/**
 * Tests for declarative per-task custom images (`buildCustomImage`, `rmCustomImage`, `[image] ad_hoc`, `UpOptions.image`).
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import type { CoreSettings } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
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

describe("custom per-task images", () => {
  test("builds once, caches by hash, distinguishes specs, removes from cache, and boots with prebuilt ID", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-img-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("img", provider, dir)
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      const first = await run(
        engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo hi", "WORKDIR /task"] }),
      )
      expect(first.cached).toBe(false)
      expect(first.provider).toBe(provider.definition.name)
      expect(provider.builds.length).toBe(1)

      // Repeat hits cache without calling provider.buildImage again
      const second = await run(
        engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo hi", "WORKDIR /task"] }),
      )
      expect(second.cached).toBe(true)
      expect(second.imageId).toBe(first.imageId)
      expect(second.hash).toBe(first.hash)
      expect(provider.builds.length).toBe(1)

      // Different command produces a new hash & build
      const third = await run(
        engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo bye"] }),
      )
      expect(third.cached).toBe(false)
      expect(third.hash).not.toBe(first.hash)
      expect(provider.builds.length).toBe(2)

      // up with string image ID uses prebuilt directly
      await run(engine.up("img-str", { image: first.imageId, open: false }))
      const req1 = provider.requests[0]!.image
      expect("spec" in req1 && req1.spec.prebuilt).toBe(first.imageId)

      // up with CustomImageSpec hits cache & boots with prebuilt image ID
      await run(engine.up("img-spec", { image: { base: "python:3.12-slim", commands: ["RUN echo bye"] }, open: false }))
      const req2 = provider.requests[1]!.image
      expect("spec" in req2 && req2.spec.prebuilt).toBe(third.imageId)

      // rmCustomImage removes from local cache
      const removed = await run(engine.rmCustomImage(first.imageId))
      expect(removed.removed).toBe(true)
      const rebuilt = await run(
        engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo hi", "WORKDIR /task"] }),
      )
      expect(rebuilt.cached).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("validates Dockerfile allowlist, enforces [image] ad_hoc = false, and refuses providers without images", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-img-val-"))
    try {
      const provider = fakeProvider()
      const store = new Store(":memory:")
      const engine = await run(makeEngine(mkProfile("img", provider, dir), store).pipe(Effect.provide(provider.layer)))

      await expect(
        run(engine.buildCustomImage({ commands: ["COPY . /app"] })),
      ).rejects.toThrow(/starts with RUN, ENV, WORKDIR, ARG, SHELL or USER/)
      await expect(
        run(engine.buildCustomImage({ commands: ["FROM ubuntu:24.04"] })),
      ).rejects.toThrow(/starts with RUN, ENV, WORKDIR, ARG, SHELL or USER/)
      await expect(
        run(engine.buildCustomImage({ commands: ["ADD https://example.com/a /a"] })),
      ).rejects.toThrow(/starts with RUN, ENV, WORKDIR, ARG, SHELL or USER/)

      // ad_hoc = false refuses custom specs while allowing profile default
      const lockedEngine = await run(
        makeEngine(mkProfile("no-adhoc", provider, dir, { ...SETTINGS, adHocImages: false }), store).pipe(
          Effect.provide(provider.layer),
        ),
      )
      await expect(
        run(lockedEngine.buildCustomImage({ base: "ubuntu:24.04", commands: ["RUN true"] })),
      ).rejects.toThrow(/ad_hoc = false/)
      const profDefault = await run(lockedEngine.buildCustomImage({}))
      expect(profDefault.cached).toBe(false)

      // Provider lacking "images" capability fails clearly
      const noImg = fakeProvider({ capabilities: ALL_CAPABILITIES.filter((c) => c !== "images") })
      const noImgEngine = await run(makeEngine(mkProfile("noimg", noImg, dir), store).pipe(Effect.provide(noImg.layer)))
      await expect(run(noImgEngine.buildCustomImage({ commands: ["RUN true"] }))).rejects.toThrow(/no images/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("rmCustomImage never deletes unknown snapshots, hashes baseSteps/prebuilt, and merges concurrent builds", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-img-sec-"))
    try {
      const provider = fakeProvider()
      provider.snapshots.add("victim-snap-1")
      const store = new Store(":memory:")
      const engine = await run(makeEngine(mkProfile("img", provider, dir), store).pipe(Effect.provide(provider.layer)))

      // Unknown image ID must NOT invoke deleteSnapshot
      const unknownRm = await run(engine.rmCustomImage("victim-snap-1"))
      expect(unknownRm).toEqual({ imageId: "victim-snap-1", removed: false })
      expect(provider.deletedSnapshots).not.toContain("victim-snap-1")
      expect(provider.snapshots.has("victim-snap-1")).toBe(true)

      // Different base steps produce different hashes
      const e2 = await run(
        makeEngine(mkProfile("img", provider, dir, { ...SETTINGS, image: ["RUN echo step-change"] }), store).pipe(
          Effect.provide(provider.layer),
        ),
      )
      const [b1, b2] = await Promise.all([
        run(engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo a"] })),
        run(engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo b"] })),
      ])
      const b3 = await run(e2.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo a"] }))
      expect(b1.hash).not.toBe(b2.hash)
      expect(b1.hash).not.toBe(b3.hash)

      // Both concurrent entries survive in cache
      const hit1 = await run(engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo a"] }))
      const hit2 = await run(engine.buildCustomImage({ base: "python:3.12-slim", commands: ["RUN echo b"] }))
      expect(hit1.cached).toBe(true)
      expect(hit2.cached).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
