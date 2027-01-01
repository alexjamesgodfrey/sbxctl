import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { Store } from "../src/core/state.ts"
import { fakeProvider } from "./fake-provider.ts"

describe("streaming and TTL hardening (PR #291)", () => {
  test("readFileStream fallback uses pipefail, fullblock, and tracked byte offset", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-stream-fb-"))
    try {
      const seen: string[] = []
      const payload = Buffer.from("hello streaming world")
      const provider = fakeProvider({
        exec: (cmd) => {
          seen.push(cmd)
          if (cmd.includes("cat /run/sbx/state")) return { stdout: "ready\n" }
          if (cmd.includes("if [ -d")) return { code: 0 }
          if (cmd.includes("dd if=")) {
            if (cmd.includes("skip=0 ")) return { code: 0, stdout: payload.toString("base64") }
            return { code: 0, stdout: "" }
          }
          return { code: 0 }
        },
      })
      const profile: ProfileConfig = {
        name: "t",
        base: "t",
        source: "test",
        shared: false,
        dir,
        provider: provider.definition,
        plugins: [],
        settings: {
          cpu: 2,
          memoryMiB: 4096,
          timeoutHours: 24,
          idleMinutes: 30,
          keepSnapshots: 2,
          git: { name: "Test", email: "test@example.com" },
          welcome: { enabled: false, prompt: "" },
          repos: [],
          repoPanes: {},
          image: [],
          ports: [],
          preview: {},
        },
      }
      const store = new Store(":memory:")
      const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))
      await Effect.runPromise(engine.up("s1", { open: false }))
      const stream = await Effect.runPromise(engine.readFileStream("s1", "/tmp/a.txt").pipe(Effect.provide(provider.layer)))
      const reader = stream.getReader()
      const chunks: Uint8Array[] = []
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        chunks.push(value)
      }
      expect(Buffer.concat(chunks)).toEqual(payload)
      const ddCmd = seen.find((c) => c.includes("dd if="))!
      expect(ddCmd).toContain("set -o pipefail")
      expect(ddCmd).toContain("iflag=skip_bytes,count_bytes,fullblock")
      expect(ddCmd).toContain("skip=0")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("expired TTL sandbox refuses to boot", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-exp-"))
    try {
      const provider = fakeProvider()
      const profile: ProfileConfig = {
        name: "t",
        base: "t",
        source: "test",
        shared: false,
        dir,
        provider: provider.definition,
        plugins: [],
        settings: {
          cpu: 2,
          memoryMiB: 4096,
          timeoutHours: 24,
          idleMinutes: 30,
          keepSnapshots: 2,
          git: { name: "Test", email: "test@example.com" },
          welcome: { enabled: false, prompt: "" },
          repos: [],
          repoPanes: {},
          image: [],
          ports: [],
          preview: {},
        },
      }
      const store = new Store(":memory:")
      store.put({
        name: "old",
        profile: "t",
        repo: null,
        branch: null,
        workdir: "/work",
        status: "asleep",
        instanceId: null,
        snapshotId: "snap-1",
        snapshotHistory: ["snap-1"],
        createdAt: 1,
        wokeAt: null,
        sleptAt: 2,
        plugins: { core: { expires_at: 1000 } },
        kind: "dev",
        owner: "",
        rev: 0,
      })
      const engine = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))
      await expect(Effect.runPromise(engine.up("old", { open: false }))).rejects.toThrow(/TTL has expired/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
