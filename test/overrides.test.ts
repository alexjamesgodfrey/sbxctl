/**
 * Tests for per-sandbox timeout, idle timeout, workdir, and tightening-only egress overrides.
 */
import { describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { run as runShell } from "../src/core/host.ts"
import type { CoreSettings, SandboxPlugin } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
import { sleep } from "../src/plugins/sleep/index.ts"
import { fakeProvider } from "./fake-provider.ts"

const run = <A, E>(eff: Effect.Effect<A, E>) => Effect.runPromise(eff)

const SETTINGS: CoreSettings = {
  cpu: 2,
  memoryMiB: 4096,
  timeoutHours: 2,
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

const egressPlugin = (allow: string[]): SandboxPlugin => ({
  id: "test-egress",
  kind: "core",
  sandbox: () => ({ outbound: { only: true, allow } }),
})

const mkProfile = (
  name: string,
  provider: ReturnType<typeof fakeProvider>,
  dir: string,
  opts: Partial<ProfileConfig> = {},
): ProfileConfig => ({
  name,
  base: name,
  source: "test",
  shared: false,
  dir,
  provider: provider.definition,
  plugins: opts.plugins ?? [sleep()],
  settings: SETTINGS,
  ...opts,
})

describe("per-sandbox overrides", () => {
  test("allows both decreasing and increasing timeout and idleMinutes, and idleMinutes=0 disables idle sleep", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-ov-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("dev", provider, dir)
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      // Increase timeout (2h -> 6h) and idleMinutes (30 -> 90)
      await run(engine.up("ov-up", { timeoutSeconds: 6 * 3600, idleMinutes: 90, open: false }))
      expect(provider.requests[0]!.timeoutSeconds).toBe(6 * 3600)
      const envUp = [...provider.instances[0]!.files.values()].map((f) => f.content).join("\n")
      expect(envUp).toContain("SBX_SLEEP_IDLE_SECONDS='5400'")

      // Decrease timeout (2h -> 15m) and disable idle sleep (idleMinutes = 0)
      await run(engine.up("ov-down", { timeoutSeconds: 900, idleMinutes: 0, open: false }))
      expect(provider.requests[1]!.timeoutSeconds).toBe(900)
      const envDown = [...provider.instances[1]!.files.values()].map((f) => f.content).join("\n")
      expect(envDown).toContain("SBX_SLEEP_IDLE_SECONDS='0'")

      // plan reflects overrides
      const p = await run(engine.plan("ov-plan", { timeoutSeconds: 3600, idleMinutes: 0 }))
      expect(p.resources.timeoutHours).toBe(1)
      expect(p.resources.idleMinutes).toBe(0)
      expect(p.guest.env.SBX_SLEEP_IDLE_SECONDS).toBe("0")

      // verdict.sh treats SBX_SLEEP_IDLE_SECONDS=0 as idle (never sleeps due to inactivity)
      const verdictPath = join(import.meta.dir, "../src/plugins/sleep/guest/verdict.sh")
      const out = await runShell("bash", ["-c", `awk -v now=10000 -v booted=0 -v idle=0 -v life=0 -v ignore="" '
        BEGIN { count = split(ignore, patterns, " "); last = booted + 0; from = "woke" }
        $2 == "busy" { if (busy == "") busy = $1; next }
        $2 ~ /^[0-9]+$/ && $2 + 0 > last && $2 + 0 <= now + 60 { last = $2 + 0; from = $1 }
        END {
          if (life + 0 > 0 && now - booted >= life + 0) print "lifetime", now - booted, "-"
          else if (busy != "") print "busy", 0, busy
          else if (idle + 0 <= 0) print "idle", now - last, from
          else print (now - last >= idle + 0 ? "sleep" : "idle"), now - last, from
        }' < /dev/null`])
      expect(out.stdout.trim()).toBe("idle 10000 woke")
      // Sanity check the actual verdict.sh file has the idle <= 0 guard
      const verdictSrc = await Bun.file(verdictPath).text()
      expect(verdictSrc).toContain("else if (idle + 0 <= 0) print \"idle\"")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("refuses overrides when corresponding settings are locked", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-ov-lock-"))
    try {
      const provider = fakeProvider()
      const store = new Store(":memory:")

      const lockTimeout = mkProfile("lt", provider, dir, { locked: ["sandbox.timeout_hours"] })
      const e1 = await run(makeEngine(lockTimeout, store).pipe(Effect.provide(provider.layer)))
      await expect(run(e1.up("b1", { timeoutSeconds: 600, open: false }))).rejects.toThrow(/locks sandbox\.timeout_hours/)

      const lockWildcard = mkProfile("lw", provider, dir, { locked: ["sandbox.*"] })
      const e2 = await run(makeEngine(lockWildcard, store).pipe(Effect.provide(provider.layer)))
      await expect(run(e2.up("b2", { timeoutSeconds: 600, open: false }))).rejects.toThrow(/locks sandbox\.timeout_hours/)
      await expect(run(e2.up("b3", { idleMinutes: 5, open: false }))).rejects.toThrow(/locks idle_minutes/)
      await expect(run(e2.up("b4", { workdir: "/app", open: false }))).rejects.toThrow(/locks sandbox\.workdir/)

      const lockSleepIdle = mkProfile("ls", provider, dir, { locked: ["sleep.idle_minutes"] })
      const e3 = await run(makeEngine(lockSleepIdle, store).pipe(Effect.provide(provider.layer)))
      await expect(run(e3.up("b5", { idleMinutes: 5, open: false }))).rejects.toThrow(/locks idle_minutes/)

      const lockEgress = mkProfile("le", provider, dir, { locked: ["egress.allow"] })
      const e4 = await run(makeEngine(lockEgress, store).pipe(Effect.provide(provider.layer)))
      await expect(run(e4.up("b6", { blockNetwork: true, open: false }))).rejects.toThrow(/locks egress\.allow/)
      await expect(run(e4.up("b7", { egressAllow: ["example.com"], open: false }))).rejects.toThrow(/locks egress\.allow/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("validates and persists workdir on creation and refuses changing it on existing sandbox", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-ov-wd-"))
    try {
      const provider = fakeProvider()
      const profile = mkProfile("dev", provider, dir)
      const store = new Store(":memory:")
      const engine = await run(makeEngine(profile, store).pipe(Effect.provide(provider.layer)))

      await expect(run(engine.up("bad1", { workdir: "relative/dir", open: false }))).rejects.toThrow(/absolute path/)
      await expect(run(engine.up("bad2", { workdir: "/work/../etc", open: false }))).rejects.toThrow(/absolute path/)
      await expect(run(engine.up("bad3", { workdir: "/work/has space", open: false }))).rejects.toThrow(/absolute path/)

      await run(engine.up("wd1", { workdir: "/task/workspace/", open: false }))
      expect(store.get("wd1")!.workdir).toBe("/task/workspace")
      const files = [...provider.instances[0]!.files.values()].map((f) => f.content).join("\n")
      expect(files).toContain("SBX_WORKDIR='/task/workspace'")

      await expect(run(engine.up("wd1", { workdir: "/other", open: false }))).rejects.toThrow(/workdir is set when a sandbox is created/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("enforces tightening-only egress overrides and refuses combining blockNetwork with egressAllow", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-ov-eg-"))
    try {
      const provider = fakeProvider()
      const store = new Store(":memory:")

      // Open profile: blockNetwork and egressAllow both tighten
      const openProfile = mkProfile("open", provider, dir)
      const eOpen = await run(makeEngine(openProfile, store).pipe(Effect.provide(provider.layer)))

      await expect(run(eOpen.up("bad-eg", { blockNetwork: true, egressAllow: ["api.example.com"], open: false }))).rejects.toThrow(/cannot combine/)

      const pBlock = await run(eOpen.plan("p-block", { blockNetwork: true }))
      expect(pBlock.spec.outbound).toEqual({ only: true, allow: [] })

      const pAllow = await run(eOpen.plan("p-allow", { egressAllow: ["API.Example.COM", "10.0.0.0/8"] }))
      expect(pAllow.spec.outbound).toEqual({ only: true, allow: ["api.example.com", "10.0.0.0/8"] })

      // Restricted profile: subset allowed (including wildcard subdomain), widening refused
      const restrictedProfile = mkProfile("restricted", provider, dir, {
        plugins: [sleep(), egressPlugin(["*.example.com", "pypi.org"])],
      })
      const eRestr = await run(makeEngine(restrictedProfile, store).pipe(Effect.provide(provider.layer)))

      const pSub = await run(eRestr.plan("p-sub", { egressAllow: ["sub.example.com", "pypi.org"] }))
      expect(pSub.spec.outbound).toEqual({ only: true, allow: ["sub.example.com", "pypi.org"] })

      await expect(run(eRestr.plan("p-wide", { egressAllow: ["evil.org"] }))).rejects.toThrow(/cannot widen/)

      // Header-injection rules are stripped on blockNetwork and filtered on egressAllow; CIDR tightening works
      const hdrPlugin: SandboxPlugin = {
        id: "hdr",
        kind: "core",
        sandbox: () => ({
          egress: [
            { domain: "api.github.com", headers: { Authorization: "Bearer x" } },
            { domain: "api.example.com", headers: { Authorization: "Bearer y" } },
          ],
          outbound: { only: true, allow: ["10.0.0.0/8", "2001:db8::/32"] },
        }),
      }
      const hdrProfile = mkProfile("hdr", provider, dir, { plugins: [sleep(), hdrPlugin] })
      const eHdr = await run(makeEngine(hdrProfile, store).pipe(Effect.provide(provider.layer)))

      const pBlockHdr = await run(eHdr.plan("p-block-hdr", { blockNetwork: true }))
      expect(pBlockHdr.spec.egress).toEqual([])
      expect(pBlockHdr.spec.outbound).toEqual({ only: true, allow: [] })

      const pAllowHdr = await run(eHdr.plan("p-allow-hdr", { egressAllow: ["api.example.com", "10.1.0.0/16", "2001:db8:1::/48"] }))
      expect(pAllowHdr.spec.egress.map((r) => r.domain)).toEqual(["api.example.com"])
      expect(pAllowHdr.spec.outbound).toEqual({ only: true, allow: ["api.example.com", "10.1.0.0/16", "2001:db8:1::/48"] })

      await expect(run(eHdr.plan("p-cidr-wide", { egressAllow: ["10.0.0.0/7"] }))).rejects.toThrow(/cannot widen/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
