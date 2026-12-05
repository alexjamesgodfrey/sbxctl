import { afterAll, describe, expect, spyOn, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import type { CommandContext, GuestContribution, SandboxContext } from "../src/core/plugin.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-sessions-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

const { tomlRoot } = await import("../src/core/toml.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { sessions } = await import("../src/plugins/sessions/index.ts")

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

const emptySandboxCtx = (): SandboxContext => ({
  profile: { name: "a", base: "a", dir: TMP },
  settings: {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 24,
    idleMinutes: 30,
    keepSnapshots: 1,
    git: { name: "", email: "" },
    welcome: { enabled: false, prompt: "" },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  },
  provider: {
    name: "fake",
    description: "Fake",
    app: "sbx",
    capabilities: new Set(["volumes"]),
    hasSecret: async () => false,
    putSecret: async () => {},
    readSecret: async () => ({}),
    identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
  },
  registry: {
    agents: [],
    mcpServers: [],
    lends: [],
    forwards: [],
    clientPorts: [],
    edge: { domains: [], hosts: [], secrets: [] },
  },
  say: () => {},
  sandbox: {
    name: "sbx-1",
    repo: null,
    branch: null,
    workdir: "/work/app",
    repos: [],
    firstBoot: true,
    kind: "dev",
    owner: "alice",
  },
  state: { get: () => ({}), set: () => {} },
  local: { get: () => ({}), set: () => {} },
  planning: true,
})

describe("sessions plugin", () => {
  test("is off by default in config.toml and enabled when [sessions] enabled = true", () => {
    const offProfile = loadToml("off.toml", BASE_TOML).profile("a")
    expect(offProfile.plugins.filter(Boolean).map((p) => p!.id)).not.toContain("sessions")

    const onProfile = loadToml(
      "on.toml",
      `${BASE_TOML}\n[profiles.a.sessions]\nenabled = true\nvolume = "team-sessions"\nmount_path = "/srv/t3-sessions"\n`,
    ).profile("a")
    expect(onProfile.plugins.filter(Boolean).map((p) => p!.id)).toContain("sessions")
    expect(onProfile.plugins.find((p) => p?.id === "sessions")?.sandbox?.(emptySandboxCtx())).toEqual({
      volumes: [{ name: "team-sessions", mountPath: "/srv/t3-sessions", version: 2 }],
      env: { T3CODE_SHARED_SESSIONS_DIR: "/srv/t3-sessions" },
    })
  })

  test("emits guest boot and stop steps and valid bash syntax", async () => {
    const plugin = sessions()
    expect(plugin.requires).toEqual(["volumes"])
    const g = (await plugin.guest!(emptySandboxCtx())) as GuestContribution
    expect(g.steps?.map((s) => `${s.kind}:${s.order}:${s.name}`)).toEqual(["boot:22:sessions", "stop:20:sessions"])

    const dir = join(import.meta.dir, "../src/plugins/sessions/guest")
    for (const file of ["boot.sh", "stop.sh"]) {
      const check = spawnSync("bash", ["-n", join(dir, file)], { encoding: "utf8" })
      expect(check.status, `${file}: ${check.stderr}`).toBe(0)
    }
  })

  test("engine.plan merges volume mount specs and sets T3CODE_SHARED_SESSIONS_DIR", async () => {
    const provider = fakeProvider()
    const profile: ProfileConfig = {
      name: "dev",
      base: "dev",
      source: join(TMP, "on.toml"),
      shared: false,
      dir: TMP,
      provider: provider.definition,
      plugins: [sessions()],
      settings: emptySandboxCtx().settings,
    }
    const store = new Store(join(TMP, "engine-store.sqlite"))
    const plan = await Effect.runPromise(
      Effect.gen(function* () {
        const engine = yield* makeEngine(profile, store)
        return yield* engine.plan("api")
      }).pipe(Effect.provide(provider.layer)),
    )
    expect(plan.spec.volumes).toEqual([{ name: "sbx-t3-sessions", mountPath: "/mnt/t3-sessions", version: 2 }])
    expect(plan.spec.env.T3CODE_SHARED_SESSIONS_DIR).toBe("/mnt/t3-sessions")
  })

  test("doctor reports ok when ensureVolume succeeds and fix when missing/failing", async () => {
    const plugin = sessions({ volume: "vol-1", mountPath: "/mnt/sessions" })
    const okCtx = {
      ...emptySandboxCtx(),
      provider: {
        ...emptySandboxCtx().provider,
        ensureVolume: async () => {},
      },
    }
    expect(await plugin.doctor!(okCtx)).toEqual([{ level: "ok", label: "sessions volume vol-1 (mounted at /mnt/sessions)" }])

    const failCtx = {
      ...emptySandboxCtx(),
      provider: {
        ...emptySandboxCtx().provider,
        ensureVolume: async () => {
          throw new Error("boom")
        },
      },
    }
    expect(await plugin.doctor!(failCtx)).toEqual([{ level: "fix", label: "sessions volume vol-1", fix: "boom" }])
  })

  test("sessions info, sync, and reload commands invoke provider hooks cleanly", async () => {
    const plugin = sessions({ volume: "sbx-t3-sessions", mountPath: "/mnt/t3-sessions" })
    const syncCalls: Array<Record<string, unknown>> = []
    let reloadCount = 0
    const logged: string[] = []
    const logSpy = spyOn(console, "log").mockImplementation((...args: unknown[]) => void logged.push(args.join(" ")))
    try {
      const cmdCtx: CommandContext = {
        ...emptySandboxCtx(),
        provider: {
          ...emptySandboxCtx().provider,
          syncVolumeDir: async (opts) => {
            syncCalls.push({ ...opts })
            return { uploaded: [opts.ownEnvId ?? ""], downloaded: ["env-remote"] }
          },
        },
        open: async () => null,
        reloadAwakeVolumes: async () => {
          reloadCount += 1
          return ["sbx-a"]
        },
      }

      const infoCmd = plugin.commands!.find((c) => c.name === "sessions info")!
      await infoCmd.run(cmdCtx, { values: { json: true }, positionals: [] })
      expect(JSON.parse(logged.pop()!)).toEqual({
        enabled: true,
        profile: "a",
        volume: "sbx-t3-sessions",
        mountPath: "/mnt/t3-sessions",
      })

      const syncCmd = plugin.commands!.find((c) => c.name === "sessions sync")!
      await syncCmd.run(cmdCtx, {
        values: { dir: join(TMP, "mirror"), "own-env": "mac-env", json: true },
        positionals: [],
      })
      expect(syncCalls).toEqual([
        {
          volume: "sbx-t3-sessions",
          version: 2,
          localDir: join(TMP, "mirror"),
          ownEnvId: "mac-env",
          pushOnly: false,
          pullOnly: false,
        },
      ])
      expect(reloadCount).toBe(1)
      expect(JSON.parse(logged.pop()!)).toEqual({
        ok: true,
        volume: "sbx-t3-sessions",
        localDir: join(TMP, "mirror"),
        uploaded: ["mac-env"],
        downloaded: ["env-remote"],
        reloaded: ["sbx-a"],
      })

      await expect(syncCmd.run(cmdCtx, { values: { "push-only": true, "pull-only": true }, positionals: [] })).rejects.toThrow(
        "cannot pass both --push-only and --pull-only",
      )
    } finally {
      logSpy.mockRestore()
    }
  })
})
