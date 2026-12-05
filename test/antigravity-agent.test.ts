import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, SandboxContext } from "../src/core/plugin.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-antigravity-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

const { tomlRoot } = await import("../src/core/toml.ts")
const { antigravity } = await import("../src/plugins/antigravity/index.ts")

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

const emptyContext = (): SandboxContext => ({
  profile: { name: "a", base: "a", dir: join(TMP, "profile") },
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
    capabilities: new Set(),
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

describe("antigravity agent plugin", () => {
  test("is off by default in config.toml and enabled via [antigravity] enabled = true or legacy [agents] antigravity = true", () => {
    const offProfile = loadToml("off.toml", BASE_TOML).profile("a")
    expect(offProfile.plugins.filter(Boolean).map((p) => p!.id)).not.toContain("antigravity")

    const onProfile = loadToml("on.toml", `${BASE_TOML}\n[profiles.a.antigravity]\nenabled = true\n`).profile("a")
    expect(onProfile.plugins.filter(Boolean).map((p) => p!.id)).toContain("antigravity")

    const legacyProfile = loadToml("legacy-on.toml", `${BASE_TOML}\n[profiles.a.agents]\nantigravity = true\n`).profile("a")
    expect(legacyProfile.plugins.filter(Boolean).map((p) => p!.id)).toContain("antigravity")
  })

  test("registers agent, single-line image install at order 45, and guest steps/files", async () => {
    const ctx = emptyContext()
    const plugin = antigravity({ model: "gemini-3-pro" })
    expect(plugin.id).toBe("antigravity")
    expect(plugin.kind).toBe("harness")

    plugin.register!(ctx)
    expect(ctx.registry.agents).toEqual([
      {
        id: "antigravity",
        name: "Antigravity",
        command: "agy",
        model: "gemini-3-pro",
      },
    ])

    const imageLayers = plugin.image!(ctx)
    expect(imageLayers).toHaveLength(1)
    expect(imageLayers[0]!.id).toBe("antigravity")
    expect(imageLayers[0]!.order).toBe(45)
    expect(imageLayers[0]!.commands).toHaveLength(1)
    expect(imageLayers[0]!.commands[0]!).toStartWith("RUN ")
    expect(imageLayers[0]!.commands[0]!).not.toContain("\n")

    const guest = (await plugin.guest!(ctx)) as GuestContribution
    expect(guest.files).toEqual([
      expect.objectContaining({ path: "/run/sbx/antigravity/install.sh", mode: "755" }),
      expect.objectContaining({ path: "/run/sbx/antigravity/enable-t3.sh", mode: "755" }),
      expect.objectContaining({ path: "/run/sbx/person.d/antigravity.sh" }),
    ])
    expect(guest.steps).toEqual([
      expect.objectContaining({ kind: "boot", order: 27, name: "antigravity" }),
      expect.objectContaining({ kind: "off", name: "antigravity" }),
    ])
  })

  test("enable-t3.sh creates and merges providerInstances.antigravity while respecting explicit disablement", () => {
    const scriptPath = join(import.meta.dir, "../src/plugins/antigravity/guest/enable-t3.sh")

    // 1. Fresh home directory
    const home1 = join(TMP, "home1")
    mkdirSync(home1)
    const run1 = spawnSync("bash", [scriptPath, home1], { encoding: "utf8" })
    expect(run1.status).toBe(0)
    const settings1Path = join(home1, ".t3/userdata/settings.json")
    expect(existsSync(settings1Path)).toBe(true)
    expect(JSON.parse(readFileSync(settings1Path, "utf8"))).toEqual({
      providerInstances: {
        antigravity: { driver: "antigravity", enabled: true },
      },
    })

    // 2. Existing settings + existing antigravity fields preserved
    const home2 = join(TMP, "home2")
    const userdata2 = join(home2, ".t3/userdata")
    mkdirSync(userdata2, { recursive: true })
    const settings2Path = join(userdata2, "settings.json")
    writeFileSync(
      settings2Path,
      JSON.stringify({
        idleCompaction: "onReturn",
        providerInstances: {
          codex: { driver: "codex", usageAccess: "allowed" },
          antigravity: { driver: "antigravity", authMethod: "oauth-personal" },
        },
      }),
    )
    const run2 = spawnSync("bash", [scriptPath, home2], { encoding: "utf8" })
    expect(run2.status).toBe(0)
    expect(JSON.parse(readFileSync(settings2Path, "utf8"))).toEqual({
      idleCompaction: "onReturn",
      providerInstances: {
        codex: { driver: "codex", usageAccess: "allowed" },
        antigravity: { driver: "antigravity", authMethod: "oauth-personal", enabled: true },
      },
    })

    // 3. Explicit enabled = false is respected
    const home3 = join(TMP, "home3")
    const userdata3 = join(home3, ".t3/userdata")
    mkdirSync(userdata3, { recursive: true })
    const settings3Path = join(userdata3, "settings.json")
    writeFileSync(
      settings3Path,
      JSON.stringify({
        providerInstances: {
          antigravity: { driver: "antigravity", enabled: false },
        },
      }),
    )
    const run3 = spawnSync("bash", [scriptPath, home3], { encoding: "utf8" })
    expect(run3.status).toBe(0)
    expect(JSON.parse(readFileSync(settings3Path, "utf8"))).toEqual({
      providerInstances: {
        antigravity: { driver: "antigravity", enabled: false },
      },
    })
  })
})
