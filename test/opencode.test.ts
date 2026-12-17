/**
 * The OpenCode plugin: the providers it writes into OpenCode's config, where their keys are added,
 * that both reach only sandboxes you made, and what a shared repo profile lets you set.
 */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Registry, SandboxContext } from "../src/core/plugin.ts"
import { SANDBOX_ONLY_KEYS } from "../src/core/repo.ts"
import { account } from "../src/core/shared.ts"
import { DEFAULTS, MACHINE_ONLY } from "../src/core/toml.ts"
import { opencode, PLACEHOLDER_KEY } from "../src/plugins/opencode/index.ts"

const MORPH = {
  npm: "@ai-sdk/openai-compatible",
  name: "Morph",
  options: { baseURL: "https://api.morphllm.com/v1" },
  secret: "sbx-morph",
  models: { "morph-kimik3": { name: "Kimi K3 (Morph)", tool_call: true } },
}

const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })
/** A plugin's own data about one sandbox, as the state database keeps it. */
const data = () => {
  let kept: Record<string, unknown> = {}
  return { get: () => kept, set: (patch: Record<string, unknown>) => void (kept = { ...kept, ...patch }) }
}
const sandboxCtx = (owner: string, state = data()) => ({ registry: registry(), sandbox: { name: "s", owner }, state, planning: false, say: () => {} }) as unknown as SandboxContext
const guestConfig = async (plugin: ReturnType<typeof opencode>, owner: string) => {
  const guest = (await Promise.resolve(plugin.guest!(sandboxCtx(owner)))) as { files: Array<{ path: string; content: string }> }
  return JSON.parse(guest.files.find((f) => f.path === "/run/sbx/opencode/config.json")!.content)
}

describe("opencode", () => {
  test("is an agent T3 and Rex know, started with the welcome prompt as --prompt", () => {
    const ctx = { registry: registry() } as never as { registry: Registry }
    opencode({ model: "morph/morph-kimik3" }).register!(ctx as never)
    expect(ctx.registry.agents).toEqual([{ id: "opencode", name: "OpenCode", command: "opencode --prompt", model: "morph/morph-kimik3" }])
  })

  test("your providers go into OpenCode's config with a placeholder for the key, and the key is added at the egress", async () => {
    const plugin = opencode({ model: "morph/morph-kimik3", providers: { morph: MORPH } })
    expect(plugin.requires).toEqual(["egress.headerInjection", "secrets"])
    const config = await guestConfig(plugin, account())
    expect(config.model).toBe("morph/morph-kimik3")
    expect(config.provider.morph.secret).toBeUndefined()
    expect(config.provider.morph.options).toEqual({ baseURL: "https://api.morphllm.com/v1", apiKey: PLACEHOLDER_KEY })
    expect(config.provider.morph.models).toEqual(MORPH.models)
    expect(config.enabled_providers).toEqual(["morph"])
    const spec = (await Promise.resolve(plugin.sandbox!(sandboxCtx(account())))) as { egress: unknown }
    expect(spec.egress).toEqual([{ domain: "api.morphllm.com", secret: "sbx-morph", headers: { Authorization: "Bearer $API_KEY" } }])
  })

  test("a teammate's sandbox gets neither your providers nor your key", async () => {
    const plugin = opencode({ model: "morph/morph-kimik3", providers: { morph: MORPH } })
    expect(await guestConfig(plugin, "someone-else")).toEqual({})
    expect(await Promise.resolve(plugin.sandbox!(sandboxCtx("someone-else")))).toEqual({})
  })

  test("it keeps its maker's: woken by someone with none of their own, it is made the same", async () => {
    const state = data()
    const maker = account()
    const yours = opencode({ model: "morph/morph-kimik3", providers: { morph: MORPH } })
    const config = JSON.parse(((await Promise.resolve(yours.guest!(sandboxCtx(maker, state)))) as { files: Array<{ path: string; content: string }> }).files[0]!.content)
    const spec = await Promise.resolve(yours.sandbox!(sandboxCtx(maker, state)))
    process.env.SBX_USER = "cron"
    try {
      const bare = opencode({})
      expect(JSON.parse(((await Promise.resolve(bare.guest!(sandboxCtx(maker, state)))) as { files: Array<{ path: string; content: string }> }).files[0]!.content)).toEqual(config)
      expect(await Promise.resolve(bare.sandbox!(sandboxCtx(maker, state)))).toEqual(spec)
    } finally {
      delete process.env.SBX_USER
    }
  })

  test("a provider without a secret is written as it is, and needs nothing of the provider", async () => {
    const local = { npm: "@ai-sdk/openai-compatible", options: { baseURL: "http://127.0.0.1:8080/v1" } }
    const plugin = opencode({ providers: { local } })
    expect(plugin.requires).toBeUndefined()
    expect((await guestConfig(plugin, account())).provider.local).toEqual(local)
  })

  test("uses the latest release for images and boots unless the profile pins one", async () => {
    for (const [version, release] of [[undefined, "latest/download"], ["2.4.4", "download/v2.4.4"]] as const) {
      const plugin = version ? opencode({ version }) : opencode()
      expect(plugin.image!({} as never)[0]!.commands[0]).toContain(`/releases/${release}/`)
      const guest = await Promise.resolve(plugin.guest!(sandboxCtx(account()))) as GuestContribution
      expect(guest?.env).toMatchObject({ SBX_OPENCODE_VERSION: version ?? "latest", SBX_OPENCODE_RELEASE: release })
      const bootStep = guest.steps!.find((s) => s.kind === "boot")!.script
      const postStep = guest.steps!.find((s) => s.kind === "post")!
      expect(bootStep).not.toContain("SBX_FIRST_BOOT")
      expect(postStep.name).toBe("opencode-refresh")
      expect(postStep.script).toContain("SBX_FIRST_BOOT")
      expect(postStep.script).toContain("/run/sbx/stopping")
      expect(postStep.script).toContain("mv -f")
    }
  })

  test("refuses what it can't use, saying what it wants", () => {
    expect(() => opencode({ model: "kimik3" })).toThrow('model is "provider/model"')
    expect(() => opencode({ version: "next" })).toThrow("version is a release")
    expect(() => opencode({ providers: { morph: { ...MORPH, options: {} } } })).toThrow("needs options.baseURL")
    expect(() => opencode({ providers: { "a b": {} } })).toThrow("a provider's name")
  })

  test("in a shared profile, the repo turns it on and the providers and model are yours", () => {
    expect(DEFAULTS.opencode).toMatchObject({ enabled: false })
    expect(SANDBOX_ONLY_KEYS.opencode).toEqual(["enabled", "version"])
    expect(MACHINE_ONLY).toContain("opencode.providers")
    expect(MACHINE_ONLY).toContain("opencode.model")
  })
})

describe("config.sh", () => {
  const script = join(import.meta.dir, "../src/plugins/opencode/guest/config.sh")
  const run = (dir: string, want: object, mcp: object[]) => {
    writeFileSync(join(dir, "want.json"), JSON.stringify(want))
    writeFileSync(join(dir, "mcp.json"), JSON.stringify(mcp))
    const r = spawnSync("bash", [script, join(dir, "home")], { env: { ...process.env, SBX_OPENCODE_JSON: join(dir, "want.json"), SBX_MCP_JSON: join(dir, "mcp.json") }, encoding: "utf8" })
    expect(r.stderr).toBe("")
    return JSON.parse(readFileSync(join(dir, "home/.config/opencode/opencode.json"), "utf8"))
  }

  test("merges sbx's part into the account's config, keeps yours, and takes out what sbx no longer sets", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-opencode-"))
    mkdirSync(join(dir, "home/.config/opencode"), { recursive: true })
    writeFileSync(join(dir, "home/.config/opencode/opencode.json"), JSON.stringify({ theme: "x", provider: { mine: { a: 1 } } }))
    const first = run(dir, { model: "morph/m", provider: { morph: { options: { apiKey: PLACEHOLDER_KEY } } }, enabled_providers: ["morph"] }, [
      { name: "browse", command: "browse", args: ["mcp"], env: { A: "1" } },
      { name: "remote", url: "https://x/mcp", headers: { H: "v" } },
    ])
    expect(first).toEqual({
      theme: "x",
      model: "morph/m",
      enabled_providers: ["morph"],
      provider: { mine: { a: 1 }, morph: { options: { apiKey: PLACEHOLDER_KEY } } },
      mcp: { servers: { browse: { type: "local", command: ["browse", "mcp"], environment: { A: "1" } }, remote: { type: "remote", url: "https://x/mcp", headers: { H: "v" } } } },
    })
    expect(run(dir, {}, [])).toEqual({ theme: "x", provider: { mine: { a: 1 } } })
  })
})
