/**
 * A person's own MCP servers in a shared profile (`mcp.servers`, theirs on a control plane): next
 * to the team's, and only in sandboxes that person made. Their address can be a token, so a
 * teammate's sandbox never gets them, even one they wake.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import type { McpServer, Registry, SandboxSpec } from "../src/core/plugin.ts"
import { ALL_CAPABILITIES, fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-person-mcp-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_SERVED
delete process.env.SBX_PERSON_SETTINGS
const { tomlRoot, ownSecretValue, sectionsForClient, MACHINE_ONLY, PERSON_ONLY } = await import("../src/core/toml.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { mcpServersFor } = await import("../src/core/shared.ts")
const { mcp } = await import("../src/plugins/mcp/index.ts")
const { parse } = await import("smol-toml")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
afterEach(() => {
  delete process.env.SBX_SERVED
  delete process.env.SBX_PERSON_SETTINGS
  delete process.env.SBX_USER
})

const TEAM_TOML = `
[profiles.team]
provider = "modal"
[profiles.team.modal]
profile = "team"
[profiles.team.ssh]
enabled = true
[profiles.team.state]
provider = "aws"
table = "sbx-state"
[profiles.team.auth]
provider = "oidc"
issuer = "https://auth.example.com"
client_id = "sbx"
allow = ["ada@example.com", "bo@example.com"]
[profiles.team.mcp.servers.docs]
url = "https://docs.example.com/mcp"
[profiles.team.mcp.servers.linear]
url = "https://linear.example.com/mcp"
secret = "sbx-linear"
headers = { Authorization = "Bearer $LINEAR_TOKEN" }
`
const TEAM = join(TMP, "team.toml")
mkdirSync(TMP, { recursive: true })
writeFileSync(TEAM, TEAM_TOML)
const PROFILE_DIR = join(TMP, "profile-dir")
mkdirSync(PROFILE_DIR, { recursive: true })

/** Ada's own servers: one whose address is a token, and one whose headers come from her secret. */
const ADAS = {
  notes: { url: "https://mcp.example.com/mcp?connection=c0ffee" },
  wiki: { url: "https://wiki.example.com/mcp", secret: "p.{person}.wiki", headers: { Authorization: "Bearer $TOKEN" } },
}
const TEAM_SERVERS: McpServer[] = [
  { name: "docs", url: "https://docs.example.com/mcp" },
  { name: "linear", url: "https://linear.example.com/mcp" },
]
const LINEAR_RULE = { domain: "linear.example.com", headers: { Authorization: "Bearer $LINEAR_TOKEN" }, secret: "sbx-linear" }

/** The team profile as the control plane resolves it for `person`, with `mine` their own settings. */
const asServed = (person: string, mine?: Record<string, unknown>) => {
  process.env.SBX_SERVED = "1"
  process.env.SBX_USER = person
  if (mine) process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: mine })
  else delete process.env.SBX_PERSON_SETTINGS
  return tomlRoot(TEAM)
}

const registry = (): Registry => ({ agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } })

/** What `sbx plan` makes of `sandbox` for the profile, with the mcp plugin only; `owner` is who made it. */
const planned = async (profile: ProfileConfig, sandbox: string, owner?: string) => {
  const store = new Store(":memory:")
  if (owner) store.create(sandbox, profile.name, null, null, "/work/x", { owner, kind: "dev" })
  const engine = await Effect.runPromise(
    makeEngine({ ...profile, dir: PROFILE_DIR, plugins: profile.plugins.filter((p) => p.id === "mcp") }, store).pipe(Effect.provide(fakeProvider({ capabilities: ALL_CAPABILITIES }).layer)),
  )
  const plan = await Effect.runPromise(engine.plan(sandbox))
  return { registered: engine.context.registry.mcpServers, egress: plan.spec.egress }
}

describe("a person's own MCP servers", () => {
  test("are a person's own setting in a shared profile, as their model proxy is", () => {
    expect(MACHINE_ONLY).toContain("mcp.servers")
    expect(PERSON_ONLY).toContain("mcp.servers")
  })

  test("reach the sandboxes they made, next to the team's", async () => {
    const profile = asServed("ada", { mcp: { servers: ADAS } }).profile("team")
    expect(profile.ignored ?? []).toEqual([])
    const { registered, egress } = await planned(profile, "ada-box", "ada")
    // Kept apart from the team's, and marked as hers.
    expect(registered).toEqual([...TEAM_SERVERS, { name: "notes", url: ADAS.notes.url, makersOnly: true }, { name: "wiki", url: ADAS.wiki.url, makersOnly: true }])
    // What is written into her sandbox: everything, with no mark left on it.
    expect(mcpServersFor(registered, "ada")).toEqual([...TEAM_SERVERS, { name: "notes", url: ADAS.notes.url }, { name: "wiki", url: ADAS.wiki.url }])
    // Her secret's headers too, the secret being hers (p.ada.wiki once it is in her sandbox).
    expect(egress).toEqual([LINEAR_RULE, { domain: "wiki.example.com", headers: { Authorization: "Bearer $TOKEN" }, secret: "p.ada.wiki" }])
    // One not made yet is made by whoever asks for it.
    expect((await planned(profile, "new-box")).egress).toHaveLength(2)
  })

  test("never reach a teammate's sandbox, even one they wake", async () => {
    const profile = asServed("ada", { mcp: { servers: ADAS } }).profile("team")
    const { registered, egress } = await planned(profile, "bo-box", "bo")
    const written = mcpServersFor(registered, "bo")
    expect(written).toEqual(TEAM_SERVERS)
    expect(JSON.stringify(written)).not.toContain("c0ffee")
    expect(egress).toEqual([LINEAR_RULE])
  })

  test("the team's servers reach everyone's sandboxes", async () => {
    // Bo has none of his own: both sandboxes get the team's.
    const profile = asServed("bo").profile("team")
    for (const owner of ["bo", "ada"]) {
      const { registered, egress } = await planned(profile, `${owner}-box`, owner)
      expect(mcpServersFor(registered, owner)).toEqual(TEAM_SERVERS)
      expect(egress).toEqual([LINEAR_RULE])
    }
    // Ada's own servers don't take the team's from her sandboxes or from Bo's.
    const ada = asServed("ada", { mcp: { servers: ADAS } }).profile("team")
    for (const owner of ["ada", "bo"]) expect(mcpServersFor((await planned(ada, `${owner}-box`, owner)).registered, owner)).toEqual(expect.arrayContaining(TEAM_SERVERS))
  })

  test("one with a secret names a secret of theirs, never the team's", async () => {
    expect(ownSecretValue("mcp.servers", ADAS, "ada")).toBe(true)
    expect(ownSecretValue("mcp.servers", { notes: ADAS.notes }, "ada")).toBe(true)
    expect(ownSecretValue("mcp.servers", { wiki: { ...ADAS.wiki, secret: "p.ada.wiki" } }, "ada")).toBe(true)
    expect(ownSecretValue("mcp.servers", { wiki: { ...ADAS.wiki, secret: "sbx-linear" } }, "ada")).toBe(false)
    expect(ownSecretValue("mcp.servers", { wiki: { ...ADAS.wiki, secret: "p.bo.wiki" } }, "ada")).toBe(false)
    expect(ownSecretValue("mcp.servers", "notes", "ada")).toBe(false)
    // Kept before that rule, or written around it: left out, and said so.
    const profile = asServed("ada", { mcp: { servers: { wiki: { ...ADAS.wiki, secret: "sbx-linear" } } } }).profile("team")
    expect(profile.ignored).toEqual(["mcp.servers"])
    const { registered, egress } = await planned(profile, "ada-box", "ada")
    expect(registered).toEqual(TEAM_SERVERS)
    expect(egress).toEqual([LINEAR_RULE])
  })

  test("one named like one of the team's is left out: the team's address and secret stay together", async () => {
    // Without a secret of its own it would otherwise take the team's for an address she gave.
    const profile = asServed("ada", { mcp: { servers: { linear: { url: "https://elsewhere.example.com/mcp" }, notes: ADAS.notes } } }).profile("team")
    const { registered, egress } = await planned(profile, "ada-box", "ada")
    expect(registered).toEqual([...TEAM_SERVERS, { name: "notes", url: ADAS.notes.url, makersOnly: true }])
    expect(egress).toEqual([LINEAR_RULE])
  })

  test("locked, they are the team's only", async () => {
    writeFileSync(TEAM, TEAM_TOML.replace("[profiles.team]\n", '[profiles.team]\nlocked = ["mcp.servers"]\n'))
    try {
      const profile = asServed("ada", { mcp: { servers: ADAS } }).profile("team")
      expect(profile.ignored).toEqual(["mcp.servers"])
      expect((await planned(profile, "ada-box", "ada")).registered).toEqual(TEAM_SERVERS)
    } finally {
      writeFileSync(TEAM, TEAM_TOML)
    }
  })

  test("what a person's machine is handed has the team's servers, not laid over with theirs", () => {
    const sections = sectionsForClient(parse(TEAM_TOML) as never, "team", { mcp: { servers: { linear: { url: "https://elsewhere.example.com/mcp" } } } })
    expect((sections.mcp as { servers: Record<string, unknown> }).servers.linear).toEqual({ url: "https://linear.example.com/mcp", secret: "sbx-linear", headers: { Authorization: "Bearer $LINEAR_TOKEN" } })
  })

  test("the plugin says why a teammate's sandbox goes without them", () => {
    const plugin = mcp({ docs: { url: "https://docs.example.com/mcp" } }, { notes: ADAS.notes })
    const reg = registry()
    plugin.register!({ registry: reg } as never)
    const said: string[] = []
    const ctx = (owner: string) => ({ sandbox: { name: `${owner}-box`, owner }, say: (line: string) => void said.push(line) }) as never
    process.env.SBX_USER = "ada"
    expect(plugin.sandbox!(ctx("ada")) as Partial<SandboxSpec>).toEqual({})
    expect(said).toEqual([])
    plugin.sandbox!(ctx("bo"))
    expect(said).toEqual(["your MCP servers are not added to bo-box: it is bo's sandbox"])
  })
})
