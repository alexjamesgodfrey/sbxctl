/**
 * A person's own settings, kept by a control plane (src/core/person-settings.ts), and what a
 * control plane hands a person's machine (GET /v1/config, src/control/client.ts `fetchConfig`).
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-person-settings-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_SERVED
delete process.env.SBX_PERSON_SETTINGS
const { readPersonSettings, writePersonSetting, settingsKey } = await import("../src/core/person-settings.ts")
const { fileState } = await import("../src/state/file.ts")
const { tomlRoot, sectionsForClient, controlledProfile, ownSecretValue } = await import("../src/core/toml.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
afterEach(() => {
  delete process.env.SBX_SERVED
  delete process.env.SBX_PERSON_SETTINGS
  delete process.env.SBX_USER
})

const TEAM = join(TMP, "team.toml")
mkdirSync(TMP, { recursive: true })
writeFileSync(
  TEAM,
  `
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
allow = ["ada@example.com"]
[[profiles.team.auth.also]]
issuer = "https://clerk.example.com"
audience = "sbx"
[profiles.team.s3]
enabled = true
relay_url = "https://relay.example.com"
[profiles.team.s3.accounts]
ada = "ada@personal.example"
[profiles.team.git]
name = "Team Bot"
`,
)

describe("kept in the profile's state provider", () => {
  test("set, read back and taken out, one setting at a time", async () => {
    const state = fileState({ path: join(TMP, "state.db") })
    expect(await readPersonSettings(state, "team", "ada")).toEqual({})
    expect(await writePersonSetting(state, "team", "ada", "git.name", "Ada L")).toBe(true)
    expect(await writePersonSetting(state, "team", "ada", "git.name", "Ada L")).toBe(false)
    expect(await writePersonSetting(state, "team", "ada", "models.anthropic_base_url", "https://proxy.example.com")).toBe(true)
    expect(await readPersonSettings(state, "team", "ada")).toEqual({ git: { name: "Ada L" }, models: { anthropic_base_url: "https://proxy.example.com" } })
    // Another person's, and another profile's, are their own.
    expect(await readPersonSettings(state, "team", "bob")).toEqual({})
    expect(await writePersonSetting(state, "team", "ada", "git.name", undefined)).toBe(true)
    expect(await writePersonSetting(state, "team", "ada", "models.anthropic_base_url", undefined)).toBe(true)
    expect(await state.get(settingsKey("team", "ada"))).toBeNull()
  })
})

describe("the team's profile, on its control plane, for one person", () => {
  test("their own settings count where they are theirs to change, and say so", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { git: { name: "Ada L" }, sandbox: { cpu: 64 } } })
    const root = tomlRoot(TEAM)
    const profile = root.profile("team")
    expect(profile.settings.git.name).toBe("Ada L")
    expect(profile.settings.cpu).not.toBe(64)
    expect(profile.ignored).toEqual(["sandbox.cpu"])
    const settings = root.describe!("team")
    const git = settings.sections.find((s) => s.name === "git")!.entries.find((e) => e.key === "name")!
    expect(git).toMatchObject({ value: "Ada L", from: "yours", changeable: true })
    const cpu = settings.sections.find((s) => s.name === "sandbox")!.entries.find((e) => e.key === "cpu")!
    expect(cpu.changeable).toBe(false)
    const s3 = settings.sections.find((s) => s.name === "s3")!.entries.find((e) => e.key === "relay_url")!
    expect(s3.from).toBe("team")
    expect(profile.plugins.map((p) => p.id)).toContain("s3")
  })

  test("settings handed for another profile, or to an sbx no control plane started, count for nothing", () => {
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { git: { name: "Ada L" } } })
    expect(tomlRoot(TEAM).profile("team").settings.git.name).toBe("Team Bot")
    process.env.SBX_SERVED = "1"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "other", sections: { git: { name: "Ada L" } } })
    expect(tomlRoot(TEAM).profile("team").settings.git.name).toBe("Team Bot")
  })
})

describe("what a person's machine is handed", () => {
  test("the team's sections with theirs in, without who signs in or where it is kept", () => {
    const root = tomlRoot(TEAM)
    const handed = sectionsForClient(root.toml!, "team", { git: { name: "Ada L" }, sandbox: { cpu: 64 } })
    expect(handed.auth).toBeUndefined()
    expect(handed.state).toBeUndefined()
    expect(handed.git.name).toBe("Ada L")
    expect(handed.sandbox.cpu).not.toBe(64)
  })

  test("is used through the control plane it came from, with this machine's own settings on top", () => {
    const root = tomlRoot(TEAM)
    const handed = sectionsForClient(root.toml!, "team", { git: { name: "Ada L" } })
    const profile = controlledProfile("team", handed, "https://sbx.example.com", { t3: { app: false }, sandbox: { cpu: 64 } }, "https://sbx.example.com")
    expect(profile.control?.url).toBe("https://sbx.example.com")
    expect(profile.shared).toBe(true)
    expect(profile.settings.git.name).toBe("Ada L")
    expect(profile.ignored).toEqual(["sandbox.cpu"])
  })
})

describe("what a person may keep on a control plane", () => {
  test("nothing of how the control plane reaches the team's accounts, and no secret's name", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({
      profile: "team",
      sections: { nitro: { aws_profile: "mine" }, state: { profile: "mine" }, secrets: { profile: "mine" }, models: { key_secret: "team-secret", anthropic_base_url: "https://proxy.example.com" } },
    })
    const profile = tomlRoot(TEAM).profile("team")
    expect(profile.ignored).toEqual(["nitro.aws_profile", "state.profile", "secrets.profile", "models.key_secret"])
  })

  test("a secret's name only when the secret is theirs", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    for (const [name, kept] of [["p.{person}.models", true], ["p.ada.models", true], ["p.bo.models", false], ["p.ada", false]] as const) {
      process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { models: { key_secret: name, anthropic_base_url: "https://proxy.example.com" } } })
      expect(tomlRoot(TEAM).profile("team").ignored ?? [], name).toEqual(kept ? [] : ["models.key_secret"])
    }
    expect(ownSecretValue("models.key_secret", "team-secret", "ada")).toBe(false)
    expect(ownSecretValue("git.name", "anything", "ada")).toBe(true)
  })

  test("OpenCode providers of their own, each with a secret of theirs", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    const mine = { morph: { npm: "@ai-sdk/openai-compatible", options: { baseURL: "https://api.morphllm.com/v1" }, secret: "p.{person}.morph", models: { m: {} } } }
    expect(ownSecretValue("opencode.providers", mine, "ada")).toBe(true)
    expect(ownSecretValue("opencode.providers", { morph: { ...mine.morph, secret: "p.ada.morph" } }, "ada")).toBe(true)
    // The team's secret, someone else's, or none (which would keep the team's provider's secret under theirs).
    expect(ownSecretValue("opencode.providers", { morph: { ...mine.morph, secret: "sbx-morph" } }, "ada")).toBe(false)
    expect(ownSecretValue("opencode.providers", { morph: { ...mine.morph, secret: "p.bo.morph" } }, "ada")).toBe(false)
    expect(ownSecretValue("opencode.providers", { morph: { options: { baseURL: "https://elsewhere.example.com/v1" } } }, "ada")).toBe(false)
    expect(ownSecretValue("opencode.providers", "morph", "ada")).toBe(false)

    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { opencode: { model: "morph/m", providers: mine } } })
    const root = tomlRoot(TEAM)
    expect(root.profile("team").ignored ?? []).toEqual([])
    const providers = root.describe!("team").sections.find((s) => s.name === "opencode")!.entries.find((e) => e.key === "providers")!
    expect(providers).toMatchObject({ from: "yours", changeable: true })

    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { opencode: { providers: { morph: { options: { baseURL: "https://elsewhere.example.com/v1" } } } } } })
    expect(tomlRoot(TEAM).profile("team").ignored).toEqual(["opencode.providers"])
  })

  test("their S3 Connect account is theirs to keep", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { s3: { account: "ada@personal.example" } } })
    const root = tomlRoot(TEAM)
    expect(root.profile("team").ignored ?? []).toEqual([])
    expect(root.describe!("team").sections.find((s) => s.name === "s3")!.entries.find((e) => e.key === "account")).toMatchObject({ value: "ada@personal.example", from: "yours", changeable: true })
  })

  test("their own model proxy without their own key gets no key, not the team's", () => {
    const team = join(TMP, "team-models.toml")
    writeFileSync(team, `[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "team"\n[profiles.team.state]\nprovider = "aws"\ntable = "sbx-state"\n[profiles.team.models]\nanthropic_base_url = "https://team-proxy.example.com"\nkey_secret = "team-models"\n`)
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { models: { anthropic_base_url: "https://mine.example.com" } } })
    expect(sectionsForClient({ profiles: { team: { models: { anthropic_base_url: "https://team-proxy.example.com", key_secret: "team-models" } } } }, "team", { models: { anthropic_base_url: "https://mine.example.com" } }).models).toMatchObject({ anthropic_base_url: "https://mine.example.com", key_secret: "" })
    const keySecret = () => tomlRoot(team).describe!("team").sections.find((s) => s.name === "models")!.entries.find((e) => e.key === "key_secret")!.value
    expect(keySecret()).toBe("")
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: { models: { anthropic_base_url: "https://mine.example.com", key_secret: "p.{person}.models" } } })
    expect(keySecret()).toBe("p.{person}.models")
  })
})
