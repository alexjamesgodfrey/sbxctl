/**
 * The team's settings, kept by a control plane and changed there by its admins
 * (src/core/team-settings.ts): how they are layered, who may change which, and the history of
 * changes. Everything is in a scratch directory; nothing reaches a provider.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-team-settings-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const SERVED = ["SBX_SERVED", "SBX_USER", "SBX_PERSON_SETTINGS", "SBX_TEAM_SETTINGS", "SBX_PERSON_ADMIN"]
for (const name of SERVED) delete process.env[name]
const { readTeamLog, readTeamSettings, settingLayer, teamFileOnly, teamKept, teamKey, writeTeamSetting } = await import("../src/core/team-settings.ts")
const { fileState } = await import("../src/state/file.ts")
const { PERSON_ONLY, TEAM_LAYER, profileWithTeam, sectionsForClient, tomlRoot } = await import("../src/core/toml.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
afterEach(() => {
  for (const name of SERVED) delete process.env[name]
})

const TEAM = join(TMP, "team.toml")
mkdirSync(TMP, { recursive: true })
writeFileSync(
  TEAM,
  `
[defaults.sandbox]
memory = 4096
[profiles.team]
provider = "modal"
[profiles.team.modal]
profile = "team"
[profiles.team.sandbox]
cpu = 2
[profiles.team.ssh]
enabled = true
[profiles.team.git]
name = "Team Bot"
[profiles.team.state]
provider = "aws"
table = "sbx-state"
[profiles.team.auth]
provider = "oidc"
issuer = "https://auth.example.com"
client_id = "sbx"
allow = ["ada@example.com"]
admins = ["ada@example.com"]
`,
)

/** As the control plane starts a command for one person: their settings and the team's. */
const servedAs = (person: string, team: Record<string, unknown>, own: Record<string, unknown> = {}, admin = false) => {
  process.env.SBX_SERVED = "1"
  process.env.SBX_USER = person
  if (admin) process.env.SBX_PERSON_ADMIN = "1"
  process.env.SBX_TEAM_SETTINGS = JSON.stringify({ profile: "team", sections: team })
  process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: own })
}
const entry = (settings: ReturnType<NonNullable<ReturnType<typeof tomlRoot>["describe"]>>, section: string, key: string) =>
  settings.sections.find((s) => s.name === section)!.entries.find((e) => e.key === key)!

describe("layering: the file, then the team's, then a person's own", () => {
  test("the team's go over the file's, and a person's own over the team's", () => {
    servedAs("ada", { sandbox: { cpu: 8 }, git: { name: "Team Kept" }, codex: { enabled: false } }, { git: { name: "Ada L" } })
    const root = tomlRoot(TEAM)
    const profile = root.profile("team")
    expect(profile.settings.cpu).toBe(8)
    expect(profile.settings.memoryMiB).toBe(4096)
    expect(profile.settings.git.name).toBe("Ada L")
    expect(profile.plugins.map((p) => p.id)).not.toContain("codex")
    const settings = root.describe!("team")
    expect(entry(settings, "sandbox", "cpu")).toMatchObject({ value: 8, from: TEAM_LAYER })
    expect(entry(settings, "sandbox", "memory")).toMatchObject({ value: 4096, from: "team defaults" })
    expect(entry(settings, "git", "name")).toMatchObject({ value: "Ada L", from: "yours" })
    expect(TEAM_LAYER).toBe("team (control plane)")
  })

  test("a person with none of their own gets the team's; a top-level setting is the team's too", () => {
    servedAs("bo", { git: { name: "Team Kept" }, provider: "modal" })
    expect(tomlRoot(TEAM).profile("team").settings.git.name).toBe("Team Kept")
    expect(entry(tomlRoot(TEAM).describe!("team"), "", "provider")).toMatchObject({ value: "modal", from: TEAM_LAYER })
  })

  test("what stays the file's counts for nothing when it is kept anyway", () => {
    servedAs("ada", { auth: { allow: ["eve@example.com"] }, state: { table: "elsewhere" }, models: { key_secret: "team-key" }, sandbox: { cpu: 4 } })
    const profile = tomlRoot(TEAM).profile("team")
    expect(profile.settings.cpu).toBe(4)
    expect(JSON.stringify(profile.settings)).not.toContain("team-key")
    expect(tomlRoot(TEAM).describe!("team").sections.find((s) => s.name === "state")!.entries.find((e) => e.key === "table")!.value).toBe("sbx-state")
  })

  test("handed for another profile, or to an sbx no control plane started, they count for nothing", () => {
    process.env.SBX_TEAM_SETTINGS = JSON.stringify({ profile: "team", sections: { sandbox: { cpu: 8 } } })
    expect(tomlRoot(TEAM).profile("team").settings.cpu).toBe(2)
    process.env.SBX_SERVED = "1"
    process.env.SBX_TEAM_SETTINGS = JSON.stringify({ profile: "other", sections: { sandbox: { cpu: 8 } } })
    expect(tomlRoot(TEAM).profile("team").settings.cpu).toBe(2)
  })

  test("what a person's machine is handed has the team's in, under their own, and none of what stays the file's", () => {
    const file = tomlRoot(TEAM).toml!
    const handed = sectionsForClient(file, "team", { git: { name: "Ada L" } }, { sandbox: { cpu: 8 }, git: { name: "Team Kept" }, auth: { allow: ["eve@example.com"] } })
    expect(handed.sandbox.cpu).toBe(8)
    expect(handed.git.name).toBe("Ada L")
    expect(handed.auth).toBeUndefined()
    // A person's own welcome wins over the team's.
    const welcomed = sectionsForClient(file, "team", { welcome: { threads: true, enabled: false } }, { welcome: { threads: false, enabled: true } })
    expect(welcomed.welcome).toMatchObject({ threads: true, enabled: false })
    // What the control plane decides itself (which commands, which providers) it decides from the same.
    expect(profileWithTeam(file, "team", { sandbox: { cpu: 8 } }, TEAM).settings.cpu).toBe(8)
  })

  test("an admin is told which settings they may change for the team; anyone else only their own", () => {
    servedAs("ada", {}, {}, true)
    const asAdmin = tomlRoot(TEAM).describe!("team")
    expect(entry(asAdmin, "sandbox", "cpu").changeable).toBe(true)
    expect(entry(asAdmin, "state", "table").changeable).toBe(false)
    servedAs("bo", {})
    delete process.env.SBX_PERSON_ADMIN
    const asBo = tomlRoot(TEAM).describe!("team")
    expect(entry(asBo, "sandbox", "cpu").changeable).toBe(false)
    expect(entry(asBo, "git", "name").changeable).toBe(true)
  })
})

describe("who changes which", () => {
  const ask = (setting: string, admin: boolean, team = false) => settingLayer(setting, { admin, team, personOnly: PERSON_ONLY, profile: "team" })

  test("an admin's change to a setting of the team's is the team's; anyone's to one of their own is theirs", () => {
    expect(ask("sandbox.cpu", true)).toEqual({ layer: "team" })
    expect(ask("provider", true)).toEqual({ layer: "team" })
    expect(ask("codex.enabled", true)).toEqual({ layer: "team" })
    expect(ask("git.name", true)).toEqual({ layer: "person" })
    expect(ask("git.name", false)).toEqual({ layer: "person" })
  })

  test("the first-boot welcome is each person's own, unless the profile locks it", () => {
    for (const setting of ["welcome.enabled", "welcome.prompt", "welcome.threads", "welcome.starter", "welcome.script"]) {
      expect(PERSON_ONLY, setting).toContain(setting)
      expect(ask(setting, false), setting).toEqual({ layer: "person" })
      expect(ask(setting, true), setting).toEqual({ layer: "person" })
    }
    expect(settingLayer("welcome.threads", { admin: false, team: false, personOnly: PERSON_ONLY.filter((k) => k !== "welcome.threads"), profile: "team", locked: true })).toMatchObject({ refused: expect.stringContaining("locked") })
  })

  test("--team makes an admin's change to one of their own the team's", () => {
    expect(ask("git.name", true, true)).toEqual({ layer: "team" })
  })

  test("someone who is not an admin can't change the team's, with --team or without", () => {
    expect(ask("sandbox.cpu", false)).toMatchObject({ refused: expect.stringContaining("sandbox.cpu is the team's") })
    expect(ask("git.name", false, true)).toMatchObject({ refused: expect.stringContaining("only an admin") })
  })

  test("what decides who gets in, where things are kept, and which credentials and secrets are used stays the file's", () => {
    for (const setting of ["auth.allow", "auth.admins", "state.table", "secrets.provider", "cron.role_arn", "knowledge.backend", "control.url", "modal.profile", "modal.secret", "nitro.aws_profile", "github.secret", "aws.role_arn", "s3.relay_url", "models.key_secret", "models.anthropic_base_url", "egress.header", "mcp.servers", "shared", "extends"]) {
      expect(teamFileOnly(setting), setting).toBeString()
      expect(ask(setting, true, true), setting).toMatchObject({ refused: expect.stringContaining("only in team's config file") })
    }
    for (const setting of ["sandbox.cpu", "provider", "codex.enabled", "ssh.enabled", "modal.environment", "git.name"]) expect(teamFileOnly(setting), setting).toBeUndefined()
    expect(teamKept({ auth: { allow: ["x"] }, sandbox: { cpu: 8, memory: 1 }, shared: true, provider: "exe" })).toEqual({ sandbox: { cpu: 8, memory: 1 }, provider: "exe" })
  })
})

describe("kept in the profile's state provider, with a history", () => {
  test("set, changed, taken out: each change written down, newest first", async () => {
    const real = fileState({ path: join(TMP, "state.db") })
    // Each change a little after the one before, as people make them: in one millisecond their order is not kept.
    const state = { ...real, put: async (key: string, value: string, options?: { ifAbsent?: boolean }) => (key.startsWith("team-log/") && (await Bun.sleep(3)), real.put(key, value, options)) }
    expect(await readTeamSettings(state, "team")).toEqual({})
    expect(await writeTeamSetting(state, "team", "ada", "sandbox.cpu", 8)).toEqual({ changed: true, before: undefined })
    expect(await writeTeamSetting(state, "team", "ada", "sandbox.cpu", 8)).toEqual({ changed: false, before: 8 })
    expect(await writeTeamSetting(state, "team", "bo", "sandbox.cpu", 16)).toEqual({ changed: true, before: 8 })
    expect(await writeTeamSetting(state, "team", "ada", "provider", "nitro")).toMatchObject({ changed: true })
    expect(await readTeamSettings(state, "team")).toEqual({ sandbox: { cpu: 16 }, provider: "nitro" })
    // Another profile's are its own.
    expect(await readTeamSettings(state, "other")).toEqual({})
    expect(await writeTeamSetting(state, "team", "ada", "sandbox.cpu", undefined)).toEqual({ changed: true, before: 16 })
    expect(await writeTeamSetting(state, "team", "ada", "provider", undefined)).toMatchObject({ changed: true })
    expect(await state.get(teamKey("team"))).toBeNull()
    const log = await readTeamLog(state, "team")
    expect(log.map(({ person, setting, before, after }) => ({ person, setting, before, after }))).toEqual([
      { person: "ada", setting: "provider", before: "nitro", after: null },
      { person: "ada", setting: "sandbox.cpu", before: 16, after: null },
      { person: "ada", setting: "provider", before: null, after: "nitro" },
      { person: "bo", setting: "sandbox.cpu", before: 8, after: 16 },
      { person: "ada", setting: "sandbox.cpu", before: null, after: 8 },
    ])
    for (const change of log) expect(new Date(change.at).toISOString()).toBe(change.at)
    expect(await readTeamLog(state, "other")).toEqual([])
  })
})

describe("the CLI", () => {
  const SRC = resolve(import.meta.dir, "..", "src")
  const home = join(TMP, "home")
  const config = join(home, "config")
  mkdirSync(config, { recursive: true })
  writeFileSync(join(config, "config.toml"), `[profiles.work]\nprovider = "modal"\n[profiles.work.modal]\nprofile = "work"\n[profiles.work.ssh]\nenabled = true\n`)
  const sbx = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
      cwd: home,
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }

  test("--team is only for a profile from a control plane, and only for set and unset", () => {
    const set = sbx("profile", "set", "work", "sandbox.cpu", "8", "--team")
    expect(set.code).toBe(1)
    expect(set.stderr).toContain("--team is for a profile used through its control plane")
    expect(sbx("profile", "settings", "work", "--team").code).toBe(2)
  })

  test("settings --json on a control plane says, for each, where a change by the one who asked is kept", () => {
    const served = join(TMP, "served")
    mkdirSync(served, { recursive: true })
    writeFileSync(join(served, "config.toml"), readFileSync(TEAM, "utf8"))
    const as = (admin: boolean) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), "profile", "settings", "team", "--json"], {
        cwd: home,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: served, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off",
          SBX_SERVED: "1", SBX_USER: admin ? "ada" : "bo", ...(admin ? { SBX_PERSON_ADMIN: "1" } : {}),
          SBX_TEAM_SETTINGS: JSON.stringify({ profile: "team", sections: {} }), SBX_PERSON_SETTINGS: JSON.stringify({ profile: "team", sections: {} }),
        },
      })
      expect(r.status).toBe(0)
      const document = JSON.parse(r.stdout) as { admin: boolean; sections: Array<{ entries: Array<{ setting: string; scope: string | null }> }> }
      const scopes = Object.fromEntries(document.sections.flatMap((s) => s.entries.map((e) => [e.setting, e.scope])))
      return { admin: document.admin, scopes }
    }
    const ada = as(true)
    expect(ada.admin).toBe(true)
    expect([ada.scopes.provider, ada.scopes["sandbox.cpu"], ada.scopes["git.name"], ada.scopes["auth.issuer"], ada.scopes["state.table"]]).toEqual(["team", "team", "yours", null, null])
    const bo = as(false)
    expect(bo.admin).toBe(false)
    expect([bo.scopes.provider, bo.scopes["sandbox.cpu"], bo.scopes["git.name"]]).toEqual([null, null, "yours"])
    // Off a control plane, neither is said.
    const local = sbx("profile", "settings", "work", "--json")
    expect(local.code).toBe(0)
    expect(local.stdout).not.toContain('"scope"')
    expect(local.stdout).not.toContain('"admin"')
  })

  test("history needs a profile that keeps things for its team", () => {
    const history = sbx("profile", "history", "work", "--json")
    expect(history.code).toBe(1)
    expect(history.stderr).toContain("it has no [state]")
    expect(history.stdout).toBe("")
  })
})
