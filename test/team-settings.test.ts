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
const SERVED = ["SBX_SERVED", "SBX_USER", "SBX_PERSON_SETTINGS", "SBX_PERSON_ADMIN"]
for (const name of SERVED) delete process.env[name]
const { adminOnly } = await import("../src/core/team-settings.ts")
const { fileState } = await import("../src/state/file.ts")
const { PERSON_ONLY, sectionsForClient, tomlRoot } = await import("../src/core/toml.ts")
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
`,
)

/** As the control plane starts a command for one person: with their own settings. */
const servedAs = (person: string, own: Record<string, unknown> = {}) => {
  process.env.SBX_SERVED = "1"
  process.env.SBX_USER = person
  process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: own })
}

describe("layering: a profile's settings, then a person's own", () => {
  test("a person's own go over the profile's, for them alone", () => {
    servedAs("ada", { git: { name: "Ada L" }, sandbox: { cpu: 64 } })
    const ada = tomlRoot(TEAM).profile("team")
    expect([ada.settings.git.name, ada.settings.cpu]).toEqual(["Ada L", 2])
    servedAs("bo")
    expect(tomlRoot(TEAM).profile("team").settings.git.name).toBe("Team Bot")
  })

  test("what a person's machine is handed has their own in, and none of who signs in or where things are kept", () => {
    const handed = sectionsForClient(tomlRoot(TEAM).toml!, "team", { git: { name: "Ada L" }, welcome: { threads: true } })
    expect([handed.git.name, handed.welcome.threads, handed.sandbox.cpu]).toEqual(["Ada L", true, 2])
    for (const section of ["auth", "state", "access"]) expect(handed[section], section).toBeUndefined()
  })
})

describe("who changes which", () => {
  test("the first-boot welcome is each person's own", () => {
    for (const setting of ["welcome.enabled", "welcome.prompt", "welcome.threads", "welcome.starter", "welcome.script"]) expect(PERSON_ONLY, setting).toContain(setting)
  })

  test("what decides where things are kept, and which credentials and secrets are used and where they are sent, is only an admin's to give", () => {
    for (const setting of ["auth.issuer", "state.table", "secrets.provider", "cron.role_arn", "knowledge.backend", "control.url", "modal.profile", "modal.secret", "nitro.aws_profile", "github.secret", "aws.role_arn", "s3.relay_url", "models.key_secret", "models.anthropic_base_url", "egress.header", "mcp.servers", "shared", "extends"]) {
      expect(adminOnly(setting), setting).toBeString()
    }
    for (const setting of ["sandbox.cpu", "provider", "codex.enabled", "ssh.enabled", "modal.environment", "git.name"]) expect(adminOnly(setting), setting).toBeUndefined()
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
          SBX_PERSON_SETTINGS: JSON.stringify({ profile: "team", sections: {} }),
        },
      })
      expect(r.status).toBe(0)
      const document = JSON.parse(r.stdout) as { admin: boolean; sections: Array<{ entries: Array<{ setting: string; scope: string | null }> }> }
      const scopes = Object.fromEntries(document.sections.flatMap((s) => s.entries.map((e) => [e.setting, e.scope])))
      return { admin: document.admin, scopes }
    }
    const ada = as(true)
    expect(ada.admin).toBe(true)
    expect([ada.scopes.provider, ada.scopes["sandbox.cpu"], ada.scopes["git.name"], ada.scopes["auth.issuer"], ada.scopes["state.table"]]).toEqual([null, null, "yours", null, null])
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
