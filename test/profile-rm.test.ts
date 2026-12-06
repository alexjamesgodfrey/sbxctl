/** Removing a profile from config.toml as text (core/toml.ts `withoutProfile`). */
import { describe, expect, test } from "bun:test"
import { parse } from "smol-toml"
import { withoutProfile, withSetting } from "../src/core/toml.ts"

const CONFIG = `# sbx config
default_profile = "old"

[defaults.tailscale]
enabled = true
tailnet = "example.ts.net"

# ---- old (to go)
[profiles.old.modal]
profile = "acme"

[profiles.old.tailscale]
tag = "tag:old"         # its tag

[[profiles.old.egress.header]]
domain = "a.example"
headers = { X = "1" }

# ---- keep
[profiles.keep.modal]
profile = "other"

[profiles."older".modal]
profile = "x"
`

describe("removing a profile from config.toml", () => {
  test("its tables, the comments right above them and a default naming it go; the rest stays as written", () => {
    const out = withoutProfile(CONFIG, "old")
    expect(out).not.toContain("profiles.old")
    expect(out).not.toContain("# ---- old")
    expect(out).not.toContain("default_profile")
    expect(out).toContain("# sbx config")
    expect(out).toContain("# ---- keep\n[profiles.keep.modal]\nprofile = \"other\"")
    expect(out).toContain('[profiles."older".modal]')
    expect(Object.keys((parse(out) as { profiles: object }).profiles)).toEqual(["keep", "older"])
  })

  test("a profile whose name starts another's leaves that one alone; a quoted name is found", () => {
    expect(withoutProfile(CONFIG, "older")).toContain("[profiles.old.modal]")
    expect(withoutProfile(CONFIG, "older")).not.toContain("older")
  })

  test("a default naming another profile stays", () => {
    expect(withoutProfile(CONFIG, "keep")).toContain('default_profile = "old"')
  })
})

describe("setting one value of a profile in config.toml", () => {
  const T = `default_profile = "a"\n\n# ---- a\n[profiles.a.modal]\nprofile = "x"\n\n[profiles.a.rex]\napp = true          # yes\n\n# ---- b\n[profiles.b.modal]\nprofile = "y"\n`

  test("a value already there is replaced in place, its comment kept", () => {
    const out = withSetting(T, "a", "rex.app", "false")
    expect(out).toContain("[profiles.a.rex]\napp = false          # yes\n")
    expect(out.replace("app = false", "app = true")).toBe(T)
  })

  test("a new one goes into its table, or a new table after the profile's last, before the next profile's comment", () => {
    expect(withSetting(T, "a", "rex.icon", '"star"')).toContain('[profiles.a.rex]\napp = true          # yes\nicon = "star"\n')
    expect(withSetting(T, "a", "t3.auto_pair", "false")).toContain("# yes\n\n[profiles.a.t3]\nauto_pair = false\n\n# ---- b\n[profiles.b.modal]")
    expect(withSetting(T, "c", "rex.app", "false")).toEndWith('profile = "y"\n\n[profiles.c.rex]\napp = false\n')
    expect(withSetting("", "c", "modal.aws_profile", '"me"')).toBe('[profiles.c.modal]\naws_profile = "me"\n')
  })

  test("unsetting takes the line out, and the table when nothing of its own is left; other comments stay", () => {
    expect(withSetting(T, "a", "rex.app", undefined)).toBe('default_profile = "a"\n\n# ---- a\n[profiles.a.modal]\nprofile = "x"\n\n# ---- b\n[profiles.b.modal]\nprofile = "y"\n')
    expect(withSetting(T, "a", "rex.icon", undefined)).toBe(T)
  })
})

describe("the commands, as a person runs them", () => {
  const { mkdtempSync, mkdirSync, writeFileSync, readFileSync } = require("node:fs") as typeof import("node:fs")
  const { join } = require("node:path") as typeof import("node:path")
  const { tmpdir } = require("node:os") as typeof import("node:os")
  const { spawnSync } = require("node:child_process") as typeof import("node:child_process")

  const home = mkdtempSync(join(tmpdir(), "sbx-settings-"))
  const config = join(home, "config")
  const repo = join(home, "repo")
  mkdirSync(config)
  mkdirSync(join(repo, ".sbxctl"), { recursive: true })
  spawnSync("git", ["init", "-q", repo])
  writeFileSync(join(config, "config.toml"), '[profiles.mine.modal]\nprofile = "m"\n[profiles.mine.ssh]\nenabled = true\n')
  writeFileSync(
    join(repo, ".sbxctl", "config.toml"),
    '[profiles.team.state]\nprovider = "aws"\n[profiles.team.modal]\nprofile = "t"\n[profiles.team.ssh]\nenabled = true\n[profiles.team.sandbox]\ndocker = true\n',
  )
  const sbx = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: repo, encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_TRUST_REPO: repo, SBX_NO_PIN: "1" },
    })
    return { code: r.status, out: `${r.stdout}${r.stderr}` }
  }
  const yours = () => readFileSync(join(config, "config.toml"), "utf8")

  test("settings lists where each comes from, and marks what is yours to change", () => {
    const team = sbx("profile", "settings", "team")
    expect(team.code).toBe(0)
    expect(team.out).toContain("team  (the repo at")
    expect(team.out).toMatch(/\n {4}docker = true +repo\n/)
    expect(team.out).toMatch(/\n {2}\* app = true +default\n/)
    expect(sbx("profile", "settings", "mine").out).toMatch(/\n {2}\* docker = false +default\n/)
  })

  test("in a shared repo profile only what touches your machine is yours to set; it is written to your config", () => {
    const refused = sbx("profile", "set", "team", "sandbox.memory", "16384")
    expect(refused.code).toBe(1)
    expect(refused.out).toContain("sandbox.memory shapes team's sandboxes, which are everyone's")
    expect(yours()).not.toContain("profiles.team")

    expect(sbx("profile", "set", "team", "rex.app", "false").code).toBe(0)
    expect(yours()).toContain("[profiles.team.rex]\napp = false\n")
    expect(sbx("profile", "settings", "team").out).toMatch(/\n {2}\* app = false +yours\n/)

    expect(sbx("profile", "unset", "team", "rex.app").code).toBe(0)
    expect(yours()).not.toContain("profiles.team")
  })

  test("your own profile is yours to change, anything in it", () => {
    expect(sbx("profile", "set", "mine", "sandbox.memory", "16384").code).toBe(0)
    expect(yours()).toContain("[profiles.mine.sandbox]\nmemory = 16384\n")
    expect(sbx("profile", "set", "mine", "modal.environment", "prod").code).toBe(0)
    expect(yours()).toContain('environment = "prod"')
  })

  test("an override of yours that the repo decides is ignored, and said so", () => {
    writeFileSync(join(config, "config.toml"), yours() + "\n[profiles.team.sandbox]\nmemory = 1024\n")
    const shown = sbx("profile", "show", "team")
    expect(JSON.parse(shown.out.slice(shown.out.indexOf("{"))).ignoredOfYours).toEqual(["sandbox.memory"])
    expect(sbx("profile", "settings", "team").out).toContain("yours, ignored here (a shared profile's sandboxes are everyone's; the repo decides): sandbox.memory")
  })
})
