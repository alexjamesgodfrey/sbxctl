/** Removing a profile from config.toml as text (core/toml.ts `withoutProfile`). */
import { describe, expect, test } from "bun:test"
import { parse } from "smol-toml"
import { withoutProfile, withRenamedProfile, withSetting } from "../src/core/toml.ts"
import { fitName, PROFILE_RE } from "../src/core/names.ts"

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

describe("renaming a profile in config.toml", () => {
  test("its tables, a default naming it and an extends naming it change; the rest stays as written", () => {
    const text = CONFIG + '\n[profiles.app]\nextends = "old"   # mine\n'
    const out = withRenamedProfile(text, "old", "a-much-longer-name-than-twenty")
    expect(out).toContain('default_profile = "a-much-longer-name-than-twenty"')
    expect(out).toContain('[profiles.a-much-longer-name-than-twenty.tailscale]\ntag = "tag:old"         # its tag')
    expect(out).toContain("[[profiles.a-much-longer-name-than-twenty.egress.header]]")
    expect(out).toContain('extends = "a-much-longer-name-than-twenty"   # mine')
    expect(out).toContain("# ---- old (to go)")
    expect(out).toContain('[profiles."older".modal]')
    expect(Object.keys((parse(out) as { profiles: object }).profiles)).toEqual(["a-much-longer-name-than-twenty", "keep", "older", "app"])
    expect(withRenamedProfile(CONFIG, "keep", "kept")).toContain('default_profile = "old"')
  })

  test("one written as an inline table or with dotted keys is refused, not passed over", () => {
    expect(() => withRenamedProfile('profiles = { work = { modal = { profile = "m" } } }\n', "work", "new")).toThrow("not written as [profiles.work] tables")
    expect(() => withRenamedProfile('[profiles]\nwork.modal.profile = "m"\n', "work", "new")).toThrow("not written as [profiles.work] tables")
    expect(withRenamedProfile('[profiles.keep.modal]\nprofile = "m"\n', "absent", "new")).toBe('[profiles.keep.modal]\nprofile = "m"\n')
  })
})

describe("a profile's name, and names made from it", () => {
  test("up to 63 lowercase letters, digits and dashes, starting with a letter", () => {
    for (const ok of ["a", "sbxctl-and-infra-spandrel", "a".repeat(63)]) expect(PROFILE_RE.test(ok), ok).toBe(true)
    for (const bad of ["", "9lives", "-a", "A", "a_b", "a".repeat(64)]) expect(PROFILE_RE.test(bad), bad).toBe(false)
  })

  test("a name too long for where it goes keeps its start and gets a hash of all of it", () => {
    expect(fitName("short", 63)).toBe("short")
    const long = `${"sbxctl-and-infra-spandrel-for-the-team"}-${"some-sandbox-with-a-long-name"}`
    const fitted = fitName(long, 63)
    expect(fitted.length).toBeLessThanOrEqual(63)
    expect(fitted).toMatch(/^sbxctl-and-infra-spandrel-for-the-team-some-sandbox-wi-[0-9a-f]{8}$/)
    expect(fitName(long, 63)).toBe(fitted)
    expect(fitName(`${long}x`, 63)).not.toBe(fitted)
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

describe("`sbx profile rename`, as a person runs it", () => {
  const { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } = require("node:fs") as typeof import("node:fs")
  const { join } = require("node:path") as typeof import("node:path")
  const { tmpdir } = require("node:os") as typeof import("node:os")
  const { spawnSync } = require("node:child_process") as typeof import("node:child_process")

  const home = mkdtempSync(join(tmpdir(), "sbx-rename-"))
  const config = join(home, "config")
  const state = join(home, "state")
  mkdirSync(join(config, "profiles", "work"), { recursive: true })
  mkdirSync(state, { recursive: true })
  writeFileSync(join(config, "profiles", "work", "setup.sh"), "true\n")
  writeFileSync(
    join(config, "config.toml"),
    'default_profile = "work"\n\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n\n# ---- work\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.other.modal]\nprofile = "o"\n',
  )
  writeFileSync(join(state, "repos.json"), JSON.stringify({ repos: [{ root: "/src/app", commonDir: "/src/app/.git", profiles: ["app"], trustedAt: 1, usedAt: 1, approved: { app: "work" } }] }))
  const sbx = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: state, SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const NEW = "work-and-infra-for-the-whole-team"

  test("refuses what it can't do, and says why", () => {
    expect(sbx("profile", "rename", "work").stderr).toContain("usage: sbx profile rename NAME NEW_NAME")
    expect(sbx("profile", "rename", "nope", "x").stderr).toContain("no profile of yours is called nope")
    expect(sbx("profile", "rename", "work", "Work").stderr).toContain('"Work" is not a profile name: lowercase letters, digits and dashes, starting with a letter, 63 at most')
    expect(sbx("profile", "rename", "work", "other").stderr).toContain("there is a profile called other already")
    expect(sbx("profile", "rename", "work", "x", "--nope").code).toBe(2)
    // A shared profile whose sandboxes can't be read: whether a teammate made one is not known.
    const before = readFileSync(join(config, "config.toml"), "utf8")
    writeFileSync(join(config, "config.toml"), `${before}\n[profiles.other.state]\nprovider = "file"\npath = "/dev/null/no/state.db"\n`)
    const shared = sbx("profile", "rename", "other", "other2")
    expect(shared.code).toBe(1)
    expect(shared.stderr).toContain("other is shared, and its sandboxes could not be read just now")
    expect(readFileSync(join(config, "config.toml"), "utf8")).toContain("[profiles.other.modal]")
    writeFileSync(join(config, "config.toml"), before)
  })

  test("renames it, to a name longer than 20: the default, its folder and the repos built on it follow, and its tailnet tag stays", () => {
    const r = sbx("profile", "rename", "work", NEW, "--json")
    expect(r.code, r.stderr).toBe(0)
    const done = JSON.parse(r.stdout)
    expect(done).toMatchObject({ renamed: "work", to: NEW, defaultProfile: NEW, pinned: { "tailscale.tag": "tag:work-sandbox" }, repos: ["/src/app"] })
    const text = readFileSync(join(config, "config.toml"), "utf8")
    expect(text).toContain(`default_profile = "${NEW}"`)
    expect(text).toContain(`[profiles.${NEW}.modal]`)
    expect(text).toContain(`[profiles.${NEW}.tailscale]\ntag = "tag:work-sandbox"`)
    expect(text).not.toContain("profiles.work.")
    expect(existsSync(join(config, "profiles", NEW, "setup.sh"))).toBe(true)
    expect(existsSync(join(config, "profiles", "work"))).toBe(false)
    expect(JSON.parse(readFileSync(join(state, "repos.json"), "utf8")).repos[0]).toMatchObject({ bases: { app: NEW }, approved: { app: NEW } })
    const listed = JSON.parse(sbx("profile", "ls", "--json").stdout)
    expect(listed.defaultProfile).toBe(NEW)
    expect(listed.profiles.map((p: { name: string }) => p.name)).toEqual([NEW, "other"])
  })
})
