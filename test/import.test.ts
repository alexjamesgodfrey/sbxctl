/** A configuration someone gave the person, added to theirs: `sbx config import` (core/toml.ts `withImported`). */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"
import { withDefault, withImported } from "../src/core/toml.ts"

const TEAM = `# The team's sandboxes. Run ./sbx in the repo.
default_profile = "team"
sbxctl = "3a4b9e1b0a8017fa1ed272a6e24894312b352a8a"

[defaults.ssh]
enabled = true

[profiles.team.state]
provider = "aws"

[profiles.team.modal]
workspace = "acme"
environment = "dev"
secret = "acme/modal"

[profiles.team.sandbox]
ports = [{ name = "web", port = 3000 }]
`

const MINE = `# mine
default_profile = "own"

[profiles.own.modal]
profile = "me"

[profiles.own.tailscale]
enabled = true
tailnet = "me.ts.net"
`

describe("importing a configuration", () => {
  test("its profiles go at the end of the person's file, which stays as written; its defaults are folded into them", () => {
    const made = withImported(MINE, TEAM)
    expect(made.text.startsWith(MINE.trimEnd())).toBe(true)
    expect(made.profiles).toEqual(["team"])
    const out = parse(made.text) as any
    expect(out.profiles.team).toEqual({ state: { provider: "aws" }, ssh: { enabled: true }, modal: { workspace: "acme", environment: "dev", secret: "acme/modal" }, sandbox: { ports: [{ name: "web", port: 3000 }] } })
    // The person's other profiles are not given the team's defaults.
    expect(out.defaults).toBeUndefined()
    expect(out.profiles.own).toEqual({ modal: { profile: "me" }, tailscale: { enabled: true, tailnet: "me.ts.net" } })
  })

  test("the person's default stays; the given one is used when they have none", () => {
    const kept = withImported(MINE, TEAM)
    expect(kept.defaultProfile).toBe("own")
    expect(kept.defaultSet).toBe(false)
    expect(kept.dropped.join("\n")).toContain('default_profile = "team": yours stays own')
    const fresh = withImported("", TEAM)
    expect(fresh.defaultProfile).toBe("team")
    expect((parse(fresh.text) as any).default_profile).toBe("team")
  })

  test("a repo's pin is left out, and said to mean a repo's own config", () => {
    const made = withImported("", TEAM)
    expect(made.text).not.toContain("sbxctl =")
    expect(made.dropped.join("\n")).toContain("a repo's pin of sbxctl")
    expect(made.notes.join("\n")).toContain("--repo OWNER/NAME")
  })

  test("with a repo, its profiles get that repo and run its own setup script", () => {
    const made = withImported("", TEAM, false, "acme/app")
    expect((parse(made.text) as any).profiles.team.sandbox).toEqual({ ports: [{ name: "web", port: 3000 }], repo: "acme/app", repo_setup: true })
    expect(made.notes).toEqual([])
    expect(() => withImported("", TEAM, false, "not a repo")).toThrow('--repo is "owner/name"')
  })

  test("a repo's own config that names its repo is taken as that repo's, without --repo", () => {
    const made = withImported("", TEAM.replace("[profiles.team.sandbox]\n", '[profiles.team.sandbox]\nrepo = "acme/app"\n'))
    expect((parse(made.text) as any).profiles.team.sandbox).toMatchObject({ repo: "acme/app", repo_setup: true })
    expect(made.notes.join("\n")).toContain("team is the profile of the repo acme/app")
    // A file that is not a repo's (no pin) only gets the repo as its default one.
    const plain = withImported("", '[profiles.p.modal]\nsecret = "x"\n\n[profiles.p.sandbox]\nrepo = "acme/app"\n')
    expect((parse(plain.text) as any).profiles.p.sandbox).toEqual({ repo: "acme/app" })
  })

  test("a profile the person has already is refused, or replaced when asked", () => {
    const once = withImported(MINE, TEAM).text
    expect(() => withImported(once, TEAM)).toThrow("you have a profile called team already")
    const again = withImported(once, TEAM.replace('workspace = "acme"', 'workspace = "acme2"'), true)
    expect(again.replaced).toEqual(["team"])
    expect((parse(again.text) as any).profiles.team.modal.workspace).toBe("acme2")
    expect(again.text.match(/\[profiles\.team\.modal\]/g)).toHaveLength(1)
  })

  test("the person's own defaults do not change what an imported profile means", () => {
    const mineWithDefaults = `default_profile = "own"\n\n[defaults.tailscale]\nenabled = true\ntailnet = "me.ts.net"\n\n[defaults.sandbox]\nmemory = 32768\n\n${MINE.replace(/^# mine\ndefault_profile = "own"\n/, "")}`
    const made = withImported(mineWithDefaults, TEAM)
    const team = (parse(made.text) as any).profiles.team
    // Its network stays ssh alone, and its memory the built-in one.
    expect(team.tailscale).toEqual({ enabled: false, tailnet: "" })
    expect(team.sandbox.memory).toBe(8192)
    expect(made.notes.filter((n) => n.includes("from your [defaults]"))).toEqual([])
    // A setting with no built-in value is said, not hidden.
    const extra = withImported(`default_profile = "own"\n\n[defaults.repo.app]\npanes = []\n\n${MINE.replace(/^# mine\ndefault_profile = "own"\n/, "")}`, TEAM)
    expect(extra.notes.join("\n")).toContain("team also takes repo.app.panes from your [defaults]")
  })

  test("a repo's profile built on one of the person's own is imported with that one's settings in it", () => {
    const REPO = '[profiles.app]\nextends = "own"\n\n[profiles.app.sandbox]\ndocker = true\n'
    const made = withImported(MINE, REPO)
    const app = (parse(made.text) as any).profiles.app
    expect(app.extends).toBeUndefined()
    expect(app).toEqual({ modal: { profile: "me" }, tailscale: { enabled: true, tailnet: "me.ts.net" }, sandbox: { docker: true } })
    expect(made.notes.join("\n")).toContain("app is built on your profile own")
    expect(() => withImported("", REPO)).toThrow('builds on a profile of yours called "own"')
  })

  test("replacing the person's default profile leaves it the default", () => {
    const TWO = 'default_profile = "b"\n\n[profiles.a.modal]\nsecret = "x"\n\n[profiles.b.modal]\nsecret = "y"\n'
    const start = withImported("", TWO).text.replace('default_profile = "b"', 'default_profile = "a"')
    const again = withImported(start, TWO, true)
    expect(again.defaultProfile).toBe("a")
    expect((parse(again.text) as any).default_profile).toBe("a")
    expect(again.text.match(/default_profile/g)).toHaveLength(1)
  })

  test("what is not a configuration is refused, saying why", () => {
    expect(() => withImported("", "not = [toml")).toThrow("not valid TOML")
    expect(() => withImported("", "token = 'abc'\n[profiles.a.modal]\nprofile = 'x'\n")).toThrow("it has token at its top level")
    expect(() => withImported("", "[defaults.ssh]\nenabled = true\n")).toThrow("it has no profile")
    expect(() => withImported("", "[profiles.Bad_Name.modal]\nprofile = 'x'\n")).toThrow("is not a profile name")
    expect(() => withImported("broken = [", TEAM)).toThrow("your own config.toml is not valid TOML")
  })

  test("a file with a credential in it is not imported at all", () => {
    expect(() => withImported("", '[profiles.data.github]\nenabled = true\ntoken = "ghp_EXAMPLE"\n')).toThrow("profiles.data.github.token looks like a credential")
    expect(() => withImported("", '[profiles.data.mcp.servers.x]\nheaders = { Authorization = "sk-ant-abc" }\n')).toThrow("looks like a credential")
    // A secret's name is not a secret.
    expect(withImported("", '[profiles.data.models]\nkey_secret = "sbx-models-key"\n').profiles).toEqual(["data"])
  })
})

describe("sbx config import", () => {
  const home = mkdtempSync(join(tmpdir(), "sbx-import-"))
  const config = join(home, "config")
  const sbx = (args: string[], input?: string) => {
    const r = spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8", ...(input !== undefined ? { input } : {}),
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const file = join(home, "team.toml")
  writeFileSync(file, TEAM)

  test("--dry-run says what it would add and writes nothing", () => {
    const r = sbx(["config", "import", file, "--dry-run", "--json"])
    expect(r.code).toBe(0)
    expect(JSON.parse(r.stdout)).toMatchObject({ profiles: ["team"], defaultProfile: "team", dryRun: true })
    expect(existsSync(join(config, "config.toml"))).toBe(false)
  })

  test("from stdin, into a configuration that passes the check; a second import keeps a copy", () => {
    const r = sbx(["config", "import", "-", "--repo", "acme/app", "--json"], TEAM)
    expect(r.code).toBe(0)
    expect(JSON.parse(r.stdout)).toMatchObject({ profiles: ["team"], replaced: [], repo: "acme/app", dryRun: false, file: join(config, "config.toml") })
    expect(sbx(["config", "check", "--json"]).code).toBe(0)
    const again = sbx(["config", "import", file])
    expect(again.code).toBe(1)
    expect(again.stderr).toContain("--replace")
    const replaced = sbx(["config", "import", file, "--replace", "--json"])
    expect(replaced.code).toBe(0)
    const { copy } = JSON.parse(replaced.stdout)
    expect(readFileSync(copy, "utf8")).toContain('repo = "acme/app"')
    expect(readdirSync(config).filter((f) => f.includes(".bak-"))).toHaveLength(1)
  })

  test("an option it does not have is refused; a missing file is a failure", () => {
    expect(sbx(["config", "import", file, "--force"]).code).toBe(2)
    const missing = sbx(["config", "import", join(home, "nope.toml")])
    expect(missing.code).toBe(1)
    expect(missing.stderr).toContain("there is no file")
  })
})

describe("the default profile", () => {
  test("is changed in place, or added before the first table, after the opening comments", () => {
    expect(withDefault(MINE, "team")).toBe(MINE.replace('default_profile = "own"', 'default_profile = "team"'))
    const none = "# mine\n\n[profiles.own.modal]\nprofile = \"me\"\n"
    const out = withDefault(none, "own")
    expect(out.startsWith('# mine\n\ndefault_profile = "own"\n')).toBe(true)
    expect((parse(out) as any).default_profile).toBe("own")
    expect(withDefault("", "own")).toBe('default_profile = "own"\n')
  })
})

describe("sbx profile default and sbx config setup", () => {
  const home = mkdtempSync(join(tmpdir(), "sbx-default-"))
  const config = join(home, "config")
  const sbx = (args: string[]) => {
    const r = spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }

  test("profile default sets it, keeps a copy, and refuses a profile that is not there", () => {
    const file = join(home, "two.toml")
    writeFileSync(file, '[profiles.a.modal]\nsecret = "x"\n[profiles.a.ssh]\nenabled = true\n\n[profiles.b.modal]\nsecret = "y"\n[profiles.b.ssh]\nenabled = true\n')
    expect(sbx(["config", "import", file]).code).toBe(0)
    const r = sbx(["profile", "default", "b", "--json"])
    expect(r.code).toBe(0)
    expect(JSON.parse(r.stdout)).toMatchObject({ defaultProfile: "b", changed: true })
    expect(JSON.parse(sbx(["profile", "ls", "--json"]).stdout).defaultProfile).toBe("b")
    expect(JSON.parse(sbx(["profile", "default", "b", "--json"]).stdout).changed).toBe(false)
    const missing = sbx(["profile", "default", "nope"])
    expect(missing.code).toBe(1)
    expect(missing.stderr).toContain("no profile called nope")
  })

  test("config setup asks only a person at a terminal, and names the commands that do the same", () => {
    const r = sbx(["config", "setup"])
    expect(r.code).toBe(1)
    expect(r.stderr).toContain("config import FILE")
    expect(r.stderr).toContain("login URL")
    expect(r.stderr).toContain("profile default NAME")
  })
})
