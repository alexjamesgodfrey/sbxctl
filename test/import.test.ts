/** A configuration someone gave the person, added to theirs: `sbx config import` (core/toml.ts `withImported`). */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"
import { withImported } from "../src/core/toml.ts"

const TEAM = `# The team's sandboxes. Run ./sbx in the repo.
default_profile = "team"
sbxctl = "3a4b9e1b0a8017fa1ed272a6e24894312b352a8a"

[defaults.ssh]
enabled = true

[profiles.team]
shared = true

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
    expect(out.profiles.team).toEqual({ shared: true, ssh: { enabled: true }, modal: { workspace: "acme", environment: "dev", secret: "acme/modal" }, sandbox: { ports: [{ name: "web", port: 3000 }] } })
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

  test("a profile the person has already is refused, or replaced when asked", () => {
    const once = withImported(MINE, TEAM).text
    expect(() => withImported(once, TEAM)).toThrow("you have a profile called team already")
    const again = withImported(once, TEAM.replace('workspace = "acme"', 'workspace = "acme2"'), true)
    expect(again.replaced).toEqual(["team"])
    expect((parse(again.text) as any).profiles.team.modal.workspace).toBe("acme2")
    expect(again.text.match(/\[profiles\.team\.modal\]/g)).toHaveLength(1)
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
