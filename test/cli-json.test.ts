import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Store } from "../src/core/state.ts"

const home = mkdtempSync(join(tmpdir(), "sbx-cli-json-"))
const configDir = join(home, "config")
const stateDir = join(home, "state")
const repoDir = join(home, "repo")
const untrustedRepoDir = join(home, "untrusted-repo")

mkdirSync(configDir, { recursive: true })
mkdirSync(stateDir, { recursive: true })
mkdirSync(repoDir, { recursive: true })
mkdirSync(join(untrustedRepoDir, ".sbxctl"), { recursive: true })

writeFileSync(
  join(configDir, "config.toml"),
  `default_profile = "work"

[profiles.work.modal]
profile = "acme"
environment = "dev"

[profiles.work.ssh]
enabled = true

[profiles.personal.modal]
profile = "me"

[profiles.personal.t3]
enabled = true
`,
)

spawnSync("git", ["init", "-q", untrustedRepoDir])
writeFileSync(
  join(untrustedRepoDir, ".sbxctl", "config.toml"),
  `[profiles.team]
extends = "work"
[profiles.team.sandbox]
repo = "acme/app"
`,
)

const store = new Store(join(stateDir, "state.db"))
const s1 = store.create("api-dev", "work", "acme/app", "main", "/work/app", { owner: "alice", kind: "dev" })
store.update(s1.name, { status: "awake", wokeAt: 1700000100 })
const s2 = store.create("feat-ui", "personal", "acme/app", "feat/ui", "/work/app", { owner: "alice", kind: "preview" })
store.update(s2.name, { status: "asleep", sleptAt: 1700000000 })

const runSbx = (args: string[], cwd = repoDir) =>
  spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
    cwd,
    encoding: "utf8",
    env: {
      PATH: process.env.PATH ?? "",
      HOME: home,
      SBX_CONFIG_DIR: configDir,
      SBX_STATE_DIR: stateDir,
      SBX_NO_PIN: "1",
    },
  })

afterAll(() => {
  rmSync(home, { recursive: true, force: true })
})

describe("CLI --json output", () => {
  test("sbx ls --local --json outputs structured sandbox records and preserves table mode", () => {
    const jsonRes = runSbx(["ls", "--local", "--json"])
    expect(jsonRes.status).toBe(0)
    const parsed = JSON.parse(jsonRes.stdout) as Array<Record<string, unknown>>
    expect(parsed).toHaveLength(2)
    expect(parsed[0]).toMatchObject({
      name: "api-dev",
      profile: "work",
      status: "awake",
      owner: "alice",
      repo: "acme/app",
      branch: "main",
      kind: "dev",
    })
    expect(typeof parsed[0]!.since).toBe("string")
    expect(typeof parsed[0]!.createdAt).toBe("number")
    expect(parsed[0]!.wokeAt).toBe(1700000100)

    expect(parsed[1]).toMatchObject({
      name: "feat-ui",
      profile: "personal",
      status: "asleep",
      kind: "preview",
      branch: "feat/ui",
    })

    const tableRes = runSbx(["ls", "--local"])
    expect(tableRes.status).toBe(0)
    expect(tableRes.stdout).toContain("NAME")
    expect(tableRes.stdout).toContain("api-dev")
    expect(tableRes.stdout).toContain("(preview of feat/ui)")
  })

  test("sbx profile ls --json outputs profiles, defaults, counts, and untrusted repo config", () => {
    const jsonRes = runSbx(["profile", "ls", "--json"])
    expect(jsonRes.status).toBe(0)
    const parsed = JSON.parse(jsonRes.stdout) as {
      defaultProfile: string | null
      repoConfig: string | null
      untrusted: { file: string; changed: boolean } | null
      profiles: Array<{
        name: string
        provider: string | null
        sandboxCount: number
        plugins: string[]
        isDefault: boolean
        shared: boolean
      }>
    }
    expect(parsed.defaultProfile).toBe("work")
    expect(parsed.repoConfig).toBeNull()
    expect(parsed.untrusted).toBeNull()
    expect(parsed.profiles).toHaveLength(2)
    const work = parsed.profiles.find((p) => p.name === "work")
    expect(work).toBeDefined()
    expect(work?.isDefault).toBe(true)
    expect(work?.sandboxCount).toBe(1)
    expect(work?.plugins).toContain("ssh")

    const untrustedRes = runSbx(["profile", "ls", "--json"], untrustedRepoDir)
    expect(untrustedRes.status).toBe(0)
    const untrustedParsed = JSON.parse(untrustedRes.stdout) as typeof parsed
    expect(untrustedParsed.untrusted).not.toBeNull()
    expect(untrustedParsed.untrusted?.file).toContain(".sbxctl/config.toml")
    expect(untrustedParsed.untrusted?.changed).toBe(false)

    const tableRes = runSbx(["profile", "ls"])
    expect(tableRes.status).toBe(0)
    expect(tableRes.stdout).toContain("PROFILE")
    expect(tableRes.stdout).toContain("*work")
  })
})
