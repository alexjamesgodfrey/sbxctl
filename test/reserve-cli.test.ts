/**
 * `sbx reserve` as the CLI gives it: a command of the nitro provider's own, there only in a
 * profile that says how much room may be held. Nothing here reaches AWS: what is tried stops
 * before a cluster is asked anything (test/nitro.test.ts has the rest, on a cluster in memory).
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-reserve-cli-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const CONFIG = `
default_profile = "work"

[defaults.ssh]
enabled = true

[profiles.work.modal]
profile = "m"

[profiles.aws.nitro]
region = "us-west-2"

[profiles.batch.nitro]
region = "us-west-2"
reserve = 6

[profiles.both]
provider = "modal"
[profiles.both.modal]
profile = "m"
[profiles.both.nitro]
region = "us-west-2"
reserve = 2
`
mkdirSync(join(TMP, "config"), { recursive: true })
writeFileSync(join(TMP, "config", "config.toml"), CONFIG)
const sbx = (...args: string[]) => {
  const r = spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
    cwd: TMP,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", HOME: TMP, SBX_CONFIG_DIR: join(TMP, "config"), SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" },
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe("sbx reserve", () => {
  test("is listed with a profile's commands only where the profile may hold room, as the nitro provider's", () => {
    const of = (profile: string) =>
      (JSON.parse(sbx("commands", "--json", "-p", profile).stdout).pluginCommands as Array<{ name: string; plugin: string; options: string[] }>).filter((c) => c.name.startsWith("reserve"))
    expect(of("work")).toEqual([])
    expect(of("aws")).toEqual([])
    expect(of("batch").map((c) => `${c.name} (${c.plugin})`)).toEqual(["reserve (nitro)", "reserve ls (nitro)", "reserve rm (nitro)"])
    expect(of("batch")[0]!.options).toEqual(["--count", "--ttl", "--wait", "--warm", "--no-image", "--json"])
    // Also when nitro is not the profile's first provider.
    expect(of("both").map((c) => c.name)).toEqual(["reserve", "reserve ls", "reserve rm"])
  })

  test("where it is off, says what turns it on and whose decision that is; where there is no nitro, that", () => {
    const off = sbx("reserve", "--count", "2", "-p", "aws")
    expect(off.code).toBe(2)
    expect(off.stderr).toContain("`sbx reserve` comes with holding room ahead of time, which is off in profile aws: `sbx profile set aws nitro.reserve N (how many sandboxes' worth of room may be held at once)` turns it on, which is the person's decision")
    const none = sbx("reserve", "ls")
    expect(none.code).toBe(2)
    expect(none.stderr).toContain("`sbx reserve` is the nitro provider's, which profile work does not have (it is on modal)")
  })

  test("says how it is used, refuses an option it does not have, and runs on no other provider", () => {
    const help = sbx("reserve", "--help", "-p", "batch")
    expect(help.code).toBe(0)
    expect(help.stdout).toContain("usage: sbx reserve [--count COUNT] [--ttl TTL] [--wait] [--warm] [--no-image] [--json]")
    expect(help.stdout).toContain("Costs what the nodes cost until --ttl")
    expect(sbx("reserve", "ls", "--frob", "-p", "batch").code).toBe(2)
    const elsewhere = sbx("reserve", "ls", "-p", "both", "--provider", "modal")
    expect(elsewhere.code).toBe(1)
    expect(elsewhere.stderr).toContain("`sbx reserve ls` is the nitro provider's: it does not take --provider modal")
    // What is asked wrongly is said before anything is asked of AWS.
    const bare = sbx("reserve", "-p", "batch")
    expect(bare.code).toBe(1)
    expect(bare.stderr).toContain("--count is how many sandboxes to hold room for")
    const long = sbx("reserve", "--count", "2", "--ttl", "2d", "-p", "batch")
    expect(long.stderr).toContain("like 30m or 2h")
    const warmNoImg = sbx("reserve", "--count", "1", "--warm", "--no-image", "-p", "batch")
    expect(warmNoImg.code).toBe(1)
    expect(warmNoImg.stderr).toContain("--warm cannot be combined with --no-image")
  })

  test("the setting is one of the profile's, with what it is for and what it costs", () => {
    const shown = JSON.parse(sbx("profile", "settings", "batch", "--json").stdout) as { sections: Array<{ name: string; entries: Array<{ key: string; value: unknown; about?: string }> }> }
    const entry = shown.sections.find((s) => s.name === "nitro")!.entries.find((e) => e.key === "reserve")!
    expect(entry.value).toBe(6)
    expect(entry.about).toContain("Held room costs what its nodes cost")
    expect(sbx("profile", "set", "aws", "nitro.reserve", "3").code).toBe(0)
    expect(JSON.parse(sbx("commands", "--json", "-p", "aws").stdout).pluginCommands.some((c: { name: string }) => c.name === "reserve")).toBe(true)
    expect(sbx("config", "check").code).toBe(0)
    const wrong = sbx("profile", "set", "aws", "nitro.reserve", "lots")
    expect(sbx("profile", "ls").stdout + wrong.stderr).toContain("reserve is how many sandboxes' worth of room may be held ahead of time")
  })
})
