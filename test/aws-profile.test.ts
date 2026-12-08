/**
 * `aws_profile`: the AWS sign-in a person names once, for every profile (`sbx config
 * aws-profile`). The CLI is run as a process in a scratch world of its own, with an `aws` on its
 * PATH that only writes down how it was called: nothing here reaches AWS or the real ~/.config/sbx.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-aws-profile-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "unused-config")
process.env.SBX_STATE_DIR = join(TMP, "unused-state")
const { withAwsProfile, withDefault, withImported } = await import("../src/core/toml.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const SRC = resolve(import.meta.dir, "..", "src")

let worlds = 0
/** A machine of its own: a config.toml, the profiles its aws CLI has, and an `aws` that writes down its arguments and is signed in nowhere. */
const machine = (config: string, awsProfiles: string[] = ["default", "acme"]) => {
  const home = join(TMP, `home-${++worlds}`)
  const dir = join(home, "config")
  const bin = join(home, "bin")
  const log = join(home, "aws.log")
  mkdirSync(dir, { recursive: true })
  mkdirSync(bin, { recursive: true })
  mkdirSync(join(home, ".aws"), { recursive: true })
  writeFileSync(join(home, ".aws", "config"), awsProfiles.map((name) => `[${name === "default" ? "default" : `profile ${name}`}]\nregion = us-west-2\n`).join(""))
  if (config) writeFileSync(join(dir, "config.toml"), config)
  writeFileSync(join(bin, "aws"), `#!/bin/sh\necho "$*" >> "${log}"\necho 'Unable to locate credentials. You can configure credentials by running "aws login".' >&2\nexit 255\n`)
  chmodSync(join(bin, "aws"), 0o755)
  const file = join(dir, "config.toml")
  const sbx = (args: string[], more: { cwd?: string; env?: Record<string, string> } = {}) => {
    const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
      cwd: more.cwd ?? home,
      encoding: "utf8",
      env: { PATH: `${bin}:${process.env.PATH ?? ""}`, HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off", ...more.env },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  /** How `aws` was called since the last look, a line for each call. */
  const calls = () => {
    const lines = existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean) : []
    rmSync(log, { force: true })
    return lines
  }
  return { home, file, sbx, calls, text: () => readFileSync(file, "utf8"), parsed: () => parse(readFileSync(file, "utf8")) as Record<string, any> }
}

/** One profile that signs in to AWS four ways: its provider's token, its list of sandboxes, a cluster and (on nitro) the cluster again. */
const WORK = `
[profiles.work]
provider = "modal"
[profiles.work.modal]
secret = "team/dev/modal"
[profiles.work.state]
provider = "aws"
[profiles.work.nitro]
region = "us-west-2"
[profiles.work.ssh]
enabled = true
`

/** Each setting of a profile as `sbx profile settings` gives it: "value (from)". */
const settings = (sbx: ReturnType<typeof machine>["sbx"], profile: string, more = {}) => {
  const shown = JSON.parse(sbx(["profile", "settings", profile, "--json"], more).stdout) as { sections: Array<{ name: string; entries: Array<{ key: string; value: unknown; from: string }> }> }
  return Object.fromEntries(shown.sections.flatMap((s) => s.entries.map((e) => [s.name ? `${s.name}.${e.key}` : e.key, `${JSON.stringify(e.value)} (${e.from})`])))
}

describe("sbx config aws-profile", () => {
  test("names it, says which it is, and takes it out again", () => {
    const { sbx, text, parsed } = machine(`# My sandboxes.\ndefault_profile = "work"\n${WORK}`)
    expect(JSON.parse(sbx(["config", "aws-profile", "--json"]).stdout)).toMatchObject({ awsProfile: null, awsProfiles: ["default", "acme"], own: [] })
    const set = sbx(["config", "aws-profile", "acme", "--json"])
    expect(set.code).toBe(0)
    expect(JSON.parse(set.stdout)).toMatchObject({ awsProfile: "acme", changed: true, found: true, own: [], copy: expect.stringContaining("config.toml.bak-") })
    expect(set.stderr).toContain("for every profile")
    // Next to the other line of its kind, and the rest of the file as it was.
    expect(text()).toStartWith('# My sandboxes.\ndefault_profile = "work"\naws_profile = "acme"\n')
    expect(parsed().profiles.work.modal).toEqual({ secret: "team/dev/modal" })
    expect(JSON.parse(sbx(["config", "aws-profile", "--json"]).stdout)).toMatchObject({ awsProfile: "acme" })
    expect(sbx(["config", "aws-profile"]).stdout).toStartWith("acme\n")
    // Again: nothing changes, and no copy is kept.
    expect(JSON.parse(sbx(["config", "aws-profile", "acme", "--json"]).stdout)).toEqual({ awsProfile: "acme", changed: false, file: expect.any(String), found: true, own: [] })
    expect(sbx(["config", "check"]).code).toBe(0)
    const unset = JSON.parse(sbx(["config", "aws-profile", "--unset", "--json"]).stdout)
    expect(unset).toMatchObject({ awsProfile: null, changed: true })
    expect(text()).toStartWith('# My sandboxes.\ndefault_profile = "work"\n\n[profiles.work]')
    expect(sbx(["config", "aws-profile"]).stdout).toStartWith("none")
  })

  test("with no configuration yet it makes the file", () => {
    const { sbx, text } = machine("")
    expect(sbx(["config", "aws-profile", "acme"]).code).toBe(0)
    expect(text()).toBe('aws_profile = "acme"\n')
  })

  test("a name the aws CLI does not have is written, and said", () => {
    const { sbx, parsed } = machine(WORK)
    const r = sbx(["config", "aws-profile", "nope", "--json"])
    expect(JSON.parse(r.stdout)).toMatchObject({ awsProfile: "nope", found: false })
    expect(r.stderr).toContain("the aws CLI on this machine has no profile called nope (it has: default, acme)")
    expect(parsed().aws_profile).toBe("nope")
  })

  test("says which profiles name a sign-in of their own, under either name of the setting", () => {
    const { sbx } = machine(`${WORK}[profiles.work.secrets]\nprofile = "acme"\n[profiles.old.modal]\nprofile = "m"\naws_profile = "elsewhere"\n[profiles.old.ssh]\nenabled = true\n`)
    const r = sbx(["config", "aws-profile", "acme", "--json"])
    expect(JSON.parse(r.stdout).own).toEqual([
      { profile: "work", setting: "secrets.profile", value: "acme" },
      { profile: "old", setting: "modal.aws_profile", value: "elsewhere" },
    ])
    expect(r.stderr).toContain("work says the same itself (secrets.profile), which it no longer needs: `sbx profile unset work secrets.profile`")
    expect(r.stderr).toContain("old names its own (modal.aws_profile = elsewhere) and keeps it")
  })

  test("refuses what is not a name, an option it does not have, and a configuration that is code", () => {
    const { sbx, text, home } = machine(WORK)
    const spaced = sbx(["config", "aws-profile", "a b"])
    expect(spaced.code).toBe(1)
    expect(spaced.stderr).toContain("has no spaces or quotes")
    expect(sbx(["config", "aws-profile", "acme", "--frob"]).code).toBe(2)
    expect(sbx(["config", "aws-profile", "acme", "--unset"]).code).toBe(1)
    expect(sbx(["config", "aws-profile", "acme", "other"]).code).toBe(1)
    expect(text()).toBe(WORK)
    writeFileSync(join(home, "config", "sbxctl.config.ts"), "export default {}\n")
    const code = sbx(["config", "aws-profile", "acme"])
    expect(code.code).toBe(1)
    expect(code.stderr).toContain("your configuration is code")
  })
})

describe("what signs in with it", () => {
  type DoctorJson = {
    findings: Array<{ label: string; fix?: string }>
    otherProviders?: Array<{ name: string; findings: Array<{ label: string; fix?: string }> }>
  }

  test("every AWS sign-in of every profile: the provider's token, the list of sandboxes, the cluster", () => {
    const { sbx, calls } = machine(`aws_profile = "acme"\n${WORK}`)
    const doctor = sbx(["doctor", "-p", "work", "--json"])
    expect(doctor.code).toBe(1)
    const made = calls()
    expect(made.length).toBeGreaterThanOrEqual(3)
    for (const call of made) expect(call).toContain("--profile acme")
    expect(made.some((call) => call.startsWith("secretsmanager get-secret-value"))).toBe(true)
    expect(made.filter((call) => call.startsWith("configure export-credentials")).length).toBeGreaterThanOrEqual(2)
    const parsedDoctor = JSON.parse(doctor.stdout) as DoctorJson
    expect(parsedDoctor.otherProviders?.find((p) => p.name === "nitro")?.findings[0]?.fix).toContain("--profile acme")
    // What to do about it names the sign-in that was used, and how to name another once.
    expect(doctor.stdout).toContain("aws sso login --profile acme")
    expect(doctor.stdout).toContain("sbx config aws-profile <yours>")
    expect(settings(sbx, "work")).toMatchObject({
      "secrets.profile": '"acme" (your aws_profile)',
      "nitro.aws_profile": '"acme" (your aws_profile)',
      "knowledge.aws_profile": '"acme" (your aws_profile)',
    })
  })

  test("without it, the aws CLI's own default: no profile is named", () => {
    const { sbx, calls } = machine(WORK)
    sbx(["doctor", "-p", "work", "--json"])
    const made = calls()
    expect(made.length).toBeGreaterThanOrEqual(3)
    for (const call of made) expect(call).not.toContain("--profile")
  })

  test("a profile that names its own keeps it, for that part of it", () => {
    const { sbx, calls } = machine(`aws_profile = "acme"\n${WORK}[profiles.work.secrets]\nprofile = "tokens"\n`)
    const doctor = sbx(["doctor", "-p", "work", "--json"])
    const made = calls()
    // The secret, and the list of sandboxes, which follows the secret provider's sign-in.
    expect(made.find((call) => call.startsWith("secretsmanager"))).toContain("--profile tokens")
    const exports = made.filter((call) => call.startsWith("configure export-credentials"))
    expect(exports.some((call) => call.includes("--profile tokens"))).toBe(true)
    // The cluster names none: yours for every profile.
    expect(exports.some((call) => call.includes("--profile acme"))).toBe(true)
    const parsedDoctor = JSON.parse(doctor.stdout) as DoctorJson
    expect(parsedDoctor.findings.find((f) => f.label.startsWith("shared:"))?.fix).toContain("--profile tokens")
    expect(parsedDoctor.otherProviders?.find((p) => p.name === "nitro")?.findings[0]?.fix).toContain("--profile acme")
    expect(settings(sbx, "work")).toMatchObject({ "secrets.profile": '"tokens" (yours)', "nitro.aws_profile": '"acme" (your aws_profile)' })
  })

  test("it gives no profile a provider: one is on AWS Nitro when its own [nitro] says so", () => {
    const { sbx } = machine('aws_profile = "acme"\n[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n')
    const listed = JSON.parse(sbx(["profile", "ls", "--json"]).stdout) as { profiles: Array<{ name: string; providers: Array<{ name: string }> }> }
    expect(listed.profiles[0]!.providers.map((p) => p.name)).toEqual(["modal"])
    expect(sbx(["config", "check"]).code).toBe(0)
  })

  test("a repo's shared profile: yours reaches it, and one written in the repo's config does not", () => {
    const { sbx, calls, home } = machine('aws_profile = "acme"\n')
    const repo = join(home, "repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    writeFileSync(join(repo, ".sbxctl", "config.toml"), `aws_profile = "the-repos"\n${WORK.replaceAll("profiles.work", "profiles.team")}`)
    spawnSync("git", ["init", "-q", repo])
    const there = { cwd: repo, env: { SBX_REPO: "", SBX_TRUST_REPO: repo } }
    expect(sbx(["doctor", "-p", "team", "--json"], there).code).toBe(1)
    const made = calls()
    expect(made.length).toBeGreaterThanOrEqual(3)
    for (const call of made) expect(call).toContain("--profile acme")
    expect(settings(sbx, "team", there)).toMatchObject({ "secrets.profile": '"acme" (your aws_profile)' })
    const check = sbx(["config", "check", "--json"], there)
    expect(JSON.parse(check.stdout).problems).toEqual([expect.objectContaining({ level: "warning", setting: "aws_profile", message: expect.stringContaining("is not read") })])
  })

  test("one that is not a name is said, not passed over", () => {
    const { sbx } = machine(`aws_profile = 7\n${WORK}`)
    const r = sbx(["profile", "ls", "--json"])
    expect(r.code).toBe(1)
    expect(r.stderr).toContain("aws_profile is the name of a profile of the aws CLI")
  })
})

describe("a new profile", () => {
  test("on AWS Nitro says no sign-in of its own when you named yours for every profile", () => {
    const { sbx, parsed } = machine('aws_profile = "acme"\n')
    const made = JSON.parse(sbx(["profile", "add", "big", "--provider", "nitro", "--json"]).stdout)
    expect(made.settings).toEqual({ region: "us-west-2" })
    expect(parsed().profiles.big.nitro).toEqual({ region: "us-west-2" })
    // Told to, it does.
    sbx(["profile", "add", "other", "--provider", "nitro", "--aws-profile", "elsewhere"])
    expect(parsed().profiles.other.nitro).toEqual({ region: "us-west-2", aws_profile: "elsewhere" })
  })

  test("and without one of yours, takes one the machine has, as before", () => {
    const { sbx, parsed } = machine("")
    sbx(["profile", "add", "big", "--provider", "nitro"])
    expect(parsed().profiles.big.nitro).toEqual({ region: "us-west-2", aws_profile: "default" })
  })
})

describe("the line in config.toml", () => {
  test("is put with the other lines of its kind, before the first table", () => {
    expect(withAwsProfile("", "acme")).toBe('aws_profile = "acme"\n')
    expect(withAwsProfile('default_profile = "work"\n\n[profiles.work.ssh]\nenabled = true\n', "acme")).toBe('default_profile = "work"\naws_profile = "acme"\n\n[profiles.work.ssh]\nenabled = true\n')
    expect(withAwsProfile("# Mine.\n\n[profiles.work.ssh]\nenabled = true\n", "acme")).toBe('# Mine.\n\naws_profile = "acme"\n\n[profiles.work.ssh]\nenabled = true\n')
    expect(withAwsProfile("[profiles.work.ssh]\nenabled = true\n", "acme")).toBe('aws_profile = "acme"\n\n[profiles.work.ssh]\nenabled = true\n')
  })

  test("is changed in place with its comment, and taken out without a trace", () => {
    const before = 'default_profile = "work"\naws_profile = "old"  # at work\n\n[profiles.work.ssh]\nenabled = true\n'
    expect(withAwsProfile(before, "acme")).toBe(before.replace('"old"', '"acme"'))
    expect(withAwsProfile(before, undefined)).toBe('default_profile = "work"\n\n[profiles.work.ssh]\nenabled = true\n')
    expect(withAwsProfile('aws_profile = "old"\n\n[profiles.work.ssh]\nenabled = true\n', undefined)).toBe("[profiles.work.ssh]\nenabled = true\n")
    const without = "[profiles.work.ssh]\nenabled = true\n"
    expect(withAwsProfile(without, undefined)).toBe(without)
    // A key of a table that happens to have the name is a profile's, not this.
    const inTable = '[profiles.work.nitro]\naws_profile = "own"\n'
    expect(withAwsProfile(inTable, undefined)).toBe(inTable)
    expect(withAwsProfile(inTable, "acme")).toBe(`aws_profile = "acme"\n\n${inTable}`)
  })

  test("the default profile's line is written as it was", () => {
    expect(withDefault("", "work")).toBe('default_profile = "work"\n')
    expect(withDefault("# Mine.\n[profiles.work.ssh]\nenabled = true\n", "work")).toBe('# Mine.\n\ndefault_profile = "work"\n\n[profiles.work.ssh]\nenabled = true\n')
    expect(withDefault('aws_profile = "acme"\n\n[profiles.work.ssh]\nenabled = true\n', "work")).toBe('aws_profile = "acme"\ndefault_profile = "work"\n\n[profiles.work.ssh]\nenabled = true\n')
  })

  test("a teammate's is not imported with their profiles: it is their sign-in", () => {
    const made = withImported("", 'aws_profile = "sams"\n[profiles.team.modal]\nprofile = "m"\n[profiles.team.ssh]\nenabled = true\n', false)
    expect(made.dropped).toEqual([expect.stringContaining('aws_profile = "sams"')])
    expect(parse(made.text)).not.toHaveProperty("aws_profile")
    expect(made.profiles).toEqual(["team"])
  })
})
