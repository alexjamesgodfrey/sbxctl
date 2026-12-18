/** `sbx profile add`: a new profile of the person's own (core/new-profile.ts), and the TUI's way to it. */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"
import { newProfile } from "../src/tui/actions.ts"

/** A machine with a Modal sign-in and an exe.dev key, and no configuration yet. */
const machine = () => {
  const home = mkdtempSync(join(tmpdir(), "sbx-add-"))
  writeFileSync(join(home, ".modal.toml"), '[other]\ntoken_id = "a"\ntoken_secret = "b"\n\n[me]\ntoken_id = "a"\ntoken_secret = "b"\nactive = true\n')
  mkdirSync(join(home, ".ssh"))
  for (const f of ["exe_dev_sbx", "exe_dev_sbx.pub", "id_ed25519", "id_ed25519.pub"]) writeFileSync(join(home, ".ssh", f), "")
  const config = join(home, "config")
  const sbx = (args: string[]) => {
    const r = spawnSync(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], {
      cwd: home, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", AWS_CONFIG_FILE: join(home, "none"), AWS_SHARED_CREDENTIALS_FILE: join(home, "none") },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const file = () => parse(readFileSync(join(config, "config.toml"), "utf8")) as any
  return { home, sbx, file }
}

describe("sbx profile add", () => {
  test("without --provider it is Modal, with what this machine has; the first profile is the default", () => {
    const { sbx, file } = machine()
    const r = sbx(["profile", "add", "work", "--json"])
    expect(r.code).toBe(0)
    expect(JSON.parse(r.stdout)).toMatchObject({ profile: "work", provider: "modal", settings: { profile: "me", environment: "main" }, repo: null, defaultProfile: "work", dryRun: false })
    expect(file()).toMatchObject({ default_profile: "work", profiles: { work: { modal: { profile: "me", environment: "main" }, ssh: { enabled: true } } } })
    const check = sbx(["config", "check", "--json"])
    expect(JSON.parse(check.stdout).ok).toBe(true)
  })

  test("on exe.dev and AWS Nitro, with a repo, and --default", () => {
    const { sbx, file } = machine()
    expect(sbx(["profile", "add", "work"]).code).toBe(0)
    expect(sbx(["profile", "add", "lab", "--provider", "exe", "--repo", "acme/lab"]).code).toBe(0)
    const nitro = sbx(["profile", "add", "aws", "--provider", "nitro", "--region", "eu-west-1", "--aws-profile", "acme", "--default", "--json"])
    expect(JSON.parse(nitro.stdout)).toMatchObject({ provider: "nitro", settings: { region: "eu-west-1", aws_profile: "acme" }, defaultProfile: "aws" })
    expect(file()).toMatchObject({
      default_profile: "aws",
      profiles: { lab: { exe: { ssh_key: "~/.ssh/exe_dev_sbx" }, sandbox: { repo: "acme/lab" } }, aws: { nitro: { region: "eu-west-1", aws_profile: "acme" } } },
    })
    expect(JSON.parse(sbx(["profile", "ls", "--json"]).stdout).profiles.map((p: { name: string }) => p.name)).toEqual(["work", "lab", "aws"])
  })

  test("writes a key or sign-in that is not there yet, and says what makes it", () => {
    const { sbx } = machine()
    const key = JSON.parse(sbx(["profile", "add", "lab", "--provider", "exe", "--ssh-key", "~/.ssh/nope", "--json"]).stdout)
    expect(key.notes).toEqual([expect.stringContaining("ssh-keygen -t ed25519")])
    const modal = JSON.parse(sbx(["profile", "add", "own", "--modal-profile", "jdoe", "--json"]).stdout)
    expect(modal.notes).toEqual([expect.stringContaining("modal token new --profile jdoe")])
    const aws = JSON.parse(sbx(["profile", "add", "big", "--provider", "nitro", "--aws-profile", "nope", "--json"]).stdout)
    expect(aws.notes).toEqual([expect.stringContaining("aws configure sso --profile nope")])
    expect(JSON.parse(sbx(["profile", "add", "work", "--json"]).stdout).notes).toEqual([])
  })

  test("its plugins: the agents in a terminal and sleep, not T3 or Rex, unless --plugins says which", () => {
    const { sbx, file } = machine()
    const plain = JSON.parse(sbx(["profile", "add", "work", "--json"]).stdout)
    expect(plain.plugins).toEqual(["ssh", "codex", "claude", "lazyvim", "sleep"])
    // Only what differs from sbx's defaults is written.
    expect(file().profiles.work).toEqual({ modal: { profile: "me", environment: "main" }, ssh: { enabled: true }, antigravity: { enabled: false }, t3: { enabled: false }, rex: { enabled: false } })
    const chosen = JSON.parse(sbx(["profile", "add", "app", "--plugins", "claude, t3,rex,ssh", "--json"]).stdout)
    expect(chosen.plugins).toEqual(["ssh", "claude", "t3", "rex"])
    expect(file().profiles.app).toMatchObject({ codex: { enabled: false }, editor: { lazyvim: false }, sleep: { enabled: false }, antigravity: { enabled: false } })
    expect(file().profiles.app.t3).toBeUndefined()
    const none = JSON.parse(sbx(["profile", "add", "bare", "--plugins", "", "--json"]).stdout)
    expect(none.plugins).toEqual(["ssh"])
    const listed = JSON.parse(sbx(["profile", "ls", "--json"]).stdout).profiles.map((p: { name: string; plugins: string[] }) => [p.name, p.plugins])
    expect(listed).toEqual([["work", ["ssh", "codex", "claude", "lazyvim", "sleep"]], ["app", ["ssh", "claude", "t3", "rex"]], ["bare", ["ssh"]]])
    expect(JSON.parse(sbx(["config", "check", "--json"]).stdout).ok).toBe(true)
  })

  test("the file's own [defaults] do not change which it has", () => {
    const { sbx, home } = machine()
    mkdirSync(join(home, "config"), { recursive: true })
    writeFileSync(join(home, "config", "config.toml"), "[defaults.t3]\nenabled = true\n\n[defaults.codex]\nenabled = false\n")
    expect(JSON.parse(sbx(["profile", "add", "work", "--json"]).stdout).plugins).toEqual(["ssh", "codex", "claude", "lazyvim", "sleep"])
    expect(JSON.parse(sbx(["profile", "ls", "--json"]).stdout).profiles[0].plugins).toEqual(["ssh", "codex", "claude", "lazyvim", "sleep"])
  })

  test("--dry-run writes nothing", () => {
    const { sbx, home } = machine()
    const r = sbx(["profile", "add", "work", "--dry-run", "--json"])
    expect(JSON.parse(r.stdout).dryRun).toBe(true)
    expect(() => readFileSync(join(home, "config", "config.toml"))).toThrow()
  })

  test("refuses what is wrong, saying why", () => {
    const { sbx } = machine()
    expect(sbx(["profile", "add", "work"]).code).toBe(0)
    const cases: Array<[string[], number, string]> = [
      [["profile", "add", "work"], 1, "you have a profile called work already"],
      [["profile", "add", "Bad_Name"], 1, "is not a profile name"],
      [["profile", "add", "x", "--provider", "gcp"], 1, "--provider is modal, exe, nitro"],
      [["profile", "add", "x", "--provider", "nitro", "--ssh-key", "k"], 1, "--ssh-key is not for AWS Nitro"],
      [["profile", "add", "x", "--repo", "not a repo"], 1, "--repo is"],
      [["profile", "add", "x", "--bogus"], 2, "Unknown option"],
      [["profile", "add", "x", "--plugins", "t3,vim"], 1, 'there is no plugin "vim" to choose here: --plugins takes codex, claude'],
      [["profile", "add", "x", "--control", "--plugins", "t3"], 1, "--plugins is for a profile of your own"],
      [["profile", "add"], 1, "usage: sbx profile add NAME"],
    ]
    for (const [args, code, said] of cases) {
      const r = sbx(args)
      expect(r.code, args.join(" ")).toBe(code)
      expect(r.stderr, args.join(" ")).toContain(said)
      expect(r.stdout, args.join(" ")).toBe("")
    }
  })

  test("Modal with no sign-in on the machine asks for --modal-profile", () => {
    const { sbx, home } = machine()
    writeFileSync(join(home, ".modal.toml"), "")
    const r = sbx(["profile", "add", "work"])
    expect(r.code).toBe(1)
    expect(r.stderr).toContain("Modal needs --modal-profile")
  })
})

describe("the TUI's new profile", () => {
  const found = (field: { flag: string }) => ({ "modal-profile": ["me", "other"], "ssh-key": ["~/.ssh/exe_dev_sbx"], "aws-profile": ["acme"] })[field.flag] ?? []
  /** The questions put, and the command, for these answers (as given for each one). */
  const walk = (answers: (asked: string) => string) => {
    const action = newProfile(["work"], found)
    const given: string[] = []
    const asked: string[] = []
    for (const ask of action.asks!) {
      const skip = ask.given?.(given)
      if (skip !== undefined) given.push(skip)
      else {
        asked.push(ask.label)
        given.push(answers(ask.label))
      }
    }
    return { asked, command: action.command(given), name: action.createsProfile?.(given) }
  }

  test("asks the provider first, then only what that provider needs", () => {
    const action = newProfile([], found)
    expect(action.asks![0]!.label).toBe("Provider")
    const modal = walk((label) => ({ Provider: "modal", Name: "dev", "Modal profile": "me", "Modal environment": "main", Repo: "acme/dev", Plugins: "codex,claude,lazyvim,sleep" })[label]!)
    expect(modal.asked).toEqual(["Provider", "Name", "Modal profile", "Modal environment", "Repo", "Plugins"])
    expect(modal.command).toEqual(["profile", "add", "dev", "--provider", "modal", "--modal-profile", "me", "--environment", "main", "--repo", "acme/dev", "--plugins", "codex,claude,lazyvim,sleep"])
    expect(modal.name).toBe("dev")
    const nitro = walk((label) => ({ Provider: "nitro", Name: "aws", "AWS region": "us-west-2", "AWS profile": "", Repo: "", Plugins: "" })[label]!)
    expect(nitro.asked).toEqual(["Provider", "Name", "AWS region", "AWS profile", "Repo", "Plugins"])
    expect(nitro.command).toEqual(["profile", "add", "aws", "--provider", "nitro", "--region", "us-west-2", "--plugins", ""])
  })

  test("its plugins start as sbx profile add has them without --plugins", () => {
    const plugins = newProfile([], found).asks!.find((a) => a.label === "Plugins")!
    expect(typeof plugins.choices === "object" && plugins.choices.checked).toEqual(["codex", "claude", "lazyvim", "sleep"])
  })

  test("an AWS sign-in named for every profile is the answer already, unless another is picked", () => {
    const action = newProfile([], found, (field) => (field.flag === "aws-profile" ? "everywhere" : undefined))
    const ask = action.asks!.find((a) => a.label === "AWS profile")!
    const choices = typeof ask.choices === "function" ? ask.choices(["nitro", "aws", "us-west-2"]) : ask.choices
    expect(choices).toEqual({ options: [{ value: "", label: "none: everywhere, the one you named for every profile" }, { value: "acme", label: "acme" }], selected: "" })
    // The other questions are as they were.
    const key = action.asks!.find((a) => a.label === "ssh key")!
    expect(typeof key.choices === "function" && key.choices(["exe", "lab"])).toMatchObject({ selected: "~/.ssh/exe_dev_sbx" })
  })

  test("the first provider is the one chosen, and a taken name is turned down", () => {
    const [provider, name] = newProfile(["work"], found).asks!
    expect(typeof provider!.choices === "object" && provider!.choices.selected).toBe("modal")
    expect(name!.refuse?.("work")).toContain("already")
    expect(name!.refuse?.("dev")).toBeUndefined()
  })
})
