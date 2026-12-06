/**
 * `sbx skill setup | remove | status` (src/skill/install.ts): the stub that points a coding agent
 * at `sbx skill show`, in each agent's skills directory. Everything runs against a temp home.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { remove, resultText, setup, status, statusText, STUB, STUB_VERSION, type Where } from "../src/skill/install.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-skill-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

let homes = 0
/** A machine with these agents' configuration directories, and nothing on PATH. */
const machine = (...agents: Array<"claude" | "codex" | "opencode">): Where => {
  const home = join(TMP, `home-${++homes}`)
  mkdirSync(home, { recursive: true })
  for (const agent of agents) mkdirSync(join(home, agent === "opencode" ? ".config/opencode" : `.${agent}`), { recursive: true })
  return { home, env: { PATH: "" }, cwd: home }
}
const CLAUDE = (at: Where) => join(at.home, ".claude", "skills", "sbxctl")
const SHARED = (at: Where) => join(at.home, ".agents", "skills", "sbxctl")
const read = (dir: string) => readFileSync(join(dir, "SKILL.md"), "utf8")

describe("the stub", () => {
  test("is a skill an agent can load: a name, a description that says when, and one thing to do", () => {
    const [, front, body] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(STUB)!
    expect(front).toContain("name: sbxctl\n")
    expect(front).toMatch(/\ndescription: .*sbx.*sandbox/)
    expect(front).toContain(`sbxctl-stub: "${STUB_VERSION}"`)
    expect(body).toContain("Run `sbx skill show` and follow the guide it prints.")
    // It holds none of the guide itself, so a newer sbxctl needs no reinstall.
    expect(STUB.split("\n").length).toBeLessThan(25)
  })
})

describe("setup", () => {
  test("installs into the agents found: Claude Code's own directory, and the one the others share, once", () => {
    const at = machine("claude", "codex", "opencode")
    const result = setup({ scope: "user" }, at)
    expect(result).toEqual({
      action: "setup", scope: "user", dryRun: false, ok: true,
      steps: [
        { agents: ["claude"], path: CLAUDE(at), change: "created" },
        // Pi was not found here, and reads that directory all the same.
        { agents: ["codex", "opencode", "pi"], path: SHARED(at), change: "created" },
      ],
    })
    expect(read(CLAUDE(at))).toBe(STUB)
    expect(read(SHARED(at))).toBe(STUB)
    expect(setup({ scope: "user" }, at).steps.map((s) => s.change)).toEqual(["unchanged", "unchanged"])
  })

  test("honours the directory an agent was told to use", () => {
    const at = machine("claude")
    const elsewhere = join(at.home, "work-claude")
    mkdirSync(elsewhere)
    const result = setup({ scope: "user", agents: ["claude"] }, { ...at, env: { PATH: "", CLAUDE_CONFIG_DIR: elsewhere } })
    expect(result.steps).toEqual([{ agents: ["claude"], path: join(elsewhere, "skills", "sbxctl"), change: "created" }])
    expect(existsSync(CLAUDE(at))).toBe(false)
  })

  test("with no agent found, goes into the shared directory for one installed later", () => {
    const at = machine()
    expect(setup({ scope: "user" }, at).steps).toEqual([{ agents: ["codex", "opencode", "pi"], path: SHARED(at), change: "created" }])
  })

  test("finds an agent by its command when it has no directory yet", () => {
    const at = machine()
    const bin = join(at.home, "bin")
    mkdirSync(bin)
    writeFileSync(join(bin, "claude"), "")
    expect(status("user", { ...at, env: { PATH: bin } }).agents.find((a) => a.id === "claude")!.detected).toBe(true)
    expect(status("user", at).agents.every((a) => !a.detected)).toBe(true)
  })

  test("only the agents named, when some are; a directory others share is said to be theirs too", () => {
    const at = machine("claude", "codex")
    expect(setup({ scope: "user", agents: ["codex"] }, at).steps).toEqual([{ agents: ["codex", "opencode", "pi"], path: SHARED(at), change: "created" }])
    expect(existsSync(CLAUDE(at))).toBe(false)
  })

  test("a file or a link where the skill would go is someone's: nothing is read through it or put over it", () => {
    const at = machine("claude")
    mkdirSync(join(at.home, ".claude", "skills"), { recursive: true })
    writeFileSync(CLAUDE(at), "not a directory")
    expect(status("user", at).agents[0]!.state).toBe("foreign")
    expect(setup({ scope: "user", agents: ["claude"] }, at).steps[0]!.change).toBe("conflict")
    expect(remove({ scope: "user", agents: ["claude"] }, at).steps[0]!.change).toBe("unchanged")
    expect(readFileSync(CLAUDE(at), "utf8")).toBe("not a directory")

    const linked = machine("claude")
    const theirs = join(linked.home, "their-skill")
    mkdirSync(theirs)
    writeFileSync(join(theirs, "SKILL.md"), STUB)
    mkdirSync(join(linked.home, ".claude", "skills"), { recursive: true })
    symlinkSync(theirs, CLAUDE(linked))
    expect(status("user", linked).agents[0]!.state).toBe("foreign")
    expect(remove({ scope: "user", agents: ["claude"] }, linked).steps[0]!.change).toBe("unchanged")
    expect(read(theirs)).toBe(STUB)
  })

  test("a dry run says what would happen and changes nothing", () => {
    const at = machine("claude")
    const result = setup({ scope: "user", dryRun: true }, at)
    expect(result.steps).toEqual([{ agents: ["claude"], path: CLAUDE(at), change: "created" }])
    expect(existsSync(CLAUDE(at))).toBe(false)
    expect(resultText(result, at)).toBe("Dry run: nothing was changed. This is what would happen.\n\nClaude Code\n  skill  created     ~/.claude/skills/sbxctl")
  })

  test("brings one that another sbxctl installed, or that was edited, up to date", () => {
    const at = machine("claude")
    setup({ scope: "user" }, at)
    writeFileSync(join(CLAUDE(at), "SKILL.md"), STUB.replace(`sbxctl-stub: "${STUB_VERSION}"`, 'sbxctl-stub: "0"'))
    expect(status("user", at).agents[0]!.state).toBe("outdated")
    expect(setup({ scope: "user" }, at).steps[0]!.change).toBe("updated")
    expect(read(CLAUDE(at))).toBe(STUB)
  })

  test("leaves a skill of the same name that it did not install, unless told to replace it", () => {
    const at = machine("claude")
    mkdirSync(CLAUDE(at), { recursive: true })
    writeFileSync(join(CLAUDE(at), "SKILL.md"), "---\nname: sbxctl\n---\nsomeone's own\n")
    writeFileSync(join(CLAUDE(at), "notes.md"), "theirs")
    expect(status("user", at).agents[0]!.state).toBe("foreign")
    const refused = setup({ scope: "user" }, at)
    expect(refused.ok).toBe(false)
    expect(refused.steps[0]).toMatchObject({ change: "conflict", reason: "a skill named sbxctl is there that sbx did not install; --force replaces it" })
    expect(read(CLAUDE(at))).toContain("someone's own")

    expect(setup({ scope: "user", force: true }, at).steps[0]!.change).toBe("replaced")
    expect(read(CLAUDE(at))).toBe(STUB)
    expect(existsSync(join(CLAUDE(at), "notes.md"))).toBe(false)
  })

  test("in a repository: its own directories, for everyone who clones it", () => {
    const at = machine("claude", "codex")
    const repo = join(at.home, "repo")
    mkdirSync(join(repo, "packages", "app"), { recursive: true })
    spawnSync("git", ["init", "-q", repo])
    const result = setup({ scope: "project" }, { ...at, cwd: join(repo, "packages", "app") })
    expect(result.steps).toEqual([
      { agents: ["claude"], path: join(repo, ".claude", "skills", "sbxctl"), change: "created" },
      { agents: ["codex", "opencode", "pi"], path: join(repo, ".agents", "skills", "sbxctl"), change: "created" },
    ])
    expect(existsSync(CLAUDE(at))).toBe(false)
    // Taking it out again leaves the directories above it: they may be empty and still be the repo's.
    remove({ scope: "project" }, { ...at, cwd: repo })
    expect(existsSync(join(repo, ".claude", "skills", "sbxctl"))).toBe(false)
    expect(existsSync(join(repo, ".claude", "skills"))).toBe(true)
  })
})

describe("remove", () => {
  test("takes out what sbx installed, from every agent, and nothing else", () => {
    const at = machine("claude", "codex")
    setup({ scope: "user" }, at)
    mkdirSync(join(at.home, ".claude", "skills", "other"))
    const result = remove({ scope: "user" }, at)
    expect(result.steps).toEqual([
      { agents: ["claude"], path: CLAUDE(at), change: "removed" },
      { agents: ["codex", "opencode", "pi"], path: SHARED(at), change: "removed" },
    ])
    expect(existsSync(CLAUDE(at))).toBe(false)
    expect(existsSync(SHARED(at))).toBe(false)
    expect(existsSync(join(at.home, ".claude", "skills", "other"))).toBe(true)
    expect(remove({ scope: "user" }, at).steps.map((s) => s.change)).toEqual(["absent", "absent"])
  })

  test("leaves a skill of the same name that sbx did not install", () => {
    const at = machine("claude")
    mkdirSync(CLAUDE(at), { recursive: true })
    writeFileSync(join(CLAUDE(at), "SKILL.md"), "someone's own\n")
    const result = remove({ scope: "user", agents: ["claude"] }, at)
    expect(result.steps[0]).toMatchObject({ change: "unchanged", reason: "a skill named sbxctl that sbx did not install: left as it is" })
    expect(read(CLAUDE(at))).toBe("someone's own\n")
  })

  test("keeps what someone else put next to the stub", () => {
    const at = machine("claude")
    setup({ scope: "user" }, at)
    writeFileSync(join(CLAUDE(at), "notes.md"), "theirs")
    expect(remove({ scope: "user", agents: ["claude"] }, at).steps[0]!.change).toBe("removed")
    expect(existsSync(join(CLAUDE(at), "SKILL.md"))).toBe(false)
    expect(existsSync(join(CLAUDE(at), "notes.md"))).toBe(true)
  })

  test("a dry run removes nothing", () => {
    const at = machine("claude")
    setup({ scope: "user" }, at)
    expect(remove({ scope: "user", dryRun: true }, at).steps[0]!.change).toBe("removed")
    expect(read(CLAUDE(at))).toBe(STUB)
  })
})

describe("status", () => {
  test("says, for each agent, whether it was found and what state its skill is in", () => {
    const at = machine("claude")
    setup({ scope: "user", agents: ["claude"] }, at)
    const report = status("user", at)
    expect(report.agents.map((a) => [a.id, a.detected, a.state])).toEqual([
      ["claude", true, "current"],
      ["codex", false, "missing"],
      ["opencode", false, "missing"],
      ["pi", false, "missing"],
    ])
    expect(statusText(report, "sbx", at)).toContain("Claude Code (found)\n  skill  current     ~/.claude/skills/sbxctl")
    expect(statusText(report, "sbx", at)).toEndWith("The skill is installed and up to date.")
    expect(statusText(status("user", machine("codex")), "sbx")).toEndWith('Run "sbx skill setup" to install or update the skill.')
  })
})
