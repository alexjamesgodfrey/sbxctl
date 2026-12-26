/**
 * What agents that drove sbx for real got wrong again and again, where the mending was sbx's:
 * a word of another tool's, a value in JSON, sandboxes of two profiles removed at once, a refusal
 * that named the way around itself.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parse } from "smol-toml"
import { splitCliArgv } from "../src/cli-parse.ts"
import { COMMANDS } from "../src/commands.ts"
import { paramsOf } from "../src/control/api/commands.ts"
import { meantCommand } from "../src/core/check.ts"
import { givenLiteral } from "../src/core/literal.ts"

const REPO = join(import.meta.dir, "..")

describe("a setting's value", () => {
  const value = (given: string) => (parse(`v = ${givenLiteral(given)}`) as { v: unknown }).v
  test("is TOML, or a list or a table as JSON, or text", () => {
    expect(value("16384")).toBe(16384)
    expect(value('["a", "b"]')).toEqual(["a", "b"])
    expect(value('[{ name = "web", port = 3000 }]')).toEqual([{ name: "web", port: 3000 }])
    expect(value('[{"name": "web", "port": 3000}]')).toEqual([{ name: "web", port: 3000 }])
    expect(value('{"docs": {"url": "https://docs.example.com/mcp"}}')).toEqual({ docs: { url: "https://docs.example.com/mcp" } })
    expect(value("acme/app")).toBe("acme/app")
    expect(value("two words")).toBe("two words")
  })
  test("that starts as a list or a table and is neither is refused, not kept as text", () => {
    for (const given of ["[web:3000]", "{name: web}", '[{"name": null}]']) expect(() => givenLiteral(given), given).toThrow(/neither TOML nor JSON/)
  })
})

test("a repo's panes are taken out by the name they were set by", () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "sbx-panes-")))
  try {
    mkdirSync(join(dir, "config"))
    const file = join(dir, "config/config.toml")
    writeFileSync(file, 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "acme"\n')
    const sbx = (...argv: string[]) => {
      const r = spawnSync(process.execPath, [join(REPO, "src/cli.ts"), ...argv], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: dir, SBX_CONFIG_DIR: join(dir, "config"), SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1" } })
      expect(r.status, r.stderr).toBe(0)
      return (parse(readFileSync(file, "utf8")) as { profiles: { work: { repo?: unknown } } }).profiles.work.repo
    }
    expect(sbx("profile", "set", "work", "repo.app.panes", '[{"label": "dev", "command": "./dev.sh"}]')).toEqual({ app: { panes: [{ label: "dev", command: "./dev.sh" }] } })
    expect(sbx("profile", "unset", "work", "repo.app.panes") ?? {}).toEqual({})
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}, 30_000)

test("an option given more than once is a list for a caller of the operation too", () => {
  for (const name of ["up", "plan"]) {
    const tag = paramsOf(COMMANDS.find((one) => one.name === name)!, undefined).find((one) => one.key === "tag")!
    const words: string[] = []
    tag.emit(["team=search", "tier=1"], words, {})
    expect(words, name).toEqual(["--tag=team=search", "--tag=tier=1"])
  }
})

describe("another tool's word", () => {
  const parsed = (...argv: string[]) => ((p) => [p.command, ...p.rest])(splitCliArgv(argv))
  test("for a command that reads or runs is taken as the command", () => {
    expect(parsed("list", "--json")).toEqual(["ls", "--json"])
    expect(parsed("profiles")).toEqual(["profile", "ls"])
    expect(parsed("profile", "list")).toEqual(["profile", "ls"])
    expect(parsed("exec", "api", "--", "list")).toEqual(["run", "api", "--", "list"])
    expect(parsed("up", "list")).toEqual(["up", "list"])
  })
  test("for one that stops, makes or deletes is never run, only named", () => {
    for (const word of ["delete", "stop", "create", "destroy"]) expect(parsed(word, "api")).toEqual([word, "api"])
    expect(meantCommand("delete", [])).toContain("`sbx rm NAME`")
    expect(meantCommand("stop", [])).toContain("`sbx sleep NAME`")
    expect(meantCommand("lss", ["ls"])).toBe(" Did you mean ls?")
    expect(meantCommand("toString", [])).toBe("")
  })
})

describe("the CLI", () => {
  let dir = ""
  let ran: Array<{ argv: string[]; exit: number; stdout: string; stderr: string }> = []
  const steps: Array<string[]> = [
    ["up", "a1", "--no-open"], ["up", "b1", "-p", "two", "--no-open"], ["up", "b2", "-p", "two", "--no-open"],
    ["rm", "a1", "b1", "nope", "--force"], ["ls", "--json"],
    ["rm", "a1", "b1", "--force", "--json"], ["ls", "--json"],
    ["plan", "x", "--tag", "team=search", "--json"], ["plan", "x", "--tag", "=", "--json"],
  ]
  const at = (...argv: string[]) => ran.find((one) => one.argv.join(" ") === argv.join(" "))!
  const names = (json: string) => (JSON.parse(json).sandboxes as Array<{ name: string }>).map((one) => one.name).sort()
  beforeAll(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), "sbx-mistakes-")))
    mkdirSync(join(dir, "config"), { recursive: true })
    writeFileSync(join(dir, "config/sbxctl.config.ts"), `import { defineConfig } from "sbxctl"
import { fakeProvider } from ${JSON.stringify(join(REPO, "test/fake-provider.ts"))}
export default defineConfig({ defaultProfile: "one", profiles: { one: { provider: fakeProvider().definition, plugins: [] }, two: { provider: fakeProvider({ name: "fake2" }).definition, plugins: [] } } })
`)
    writeFileSync(join(dir, "run.ts"), `import { writeFileSync } from "node:fs"
const { withRequestContext } = await import(${JSON.stringify(join(REPO, "src/core/context.ts"))})
const { runCliArgv } = await import(${JSON.stringify(join(REPO, "src/cli-main.ts"))})
const ran = []
for (const argv of ${JSON.stringify(steps)}) {
  const stdout: string[] = [], stderr: string[] = []
  const exit = await withRequestContext({ env: {}, stdout, stderr } as never, () => runCliArgv(argv, "sbx"))
  ran.push({ argv, exit, stdout: stdout.join(""), stderr: stderr.join("") })
}
writeFileSync("ran.json", JSON.stringify(ran))
process.exit(0)
`)
    const env = { ...process.env, HOME: dir, SBX_CONFIG_DIR: join(dir, "config"), SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBX_REPO: "off" }
    const r = spawnSync(process.execPath, [join(dir, "run.ts")], { cwd: dir, encoding: "utf8", env })
    if (r.status !== 0) throw new Error(r.stderr)
    ran = JSON.parse(readFileSync(join(dir, "ran.json"), "utf8"))
  }, 60_000)
  afterAll(() => rmSync(dir, { recursive: true, force: true }))

  test("removes sandboxes of several profiles at once, and none of them when one is not there", () => {
    const refused = at("rm", "a1", "b1", "nope", "--force")
    expect([refused.exit, refused.stderr]).toEqual([1, expect.stringContaining("no sandbox named nope: nothing was removed")])
    expect(names(ran[4]!.stdout)).toEqual(["a1", "b1", "b2"])
    const done = at("rm", "a1", "b1", "--force", "--json")
    expect([done.exit, JSON.parse(done.stdout)]).toEqual([0, { removed: ["a1", "b1"] }])
    expect(names(ran[6]!.stdout)).toEqual(["b2"])
  })

  test("plans with the tags `up` would set, held to the same rules", () => {
    expect(JSON.parse(ran[7]!.stdout).tags).toEqual({ team: "search" })
    expect(ran[8]!.exit).toBe(1)
  })

  test("a refusal does not name the way around itself", () => {
    const source = readFileSync(join(REPO, "src/cli-main.ts"), "utf8")
    const from = source.indexOf("this repo has a sandbox config, ")
    const message = source.slice(from, source.indexOf("const store = host?.store", from))
    expect(message).toContain("trust")
    expect(message).not.toContain("SBX_REPO=off")
  })
})
