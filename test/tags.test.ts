/** Tags (src/core/tags.ts, `sbx tag`): reading `KEY=VALUE`, and the command on a scratch configuration. */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parseTag, tagKey, tagsLine, tagsOf } from "../src/core/tags.ts"

describe("a tag as typed", () => {
  test("is a key and a value, split at the first =", () => {
    expect(parseTag("team=search")).toEqual(["team", "search"])
    expect(parseTag("note=a=b c")).toEqual(["note", "a=b c"])
    expect(parseTag("done=")).toEqual(["done", ""])
    expect(parseTag("acme.dev/ticket=ENG-812")).toEqual(["acme.dev/ticket", "ENG-812"])
  })

  test("is refused, with what is wrong, when it is not that", () => {
    expect(() => parseTag("team")).toThrow('a tag is KEY=VALUE: "team" has no "=" (to take a tag away: --rm team)')
    expect(() => parseTag("=search")).toThrow("a tag needs a key")
    expect(() => parseTag("my team=search")).toThrow("no spaces")
    expect(() => parseTag(`team=${"x".repeat(257)}`)).toThrow("256 characters at most")
    expect(() => parseTag("team=a\nb")).toThrow("one line")
    expect(() => tagKey("k".repeat(65))).toThrow("64 characters at most")
  })

  test("as kept: by key, and only what is a text", () => {
    expect(tagsOf({ team: "search", env: "dev", n: 3 })).toEqual({ env: "dev", team: "search" })
    expect(Object.keys(tagsOf({ team: "search", env: "dev" }))).toEqual(["env", "team"])
    expect(tagsOf(undefined)).toEqual({})
    expect(tagsOf(["a"])).toEqual({})
    expect(tagsLine({ env: "dev", team: "search" })).toBe("env=dev team=search")
  })
})

describe("sbx tag", () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "sbx-tags-test-")))
  afterAll(() => rmSync(home, { recursive: true, force: true }))
  const dir = join(home, "config")
  mkdirSync(dir)
  writeFileSync(
    join(dir, "sbxctl.config.ts"),
    `import { defineConfig } from "sbxctl"\nimport { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}\nexport default defineConfig({ profiles: { test: { provider: fakeProvider().definition, plugins: [] } } })\n`,
  )
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], { cwd: home, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" } })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: () => JSON.parse(r.stdout) }
  }
  const listed = () => Object.fromEntries((run("ls", "--local", "--json").json().sandboxes as Array<{ name: string; tags: Record<string, string> }>).map((s) => [s.name, s.tags]))

  test("sets the tags given, takes away the ones named, and leaves the rest", () => {
    expect(run("up", "api", "--no-open", "--json").json().sandbox.tags).toEqual({})
    expect(run("up", "web", "--no-open").code).toBe(0)
    expect(run("tag", "api").stdout).toBe("api has no tags (`sbx tag api KEY=VALUE` gives it one)\n")

    const set = run("tag", "api", "team=search", "ticket=ENG-812", "--json")
    expect(set.code).toBe(0)
    expect(set.json()).toEqual({ sandbox: "api", tags: { team: "search", ticket: "ENG-812" } })
    expect(set.stderr).toContain("api: team=search ticket=ENG-812")

    expect(run("tag", "api", "team=infra", "note=a b", "--rm", "ticket", "--json").json()).toEqual({ sandbox: "api", tags: { note: "a b", team: "infra" } })
    // Without --json a change says what it has now on stderr; reading prints it.
    const changed = run("tag", "api", "env=dev")
    expect([changed.stdout, changed.stderr]).toEqual(["", "sbx: api: env=dev note=a b team=infra\n"])
    expect(run("tag", "api").stdout).toBe("api: env=dev note=a b team=infra\n")
    expect(run("tag", "api", "--json").json()).toEqual({ sandbox: "api", tags: { env: "dev", note: "a b", team: "infra" } })
    // Taking away one it does not have is no error: it is gone either way.
    expect(run("tag", "api", "--rm", "nope", "--rm", "note", "--json").json().tags).toEqual({ env: "dev", team: "infra" })
  })

  test("the list has them, for people and as JSON", () => {
    expect(listed()).toEqual({ api: { env: "dev", team: "infra" }, web: {} })
    expect(run("ls", "--local").stdout).toMatch(/NAME +PROFILE +STATUS +SINCE +BY +REPO +TAGS\napi [^\n]* - +env=dev team=infra\nweb [^\n]* -\n/)
    // They stay through a sleep and a wake.
    expect(run("sleep", "api", "--json").json().sandbox.tags).toEqual({ env: "dev", team: "infra" })
    expect(run("up", "api", "--no-open", "--json").json().sandbox.tags).toEqual({ env: "dev", team: "infra" })
  })

  test("up sets them on a new sandbox and on one that is there, and ls --tag lists by them", () => {
    const made = run("up", "jobs", "--tag", "team=infra", "--tag", "ticket=OPS-77", "--no-open", "--json")
    expect([made.code, made.json().sandbox.tags]).toEqual([0, { team: "infra", ticket: "OPS-77" }])
    // On one that exists: set as `tag` does, the others stay.
    expect(run("up", "jobs", "--tag", "ticket=OPS-78", "--no-open", "--json").json().sandbox.tags).toEqual({ team: "infra", ticket: "OPS-78" })
    expect(run("up", "jobs", "--no-open", "--json").json().sandbox.tags).toEqual({ team: "infra", ticket: "OPS-78" })

    const names = (...args: string[]) => (run("ls", "--local", "--json", ...args).json().sandboxes as Array<{ name: string }>).map((s) => s.name)
    expect(names("--tag", "team=infra")).toEqual(["api", "jobs"])
    expect(names("--tag", "team")).toEqual(["api", "jobs"])
    expect(names("--tag", "team=infra", "--tag", "ticket")).toEqual(["jobs"])
    expect(names("--tag", "team=search")).toEqual([])
    expect(names("--tag", "ticket=")).toEqual([])
    expect(run("ls", "--local", "--tag", "ticket").stdout).toMatch(/^NAME [^\n]* TAGS\njobs [^\n]* team=infra ticket=OPS-78\n$/)

    // Refused before anything is made.
    const bad = run("up", "other", "--tag", "team", "--no-open")
    expect([bad.code, bad.stderr.trim()]).toEqual([1, 'sbx: a tag is KEY=VALUE: "team" has no "=" (to take a tag away: --rm team)'])
    const many = run("up", "other", ...Array.from({ length: 51 }, (_, i) => ["--tag", `k${i}=`]).flat(), "--no-open")
    expect([many.code, many.stderr.trim()]).toEqual([1, "sbx: other would have 51 tags; a sandbox has 50 at most"])
    expect(names()).toEqual(["api", "jobs", "web"])
    expect(run("ls", "--local", "--tag", "a b").stderr.trim()).toBe('sbx: a tag\'s key has no spaces and no "=": "a b"')
    expect(run("rm", "jobs", "--force").code).toBe(0)
  })

  test("says what is wrong, and changes nothing", () => {
    const refused = (...args: string[]) => {
      const r = run("tag", ...args)
      expect(r.stdout).toBe("")
      return [r.code, r.stderr.trim()]
    }
    expect(refused("api", "team")).toEqual([1, 'sbx: a tag is KEY=VALUE: "team" has no "=" (to take a tag away: --rm team)'])
    expect(refused("api", "team=x", "--rm", "team")).toEqual([1, "sbx: tag team is both set and taken away: which is it?"])
    expect(refused("nope", "team=x")).toEqual([1, "sbx: no sandbox named nope"])
    expect(refused()).toEqual([1, "sbx: usage: sbx tag NAME [KEY=VALUE...] [--rm KEY] [--json]"])
    expect(run("tag", "api", "--key", "x").code).toBe(2)
    expect(listed().api).toEqual({ env: "dev", team: "infra" })
  })

  test("without tags the list is as it was", () => {
    expect(run("tag", "api", "--rm", "env", "--rm", "team", "--json").json().tags).toEqual({})
    expect(run("ls", "--local").stdout).toMatch(/^NAME +PROFILE +STATUS +SINCE +BY +REPO\n/)
  })
})
