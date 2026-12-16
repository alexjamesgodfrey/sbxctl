/** Tags (src/core/tags.ts, `sbx tag`): reading `KEY=VALUE`, and the command on a scratch configuration. */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { configTagKeyProblem, configTagValueProblem, isConfigTagKey, parseTag, tagKey, tagsLine, tagsOf, validateConfigTags } from "../src/core/tags.ts"
import { rootFromInput } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { Store } from "../src/core/state.ts"
import { tomlRoot } from "../src/core/toml.ts"
import { Effect } from "effect"
import { fakeProvider } from "./fake-provider.ts"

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

describe("config [tags] defaults", () => {
  test("validates keys, values, reserved system tags, and empty clears", () => {
    expect(validateConfigTags({ team: "infra", env: "", "acme.team": "search", cost_center: "123" })).toEqual({
      "acme.team": "search",
      cost_center: "123",
      team: "infra",
    })
    expect(isConfigTagKey("team")).toBe(true)
    expect(isConfigTagKey("acme.dev/ticket")).toBe(true)
    expect(isConfigTagKey("sbx.parent")).toBe(false)
    expect(configTagKeyProblem("sbx.depth")).toContain("reserved by sbx")
    expect(configTagValueProblem("acme", { team: "x" })).toContain('quote dotted tag keys in TOML, e.g. "acme.sub" = "value"')
    expect(configTagValueProblem("count", 123)).toContain("must be a string")
    expect(configTagValueProblem("note", "a\nb")).toContain("one line")
    expect(configTagValueProblem("note", "x".repeat(257))).toContain("256 characters at most")
    expect(() => validateConfigTags("bad")).toThrow("must be a table")
    expect(() => validateConfigTags(Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, "v"])))).toThrow("50 at most")
  })

  test("CLI profile set/unset/check and sbx up seed configured default tags without re-adding removed ones", async () => {
    const home = realpathSync(mkdtempSync(join(tmpdir(), "sbx-cfg-tags-")))
    try {
      const cfgTomlDir = join(home, "toml-cfg")
      mkdirSync(cfgTomlDir)
      const tomlPath = join(cfgTomlDir, "config.toml")
      writeFileSync(
        tomlPath,
        `default_profile = "work"
[defaults.ssh]
enabled = true
[defaults.modal]
profile = "m"
[defaults.tags]
env = "prod"
team = "core"
[profiles.work]
`,
      )
      const runToml = (...args: string[]) => {
        const r = spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
          cwd: home,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: cfgTomlDir, SBX_STATE_DIR: join(cfgTomlDir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: () => JSON.parse(r.stdout) }
      }

      expect(runToml("config", "check", "--json").json().ok).toBe(true)
      expect(runToml("profile", "set", "work", "tags.team", "infra", "--json").json().changed).toBe(true)
      expect(runToml("profile", "set", "work", "tags.acme.team", "search", "--json").json().changed).toBe(true)
      expect(runToml("profile", "set", "work", "tags.cost_center", '"12345"', "--json").json().changed).toBe(true)
      expect(runToml("profile", "set", "work", "tags.env", "", "--json").json().changed).toBe(true)
      expect(runToml("config", "check", "--json").json().ok).toBe(true)
      expect(tomlRoot(tomlPath).profile("work").settings.tags).toEqual({
        "acme.team": "search",
        cost_center: "12345",
        team: "infra",
      })

      // Unquoted number / reserved tag refused cleanly
      const numErr = runToml("profile", "set", "work", "tags.cost_center", "12345")
      expect(numErr.code).toBe(1)
      expect(numErr.stderr).toContain("must be a string")
      const sysErr = runToml("profile", "set", "work", "tags.sbx.parent", "root")
      expect(sysErr.code).toBe(1)
      expect(sysErr.stderr).toContain("reserved by sbx")

      // Unset works for regular and dotted tag keys
      expect(runToml("profile", "unset", "work", "tags.acme.team", "--json").json().changed).toBe(true)
      expect(tomlRoot(tomlPath).profile("work").settings.tags).toEqual({ cost_center: "12345", team: "infra" })

      // `config check` catches unquoted dotted keys and reserved system tags in TOML
      writeFileSync(
        tomlPath,
        `[profiles.work.modal]
profile = "m"
[profiles.work.ssh]
enabled = true
[profiles.work.tags]
acme.team = "bad"
"sbx.parent" = "bad"
`,
      )
      const checked = runToml("config", "check", "--json")
      expect(checked.code).toBe(1)
      const msgs = (checked.json().problems as Array<{ message: string }>).map((p) => p.message)
      expect(msgs.some((m) => m.includes("quote dotted tag keys in TOML"))).toBe(true)
      expect(msgs.some((m) => m.includes("reserved by sbx"))).toBe(true)

      // End-to-end `sbx up` with config-as-code defaults + profile overrides + clearing
      const codeDir = join(home, "code-cfg")
      mkdirSync(codeDir)
      writeFileSync(
        join(codeDir, "sbxctl.config.ts"),
        `import { defineConfig } from "sbxctl"
import { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}
export default defineConfig({
  defaults: { provider: fakeProvider().definition, plugins: [], tags: { team: "core", env: "prod", project: "web" } },
  profiles: { test: { tags: { team: "infra", env: "" } } },
})
`,
      )
      const runCode = (...args: string[]) => {
        const r = spawnSync(process.execPath, [join(import.meta.dir, "..", "src", "cli.ts"), ...args], {
          cwd: home,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: codeDir, SBX_STATE_DIR: join(codeDir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: () => JSON.parse(r.stdout) }
      }
      expect(runCode("up", "box1", "--no-open", "--json").json().sandbox.tags).toEqual({ project: "web", team: "infra" })
      expect(runCode("tag", "box1", "--json").json().tags).toEqual({ project: "web", team: "infra" })
      expect(runCode("up", "box2", "--tag", "team=ml", "--tag", "owner_note=hi", "--no-open", "--json").json().sandbox.tags).toEqual({
        owner_note: "hi",
        project: "web",
        team: "ml",
      })
      // Removing a default tag on box1 stays removed after sleep + wake
      expect(runCode("tag", "box1", "--rm", "team", "--json").json().tags).toEqual({ project: "web" })
      expect(runCode("sleep", "box1").code).toBe(0)
      expect(runCode("up", "box1", "--no-open", "--json").json().sandbox.tags).toEqual({ project: "web" })

      // `sbx spawn` child sandboxes inherit profile default tags while keeping child/system tags
      const fp = fakeProvider()
      const store = new Store(join(home, "spawn-store"))
      const prof = rootFromInput(join(home, "spawn.ts"), {
        profiles: { p: { provider: fp.definition, maxDepth: 2, maxChildren: 4, tags: { team: "infra", env: "staging" } } },
      }).profile("p")
      const engine = await Effect.runPromise(makeEngine(prof, store).pipe(Effect.provide(fp.layer)))
      await Effect.runPromise(engine.up("parent", { open: false }))
      expect(store.get("parent")!.plugins.core?.tags).toEqual({ env: "staging", team: "infra" })
      const spawned = await Effect.runPromise(engine.spawn("parent", { name: "child", tags: { team: "ml" } }))
      expect(spawned.sandbox.plugins.core?.tags).toMatchObject({ env: "staging", team: "ml", "sbx.parent": "parent", "sbx.depth": "1" })

      // Backwards compatibility: legacy [sandbox] team maps to [tags] team via MOVED, and [tags] team wins
      const legacyToml = join(home, "legacy-team.toml")
      writeFileSync(
        legacyToml,
        `[profiles.a.modal]\nprofile = "m"\n[profiles.a.ssh]\nenabled = true\n[profiles.a.sandbox]\nteam = "legacy"\n[profiles.b.modal]\nprofile = "m"\n[profiles.b.ssh]\nenabled = true\n[profiles.b.sandbox]\nteam = "legacy"\n[profiles.b.tags]\nteam = "new"\n`,
      )
      expect(tomlRoot(legacyToml).profile("a").settings.tags).toEqual({ team: "legacy" })
      expect(tomlRoot(legacyToml).profile("b").settings.tags).toEqual({ team: "new" })
    } finally {
      rmSync(home, { recursive: true, force: true })
    }
  })
})
