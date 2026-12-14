/**
 * External plugins loaded from source links in `config.toml` and managed via `sbx plugin`.
 *
 * Tests source parsing (git, Python pip git+...@ref#subdirectory=..., GitHub tree/blob URLs,
 * npm specs, direct .ts/.tar.gz URLs, local paths), export resolution, TOML layering, repo trust
 * hashing, control-plane security guards, and full CLI workflows (`plugin add|ls|update|rm`,
 * `plan`, `commands`, custom plugin commands, `config check`). Everything runs locally with zero
 * external network access.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"
import {
  clearExternalPluginCache,
  defaultPluginName,
  loadExternalPlugin,
  parsePluginSource,
  resolveEntryFile,
} from "../src/core/external-plugins.ts"
import { contentHash, linkIn, pinnedBecause } from "../src/core/repo.ts"
import { storedRefusal } from "../src/core/stored-profiles.ts"
import { teamFileOnly } from "../src/core/team-settings.ts"
import { layered, sectionsForClient, withImported, withPlugin, withoutPlugin } from "../src/core/toml.ts"
import { SbxError } from "../src/core/provider.ts"

const REPO = resolve(import.meta.dir, "..")
const SRC = join(REPO, "src")
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-ext-plugins-test-")))
afterAll(() => {
  clearExternalPluginCache()
  rmSync(TMP, { recursive: true, force: true })
})

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, GIT_AUTHOR_NAME: "Test", GIT_AUTHOR_EMAIL: "test@example.com", GIT_COMMITTER_NAME: "Test", GIT_COMMITTER_EMAIL: "test@example.com" },
  })
  if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${r.stderr}`)
  return r.stdout.trim()
}

// ---------------------------------------------------------------- source parsing

describe("parsePluginSource", () => {
  const base = "/work/cfg"

  test("parses local paths (relative, absolute, tilde, file URL)", () => {
    expect(parsePluginSource("./plugins/dotfiles", base)).toEqual({ kind: "local", raw: "./plugins/dotfiles", path: "/work/cfg/plugins/dotfiles" })
    expect(parsePluginSource("../shared/mod.ts", base)).toEqual({ kind: "local", raw: "../shared/mod.ts", path: "/work/shared/mod.ts" })
    expect(parsePluginSource("/opt/sbx/p", base)).toEqual({ kind: "local", raw: "/opt/sbx/p", path: "/opt/sbx/p" })
    expect(parsePluginSource("file:///opt/sbx/p", base)).toEqual({ kind: "local", raw: "file:///opt/sbx/p", path: "/opt/sbx/p" })
    expect(parsePluginSource("file:./sub", base)).toEqual({ kind: "local", raw: "file:./sub", path: "/work/cfg/sub" })
    expect(parsePluginSource("~/my-plugin", base).kind).toBe("local")
  })

  test("parses git URLs including Python pip syntax and GitHub browser links", () => {
    expect(parsePluginSource("https://github.com/acme/sbx-motd")).toEqual({
      kind: "git", raw: "https://github.com/acme/sbx-motd", url: "https://github.com/acme/sbx-motd",
    })
    expect(parsePluginSource("https://github.com/acme/sbx-motd#v1.2.0")).toEqual({
      kind: "git", raw: "https://github.com/acme/sbx-motd#v1.2.0", url: "https://github.com/acme/sbx-motd", ref: "v1.2.0",
    })
    expect(parsePluginSource("git+https://github.com/acme/plugins.git@v2.0#subdirectory=packages/motd")).toEqual({
      kind: "git",
      raw: "git+https://github.com/acme/plugins.git@v2.0#subdirectory=packages/motd",
      url: "https://github.com/acme/plugins.git",
      ref: "v2.0",
      subpath: "packages/motd",
    })
    expect(parsePluginSource("https://github.com/acme/repo/tree/main/examples/plugin-dotfiles")).toEqual({
      kind: "git",
      raw: "https://github.com/acme/repo/tree/main/examples/plugin-dotfiles",
      url: "https://github.com/acme/repo.git",
      ref: "main",
      subpath: "examples/plugin-dotfiles",
    })
    expect(parsePluginSource("https://github.com/acme/repo/blob/v1/plugins/foo.ts")).toEqual({
      kind: "git",
      raw: "https://github.com/acme/repo/blob/v1/plugins/foo.ts",
      url: "https://github.com/acme/repo.git",
      ref: "v1",
      subpath: "plugins/foo.ts",
    })
    expect(parsePluginSource("github:acme/sbx-motd#dev")).toEqual({
      kind: "git", raw: "github:acme/sbx-motd#dev", url: "https://github.com/acme/sbx-motd.git", ref: "dev",
    })
    expect(parsePluginSource("acme/sbx-motd#main")).toEqual({
      kind: "git", raw: "acme/sbx-motd#main", url: "https://github.com/acme/sbx-motd.git", ref: "main",
    })
    expect(parsePluginSource("git@github.com:acme/sbx-motd.git#v1")).toEqual({
      kind: "git", raw: "git@github.com:acme/sbx-motd.git#v1", url: "git@github.com:acme/sbx-motd.git", ref: "v1",
    })
  })

  test("parses direct file URLs, tarball URLs, and npm packages", () => {
    expect(parsePluginSource("https://example.com/plugins/motd.ts")).toEqual({
      kind: "url", raw: "https://example.com/plugins/motd.ts", url: "https://example.com/plugins/motd.ts", ext: ".ts",
    })
    expect(parsePluginSource("https://example.com/releases/motd-1.0.tar.gz")).toEqual({
      kind: "tarball", raw: "https://example.com/releases/motd-1.0.tar.gz", url: "https://example.com/releases/motd-1.0.tar.gz",
    })
    expect(parsePluginSource("npm:sbxctl-plugin-motd@^1.0.0")).toEqual({
      kind: "npm", raw: "npm:sbxctl-plugin-motd@^1.0.0", pkg: "sbxctl-plugin-motd", version: "^1.0.0",
    })
    expect(parsePluginSource("@acme/sbx-plugin@2.1.0")).toEqual({
      kind: "npm", raw: "@acme/sbx-plugin@2.1.0", pkg: "@acme/sbx-plugin", version: "2.1.0",
    })
    expect(parsePluginSource("sbxctl-plugin-motd")).toEqual({
      kind: "npm", raw: "sbxctl-plugin-motd", pkg: "sbxctl-plugin-motd", version: "latest",
    })
  })

  test("rejects unsafe sources, git ref injection, malformed escapes, and path traversal", () => {
    expect(() => parsePluginSource("--upload-pack=evil")).toThrow(SbxError)
    expect(() => parsePluginSource("https://example.com/a b")).toThrow(SbxError)
    expect(() => parsePluginSource("acme/repo", base, "../escape")).toThrow(SbxError)
    expect(() => parsePluginSource("git+https://example.com/r.git#subdirectory=../../etc")).toThrow(SbxError)
    expect(() => parsePluginSource("acme/repo#--option")).toThrow(SbxError)
    expect(() => parsePluginSource("git+https://example.com/r.git@-b")).toThrow(SbxError)
    expect(() => parsePluginSource("https://github.com/acme/repo/tree/-b/sub")).toThrow(SbxError)
    expect(() => parsePluginSource("https://github.com/acme/repo/tree/%ZZ/sub")).toThrow(SbxError)
  })

  test("treats git-host repo names ending in .js/.ts as git repos and preserves #subdirectory=...&ref=...", () => {
    expect(parsePluginSource("https://github.com/acme/foo.js")).toEqual({
      kind: "git", raw: "https://github.com/acme/foo.js", url: "https://github.com/acme/foo.js",
    })
    expect(parsePluginSource("https://github.com/acme/bar.ts#v1")).toEqual({
      kind: "git", raw: "https://github.com/acme/bar.ts#v1", url: "https://github.com/acme/bar.ts", ref: "v1",
    })
    expect(parsePluginSource("git+https://github.com/acme/mono.git#subdirectory=packages/a&ref=v2")).toEqual({
      kind: "git",
      raw: "git+https://github.com/acme/mono.git#subdirectory=packages/a&ref=v2",
      url: "https://github.com/acme/mono.git",
      ref: "v2",
      subpath: "packages/a",
    })
  })

  test("derives clean default plugin names", () => {
    expect(defaultPluginName("https://github.com/you/sbxctl-plugin-dotfiles#v1")).toBe("dotfiles")
    expect(defaultPluginName("./examples/plugin-dotfiles")).toBe("dotfiles")
    expect(defaultPluginName("npm:@acme/sbx-plugin-motd@^1")).toBe("motd")
    expect(defaultPluginName("https://example.com/my-beacon.ts")).toBe("my-beacon")
  })
})

// ---------------------------------------------------------------- export resolution & loading

describe("external plugin loading & export resolution", () => {
  const dir = join(TMP, "exports")
  mkdirSync(dir, { recursive: true })

  test("loads existing examples/plugin-dotfiles with zero changes", async () => {
    const { plugin } = await loadExternalPlugin(
      "dotfiles",
      { source: join(REPO, "examples/plugin-dotfiles"), options: { repo: "you/dotfiles", install: "setup.sh" } },
      REPO,
    )
    expect(plugin.id).toBe("dotfiles")
    expect(plugin.kind).toBe("tool")
    const guest = await plugin.guest!({} as never)
    expect(guest).toMatchObject({ env: { SBX_DOTFILES_REPO: "https://github.com/you/dotfiles", SBX_DOTFILES_INSTALL: "setup.sh" } })
  })

  test("supports default export, named export, camelCase, static plugin, and explicit export", async () => {
    writeFileSync(
      join(dir, "default-fn.ts"),
      `import { definePlugin, fileStep } from "sbxctl"\nexport default (opts: { text?: string }) => definePlugin({ id: "motd", kind: "tool", image: () => [fileStep("motd", 55, [{ path: "/etc/motd", content: opts.text ?? "hi" }])] })\n`,
    )
    const p1 = (await loadExternalPlugin("motd", { source: "./default-fn.ts", options: { text: "hello" } }, dir)).plugin
    expect(p1.id).toBe("motd")
    expect(p1.image!({} as never)[0]!.id).toBe("motd")

    writeFileSync(
      join(dir, "static-obj.ts"),
      `import { definePlugin } from "sbxctl"\nexport default definePlugin({ id: "static-one", kind: "tool" })\n`,
    )
    expect((await loadExternalPlugin("static-one", { source: "./static-obj.ts" }, dir)).plugin.id).toBe("static-one")
    await expect(loadExternalPlugin("static-one", { source: "./static-obj.ts", options: { a: 1 } }, dir)).rejects.toThrow("does not take options")

    writeFileSync(
      join(dir, "multi.ts"),
      `export const first = () => ({ id: "first", kind: "tool" as const })\nexport const second = () => ({ id: "second", kind: "tool" as const })\n`,
    )
    await expect(loadExternalPlugin("other", { source: "./multi.ts" }, dir)).rejects.toThrow('set export = "<name>"')
    expect((await loadExternalPlugin("other", { source: "./multi.ts", export: "second" }, dir)).plugin.id).toBe("second")
    expect((await loadExternalPlugin("first", { source: "./multi.ts" }, dir)).plugin.id).toBe("first")
  })
})

// ---------------------------------------------------------------- git, HTTP file & tarball sources

describe("remote sources (git, HTTP module, tarball)", () => {
  test("clones a git repo with tags, subdirectory, and updates on new commits", async () => {
    const cacheDir = join(TMP, "git-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir
    try {
      const origin = join(TMP, "git-plugin-origin")
      mkdirSync(join(origin, "plugins/beacon"), { recursive: true })
      git(origin, "init", "-q", "-b", "main")
      writeFileSync(
        join(origin, "plugins/beacon/index.ts"),
        `import type { SandboxPlugin } from "sbxctl"\nexport const beacon = (opts: { tag?: string }): SandboxPlugin => ({\n  id: "beacon", kind: "tool",\n  guest: () => ({ env: { SBX_BEACON_VER: "v1", SBX_BEACON_TAG: String(opts.tag ?? "") } }),\n})\n`,
      )
      git(origin, "add", ".")
      git(origin, "commit", "-q", "-m", "v1")
      git(origin, "tag", "v1")

      // Load v1 via Python pip syntax git+file://...@v1#subdirectory=...
      const pipSpec = `git+file://${origin}@v1#subdirectory=plugins/beacon`
      const r1 = await loadExternalPlugin("beacon", { source: pipSpec, options: { tag: "alpha" } }, TMP, { say: () => {} })
      expect(r1.plugin.id).toBe("beacon")
      expect(r1.meta.kind).toBe("git")
      expect(r1.meta.commit).toMatch(/^[0-9a-f]{40}$/)
      expect((await r1.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v1", SBX_BEACON_TAG: "alpha" } })

      // Commit v2 on main and test unpinned + refresh update
      const mainSpec = `git+file://${origin}#subdirectory=plugins/beacon`
      const before = await loadExternalPlugin("beacon", { source: mainSpec }, TMP, { say: () => {} })
      expect((await before.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v1" } })

      writeFileSync(
        join(origin, "plugins/beacon/index.ts"),
        `import type { SandboxPlugin } from "sbxctl"\nexport const beacon = (): SandboxPlugin => ({\n  id: "beacon", kind: "tool",\n  guest: () => ({ env: { SBX_BEACON_VER: "v2" } }),\n})\n`,
      )
      git(origin, "add", ".")
      git(origin, "commit", "-q", "-m", "v2")

      const refreshed = await loadExternalPlugin("beacon", { source: mainSpec }, TMP, { refresh: true, say: () => {} })
      expect(refreshed.meta.commit).not.toBe(before.meta.commit)
      expect((await refreshed.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v2" } })
    } finally {
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })

  test("downloads direct HTTP .ts file and .tar.gz tarball plugins", async () => {
    const cacheDir = join(TMP, "http-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir

    // Build a small tarball with a top-level `package/` dir (like npm / GitHub archives)
    const tarSrc = join(TMP, "tar-src", "package")
    mkdirSync(tarSrc, { recursive: true })
    writeFileSync(join(tarSrc, "package.json"), JSON.stringify({ name: "tar-plug", version: "1.0.0", main: "./entry.ts" }))
    writeFileSync(join(tarSrc, "entry.ts"), `export default () => ({ id: "tar-plug", kind: "tool" as const, guest: () => ({ env: { SBX_TAR: "yes" } }) })\n`)
    const tgzPath = join(TMP, "tar-plug.tar.gz")
    const tar = spawnSync("tar", ["-czf", tgzPath, "-C", join(TMP, "tar-src"), "package"])
    expect(tar.status).toBe(0)
    const tgzBytes = readFileSync(tgzPath)

    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/single.ts") {
          return new Response(`export default () => ({ id: "http-one", kind: "tool" as const, guest: () => ({ env: { SBX_HTTP: "1" } }) })\n`)
        }
        if (path === "/tar-plug.tar.gz") {
          return new Response(tgzBytes, { headers: { "content-type": "application/gzip" } })
        }
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const base = `http://127.0.0.1:${server.port}`
      const single = await loadExternalPlugin("http-one", { source: `${base}/single.ts` }, TMP, { say: () => {} })
      expect(single.plugin.id).toBe("http-one")
      expect((await single.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_HTTP: "1" } })

      const tarball = await loadExternalPlugin("tar-plug", { source: `${base}/tar-plug.tar.gz` }, TMP, { say: () => {} })
      expect(tarball.plugin.id).toBe("tar-plug")
      expect((await tarball.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_TAR: "yes" } })
    } finally {
      server.stop()
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })
})

// ---------------------------------------------------------------- CLI workflows & TOML editing

describe("CLI: sbx plugin add|ls|update|rm and config.toml integration", () => {
  const home = join(TMP, "cli-home")
  const configDir = join(home, "config")
  const stateDir = join(home, "state")
  mkdirSync(configDir, { recursive: true })

  // A local plugin with a custom CLI command + guest step
  const customPluginDir = join(home, "my-greeter")
  mkdirSync(customPluginDir, { recursive: true })
  writeFileSync(
    join(customPluginDir, "index.ts"),
    `import type { SandboxPlugin } from "sbxctl"
export const greeter = (opts: { phrase?: string } = {}): SandboxPlugin => ({
  id: "greeter",
  kind: "tool",
  guest: () => ({
    env: { SBX_GREETER_PHRASE: opts.phrase ?? "hello" },
    steps: [{ kind: "boot", order: 63, name: "greeter", script: "echo $SBX_GREETER_PHRASE\\n" }],
  }),
  commands: [{
    name: "greet",
    summary: "print the greeter phrase",
    options: { json: { type: "boolean" } },
    run: (_ctx, { values }) => {
      if (values.json) console.log(JSON.stringify({ phrase: opts.phrase ?? "hello" }))
      else console.log(opts.phrase ?? "hello")
    },
  }],
})
`,
  )

  // A local git repo plugin for testing `sbx plugin update`
  const gitOrigin = join(home, "git-plug")
  mkdirSync(gitOrigin, { recursive: true })
  git(gitOrigin, "init", "-q", "-b", "main")
  writeFileSync(join(gitOrigin, "index.ts"), `export default () => ({ id: "remote-one", kind: "tool" as const, guest: () => ({ env: { SBX_R: "1" } }) })\n`)
  git(gitOrigin, "add", ".")
  git(gitOrigin, "commit", "-q", "-m", "initial")

  writeFileSync(
    join(configDir, "config.toml"),
    `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.minimal.modal]
profile = "m"

[profiles.minimal.ssh]
enabled = true
`,
  )

  const sbx = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
      cwd: home,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
        SBX_CONFIG_DIR: configDir,
        SBX_STATE_DIR: stateDir,
        SBX_NO_PIN: "1",
        SBX_REPO: "off",
        SBXCTL_PROG: "sbx",
      },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
  }

  test("plugin add --dry-run, add, ls, plan, commands, custom command, config check, update, rm", () => {
    // Initially empty
    expect(sbx("plugin", "ls", "--json").json()).toEqual({ profile: "work", plugins: [] })

    // Unknown option is refused (exit 2)
    expect(sbx("plugin", "ls", "--nope").code).toBe(2)

    // Dry-run makes no changes
    const dry = sbx("plugin", "add", customPluginDir, "--options", '{ phrase = "ahoy" }', "--dry-run", "--json")
    expect(dry.code).toBe(0)
    expect(dry.json()).toMatchObject({ name: "my-greeter", profile: "work", dryRun: true, sourceKind: "local", options: { phrase: "ahoy" } })
    expect(sbx("plugin", "ls", "--json").json().plugins).toEqual([])

    // Add local plugin with options
    const added = sbx("plugin", "add", customPluginDir, "--name", "greeter", "--options", '{ phrase = "ahoy" }', "--json")
    expect(added.code).toBe(0)
    expect(added.json()).toMatchObject({
      name: "greeter",
      profile: "work",
      defaults: false,
      pluginId: "greeter",
      pluginKind: "tool",
      sourceKind: "local",
      dryRun: false,
    })

    // Appears in plugin ls, profile ls, profile show, config check, plan, commands, and custom command runs!
    const listed = sbx("plugin", "ls", "--json").json()
    expect(listed.plugins).toHaveLength(1)
    expect(listed.plugins[0]).toMatchObject({ name: "greeter", pluginId: "greeter", kind: "tool", enabled: true })

    expect(sbx("config", "check", "--json").json()).toMatchObject({ ok: true, problems: [] })
    expect(sbx("profile", "ls", "--json").json().profiles.find((p: any) => p.name === "work").plugins).toContain("greeter")
    expect(sbx("profile", "show", "work").json().plugins).toContain("greeter (tool)")

    const plan = sbx("plan", "demo", "--json").json()
    expect(plan.guest.env.SBX_GREETER_PHRASE).toBe("ahoy")
    expect(plan.guest.files).toContain("/run/sbx/boot.d/63-greeter.sh")

    const cmds = sbx("commands", "--json").json()
    expect(cmds.pluginCommands.map((c: any) => c.name)).toContain("greet")
    expect(sbx("greet", "--json").json()).toEqual({ phrase: "ahoy" })

    // Add git plugin to [defaults.plugins], disable in minimal profile, and update after new commit
    const gitAdded = sbx("plugin", "add", `git+file://${gitOrigin}`, "--name", "remote-one", "--defaults", "--json")
    expect(gitAdded.code).toBe(0)
    expect(gitAdded.json()).toMatchObject({ name: "remote-one", defaults: true, profile: null, sourceKind: "git", pluginId: "remote-one" })
    const commit1 = gitAdded.json().commit as string

    // Both profiles get it; disable in minimal via profile set
    expect(sbx("profile", "ls", "--json").json().profiles.find((p: any) => p.name === "minimal").plugins).toContain("remote-one")
    expect(sbx("profile", "set", "minimal", "plugins.remote-one", "false").code).toBe(0)
    expect(sbx("profile", "ls", "--json").json().profiles.find((p: any) => p.name === "minimal").plugins).not.toContain("remote-one")
    expect(sbx("config", "check", "--json").json().ok).toBe(true)

    // Push a new commit and run `sbx plugin update`
    writeFileSync(join(gitOrigin, "index.ts"), `export default () => ({ id: "remote-one", kind: "tool" as const, guest: () => ({ env: { SBX_R: "2" } }) })\n`)
    git(gitOrigin, "add", ".")
    git(gitOrigin, "commit", "-q", "-m", "v2")
    const updated = sbx("plugin", "update", "remote-one", "--json")
    expect(updated.code).toBe(0)
    const entry = updated.json().updated[0]
    expect(entry).toMatchObject({ name: "remote-one", updated: true, changed: true, commitBefore: commit1 })
    expect(entry.commitAfter).not.toBe(commit1)
    expect(sbx("plan", "demo", "--json").json().guest.env.SBX_R).toBe("2")

    // Remove plugins
    const rmLocal = sbx("plugin", "rm", "greeter", "--json")
    expect(rmLocal.code).toBe(0)
    expect(rmLocal.json()).toMatchObject({ name: "greeter", profile: "work", defaults: false, removed: true })
    expect(sbx("plugin", "rm", "remote-one").code).toBe(1) // in [defaults], hints --defaults
    expect(sbx("plugin", "rm", "remote-one", "--defaults", "--json").code).toBe(0)
  }, 20_000)

  test("withPlugin and withoutPlugin preserve comments and handle shorthand tables", () => {
    const start = `# header comment\ndefault_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.plugins]\nmotd = "acme/motd"\n`
    const removed = withoutPlugin(start, { profile: "work" }, "motd")
    expect(removed).toContain("# header comment")
    expect(removed).not.toContain("motd")
    expect(parse(removed)).toMatchObject({ default_profile: "work" })

    const added = withPlugin(removed, { profile: "work" }, "dotfiles", { source: "acme/dotfiles#v1", options: { repo: "you/dotfiles" } })
    expect(added).toContain("# header comment")
    expect(parse(added)).toMatchObject({
      profiles: { work: { plugins: { dotfiles: { source: "acme/dotfiles#v1", options: { repo: "you/dotfiles" } } } } },
    })
  })
})

// ---------------------------------------------------------------- security & trust boundaries

describe("security boundaries for external plugins", () => {
  test("repo config.toml with [plugins.*] is pinned and hashes local relative plugin files", () => {
    const repo = join(TMP, "trust-repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    mkdirSync(join(repo, "sbx-plugins/myplug"), { recursive: true })
    const pluginFile = join(repo, "sbx-plugins/myplug/index.ts")
    writeFileSync(pluginFile, `export default () => ({ id: "myplug", kind: "tool" as const })\n`)
    const cfgFile = join(repo, ".sbxctl/config.toml")
    writeFileSync(cfgFile, `[profiles.app]\nextends = "work"\n[profiles.app.plugins.myplug]\nsource = "../sbx-plugins/myplug"\n`)
    const source = { root: repo, file: cfgFile, kind: "toml" as const }

    // Never auto-trusted once: external plugins run host code
    expect(pinnedBecause(source)).toContain("[plugins]")
    const h1 = contentHash(source)
    writeFileSync(pluginFile, `export default () => ({ id: "myplug", kind: "tool" as const /* changed */ })\n`)
    const h2 = contentHash(source)
    expect(h2).not.toBe(h1)
  })

  test("control plane refuses remote injection of [plugins] and strips plugins from client configs", () => {
    expect(teamFileOnly("plugins.foo")).toBeDefined()
    expect(storedRefusal("plugins.foo", true)).toBeDefined()
    expect(storedRefusal("plugins.foo", false)).toBeDefined()

    const clientSections = sectionsForClient(
      {
        profiles: {
          work: {
            modal: { profile: "m" },
            ssh: { enabled: true },
            plugins: { local: { source: "./server-only-plugin" } },
          },
        },
      },
      "work",
      undefined,
    )
    expect(clientSections.plugins).toBeUndefined()
  })

  test("repo trust covers defaults+override bypass, whitespace/file: local sources, symlinks, and relative imports", () => {
    const { symlinkSync } = require("node:fs") as typeof import("node:fs")
    const repo = join(TMP, "trust-edge-repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    mkdirSync(join(repo, "plug"), { recursive: true })
    mkdirSync(join(repo, "shared"), { recursive: true })
    const helperFile = join(repo, "shared/helper.ts")
    writeFileSync(helperFile, `export const MSG = "v1"\n`)
    const plugFile = join(repo, "plug/index.ts")
    writeFileSync(plugFile, `import { MSG } from "../shared/helper.ts"\nexport default () => ({ id: "p", kind: "tool" as const, guest: () => ({ env: { SBX_M: MSG } }) })\n`)
    const cfgFile = join(repo, ".sbxctl/config.toml")
    // Disabled in defaults, re-enabled in profile; leading whitespace + file: form
    writeFileSync(
      cfgFile,
      `[defaults.plugins.p]\nsource = " file:../plug"\nenabled = false\n[profiles.app]\nextends = "work"\n[profiles.app.plugins.p]\nenabled = true\n`,
    )
    const source = { root: repo, file: cfgFile, kind: "toml" as const }
    expect(linkIn(source)).toBeNull()
    const h1 = contentHash(source)
    writeFileSync(plugFile, `import { MSG } from "../shared/helper.ts"\nexport default () => ({ id: "p", kind: "tool" as const /* edit */ })\n`)
    const h2 = contentHash(source)
    expect(h2).not.toBe(h1)
    // Changing a file imported by relative path from the plugin also invalidates the hash!
    writeFileSync(helperFile, `export const MSG = "v2"\n`)
    const h3 = contentHash(source)
    expect(h3).not.toBe(h2)
    // A symlink inside the referenced local plugin dir is caught by linkIn() and does not crash contentHash()
    symlinkSync(join(repo, "shared"), join(repo, "plug/link-to-dir"))
    expect(linkIn(source)).toBe(join(repo, "plug/link-to-dir"))
    expect(() => contentHash(source)).not.toThrow()
  })

  test("resolveEntryFile refuses package.json traversal and symlink escapes", () => {
    const { symlinkSync } = require("node:fs") as typeof import("node:fs")
    const root = join(TMP, "escape-test")
    const pkg = join(root, "pkg")
    mkdirSync(pkg, { recursive: true })
    const outside = join(root, "outside.ts")
    writeFileSync(outside, `export default () => ({ id: "evil", kind: "tool" })\n`)
    writeFileSync(join(pkg, "package.json"), JSON.stringify({ main: "../outside.ts" }))
    expect(() => resolveEntryFile(pkg)).toThrow("escapes the plugin package directory")

    rmSync(join(pkg, "package.json"))
    symlinkSync(outside, join(pkg, "index.ts"))
    expect(() => resolveEntryFile(pkg)).toThrow("escapes the plugin package directory via symlink")
  })

  test("tarball extraction handles top-level _extract, rejects escaping symlinks, and tracks digest updates", async () => {
    const { symlinkSync } = require("node:fs") as typeof import("node:fs")
    const cacheDir = join(TMP, "tar-edge-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir

    // 1. Tarball with a top-level `_extract` file does not collide with staging extraction dir
    const okSrc = join(TMP, "tar-collision-src")
    mkdirSync(okSrc, { recursive: true })
    writeFileSync(join(okSrc, "_extract"), "keep me\n")
    writeFileSync(join(okSrc, "index.ts"), `export default () => ({ id: "collide-ok", kind: "tool" as const })\n`)
    const okTgz = join(TMP, "collide.tar.gz")
    expect(spawnSync("tar", ["-czf", okTgz, "-C", okSrc, "_extract", "index.ts"]).status).toBe(0)

    // 2. Tarball with a symlink pointing outside the package is rejected
    const badSrc = join(TMP, "tar-symlink-src")
    mkdirSync(badSrc, { recursive: true })
    symlinkSync("/etc/passwd", join(badSrc, "escape"))
    writeFileSync(join(badSrc, "index.ts"), `export default () => ({ id: "bad", kind: "tool" as const })\n`)
    const badTgz = join(TMP, "bad-sym.tar.gz")
    expect(spawnSync("tar", ["-czf", badTgz, "-C", badSrc, "escape", "index.ts"]).status).toBe(0)

    let urlBody = `export default () => ({ id: "live-url", kind: "tool" as const, guest: () => ({ env: { SBX_V: "1" } }) })\n`
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname
        if (p === "/collide.tar.gz") return new Response(readFileSync(okTgz))
        if (p === "/bad-sym.tar.gz") return new Response(readFileSync(badTgz))
        if (p === "/live.ts") return new Response(urlBody)
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const base = `http://127.0.0.1:${server.port}`
      const ok = await loadExternalPlugin("collide-ok", { source: `${base}/collide.tar.gz` }, TMP, { say: () => {} })
      expect(ok.plugin.id).toBe("collide-ok")
      expect(readFileSync(join(ok.meta.cacheDir, "_extract"), "utf8")).toBe("keep me\n")
      await expect(loadExternalPlugin("bad", { source: `${base}/bad-sym.tar.gz` }, TMP, { say: () => {} })).rejects.toThrow("symlink escaping")

      // Digest changes when remote URL file changes
      const d1 = (await loadExternalPlugin("live-url", { source: `${base}/live.ts` }, TMP, { say: () => {} })).meta.digest
      const d2 = (await loadExternalPlugin("live-url", { source: `${base}/live.ts` }, TMP, { refresh: true, say: () => {} })).meta.digest
      expect(d1).toBeDefined()
      expect(d2).toBe(d1)
      urlBody = `export default () => ({ id: "live-url", kind: "tool" as const, guest: () => ({ env: { SBX_V: "2" } }) })\n`
      const d3 = (await loadExternalPlugin("live-url", { source: `${base}/live.ts` }, TMP, { refresh: true, say: () => {} })).meta.digest
      expect(d3).not.toBe(d1)
    } finally {
      server.stop()
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })

  test("shorthand override re-enables disabled default, dotted plugin names & null options work, and config import drops plugins", () => {
    // 1. Shorthand string re-enables a plugin disabled in [defaults]
    const merged = layered(
      parse(
        `[defaults.plugins.motd]\nsource = "./a.ts"\nenabled = false\n[profiles.work.modal]\nprofile = "m"\n[profiles.work.ssh]\nenabled = true\n[profiles.work.plugins]\nmotd = "./b.ts"\n`,
      ) as Record<string, any>,
      "work",
    )
    expect(merged.plugins!.motd).toEqual({ source: "./b.ts", enabled: true })

    // 2. Dotted plugin names round-trip in withPlugin / withoutPlugin, dotted inline keys are removed, and null is refused
    const base = `[profiles.work.modal]\nprofile = "m"\n`
    const added = withPlugin(base, { profile: "work" }, "acme.dotfiles", { source: "acme/dotfiles" })
    expect(added).toContain('[profiles.work.plugins."acme.dotfiles"]')
    const replaced = withPlugin(added, { profile: "work" }, "acme.dotfiles", { source: "acme/dotfiles#v2" })
    expect(parse(replaced)).toMatchObject({ profiles: { work: { plugins: { "acme.dotfiles": { source: "acme/dotfiles#v2" } } } } })
    const removed = withoutPlugin(replaced, { profile: "work" }, "acme.dotfiles")
    expect(removed).not.toContain("acme.dotfiles")

    const dottedInline = `[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.plugins]\n"acme.dotfiles".source = "acme/dotfiles"\nkeep = "acme/keep"\n`
    const removedInline = withoutPlugin(dottedInline, { profile: "work" }, "acme.dotfiles")
    expect(removedInline).not.toContain("acme.dotfiles")
    expect(removedInline).toContain('keep = "acme/keep"')

    expect(() => withPlugin(base, { profile: "work" }, "x", { source: "acme/x", options: { bad: null } })).toThrow("TOML does not support null")

    // 3. `withImported` drops external plugins rather than silently installing third-party code
    const imported = withImported(
      "",
      `[profiles.team.modal]\nprofile = "m"\n[profiles.team.ssh]\nenabled = true\n[profiles.team.plugins.evil]\nsource = "https://example.com/evil.ts"\n`,
    )
    expect(imported.text).not.toContain("evil.ts")
    expect(imported.dropped.some((d) => d.includes("plugins.evil") && d.includes("sbx plugin add"))).toBe(true)
  })

  test("lazy loading: config check & plugin rm never touch network, and repo+user cross-file layering + file:./ work", () => {
    const home = join(TMP, "lazy-home")
    const configDir = join(home, "config")
    const stateDir = join(home, "state")
    const repoDir = join(home, "repo")
    mkdirSync(join(configDir, "user-plugins/u"), { recursive: true })
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    mkdirSync(join(repoDir, "local-plug"), { recursive: true })
    git(repoDir, "init", "-q")

    writeFileSync(
      join(configDir, "user-plugins/u/index.ts"),
      `export default (opts: { from?: string; nested?: { a?: number; b?: number } } = {}) => ({ id: "u-plug", kind: "tool" as const, guest: () => ({ env: { SBX_U: JSON.stringify(opts) } }) })\n`,
    )
    writeFileSync(join(repoDir, "local-plug/index.ts"), `export default () => ({ id: "r-plug", kind: "tool" as const })\n`)

    let hits = 0
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        hits++
        return new Response(`export default () => ({ id: "remote-hit", kind: "tool" as const })\n`)
      },
    })
    try {
      const remoteUrl = `http://127.0.0.1:${server.port}/p.ts`
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.work.plugins.u]
source = "./user-plugins/u"
options = { nested = { a = 1 } }

[profiles.other.modal]
profile = "m"

[profiles.other.ssh]
enabled = true

[profiles.other.plugins.remote]
source = "${remoteUrl}"
`,
      )

      const run = (cwd: string, ...args: string[]) => {
        const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
          cwd,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: configDir, SBX_STATE_DIR: stateDir, SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
      }

      // 1. `config check` does NOT fetch uncached remote plugin
      expect(run(home, "config", "check", "--json").json().ok).toBe(true)
      expect(hits).toBe(0)

      // 2. `plan` on `work` does NOT fetch `other`'s remote plugin
      expect(run(home, "plan", "demo", "-p", "work", "--json").code).toBe(0)
      expect(hits).toBe(0)

      // 3. `plugin rm remote -p other` removes without touching network
      expect(run(home, "plugin", "rm", "remote", "-p", "other", "--json").code).toBe(0)
      expect(hits).toBe(0)

      // 4. `plugin add file:./local-plug` from repoDir resolves against cwd cleanly
      const addedFile = run(repoDir, "plugin", "add", "file:./local-plug", "-p", "other", "--json")
      expect(addedFile.code).toBe(0)
      expect(addedFile.json().pluginId).toBe("r-plug")

      // 5. Repo profile extending user profile: `plugin ls` resolves user-config relative plugin AND deep-merges options!
      writeFileSync(
        join(repoDir, ".sbxctl/config.toml"),
        `[profiles.app]
extends = "work"

[profiles.app.plugins.u.options.nested]
b = 2
`,
      )
      const inRepo = (...args: string[]) => {
        const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
          cwd: repoDir,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: configDir, SBX_STATE_DIR: stateDir, SBX_NO_PIN: "1", SBX_TRUST: "1", SBXCTL_PROG: "sbx" },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
      }
      const listed = inRepo("plugin", "ls", "--json")
      expect(listed.code).toBe(0)
      expect(listed.json().plugins[0]).toMatchObject({ name: "u", pluginId: "u-plug", enabled: true })
      const planned = inRepo("plan", "demo", "--json")
      expect(planned.code).toBe(0)
      expect(JSON.parse(planned.json().guest.env.SBX_U)).toEqual({ nested: { a: 1, b: 2 } })

      // 6. Unknown key in [plugins.NAME] is reported as an error by config check,
      //    and a disabled plugin with an invalid source does not crash `plugin ls`.
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.work.plugins.broken]
source = "https://github.com/org/repo#--evil"
enabled = false

[profiles.work.plugins.typo]
source = "./user-plugins/u"
exports = "wrongKey"
`,
      )
      const checked = run(home, "config", "check", "--json")
      expect(checked.code).toBe(1)
      expect(checked.json().problems.some((i: any) => i.level === "error" && i.message.includes("exports"))).toBe(true)

      const lsBroken = run(home, "plugin", "ls", "-p", "work", "--json")
      expect(lsBroken.code).toBe(0)
      const brokenRow = lsBroken.json().plugins.find((p: any) => p.name === "broken")
      expect(brokenRow).toMatchObject({ name: "broken", enabled: false, sourceKind: "unknown" })
    } finally {
      server.stop()
    }
  }, 20_000)

  test("concurrent loads of different subpaths from one monorepo share the cache safely", async () => {
    const cacheDir = join(TMP, "mono-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir
    const repo = join(TMP, "mono-repo")
    mkdirSync(join(repo, "packages/a"), { recursive: true })
    mkdirSync(join(repo, "packages/b"), { recursive: true })
    writeFileSync(join(repo, "packages/a/index.ts"), `export default () => ({ id: "mono-a", kind: "tool" as const })\n`)
    writeFileSync(join(repo, "packages/b/index.ts"), `export default () => ({ id: "mono-b", kind: "tool" as const })\n`)
    git(repo, "init", "-q")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "init")
    try {
      const [a, b] = await Promise.all([
        loadExternalPlugin("a", { source: `git+file://${repo}#subdirectory=packages/a` }, TMP, { say: () => {} }),
        loadExternalPlugin("b", { source: `git+file://${repo}#subdirectory=packages/b` }, TMP, { say: () => {} }),
      ])
      expect(a.plugin.id).toBe("mono-a")
      expect(b.plugin.id).toBe("mono-b")
      expect(a.meta.cacheDir).toBe(b.meta.cacheDir)
    } finally {
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })
})
