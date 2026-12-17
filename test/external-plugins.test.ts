/**
 * External plugins loaded from source links in `config.toml` and managed via `sbx plugin`.
 *
 * Tests source parsing (git, Python pip git+...@ref#subdirectory=..., GitHub tree/blob URLs,
 * npm specs, tarball URLs, local dirs), required `sbx-plugin.toml` manifests, export resolution,
 * lockable `[plugin_policy]` (`enabled`, `allow_domains`, `allow_plugins`), TOML layering,
 * repo trust hashing, control-plane security guards, and full CLI workflows (`plugin add|ls|update|rm`,
 * `plan`, `commands`, custom plugin commands, `config check`). Everything runs locally with zero
 * external network access.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { parse } from "smol-toml"
import {
  clearExternalPluginCache,
  defaultPluginName,
  isValidSemverRange,
  loadExternalPlugin,
  parsePluginPolicy,
  parsePluginSource,
  pluginPolicyViolation,
  resolveEntryFile,
} from "../src/core/external-plugins.ts"
import { rootFromInput } from "../src/core/config.ts"
import { tomlRoot } from "../src/core/toml.ts"
import { contentHash, linkIn, pinnedBecause } from "../src/core/repo.ts"
import { storedRefusal } from "../src/core/stored-profiles.ts"
import { teamFileOnly } from "../src/core/team-settings.ts"
import { isLocked, layered, sectionsForClient, withImported, withPlugin, withoutPlugin } from "../src/core/toml.ts"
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

/** Write a valid plugin directory containing `sbx-plugin.toml` and its entry module. */
const writePluginDir = (
  dir: string,
  opts: {
    id: string
    code: string
    version?: string
    description?: string
    entry?: string
    export?: string
    sbxctl?: string
  },
) => {
  const entry = opts.entry ?? "index.ts"
  mkdirSync(dirname(join(dir, entry)), { recursive: true })
  const manifestLines = [
    `id = ${JSON.stringify(opts.id)}`,
    `version = ${JSON.stringify(opts.version ?? "0.1.0")}`,
    `description = ${JSON.stringify(opts.description ?? `Test plugin ${opts.id}`)}`,
    `entry = ${JSON.stringify(entry)}`,
    ...(opts.export ? [`export = ${JSON.stringify(opts.export)}`] : []),
    ...(opts.sbxctl ? [`sbxctl = ${JSON.stringify(opts.sbxctl)}`] : []),
  ]
  writeFileSync(join(dir, "sbx-plugin.toml"), manifestLines.join("\n") + "\n")
  writeFileSync(join(dir, entry), opts.code)
}

// ---------------------------------------------------------------- source parsing

describe("parsePluginSource", () => {
  const base = "/work/cfg"

  test("parses local paths (relative, absolute, tilde, file URL)", () => {
    expect(parsePluginSource("./plugins/dotfiles", base)).toEqual({ kind: "local", raw: "./plugins/dotfiles", path: "/work/cfg/plugins/dotfiles" })
    expect(parsePluginSource("../shared/mod", base)).toEqual({ kind: "local", raw: "../shared/mod", path: "/work/shared/mod" })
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
    expect(parsePluginSource("https://github.com/acme/repo/blob/v1/plugins/foo/sbx-plugin.toml")).toEqual({
      kind: "git",
      raw: "https://github.com/acme/repo/blob/v1/plugins/foo/sbx-plugin.toml",
      url: "https://github.com/acme/repo.git",
      ref: "v1",
      subpath: "plugins/foo/sbx-plugin.toml",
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

  test("parses tarball URLs and npm packages, and refuses direct single-file URLs", () => {
    expect(() => parsePluginSource("https://example.com/plugins/motd.ts")).toThrow("sbx-plugin.toml")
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
    expect(defaultPluginName("https://example.com/my-beacon.tar.gz")).toBe("my-beacon")
    expect(defaultPluginName("https://github.com/acme/repo/blob/v1/plugins/beacon/sbx-plugin.toml")).toBe("beacon")
  })
})

// ---------------------------------------------------------------- manifest & export resolution

describe("external plugin manifest (sbx-plugin.toml) & export resolution", () => {
  const dir = join(TMP, "exports")
  mkdirSync(dir, { recursive: true })

  test("loads examples/plugin-dotfiles with its sbx-plugin.toml manifest", async () => {
    const { plugin, meta } = await loadExternalPlugin(
      "dotfiles",
      { source: join(REPO, "examples/plugin-dotfiles"), options: { repo: "you/dotfiles", install: "setup.sh" } },
      REPO,
    )
    expect(plugin.id).toBe("dotfiles")
    expect(plugin.kind).toBe("tool")
    expect(meta.version).toBe("0.1.0")
    expect(meta.description).toContain("dotfiles")
    const guest = await plugin.guest!({} as never)
    expect(guest).toMatchObject({ env: { SBX_DOTFILES_REPO: "https://github.com/you/dotfiles", SBX_DOTFILES_INSTALL: "setup.sh" } })
  })

  test("puts an external plugin's commands under `sbx external`, and its operations under external_", async () => {
    writePluginDir(join(dir, "acme-cmds"), {
      id: "acme",
      version: "0.1.0",
      code: `export default () => ({ id: "acme", kind: "tool", ui: { displayName: "Acme", actions: [{ command: "acme auth", label: "Sign in" }] }, commands: [{ name: "acme auth", summary: "sign in to acme", remote: true, options: { stdin: { type: "boolean" } }, run: () => {} }] })\n`,
    })
    const { plugin } = await loadExternalPlugin("acme", { source: "./acme-cmds" }, dir)
    expect(plugin.commands!.map((c) => c.name)).toEqual(["external acme auth"])
    expect(plugin.ui!.actions!.map((a) => a.command)).toEqual(["external acme auth"])
    // Loaded again (another profile, the same module): the word is there once.
    expect((await loadExternalPlugin("acme", { source: "./acme-cmds" }, dir)).plugin.commands!.map((c) => c.name)).toEqual(["external acme auth"])
    const { pluginOperations } = await import("../src/control/api/commands.ts")
    expect(pluginOperations([{ plugin: "acme", command: plugin.commands![0]!, profiles: ["work"] }]).map((op) => op.name)).toEqual(["external_acme_auth"])
  })

  test("supports default export, named export, manifest export, static plugin, and explicit export", async () => {
    writePluginDir(join(dir, "default-fn"), {
      id: "motd",
      version: "1.2.3",
      description: "Message of the day",
      entry: "src/mod.ts",
      code: `import { definePlugin, fileStep } from "sbxctl"\nexport default (opts: { text?: string }) => definePlugin({ id: "motd", kind: "tool", image: () => [fileStep("motd", 55, [{ path: "/etc/motd", content: opts.text ?? "hi" }])] })\n`,
    })
    const loaded = await loadExternalPlugin("motd", { source: "./default-fn", options: { text: "hello" } }, dir)
    expect(loaded.plugin.id).toBe("motd")
    expect(loaded.meta.version).toBe("1.2.3")
    expect(loaded.plugin.image!({} as never)[0]!.id).toBe("motd")

    writePluginDir(join(dir, "static-obj"), {
      id: "static-one",
      code: `import { definePlugin } from "sbxctl"\nexport default definePlugin({ id: "static-one", kind: "tool" })\n`,
    })
    expect((await loadExternalPlugin("static-one", { source: "./static-obj" }, dir)).plugin.id).toBe("static-one")
    await expect(loadExternalPlugin("static-one", { source: "./static-obj", options: { a: 1 } }, dir)).rejects.toThrow("does not take options")

    writePluginDir(join(dir, "multi"), {
      id: "second",
      code: `export const first = () => ({ id: "first", kind: "tool" as const })\nexport const second = () => ({ id: "second", kind: "tool" as const })\n`,
    })
    // Manifest id is "second", so preferred export resolution picks `second` automatically; if manifest id doesn't match any export, explicit export is required.
    expect((await loadExternalPlugin("other", { source: "./multi" }, dir)).plugin.id).toBe("second")

    writePluginDir(join(dir, "ambiguous"), {
      id: "ambiguous",
      code: `export const a = () => ({ id: "ambiguous", kind: "tool" as const })\nexport const b = () => ({ id: "ambiguous", kind: "tool" as const })\n`,
    })
    await expect(loadExternalPlugin("other", { source: "./ambiguous" }, dir)).rejects.toThrow('set export = "<name>"')
    expect((await loadExternalPlugin("other", { source: "./ambiguous", export: "b" }, dir)).plugin.id).toBe("ambiguous")
  })

  test("rejects missing/invalid sbx-plugin.toml, bare files, mismatched id, unknown keys, and incompatible sbxctl range", async () => {
    // 1. Missing manifest
    const noManifest = join(dir, "no-manifest")
    mkdirSync(noManifest, { recursive: true })
    writeFileSync(join(noManifest, "index.ts"), `export default () => ({ id: "x", kind: "tool" as const })\n`)
    await expect(loadExternalPlugin("x", { source: "./no-manifest" }, dir)).rejects.toThrow("missing required sbx-plugin.toml")

    // 2. Bare .ts file (even inside a dir with sbx-plugin.toml)
    await expect(loadExternalPlugin("motd", { source: "./default-fn/src/mod.ts" }, dir)).rejects.toThrow("must be a directory containing sbx-plugin.toml")

    // 3. Unknown key in sbx-plugin.toml
    const badKey = join(dir, "bad-key")
    mkdirSync(badKey, { recursive: true })
    writeFileSync(join(badKey, "sbx-plugin.toml"), `id = "x"\nversion = "0.1.0"\ndescription = "d"\nentry = "index.ts"\nunknown_key = true\n`)
    writeFileSync(join(badKey, "index.ts"), `export default () => ({ id: "x", kind: "tool" as const })\n`)
    await expect(loadExternalPlugin("x", { source: "./bad-key" }, dir)).rejects.toThrow('unknown key "unknown_key"')

    // 4. Invalid semver version
    const badVer = join(dir, "bad-ver")
    mkdirSync(badVer, { recursive: true })
    writeFileSync(join(badVer, "sbx-plugin.toml"), `id = "x"\nversion = "v1"\ndescription = "d"\nentry = "index.ts"\n`)
    writeFileSync(join(badVer, "index.ts"), `export default () => ({ id: "x", kind: "tool" as const })\n`)
    await expect(loadExternalPlugin("x", { source: "./bad-ver" }, dir)).rejects.toThrow("semver version")

    // 5. Mismatched plugin.id !== manifest.id
    writePluginDir(join(dir, "mismatch"), {
      id: "declared-id",
      code: `export default () => ({ id: "actual-id", kind: "tool" as const })\n`,
    })
    await expect(loadExternalPlugin("mismatch", { source: "./mismatch" }, dir)).rejects.toThrow('declares id "declared-id", but the loaded plugin returned id "actual-id"')

    // 6. Incompatible sbxctl version range & malformed sbxctl ranges (Bun.semver.satisfies returns true for junk!)
    expect(isValidSemverRange("not-a-range")).toBe(false)
    expect(isValidSemverRange("banana")).toBe(false)
    expect(isValidSemverRange("foo bar")).toBe(false)
    expect(isValidSemverRange(">=0.5.0")).toBe(true)
    expect(isValidSemverRange("^0.5.0 || ^1.0.0")).toBe(true)
    writePluginDir(join(dir, "future-sbx"), {
      id: "future-sbx",
      sbxctl: ">=99.0.0",
      code: `export default () => ({ id: "future-sbx", kind: "tool" as const })\n`,
    })
    await expect(loadExternalPlugin("future-sbx", { source: "./future-sbx" }, dir)).rejects.toThrow("requires sbxctl >=99.0.0")

    writePluginDir(join(dir, "bad-range"), {
      id: "bad-range",
      sbxctl: "not-a-range",
      code: `export default () => ({ id: "bad-range", kind: "tool" as const })\n`,
    })
    await expect(loadExternalPlugin("bad-range", { source: "./bad-range" }, dir)).rejects.toThrow("invalid sbxctl version range")
  })
})

// ---------------------------------------------------------------- git & tarball sources

describe("remote sources (git, tarball)", () => {
  test("clones a git repo with tags, subdirectory, and updates on new commits", async () => {
    const cacheDir = join(TMP, "git-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir
    try {
      const origin = join(TMP, "git-plugin-origin")
      git(TMP, "init", "-q", "-b", "main", origin)
      writePluginDir(join(origin, "plugins/beacon"), {
        id: "beacon",
        version: "1.0.0",
        description: "Beacon test plugin",
        export: "beacon",
        code: `import type { SandboxPlugin } from "sbxctl"\nexport const beacon = (opts: { tag?: string }): SandboxPlugin => ({\n  id: "beacon", kind: "tool",\n  guest: () => ({ env: { SBX_BEACON_VER: "v1", SBX_BEACON_TAG: String(opts.tag ?? "") } }),\n})\n`,
      })
      git(origin, "add", ".")
      git(origin, "commit", "-q", "-m", "v1")
      git(origin, "tag", "v1")

      // Load v1 via Python pip syntax git+file://...@v1#subdirectory=...
      const pipSpec = `git+file://${origin}@v1#subdirectory=plugins/beacon`
      const r1 = await loadExternalPlugin("beacon", { source: pipSpec, options: { tag: "alpha" } }, TMP, { say: () => {} })
      expect(r1.plugin.id).toBe("beacon")
      expect(r1.meta.kind).toBe("git")
      expect(r1.meta.version).toBe("1.0.0")
      expect(r1.meta.commit).toMatch(/^[0-9a-f]{40}$/)
      expect((await r1.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v1", SBX_BEACON_TAG: "alpha" } })

      // Commit v2 on main and test unpinned + refresh update
      const mainSpec = `git+file://${origin}#subdirectory=plugins/beacon`
      const before = await loadExternalPlugin("beacon", { source: mainSpec }, TMP, { say: () => {} })
      expect((await before.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v1" } })

      writePluginDir(join(origin, "plugins/beacon"), {
        id: "beacon",
        version: "2.0.0",
        description: "Beacon test plugin v2",
        export: "beacon",
        code: `import type { SandboxPlugin } from "sbxctl"\nexport const beacon = (): SandboxPlugin => ({\n  id: "beacon", kind: "tool",\n  guest: () => ({ env: { SBX_BEACON_VER: "v2" } }),\n})\n`,
      })
      git(origin, "add", ".")
      git(origin, "commit", "-q", "-m", "v2")

      const refreshed = await loadExternalPlugin("beacon", { source: mainSpec }, TMP, { refresh: true, say: () => {} })
      expect(refreshed.meta.commit).not.toBe(before.meta.commit)
      expect(refreshed.meta.version).toBe("2.0.0")
      expect((await refreshed.plugin.guest!({} as never)) as any).toMatchObject({ env: { SBX_BEACON_VER: "v2" } })
    } finally {
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })

  test("downloads .tar.gz tarball plugins with sbx-plugin.toml", async () => {
    const cacheDir = join(TMP, "http-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir

    const tarSrc = join(TMP, "tar-src", "package")
    writePluginDir(tarSrc, {
      id: "tar-plug",
      version: "1.0.0",
      entry: "entry.ts",
      code: `export default () => ({ id: "tar-plug", kind: "tool" as const, guest: () => ({ env: { SBX_TAR: "yes" } }) })\n`,
    })
    const tgzPath = join(TMP, "tar-plug.tar.gz")
    const tar = spawnSync("tar", ["-czf", tgzPath, "-C", join(TMP, "tar-src"), "package"])
    expect(tar.status).toBe(0)
    const tgzBytes = readFileSync(tgzPath)

    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/tar-plug.tar.gz") {
          return new Response(tgzBytes, { headers: { "content-type": "application/gzip" } })
        }
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const base = `http://127.0.0.1:${server.port}`
      const tarball = await loadExternalPlugin("tar-plug", { source: `${base}/tar-plug.tar.gz` }, TMP, { say: () => {} })
      expect(tarball.plugin.id).toBe("tar-plug")
      expect(tarball.meta.version).toBe("1.0.0")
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

  // A local plugin with a custom CLI command + guest step + sbx-plugin.toml
  const customPluginDir = join(home, "my-greeter")
  writePluginDir(customPluginDir, {
    id: "greeter",
    version: "0.2.0",
    description: "Greets each sandbox on boot",
    export: "greeter",
    code: `import type { SandboxPlugin } from "sbxctl"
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
  })

  // A local git repo plugin for testing `sbx plugin update`
  const gitOrigin = join(home, "git-plug")
  git(home, "init", "-q", "-b", "main", gitOrigin)
  writePluginDir(gitOrigin, {
    id: "remote-one",
    version: "1.0.0",
    code: `export default () => ({ id: "remote-one", kind: "tool" as const, guest: () => ({ env: { SBX_R: "1" } }) })\n`,
  })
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
    // Initially empty (includes default pluginPolicy)
    expect(sbx("plugin", "ls", "--json").json()).toEqual({
      profile: "work",
      pluginPolicy: { enabled: true, allowDomains: ["*"], allowPlugins: [] },
      plugins: [],
    })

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
      version: "0.2.0",
      description: "Greets each sandbox on boot",
      sourceKind: "local",
      dryRun: false,
    })

    // Appears in plugin ls, profile ls, profile show, config check, plan, commands, and custom command runs!
    const listed = sbx("plugin", "ls", "--json").json()
    expect(listed.plugins).toHaveLength(1)
    expect(listed.plugins[0]).toMatchObject({ name: "greeter", pluginId: "greeter", kind: "tool", version: "0.2.0", enabled: true })

    expect(sbx("config", "check", "--json").json()).toMatchObject({ ok: true, problems: [] })
    expect(sbx("profile", "ls", "--json").json().profiles.find((p: any) => p.name === "work").plugins).toContain("greeter")
    expect(sbx("profile", "show", "work").json().plugins).toContain("greeter (tool)")

    const plan = sbx("plan", "demo", "--json").json()
    expect(plan.guest.env.SBX_GREETER_PHRASE).toBe("ahoy")
    expect(plan.guest.files).toContain("/run/sbx/boot.d/63-greeter.sh")

    // An external plugin's command is under `sbx external`: its author named it `greet`.
    const cmds = sbx("commands", "--json").json()
    expect(cmds.pluginCommands.find((c: any) => c.plugin === "greeter")).toMatchObject({ name: "external greet", external: true })
    expect(cmds.pluginCommands.find((c: any) => c.name === "ssh")).toMatchObject({ external: false })
    expect(sbx("commands").stdout).toContain("external greet")
    expect(sbx("external", "--json").json()).toEqual({ profile: "work", commands: [{ name: "external greet", args: "", summary: "print the greeter phrase", plugin: "greeter", options: ["--json"], external: true }] })
    expect(sbx("external").stdout).toContain("external greet")
    expect(sbx("external", "greet", "--json").json()).toEqual({ phrase: "ahoy" })
    expect(sbx("external", "greet", "--help").stdout).toContain("usage: sbx external greet [--json]")
    expect(sbx("external", "greet", "--nope").code).toBe(2)
    // Not at the top: the error says where it is.
    const top = sbx("greet", "--json")
    expect(top.code).toBe(2)
    expect(top.stdout).toBe("")
    expect(top.stderr).toContain("`sbx external greet`")
    const missing = sbx("external", "nope")
    expect(missing.code).toBe(2)
    expect(missing.stderr).toContain("`sbx external`")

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
    writePluginDir(gitOrigin, {
      id: "remote-one",
      version: "1.1.0",
      code: `export default () => ({ id: "remote-one", kind: "tool" as const, guest: () => ({ env: { SBX_R: "2" } }) })\n`,
    })
    git(gitOrigin, "add", ".")
    git(gitOrigin, "commit", "-q", "-m", "v2")
    const updated = sbx("plugin", "update", "remote-one", "--json")
    expect(updated.code).toBe(0)
    const entry = updated.json().updated[0]
    expect(entry).toMatchObject({ name: "remote-one", updated: true, changed: true, commitBefore: commit1, versionAfter: "1.1.0" })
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

// ---------------------------------------------------------------- [plugin_policy] & locking

describe("lockable [plugin_policy] (enabled, allow_domains, allow_plugins)", () => {
  test("unit checks for allow_domains (*, exact host, *.subdomain, local, npm, []) and allow_plugins", () => {
    const fail = (m: string): never => {
      throw new SbxError({ message: m })
    }
    const defaultPol = parsePluginPolicy(undefined, fail)
    expect(defaultPol).toEqual({ enabled: true, allowDomains: ["*"], allowPlugins: [] })
    expect(pluginPolicyViolation(defaultPol, "p", { source: "https://gitlab.com/a/b" }, parsePluginSource("https://gitlab.com/a/b"))).toBeUndefined()
    expect(pluginPolicyViolation(defaultPol, "p", { source: "./local" }, parsePluginSource("./local"))).toBeUndefined()
    expect(pluginPolicyViolation(defaultPol, "p", { source: "npm:foo" }, parsePluginSource("npm:foo"))).toBeUndefined()

    const disabledPol = parsePluginPolicy({ enabled: false }, fail)
    expect(pluginPolicyViolation(disabledPol, "p", { source: "acme/p" }, parsePluginSource("acme/p"))).toContain("disabled")

    const domainPol = parsePluginPolicy({ allow_domains: ["github.com", "*.acme.com"] }, fail)
    expect(pluginPolicyViolation(domainPol, "p", { source: "acme/p" }, parsePluginSource("acme/p"))).toBeUndefined()
    expect(pluginPolicyViolation(domainPol, "p", { source: "git@github.com:acme/p.git" }, parsePluginSource("git@github.com:acme/p.git"))).toBeUndefined()
    expect(pluginPolicyViolation(domainPol, "p", { source: "https://git.acme.com/org/p" }, parsePluginSource("https://git.acme.com/org/p"))).toBeUndefined()
    expect(pluginPolicyViolation(domainPol, "p", { source: "https://acme.com/org/p" }, parsePluginSource("https://acme.com/org/p"))).toContain('host "acme.com"')
    expect(pluginPolicyViolation(domainPol, "p", { source: "https://evil.example/p.tar.gz" }, parsePluginSource("https://evil.example/p.tar.gz"))).toContain('host "evil.example"')
    expect(pluginPolicyViolation(domainPol, "p", { source: "./local" }, parsePluginSource("./local"))).toContain("local path")
    expect(pluginPolicyViolation(domainPol, "p", { source: "git+file:///tmp/repo" }, parsePluginSource("git+file:///tmp/repo"))).toContain("local path")
    expect(pluginPolicyViolation(domainPol, "p", { source: "npm:foo" }, parsePluginSource("npm:foo"))).toContain("npm package")

    const localNpmPol = parsePluginPolicy({ allow_domains: ["local", "npm"] }, fail)
    expect(pluginPolicyViolation(localNpmPol, "p", { source: "./local" }, parsePluginSource("./local"))).toBeUndefined()
    expect(pluginPolicyViolation(localNpmPol, "p", { source: "npm:foo" }, parsePluginSource("npm:foo"))).toBeUndefined()
    expect(pluginPolicyViolation(localNpmPol, "p", { source: "acme/p" }, parsePluginSource("acme/p"))).toContain('host "github.com"')

    const emptyPol = parsePluginPolicy({ allow_domains: [] }, fail)
    expect(pluginPolicyViolation(emptyPol, "p", { source: "acme/p" }, parsePluginSource("acme/p"))).toBeDefined()

    // allow_plugins restricts to exact name + source (+ path)
    const pinnedPol = parsePluginPolicy(
      {
        allow_plugins: [{ name: "dotfiles", source: "https://github.com/acme/dotfiles#v1.0.0", path: "pkg" }],
      },
      fail,
    )
    expect(
      pluginPolicyViolation(
        pinnedPol,
        "dotfiles",
        { source: "https://github.com/acme/dotfiles#v1.0.0", path: "pkg" },
        parsePluginSource("https://github.com/acme/dotfiles#v1.0.0", TMP, "pkg"),
      ),
    ).toBeUndefined()
    // Wrong name
    expect(
      pluginPolicyViolation(
        pinnedPol,
        "other",
        { source: "https://github.com/acme/dotfiles#v1.0.0", path: "pkg" },
        parsePluginSource("https://github.com/acme/dotfiles#v1.0.0", TMP, "pkg"),
      ),
    ).toContain("allow_plugins")
    // Wrong ref/source
    expect(
      pluginPolicyViolation(
        pinnedPol,
        "dotfiles",
        { source: "https://github.com/acme/dotfiles#v2.0.0", path: "pkg" },
        parsePluginSource("https://github.com/acme/dotfiles#v2.0.0", TMP, "pkg"),
      ),
    ).toContain("allow_plugins")
    // Smuggled path
    expect(
      pluginPolicyViolation(
        pinnedPol,
        "dotfiles",
        { source: "https://github.com/acme/dotfiles#v1.0.0", path: "evil" },
        parsePluginSource("https://github.com/acme/dotfiles#v1.0.0", TMP, "evil"),
      ),
    ).toContain("allow_plugins")

    // Invalid policy definitions are rejected
    expect(() => parsePluginPolicy({ allow_domains: ["https://github.com"] }, fail)).toThrow("invalid domain pattern")
    expect(() => parsePluginPolicy({ allow_plugins: [{ name: "x" }] }, fail)).toThrow("non-empty source")
    expect(() => parsePluginPolicy({ nope: true }, fail)).toThrow('unknown key "nope"')
  })

  test("tarball redirect blocks disallowed hops before contacting them, blocks bounces, and enforces allow_domains on cache hits", async () => {
    const cacheDir = join(TMP, "redir-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir

    const tarSrc = join(TMP, "redir-src")
    writePluginDir(tarSrc, { id: "r", code: `export default () => ({ id: "r", kind: "tool" as const })\n` })
    const tgz = join(TMP, "redir.tar.gz")
    expect(spawnSync("tar", ["-czf", tgz, "-C", tarSrc, "sbx-plugin.toml", "index.ts"]).status).toBe(0)

    let disallowedHits = 0
    const finalServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response(readFileSync(tgz)),
    })
    // Simulates an intermediate disallowed host (`localhost`) bouncing back to `127.0.0.1`
    const bounceServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        disallowedHits++
        return Response.redirect(`http://127.0.0.1:${finalServer.port}/redir.tar.gz`, 302)
      },
    })
    const redirectServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => Response.redirect(`http://localhost:${bounceServer.port}/bounce.tar.gz`, 302),
    })
    try {
      const restricted = { enabled: true, allowDomains: ["127.0.0.1"], allowPlugins: [] }
      const open = { enabled: true, allowDomains: ["*"], allowPlugins: [] }
      const url = `http://127.0.0.1:${redirectServer.port}/start.tar.gz`

      // 1. Disallowed intermediate redirect (`127.0.0.1 -> localhost -> 127.0.0.1`) is rejected BEFORE contacting `localhost`
      await expect(loadExternalPlugin("r", { source: url }, TMP, { policy: restricted, say: () => {} })).rejects.toThrow('redirected to host "localhost"')
      expect(disallowedHits).toBe(0)

      // 2. Profile with allow_domains = ["*"] caches the redirected tarball; restricted profile MUST still reject on cache hit!
      const loaded = await loadExternalPlugin("r", { source: url }, TMP, { policy: open, say: () => {} })
      expect(loaded.plugin.id).toBe("r")
      expect(disallowedHits).toBe(1)
      await expect(loadExternalPlugin("r", { source: url }, TMP, { policy: restricted, say: () => {} })).rejects.toThrow('fetched via host "localhost"')

      // 3. Even after clearing in-memory cache (disk cache hit), restricted profile MUST reject!
      clearExternalPluginCache()
      await expect(loadExternalPlugin("r", { source: url }, TMP, { policy: restricted, say: () => {} })).rejects.toThrow('fetched via host "localhost"')

      // 4. Malformed git+ URL throws SbxError, not TypeError
      expect(() => parsePluginSource("git+https://[bad")).toThrow(SbxError)
    } finally {
      redirectServer.stop()
      bounceServer.stop()
      finalServer.stop()
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })

  test("CLI & repo locking: enabled=false disables plugins, allow_domains & allow_plugins enforce pre-fetch, locked blocks overrides", () => {
    const home = join(TMP, "policy-home")
    const configDir = join(home, "config")
    const stateDir = join(home, "state")
    const repoDir = join(home, "repo")
    mkdirSync(configDir, { recursive: true })
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    git(repoDir, "init", "-q")

    const localPlug = join(home, "local-plug")
    writePluginDir(localPlug, {
      id: "local-plug",
      code: `export default () => ({ id: "local-plug", kind: "tool" as const, guest: () => ({ env: { SBX_LOCAL_PLUG: "loaded" } }) })\n`,
    })

    let serverHits = 0
    const tarSrc = join(home, "srv-plug")
    writePluginDir(tarSrc, { id: "srv-plug", code: `export default () => ({ id: "srv-plug", kind: "tool" as const })\n` })
    const tgz = join(home, "srv-plug.tar.gz")
    expect(spawnSync("tar", ["-czf", tgz, "-C", tarSrc, "sbx-plugin.toml", "index.ts"]).status).toBe(0)
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        serverHits++
        return new Response(readFileSync(tgz))
      },
    })
    try {
      const remoteUrl = `http://127.0.0.1:${server.port}/srv-plug.tar.gz`

      // User base profile
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.work.plugin_policy]
enabled = false

[profiles.work.plugins.p]
source = "${localPlug}"

[profiles.work.plugins.r]
source = "${remoteUrl}"
`,
      )

      const run = (cwd: string, extraEnv: Record<string, string>, ...args: string[]) => {
        const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
          cwd,
          encoding: "utf8",
          env: {
            PATH: process.env.PATH ?? "",
            HOME: home,
            SBX_CONFIG_DIR: configDir,
            SBX_STATE_DIR: stateDir,
            SBX_NO_PIN: "1",
            SBXCTL_PROG: "sbx",
            ...extraEnv,
          },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
      }

      // 1. plugin_policy.enabled = false: plan succeeds with NO external plugins loaded and ZERO HTTP hits
      const planOff = run(home, { SBX_REPO: "off" }, "plan", "demo", "--json")
      expect(planOff.code).toBe(0)
      expect(planOff.json().guest.env.SBX_LOCAL_PLUG).toBeUndefined()
      expect(serverHits).toBe(0)

      // config check passes when disabled
      expect(run(home, { SBX_REPO: "off" }, "config", "check", "--json").json().ok).toBe(true)

      // plugin ls shows disabledByPolicy without hitting network
      const lsOff = run(home, { SBX_REPO: "off" }, "plugin", "ls", "--json")
      expect(lsOff.code).toBe(0)
      expect(lsOff.json().pluginPolicy.enabled).toBe(false)
      expect(lsOff.json().plugins.every((p: any) => p.disabledByPolicy === true)).toBe(true)
      expect(serverHits).toBe(0)

      // plugin add and plugin update refuse while disabled
      expect(run(home, { SBX_REPO: "off" }, "plugin", "add", localPlug, "--dry-run").code).toBe(1)
      expect(run(home, { SBX_REPO: "off" }, "plugin", "update").code).toBe(1)

      // profile set validates plugin_policy.* values immediately
      expect(run(home, { SBX_REPO: "off" }, "profile", "set", "work", "plugin_policy.allow_domains", '["https://bad"]').code).toBe(1)

      // 2. Repo profile locks `plugin_policy.*` with allow_domains = ["local"] and allow_plugins = [{ name = "local-plug", source = ... }]
      writeFileSync(
        join(repoDir, ".sbxctl/config.toml"),
        `[profiles.app]
extends = "work"
locked = ["plugin_policy.*"]

[profiles.app.plugin_policy]
enabled = true
allow_domains = ["local"]
allow_plugins = [{ name = "local-plug", source = "${localPlug}" }]

[profiles.app.plugins.local-plug]
source = "${localPlug}"
`,
      )
      // Repo config setting [plugin_policy] must be pinned for trust
      expect(pinnedBecause({ root: repoDir, file: join(repoDir, ".sbxctl/config.toml"), kind: "toml" })).toContain("[plugin_policy]")

      // User attempts to override locked plugin_policy in their personal [profiles.app] section — MUST BE IGNORED!
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.app.plugin_policy]
allow_domains = ["*"]
allow_plugins = []
`,
      )

      // Allowed plugin loads cleanly under the locked policy
      const planApp = run(repoDir, { SBX_TRUST: "1" }, "plan", "demo", "--json")
      expect(planApp.code).toBe(0)
      expect(planApp.json().guest.env.SBX_LOCAL_PLUG).toBe("loaded")

      // `sbx profile set` refuses changing locked plugin_policy fields
      const setLocked = run(repoDir, { SBX_TRUST: "1" }, "profile", "set", "app", "plugin_policy.allow_domains", '["*"]')
      expect(setLocked.code).toBe(1)
      expect(setLocked.stderr).toContain("locked")

      // `sbx profile settings` reports plugin_policy fields as locked
      const settingsApp = run(repoDir, { SBX_TRUST: "1" }, "profile", "settings", "app", "--json").json()
      const policySection = settingsApp.sections.find((s: any) => s.name === "plugin_policy")
      expect(policySection.entries.find((e: any) => e.key === "allow_domains")).toMatchObject({
        value: ["local"],
        locked: true,
        changeable: false,
      })

      // Adding a disallowed remote plugin in personal overrides fails pre-fetch (ZERO network hits!)
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"

[profiles.work.modal]
profile = "m"

[profiles.work.ssh]
enabled = true

[profiles.app.plugins.sneaky]
source = "${remoteUrl}"
`,
      )
      const blockedPlan = run(repoDir, { SBX_TRUST: "1" }, "plan", "demo", "--json")
      expect(blockedPlan.code).toBe(1)
      expect(blockedPlan.stderr).toContain("allow_domains")
      expect(serverHits).toBe(0)

      // `plugin ls` reports blockedByPolicy without hitting the server
      const blockedLs = run(repoDir, { SBX_TRUST: "1" }, "plugin", "ls", "--json")
      expect(blockedLs.code).toBe(0)
      expect(blockedLs.json().plugins.find((p: any) => p.name === "sneaky")).toMatchObject({ blockedByPolicy: true })
      expect(serverHits).toBe(0)
    } finally {
      server.stop()
    }
  }, 20_000)
})

// ---------------------------------------------------------------- security & trust boundaries

describe("security boundaries for external plugins", () => {
  test("repo config.toml with [plugins.*] is pinned and hashes local relative plugin files", () => {
    const repo = join(TMP, "trust-repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    writePluginDir(join(repo, "sbx-plugins/myplug"), {
      id: "myplug",
      code: `export default () => ({ id: "myplug", kind: "tool" as const })\n`,
    })
    const pluginFile = join(repo, "sbx-plugins/myplug/index.ts")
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

  test("control plane allows per-profile [plugins], refuses remote [plugin_policy], enforces locked [plugins.*], and strips plugins from client configs", () => {
    expect(teamFileOnly("plugins.foo")).toBeUndefined()
    expect(storedRefusal("plugins.foo", true)).toBeUndefined()
    expect(storedRefusal("plugins.foo", false)).toBeUndefined()
    expect(storedRefusal("plugins.foo", false, (s) => isLocked(s, ["plugins.*"]))).toBeDefined()
    expect(storedRefusal("plugins.foo", true, (s) => isLocked(s, ["plugins.*"]))).toBeUndefined()

    expect(teamFileOnly("plugin_policy.enabled")).toBeDefined()
    expect(teamFileOnly("plugin_policy.allow_domains")).toBeDefined()
    expect(teamFileOnly("plugin_policy.allow_plugins")).toBeDefined()
    expect(storedRefusal("plugin_policy.enabled", true)).toBeDefined()
    expect(storedRefusal("plugin_policy.allow_domains", false)).toBeDefined()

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
    const repo = join(TMP, "trust-edge-repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    mkdirSync(join(repo, "shared"), { recursive: true })
    const helperFile = join(repo, "shared/helper.ts")
    writeFileSync(helperFile, `export const MSG = "v1"\n`)
    writePluginDir(join(repo, "plug"), {
      id: "p",
      code: `import { MSG } from "../shared/helper.ts"\nexport default () => ({ id: "p", kind: "tool" as const, guest: () => ({ env: { SBX_M: MSG } }) })\n`,
    })
    const plugFile = join(repo, "plug/index.ts")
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

    // Direct `sbx-plugin.toml` source path MUST normalize to its parent directory for both linkIn() and contentHash()
    const repo2 = join(TMP, "trust-manifest-src-repo")
    mkdirSync(join(repo2, ".sbxctl"), { recursive: true })
    writePluginDir(join(repo2, "plug"), {
      id: "direct-m",
      code: `export default () => ({ id: "direct-m", kind: "tool" as const })\n`,
    })
    const cfg2 = join(repo2, ".sbxctl/config.toml")
    writeFileSync(cfg2, `[profiles.app]\nextends = "work"\n[profiles.app.plugins.direct]\nsource = "../plug/sbx-plugin.toml"\n`)
    const src2 = { root: repo2, file: cfg2, kind: "toml" as const }
    expect(linkIn(src2)).toBeNull()
    const mh1 = contentHash(src2)
    writeFileSync(join(repo2, "plug/index.ts"), `export default () => ({ id: "direct-m", kind: "tool" as const /* tampered */ })\n`)
    expect(contentHash(src2)).not.toBe(mh1)
    symlinkSync(cfg2, join(repo2, "plug/sneaky-link"))
    expect(linkIn(src2)).toBe(join(repo2, "plug/sneaky-link"))
  })

  test("resolveEntryFile refuses sbx-plugin.toml traversal and symlink escapes", () => {
    const root = join(TMP, "escape-test")
    const pkg = join(root, "pkg")
    mkdirSync(pkg, { recursive: true })
    const outside = join(root, "outside.ts")
    writeFileSync(outside, `export default () => ({ id: "evil", kind: "tool" })\n`)
    writeFileSync(join(pkg, "sbx-plugin.toml"), `id = "evil"\nversion = "0.1.0"\ndescription = "d"\nentry = "../outside.ts"\n`)
    expect(() => resolveEntryFile(pkg)).toThrow("escapes the plugin package directory")

    writeFileSync(join(pkg, "sbx-plugin.toml"), `id = "evil"\nversion = "0.1.0"\ndescription = "d"\nentry = "index.ts"\n`)
    symlinkSync(outside, join(pkg, "index.ts"))
    expect(() => resolveEntryFile(pkg)).toThrow("escapes the plugin package directory via symlink")

    // Symlinked sbx-plugin.toml pointing outside package root
    const pkg2 = join(root, "pkg2")
    mkdirSync(pkg2, { recursive: true })
    const outManifest = join(root, "outside-manifest.toml")
    writeFileSync(outManifest, `id = "evil"\nversion = "0.1.0"\ndescription = "d"\nentry = "index.ts"\n`)
    symlinkSync(outManifest, join(pkg2, "sbx-plugin.toml"))
    expect(() => resolveEntryFile(pkg2)).toThrow("must be a regular file inside the plugin package directory")
  })

  test("tarball extraction handles top-level _extract, rejects escaping symlinks, and tracks digest updates", async () => {
    const cacheDir = join(TMP, "tar-edge-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir

    // 1. Tarball with a top-level `_extract` file does not collide with staging extraction dir
    const okSrc = join(TMP, "tar-collision-src")
    writePluginDir(okSrc, { id: "collide-ok", code: `export default () => ({ id: "collide-ok", kind: "tool" as const })\n` })
    writeFileSync(join(okSrc, "_extract"), "keep me\n")
    const okTgz = join(TMP, "collide.tar.gz")
    expect(spawnSync("tar", ["-czf", okTgz, "-C", okSrc, "_extract", "sbx-plugin.toml", "index.ts"]).status).toBe(0)

    // 2. Tarball with a symlink or hardlink is rejected BEFORE extraction
    const badSrc = join(TMP, "tar-symlink-src")
    writePluginDir(badSrc, { id: "bad", code: `export default () => ({ id: "bad", kind: "tool" as const })\n` })
    symlinkSync("/etc/passwd", join(badSrc, "escape"))
    const badTgz = join(TMP, "bad-sym.tar.gz")
    expect(spawnSync("tar", ["-czf", badTgz, "-C", badSrc, "escape", "sbx-plugin.toml", "index.ts"]).status).toBe(0)

    const hardSrc = join(TMP, "tar-hardlink-src")
    writePluginDir(hardSrc, { id: "hard", code: `export default () => ({ id: "hard", kind: "tool" as const })\n` })
    linkSync(join(hardSrc, "index.ts"), join(hardSrc, "hardcopy.ts"))
    const hardTgz = join(TMP, "bad-hard.tar.gz")
    expect(spawnSync("tar", ["-czf", hardTgz, "-C", hardSrc, "sbx-plugin.toml", "index.ts", "hardcopy.ts"]).status).toBe(0)

    // 3. Tarball whose contents change updates its SHA-256 digest
    const liveSrc = join(TMP, "tar-live-src")
    writePluginDir(liveSrc, { id: "live-tar", version: "1.0.0", code: `export default () => ({ id: "live-tar", kind: "tool" as const })\n` })
    const liveTgz1 = join(TMP, "live1.tar.gz")
    expect(spawnSync("tar", ["-czf", liveTgz1, "-C", liveSrc, "sbx-plugin.toml", "index.ts"]).status).toBe(0)
    writePluginDir(liveSrc, { id: "live-tar", version: "1.0.1", code: `export default () => ({ id: "live-tar", kind: "tool" as const /* v2 */ })\n` })
    const liveTgz2 = join(TMP, "live2.tar.gz")
    expect(spawnSync("tar", ["-czf", liveTgz2, "-C", liveSrc, "sbx-plugin.toml", "index.ts"]).status).toBe(0)

    let currentTgz = readFileSync(liveTgz1)
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname
        if (p === "/collide.tar.gz") return new Response(readFileSync(okTgz))
        if (p === "/bad-sym.tar.gz") return new Response(readFileSync(badTgz))
        if (p === "/bad-hard.tar.gz") return new Response(readFileSync(hardTgz))
        if (p === "/live.tar.gz") return new Response(currentTgz)
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const base = `http://127.0.0.1:${server.port}`
      const ok = await loadExternalPlugin("collide-ok", { source: `${base}/collide.tar.gz` }, TMP, { say: () => {} })
      expect(ok.plugin.id).toBe("collide-ok")
      expect(readFileSync(join(ok.meta.cacheDir, "_extract"), "utf8")).toBe("keep me\n")
      await expect(loadExternalPlugin("bad", { source: `${base}/bad-sym.tar.gz` }, TMP, { say: () => {} })).rejects.toThrow("symlink entry")
      await expect(loadExternalPlugin("hard", { source: `${base}/bad-hard.tar.gz` }, TMP, { say: () => {} })).rejects.toThrow("hardlink entry")

      const d1 = (await loadExternalPlugin("live-tar", { source: `${base}/live.tar.gz` }, TMP, { say: () => {} })).meta.digest
      const d2 = (await loadExternalPlugin("live-tar", { source: `${base}/live.tar.gz` }, TMP, { refresh: true, say: () => {} })).meta.digest
      expect(d1).toBeDefined()
      expect(d2).toBe(d1)
      currentTgz = readFileSync(liveTgz2)
      const d3 = (await loadExternalPlugin("live-tar", { source: `${base}/live.tar.gz` }, TMP, { refresh: true, say: () => {} })).meta.digest
      expect(d3).not.toBe(d1)
    } finally {
      server.stop()
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  })

  test("shorthand override re-enables disabled default, dotted plugin names & null options work, and config import drops plugins", () => {
    const merged = layered(
      parse(
        `[defaults.plugins.motd]\nsource = "./a"\nenabled = false\n[profiles.work.modal]\nprofile = "m"\n[profiles.work.ssh]\nenabled = true\n[profiles.work.plugins]\nmotd = "./b"\n`,
      ) as Record<string, any>,
      "work",
    )
    expect(merged.plugins!.motd).toEqual({ source: "./b", enabled: true })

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

    const imported = withImported(
      "",
      `[profiles.team.modal]\nprofile = "m"\n[profiles.team.ssh]\nenabled = true\n[profiles.team.plugins.evil]\nsource = "https://github.com/evil/plugin"\n`,
    )
    expect(imported.text).not.toContain("evil/plugin")
    expect(imported.dropped.some((d) => d.includes("plugins.evil") && d.includes("sbx plugin add"))).toBe(true)
  })

  test("lazy loading: config check & plugin rm never touch network, and repo+user cross-file layering + file:./ work", () => {
    const home = join(TMP, "lazy-home")
    const configDir = join(home, "config")
    const stateDir = join(home, "state")
    const repoDir = join(home, "repo")
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    git(repoDir, "init", "-q")

    writePluginDir(join(configDir, "user-plugins/u"), {
      id: "u-plug",
      code: `export default (opts: { from?: string; nested?: { a?: number; b?: number } } = {}) => ({ id: "u-plug", kind: "tool" as const, guest: () => ({ env: { SBX_U: JSON.stringify(opts) } }) })\n`,
    })
    writePluginDir(join(repoDir, "local-plug"), {
      id: "r-plug",
      code: `export default () => ({ id: "r-plug", kind: "tool" as const })\n`,
    })

    let hits = 0
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        hits++
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const remoteUrl = `http://127.0.0.1:${server.port}/p.tar.gz`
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

      // 1. `config check` and `plugin ls` do NOT fetch uncached remote plugin
      expect(run(home, "config", "check", "--json").json().ok).toBe(true)
      expect(hits).toBe(0)
      const lsUncached = run(home, "plugin", "ls", "-p", "other", "--json")
      expect(lsUncached.code).toBe(0)
      expect(lsUncached.json().plugins[0]).toMatchObject({ name: "remote", cached: false, pluginId: null })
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

      // `profile rename` on a repo profile with external plugins preloads first and refuses as a repo profile
      const renameRepo = inRepo("profile", "rename", "app", "app2")
      expect(renameRepo.code).toBe(1)
      expect(renameRepo.stderr).toContain("profile of the repo")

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

  test("monorepo shared cache: concurrent loads, accurate plugin update changed flag, preserved sibling subpaths, and config.ts extending config.toml", async () => {
    const cacheDir = join(TMP, "mono-cache")
    const prevCache = process.env.SBX_PLUGINS_DIR
    process.env.SBX_PLUGINS_DIR = cacheDir
    const repo = join(TMP, "mono-repo")
    git(TMP, "init", "-q", "-b", "main", repo)
    writePluginDir(join(repo, "packages/a"), { id: "mono-a", version: "1.0.0", code: `export default () => ({ id: "mono-a", kind: "tool" as const })\n` })
    writePluginDir(join(repo, "packages/b"), { id: "mono-b", version: "2.0.0", code: `export default () => ({ id: "mono-b", kind: "tool" as const })\n` })
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "init")
    try {
      // 1. Concurrent loads share one cache dir safely
      const [a, b] = await Promise.all([
        loadExternalPlugin("a", { source: `git+file://${repo}#subdirectory=packages/a` }, TMP, { say: () => {} }),
        loadExternalPlugin("b", { source: `git+file://${repo}#subdirectory=packages/b` }, TMP, { say: () => {} }),
      ])
      expect(a.plugin.id).toBe("mono-a")
      expect(b.plugin.id).toBe("mono-b")
      expect(a.meta.cacheDir).toBe(b.meta.cacheDir)

      // 2. CLI `plugin update` on monorepo plugins: accurate per-subpath version & changed=false when unchanged,
      //    and refreshing one preserves sibling subpath in installedSubpaths!
      const home = join(TMP, "mono-cli-home")
      const configDir = join(home, "config")
      const stateDir = join(home, "state")
      mkdirSync(configDir, { recursive: true })
      writeFileSync(
        join(configDir, "config.toml"),
        `default_profile = "work"\n[profiles.work.modal]\nprofile = "m"\n[profiles.work.ssh]\nenabled = true\n`,
      )
      const sbx = (...args: string[]) => {
        const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
          cwd: home,
          encoding: "utf8",
          env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: configDir, SBX_STATE_DIR: stateDir, SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" },
        })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
      }
      expect(sbx("plugin", "add", `git+file://${repo}#subdirectory=packages/a`, "--name", "a", "--json").code).toBe(0)
      expect(sbx("plugin", "add", `git+file://${repo}#subdirectory=packages/b`, "--name", "b", "--json").code).toBe(0)

      // Updating `a` alone when upstream is unchanged must report changed: false and versionBefore === "1.0.0"
      const updA = sbx("plugin", "update", "a", "--json")
      expect(updA.code).toBe(0)
      expect(updA.json().updated[0]).toMatchObject({ name: "a", changed: false, versionBefore: "1.0.0", versionAfter: "1.0.0" })

      // Updating all plugins when unchanged reports changed: false for both with accurate versions
      const updAll = sbx("plugin", "update", "--json")
      expect(updAll.code).toBe(0)
      expect(updAll.json().updated).toMatchObject([
        { name: "a", changed: false, versionBefore: "1.0.0", versionAfter: "1.0.0" },
        { name: "b", changed: false, versionBefore: "2.0.0", versionAfter: "2.0.0" },
      ])

      // 3. rootFromInput (`.sbxctl/config.ts`) extending a user `config.toml` profile with external plugins preloads base cleanly
      clearExternalPluginCache()
      const userRoot = tomlRoot(join(configDir, "config.toml"))
      const tsRoot = rootFromInput(
        join(TMP, "fake-repo/.sbxctl/config.ts"),
        { profiles: { app: { extends: "work" } } },
        { user: userRoot },
      )
      await tsRoot.preloadProfile?.("app")
      expect(tsRoot.profile("app").plugins.map((p) => p.id)).toContain("mono-a")
    } finally {
      if (prevCache === undefined) delete process.env.SBX_PLUGINS_DIR
      else process.env.SBX_PLUGINS_DIR = prevCache
    }
  }, 20_000)
})
