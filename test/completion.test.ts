/**
 * Shell tab completion: settings metadata sync, control-plane & local profile discovery,
 * background stale-cache refresh, positional/flag/value/plugin completions, all 6 shell scripts,
 * real `/usr/bin/bash` end-to-end execution, and `sbx completion setup | remove`.
 */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { complete, DIRECTIVE, formatCompleteOutput, SUPPORTED_SHELLS } from "../src/completion/engine.ts"
import { detectShell, removeCompletion, setupCompletion, withCompletionBlock, withoutCompletionBlock, type CompletionWhere } from "../src/completion/install.ts"
import { completionScript, normalizeShell } from "../src/completion/shells.ts"
import { BOOLEAN_SETTINGS, ENUM_SETTINGS, SETTABLE } from "../src/core/settings-data.ts"
import { Store } from "../src/core/state.ts"
import { DEFAULTS } from "../src/core/toml.ts"

const CLI = resolve(import.meta.dir, "..", "src", "cli.ts")
const controlHash = (url: string) => createHash("sha256").update(url).digest("hex").slice(0, 16)

const makeWorld = () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "sbx-complete-")))
  const configDir = join(root, "config")
  const stateDir = join(root, "state")
  const home = join(root, "home")
  const cwd = join(root, "work")
  mkdirSync(configDir, { recursive: true })
  mkdirSync(join(stateDir, "control"), { recursive: true })
  mkdirSync(home, { recursive: true })
  mkdirSync(cwd, { recursive: true })
  const paths = {
    configDir,
    stateDir,
    home,
    cwd,
    env: { HOME: home, SBX_CONFIG_DIR: configDir, SBX_STATE_DIR: stateDir, SBX_COMPLETION_NO_REFRESH: "1" },
  }
  const writeHanded = (url: string, profiles: Record<string, Record<string, unknown>>, opts: { at?: number; defaultProfile?: string; providerFacts?: Record<string, Record<string, unknown>>; token?: string } = {}) => {
    const hash = controlHash(url)
    writeFileSync(join(stateDir, "control", `${hash}.json`), JSON.stringify({ url, token: opts.token ?? "tok" }))
    writeFileSync(
      join(stateDir, "control", `${hash}.config.json`),
      JSON.stringify({
        url,
        at: opts.at ?? Math.floor(Date.now() / 1000),
        defaultProfile: opts.defaultProfile ?? Object.keys(profiles)[0] ?? "",
        profiles,
        ...(opts.providerFacts ? { providerFacts: opts.providerFacts } : {}),
      }),
    )
  }
  const writeAbout = (url: string, profiles: string[], defaultProfile = profiles[0] ?? "") => {
    const hash = controlHash(url)
    writeFileSync(join(stateDir, "control", `${hash}.json`), JSON.stringify({ url, token: "tok" }))
    writeFileSync(
      join(stateDir, "control", `${hash}.about`),
      JSON.stringify({ url, at: Math.floor(Date.now() / 1000), defaultProfile, profiles }),
    )
  }
  const seedSandboxes = (
    rows: Array<{
      name: string
      profile: string
      status: "awake" | "asleep" | "new" | "crashed"
      kind?: "dev" | "preview"
      snapshotId?: string | null
      snapshotHistory?: string[]
      tags?: Record<string, string>
      repos?: string[]
      provider?: string
    }>,
  ) => {
    const store = new Store(join(stateDir, "state.db"))
    for (const r of rows) {
      store.put({
        name: r.name,
        profile: r.profile,
        repo: "https://github.com/acme/app",
        branch: null,
        workdir: "/work/app",
        status: r.status,
        instanceId: r.status === "awake" ? "i-1" : null,
        snapshotId: r.snapshotId ?? null,
        snapshotHistory: r.snapshotHistory ?? [],
        createdAt: 1,
        wokeAt: r.status === "awake" ? 2 : null,
        sleptAt: r.status === "asleep" ? 3 : null,
        kind: r.kind ?? "dev",
        owner: "alex",
        rev: 1,
        plugins: {
          core: {
            ...(r.tags ? { tags: r.tags } : {}),
            ...(r.repos ? { repos: r.repos } : {}),
            ...(r.provider ? { provider: r.provider } : {}),
          },
        },
      })
    }
    store.close()
  }
  const cleanup = () => rmSync(root, { recursive: true, force: true })
  return { root, configDir, stateDir, home, cwd, paths, writeHanded, writeAbout, seedSandboxes, cleanup }
}

describe("settings completion metadata", () => {
  test("BOOLEAN_SETTINGS stays in exact sync with every boolean default in DEFAULTS", () => {
    const actualBooleans = new Set<string>()
    for (const [section, table] of Object.entries(DEFAULTS)) {
      for (const [key, value] of Object.entries(table)) {
        if (typeof value === "boolean") actualBooleans.add(`${section}.${key}`)
      }
    }
    expect([...BOOLEAN_SETTINGS].sort()).toEqual([...actualBooleans].sort())
  })

  test("every key in BOOLEAN_SETTINGS and ENUM_SETTINGS is a real SETTABLE key", () => {
    const settable = new Set(SETTABLE)
    for (const key of BOOLEAN_SETTINGS) expect(settable.has(key), key).toBe(true)
    for (const key of Object.keys(ENUM_SETTINGS)) expect(settable.has(key), key).toBe(true)
  })
})

describe("completion engine", () => {
  test("completes control-plane profiles, setting keys, and boolean/enum values for `sbx profile set`", () => {
    const w = makeWorld()
    try {
      w.writeHanded("https://sbx.example.com", {
        "sbxctl-infra": {
          provider: "nitro",
          locked: ["aws.*"],
          nitro: { region: "us-west-2", reserve: 4 },
          ssh: { enabled: true },
          rex: { enabled: false },
          board: { enabled: true },
          repo: { sbxctl: { panes: [] } },
          opencode: { enabled: true, providers: { morph: {}, openrouter: {} } },
        },
        "sbxctl-dev": {
          provider: "modal",
          modal: { profile: "team" },
          ssh: { enabled: true },
        },
      })
      writeFileSync(join(w.configDir, "config.toml"), 'default_profile = "local"\n[profiles.local.modal]\nprofile = "m"\n[profiles.local.ssh]\nenabled = true\n')

      // 1. `sbx profile set sbxctl-<TAB>` -> finds both control-plane profiles from cached `.config.json`
      const profs = complete(["profile", "set", "sbxctl-"], 2, { paths: w.paths, refresh: false })
      expect(profs.candidates.map((c) => c.value)).toEqual(["sbxctl-infra", "sbxctl-dev"])
      expect(profs.candidates[0]!.description).toContain("control plane (sbx.example.com)")
      expect(profs.directive).toBe(DIRECTIVE.NO_FILE_COMP)

      // 2. `sbx profile set sbxctl-infra rex.<TAB>` -> setting keys with descriptions
      const keys = complete(["profile", "set", "sbxctl-infra", "rex."], 3, { paths: w.paths, refresh: false })
      expect(keys.candidates.map((c) => c.value)).toContain("rex.enabled")
      expect(keys.candidates.map((c) => c.value)).toContain("rex.channel")
      expect(keys.candidates.find((c) => c.value === "rex.enabled")?.description).toContain("Rex server")

      // Locked keys are annotated
      const awsKeys = complete(["profile", "set", "sbxctl-infra", "aws."], 3, { paths: w.paths, refresh: false })
      expect(awsKeys.candidates.find((c) => c.value === "aws.enabled")?.description).toStartWith("(locked)")

      // Repo tables on that profile appear too
      const repoKeys = complete(["profile", "set", "sbxctl-infra", "repo."], 3, { paths: w.paths, refresh: false })
      expect(repoKeys.candidates.map((c) => c.value)).toContain("repo.sbxctl")

      // 3. `sbx profile set sbxctl-infra rex.enabled <TAB>` -> true / false
      const boolVals = complete(["profile", "set", "sbxctl-infra", "rex.enabled", ""], 4, { paths: w.paths, refresh: false })
      expect(boolVals.candidates.map((c) => c.value)).toEqual(["true", "false"])

      // Works after `--` and with `--team` flag before positionals
      const afterDash = complete(["profile", "set", "--team", "sbxctl-infra", "rex.enabled", "--", "t"], 6, { paths: w.paths, refresh: false })
      expect(afterDash.candidates.map((c) => c.value)).toEqual(["true"])

      // Enum setting values
      const enumVals = complete(["profile", "set", "sbxctl-infra", "sandbox.visibility", ""], 4, { paths: w.paths, refresh: false })
      expect(enumVals.candidates.map((c) => c.value)).toEqual(["profile", "owner"])

      // `profile unset` prioritizes keys actually set on the profile
      const unsetKeys = complete(["profile", "unset", "sbxctl-infra", ""], 3, { paths: w.paths, refresh: false })
      expect(unsetKeys.candidates[0]!.description).toContain("currently")
      expect(unsetKeys.candidates.slice(0, 10).map((c) => c.value)).toContain("rex.enabled")

      // Cursor in the middle of a command line still completes the token under cursor
      const midLine = complete(["profile", "set", "sbxctl-i", "rex.enabled", "true"], 2, { paths: w.paths, refresh: false })
      expect(midLine.candidates.map((c) => c.value)).toEqual(["sbxctl-infra"])

      // OpenCode provider names on `sbx -p sbxctl-infra secret opencode <TAB>`
      const oc = complete(["-p", "sbxctl-infra", "secret", "opencode", ""], 4, { paths: w.paths, refresh: false })
      expect(oc.candidates.map((c) => c.value)).toEqual(["morph", "openrouter"])
    } finally {
      w.cleanup()
    }
  })

  test("falls back to `.about` cache for code-configured control planes and respects `SBX_CONTROL=off`", () => {
    const w = makeWorld()
    try {
      w.writeAbout("https://code-cp.example.com", ["prod-cp", "staging-cp"])
      const r = complete(["profile", "show", "prod"], 2, { paths: w.paths, refresh: false })
      expect(r.candidates.map((c) => c.value)).toEqual(["prod-cp"])

      const off = complete(["profile", "show", "prod"], 2, {
        paths: { ...w.paths, env: { ...w.paths.env, SBX_CONTROL: "off" } },
        refresh: false,
      })
      expect(off.candidates).toEqual([])
    } finally {
      w.cleanup()
    }
  })

  test("merges trusted repo profiles with base inheritance (`extends` and `trust --base`) and ignores untrusted repo configs", () => {
    const w = makeWorld()
    try {
      // Base profiles in user config.toml with distinct providers and plugins.
      writeFileSync(
        join(w.configDir, "config.toml"),
        [
          '[profiles.work.modal]',
          'profile = "m"',
          '[profiles.work.ssh]',
          'enabled = true',
          '[profiles.work.board]',
          'enabled = true',
          '[profiles.nitro-base.nitro]',
          'region = "us-west-2"',
          'reserve = 2',
          '[profiles.nitro-base.ssh]',
          'enabled = true',
          '[profiles.nitro-base.sessions]',
          'enabled = true',
        ].join("\n") + "\n",
      )
      mkdirSync(join(w.cwd, ".sbxctl"), { recursive: true })
      writeFileSync(join(w.cwd, ".sbxctl", "config.toml"), '[profiles.repo-app]\nextends = "work"\n')

      // Untrusted repo should NOT appear
      const untrusted = complete(["-p", "repo-"], 1, { paths: w.paths, refresh: false })
      expect(untrusted.candidates).toEqual([])

      // Trusted in state/repos.json inherits `work` base plugins (`ssh`, `board`) and provider (`modal`)
      writeFileSync(
        join(w.stateDir, "repos.json"),
        JSON.stringify({ repos: [{ root: w.cwd, commonDir: "", profiles: ["repo-app"], trustedAt: 1, usedAt: 1 }] }),
      )
      const trusted = complete(["-p", "repo-"], 1, { paths: w.paths, refresh: false })
      expect(trusted.candidates.map((c) => c.value)).toEqual(["repo-app"])
      expect(trusted.candidates[0]!.description).toContain("repo profile")

      const topInherited = complete([""], 0, { paths: w.paths, refresh: false })
      expect(topInherited.candidates.map((c) => c.value)).toContain("ssh")
      expect(topInherited.candidates.map((c) => c.value)).toContain("board")
      const provInherited = complete(["up", "api", "--provider", ""], 3, { paths: w.paths, refresh: false })
      expect(provInherited.candidates.map((c) => c.value)).toEqual(["modal"])

      // `sbx trust --base` override recorded in repos.json overrides `extends` (and works from outside the repo too)
      const outside = join(w.root, "elsewhere")
      mkdirSync(outside, { recursive: true })
      writeFileSync(
        join(w.stateDir, "repos.json"),
        JSON.stringify({
          repos: [{ root: w.cwd, commonDir: "", profiles: ["repo-app"], bases: { "repo-app": "nitro-base" }, trustedAt: 1, usedAt: 1 }],
        }),
      )
      const overrideTop = complete(["-p", "repo-app", ""], 2, { paths: { ...w.paths, cwd: outside }, refresh: false })
      expect(overrideTop.candidates.map((c) => c.value)).toContain("sessions")
      expect(overrideTop.candidates.map((c) => c.value)).toContain("reserve")
      const overrideProv = complete(["-p", "repo-app", "up", "api", "--provider", ""], 5, { paths: { ...w.paths, cwd: outside }, refresh: false })
      expect(overrideProv.candidates.map((c) => c.value)).toEqual(["nitro"])
    } finally {
      w.cleanup()
    }
  })

  test("completes sandboxes, snapshots, tags, repos, previews and global flags", () => {
    const w = makeWorld()
    try {
      w.writeHanded("https://sbx.example.com", {
        "sbxctl-infra": {
          provider: "nitro",
          nitro: { region: "us-west-2" },
          modal: { secret: "m" },
          ssh: { enabled: true },
        },
      })
      w.seedSandboxes([
        { name: "api", profile: "sbxctl-infra", status: "awake", snapshotId: "snap-cur", snapshotHistory: ["snap-old"], tags: { team: "infra", env: "staging" }, repos: ["https://github.com/acme/shared"] },
        { name: "web", profile: "sbxctl-infra", status: "asleep", snapshotId: "snap-w1", tags: { team: "product" } },
        { name: "pr-42", profile: "sbxctl-infra", status: "awake", kind: "preview" },
      ])

      // `sleep` prefers awake sandboxes first
      const sleepRes = complete(["sleep", ""], 1, { paths: w.paths, refresh: false })
      expect(sleepRes.candidates.map((c) => c.value)).toEqual(["api", "pr-42", "web"])
      expect(sleepRes.candidates[0]!.description).toContain("awake")

      // `rm` excludes sandboxes already listed
      const rmRes = complete(["rm", "api", ""], 2, { paths: w.paths, refresh: false })
      expect(rmRes.candidates.map((c) => c.value)).not.toContain("api")
      expect(rmRes.candidates.map((c) => c.value)).toContain("web")

      // `restore api <TAB>` completes snapshots with current first
      const snapRes = complete(["restore", "api", ""], 2, { paths: w.paths, refresh: false })
      expect(snapRes.candidates.map((c) => c.value)).toEqual(["snap-cur", "snap-old"])
      expect(snapRes.candidates[0]!.description).toBe("current snapshot")

      // `tag api --rm <TAB>` completes tags on `api`
      const tagRm = complete(["tag", "api", "--rm", ""], 3, { paths: w.paths, refresh: false })
      expect(tagRm.candidates.map((c) => c.value).sort()).toEqual(["env", "team"])

      // `tag api <TAB>` completes existing tag keys with `=` and NO_SPACE
      const tagAdd = complete(["tag", "api", ""], 2, { paths: w.paths, refresh: false })
      expect(tagAdd.candidates.map((c) => c.value)).toEqual(["env=", "team="])
      expect(tagAdd.directive & DIRECTIVE.NO_SPACE).toBe(DIRECTIVE.NO_SPACE)

      // `ls --tag <TAB>` completes KEY=VALUE and KEY
      const lsTag = complete(["ls", "--tag", "team"], 2, { paths: w.paths, refresh: false })
      expect(lsTag.candidates.map((c) => c.value)).toEqual(["team=infra", "team=product", "team"])

      // `repos api --rm <TAB>` completes extra repos on `api`
      const reposRm = complete(["repos", "api", "--rm", ""], 3, { paths: w.paths, refresh: false })
      expect(reposRm.candidates.map((c) => c.value)).toContain("shared")

      // `preview rm <TAB>` only suggests preview sandboxes
      const prevRm = complete(["preview", "rm", ""], 2, { paths: w.paths, refresh: false })
      expect(prevRm.candidates.map((c) => c.value)).toEqual(["pr-42"])

      // `--profile=` and `--provider=` inline `=` syntax
      const eqProf = complete(["--profile=sbxctl-"], 0, { paths: w.paths, refresh: false })
      expect(eqProf.candidates.map((c) => c.value)).toEqual(["--profile=sbxctl-infra"])

      const eqProv = complete(["-p", "sbxctl-infra", "up", "api", "--provider="], 4, { paths: w.paths, refresh: false })
      expect(eqProv.candidates.map((c) => c.value)).toEqual(["--provider=nitro", "--provider=modal"])

      // `--set` on `profile add` completes `KEY=` with NO_SPACE, and `KEY=VALUE` after `=`
      const setKey = complete(["profile", "add", "p2", "--control", "--set", "rex.en"], 5, { paths: w.paths, refresh: false })
      expect(setKey.candidates.map((c) => c.value)).toEqual(["rex.enabled="])
      expect(setKey.directive & DIRECTIVE.NO_SPACE).toBe(DIRECTIVE.NO_SPACE)

      const setVal = complete(["profile", "add", "p2", "--control", "--set", "rex.enabled="], 5, { paths: w.paths, refresh: false })
      expect(setVal.candidates.map((c) => c.value)).toEqual(["rex.enabled=true", "rex.enabled=false"])

      // `login <TAB>` completes known control plane URLs
      const loginRes = complete(["login", "https://"], 1, { paths: w.paths, refresh: false })
      expect(loginRes.candidates.map((c) => c.value)).toEqual(["https://sbx.example.com"])

      // After `--` in `run`, stops completing sbx flags and delegates to file completion
      const afterRunDash = complete(["run", "api", "--", "--"], 3, { paths: w.paths, refresh: false })
      expect(afterRunDash.candidates).toEqual([])
      expect(afterRunDash.directive).toBe(DIRECTIVE.FILES)
    } finally {
      w.cleanup()
    }
  })

  test("completes git branches, external plugins, browse contexts, plugin subcommands and file flags", () => {
    const w = makeWorld()
    try {
      // Seed a fake .git directory with loose & packed branches
      mkdirSync(join(w.cwd, ".git", "refs", "heads", "feat"), { recursive: true })
      writeFileSync(join(w.cwd, ".git", "HEAD"), "ref: refs/heads/feat/tab-complete\n")
      writeFileSync(join(w.cwd, ".git", "refs", "heads", "main"), "a".repeat(40) + "\n")
      writeFileSync(join(w.cwd, ".git", "refs", "heads", "feat", "tab-complete"), "b".repeat(40) + "\n")
      writeFileSync(join(w.cwd, ".git", "packed-refs"), `${"c".repeat(40)} refs/heads/release/v1\n`)

      // Seed local config with external plugins & enabled plugins
      writeFileSync(
        join(w.configDir, "config.toml"),
        [
          'default_profile = "work"',
          '[defaults.plugins]',
          'global-plug = "owner/global"',
          '[profiles.work.modal]',
          'profile = "m"',
          '[profiles.work.ssh]',
          'enabled = true',
          '[profiles.work.plugins]',
          'dotfiles = "owner/dotfiles"',
          '[profiles.work.t3_link]',
          'enabled = true',
          'sandboxes = true',
        ].join("\n") + "\n",
      )
      mkdirSync(join(w.stateDir, "browse"), { recursive: true })
      writeFileSync(join(w.stateDir, "browse", "contexts.json"), JSON.stringify({ agents: { port: 19990 }, qa: { port: 19991 } }))

      // Git branches on `preview` and `up --branch` (current branch first)
      const prevBranches = complete(["preview", ""], 1, { paths: w.paths, refresh: false })
      expect(prevBranches.candidates.map((c) => c.value)).toEqual(["ls", "rm", "feat/tab-complete", "main", "release/v1"])

      const upBranch = complete(["up", "api", "--branch", "feat/"], 3, { paths: w.paths, refresh: false })
      expect(upBranch.candidates.map((c) => c.value)).toEqual(["feat/tab-complete"])

      // `--clone` and `git.clone` complete `full`, `thin`, `blobless`
      const upClone = complete(["up", "api", "--clone", ""], 3, { paths: w.paths, refresh: false })
      expect(upClone.candidates.map((c) => c.value)).toEqual(["full", "thin", "blobless"])
      const planClone = complete(["plan", "api", "--clone", "t"], 3, { paths: w.paths, refresh: false })
      expect(planClone.candidates.map((c) => c.value)).toEqual(["thin"])
      const bakeClone = complete(["image", "bake", "--clone", "b"], 3, { paths: w.paths, refresh: false })
      expect(bakeClone.candidates.map((c) => c.value)).toEqual(["blobless"])
      const setGitClone = complete(["profile", "set", "work", "git.clone", ""], 4, { paths: w.paths, refresh: false })
      expect(setGitClone.candidates.map((c) => c.value)).toEqual(["full", "thin", "blobless"])

      // External plugins (`plugin rm` vs `plugin rm --defaults`)
      const plugProf = complete(["plugin", "rm", ""], 2, { paths: w.paths, refresh: false })
      expect(plugProf.candidates.map((c) => c.value)).toEqual(["dotfiles"])
      const plugDef = complete(["plugin", "rm", "--defaults", ""], 3, { paths: w.paths, refresh: false })
      expect(plugDef.candidates.map((c) => c.value)).toEqual(["global-plug"])

      // Browse contexts (`browse context rm` and `profile set work browse.context`)
      const bCtx = complete(["browse", "context", "rm", ""], 3, { paths: w.paths, refresh: false })
      expect(bCtx.candidates.map((c) => c.value)).toEqual(["agents", "qa"])
      const bSet = complete(["profile", "set", "work", "browse.context", ""], 4, { paths: w.paths, refresh: false })
      expect(bSet.candidates.map((c) => c.value)).toEqual(["agents", "qa"])

      // Nested plugin subcommands (`t3-link sandbox <TAB>`, `--access <TAB>`)
      const t3Sub = complete(["t3-link", "sandbox", ""], 2, { paths: w.paths, refresh: false })
      expect(t3Sub.candidates.map((c) => c.value)).toEqual(["ls", "add", "rm"])
      const t3Access = complete(["t3-link", "add", "api", "--access", ""], 4, { paths: w.paths, refresh: false })
      expect(t3Access.candidates.map((c) => c.value)).toContain("full-access")
      expect(t3Access.candidates.map((c) => c.value)).toContain("read-only")

      // `config import` enables file completion plus `-`
      const imp = complete(["config", "import", ""], 2, { paths: w.paths, refresh: false })
      expect(imp.directive & DIRECTIVE.FILES).toBe(DIRECTIVE.FILES)
      expect(imp.candidates.map((c) => c.value)).toContain("-")

      // `skill show` & `completion`
      const skill = complete(["skill", "show", "c"], 2, { paths: w.paths, refresh: false })
      expect(skill.candidates.map((c) => c.value)).toEqual(["commands", "config"])
      const comp = complete(["completion", ""], 1, { paths: w.paths, refresh: false })
      expect(comp.candidates.map((c) => c.value)).toEqual([...SUPPORTED_SHELLS, "setup", "remove"])
    } finally {
      w.cleanup()
    }
  })

  test("stale control-plane cache returns immediately and triggers background refresh", async () => {
    const w = makeWorld()
    let hits = 0
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/v1/config") {
          hits++
          return Response.json({
            defaultProfile: "sbxctl-infra",
            profiles: {
              "sbxctl-infra": { provider: "nitro", nitro: { region: "us-west-2" }, ssh: { enabled: true } },
              "sbxctl-fresh": { provider: "modal", modal: { secret: "m" }, ssh: { enabled: true } },
            },
          })
        }
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const url = `http://127.0.0.1:${server.port}`
      // Seed a stale cache (> 10 min old) with only `sbxctl-infra`.
      w.writeHanded(url, { "sbxctl-infra": { provider: "nitro" } }, { at: Math.floor(Date.now() / 1000) - 3600 })

      const env = {
        PATH: process.env.PATH ?? "",
        HOME: w.home,
        SBX_CONFIG_DIR: w.configDir,
        SBX_STATE_DIR: w.stateDir,
        SBX_NO_PIN: "1",
      }
      // First Tab returns cached `sbxctl-infra` immediately (does NOT block waiting for `/v1/config`).
      const first = spawnSync(process.execPath, [CLI, "_complete", "--no-descriptions", "--index", "2", "--", "profile", "set", "sbxctl-"], {
        cwd: w.cwd,
        encoding: "utf8",
        env,
      })
      expect(first.status).toBe(0)
      expect(first.stdout.trim().split("\n")).toEqual(["sbxctl-infra", ":4"])

      // Wait briefly for the detached `_refresh-config` child to update `.config.json`.
      const deadline = Date.now() + 5_000
      let secondOut: string[] = []
      while (Date.now() < deadline) {
        const second = spawnSync(process.execPath, [CLI, "_complete", "--no-descriptions", "--index", "2", "--", "profile", "set", "sbxctl-"], {
          cwd: w.cwd,
          encoding: "utf8",
          env: { ...env, SBX_COMPLETION_NO_REFRESH: "1" },
        })
        secondOut = second.stdout.trim().split("\n")
        if (secondOut.includes("sbxctl-fresh")) break
        await Bun.sleep(50)
      }
      expect(hits).toBeGreaterThanOrEqual(1)
      expect(secondOut).toEqual(["sbxctl-infra", "sbxctl-fresh", ":4"])
    } finally {
      server.stop(true)
      w.cleanup()
    }
  })
})

describe("shell scripts and real bash execution", () => {
  test("every supported shell and alias generates a valid script registering sbx and sbxctl", () => {
    expect(normalizeShell("pwsh")).toBe("powershell")
    expect(normalizeShell("nu")).toBe("nushell")
    expect(normalizeShell("ZSH")).toBe("zsh")
    expect(normalizeShell("bogus")).toBeUndefined()

    for (const shell of SUPPORTED_SHELLS) {
      const script = completionScript(shell)
      expect(script).toContain(`# sbxctl-completion: ${shell}`)
      expect(script).toContain("sbx")
      expect(script).toContain("sbxctl")
      expect(script).toContain("_complete")
    }
    // Check bash syntax directly with `bash -n`.
    const syntax = spawnSync("bash", ["-n"], { input: completionScript("bash"), encoding: "utf8" })
    expect(syntax.status, syntax.stderr).toBe(0)
  })

  test("generated bash script executes end-to-end in real `/usr/bin/bash` including `=` and `:` wordbreaks", () => {
    const w = makeWorld()
    try {
      w.writeHanded("https://sbx.example.com", {
        "sbxctl-infra": { provider: "nitro", nitro: { region: "us-west-2" }, ssh: { enabled: true } },
        "sbxctl-dev": { provider: "modal", modal: { profile: "m" }, ssh: { enabled: true } },
      })
      const binDir = join(w.root, "bin")
      mkdirSync(binDir)
      const wrapper = join(binDir, "sbx")
      writeFileSync(wrapper, `#!/usr/bin/env bash\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} "$@"\n`)
      chmodSync(wrapper, 0o755)

      const runBash = (snippet: string) =>
        spawnSync("bash", ["-c", `eval "$(sbx completion bash)"\n${snippet}`], {
          cwd: w.cwd,
          encoding: "utf8",
          env: {
            PATH: `${binDir}:${process.env.PATH ?? ""}`,
            HOME: w.home,
            SBX_CONFIG_DIR: w.configDir,
            SBX_STATE_DIR: w.stateDir,
            SBX_NO_PIN: "1",
            SBX_COMPLETION_NO_REFRESH: "1",
          },
        })

      // 1. `sbx profile set sbxctl-<TAB>`
      const r1 = runBash(`COMP_WORDS=(sbx profile set sbxctl-); COMP_CWORD=3; _sbx_completions; printf '%s\\n' "\${COMPREPLY[@]}"`)
      expect(r1.status, r1.stderr).toBe(0)
      expect(r1.stdout.trim().split("\n")).toEqual(["sbxctl-infra", "sbxctl-dev"])

      // 2. `sbx profile set sbxctl-infra rex.enabled <TAB>`
      const r2 = runBash(`COMP_WORDS=(sbx profile set sbxctl-infra rex.enabled ""); COMP_CWORD=5; _sbx_completions; printf '%s\\n' "\${COMPREPLY[@]}"`)
      expect(r2.status, r2.stderr).toBe(0)
      expect(r2.stdout.trim().split("\n")).toEqual(["true", "false"])

      // 3. `sbx --profile=sbxctl-<TAB>` (bash splits on `=`)
      const r3 = runBash(`COMP_WORDS=(sbx --profile = sbxctl-); COMP_CWORD=3; _sbx_completions; printf '%s\\n' "\${COMPREPLY[@]}"`)
      expect(r3.status, r3.stderr).toBe(0)
      expect(r3.stdout.trim().split("\n")).toEqual(["sbxctl-infra", "sbxctl-dev"])

      // 4. `sbx login https://sbx.<TAB>` (bash splits on `:`)
      const r4 = runBash(`COMP_WORDS=(sbx login https : //sbx.); COMP_CWORD=4; _sbx_completions; printf '%s\\n' "\${COMPREPLY[@]}"`)
      expect(r4.status, r4.stderr).toBe(0)
      expect(r4.stdout.trim().split("\n")).toEqual(["//sbx.example.com"])
    } finally {
      w.cleanup()
    }
  })
})

describe("completion setup and remove", () => {
  test("detectShell reads $SHELL and shell version env vars", () => {
    expect(detectShell({ SHELL: "/bin/zsh" })).toBe("zsh")
    expect(detectShell({ SHELL: "/opt/homebrew/bin/fish" })).toBe("fish")
    expect(detectShell({ SHELL: "/usr/local/bin/nu" })).toBe("nushell")
    expect(detectShell({ SHELL: "/usr/local/bin/elvish" })).toBe("elvish")
    expect(detectShell({ SHELL: "/usr/local/bin/pwsh" })).toBe("powershell")
    expect(detectShell({ ZSH_VERSION: "5.9" })).toBe("zsh")
    expect(detectShell({ SHELL: "/bin/sh" })).toBeUndefined()
  })

  test("withCompletionBlock and withoutCompletionBlock are idempotent and preserve surrounding lines", () => {
    const base = 'export FOO=1\nexport BAR=2\n'
    const line = '[ -f "$HOME/.local/state/sbx/completions/sbx.zsh" ] && source "$HOME/.local/state/sbx/completions/sbx.zsh"'
    const added = withCompletionBlock(base, line)
    expect(added).toBe(`export FOO=1\nexport BAR=2\n\n# sbxctl completion\n${line}\n`)
    // Running again is a no-op
    expect(withCompletionBlock(added, line)).toBe(added)
    // Updating the line replaces in-place without duplicating
    const updated = withCompletionBlock(added, '[ -f "/other/sbx.zsh" ] && source "/other/sbx.zsh"')
    expect(updated.match(/# sbxctl completion/g)?.length).toBe(1)
    expect(updated).toContain("/other/sbx.zsh")
    // Removing restores original content cleanly
    expect(withoutCompletionBlock(added)).toBe(base)
  })

  test("installs, stays idempotent, honors --dry-run, and cleanly removes across all 6 shells", () => {
    for (const shell of SUPPORTED_SHELLS) {
      const root = realpathSync(mkdtempSync(join(tmpdir(), `sbx-install-${shell}-`)))
      try {
        const home = join(root, "home")
        const stateDir = join(root, "state")
        mkdirSync(home, { recursive: true })
        const where: CompletionWhere = { home, env: { HOME: home }, stateDir, platform: "darwin" }

        // Dry run creates nothing
        const dry = setupCompletion(shell, { dryRun: true, where })
        expect(dry.dryRun).toBe(true)
        expect(dry.steps.every((s) => s.change === "created")).toBe(true)
        for (const step of dry.steps) expect(existsSync(step.path), step.path).toBe(false)

        // Real setup creates files & rc entries
        const first = setupCompletion(shell, { where })
        expect(first.steps.every((s) => s.change === "created")).toBe(true)
        for (const step of first.steps) expect(existsSync(step.path), step.path).toBe(true)

        // Second setup is completely unchanged
        const second = setupCompletion(shell, { where })
        expect(second.steps.every((s) => s.change === "unchanged")).toBe(true)

        // Remove cleans up scripts and rc lines
        const removed = removeCompletion(shell, { where })
        for (const step of removed.steps) {
          if (step.kind === "script") {
            expect(step.change).toBe("removed")
            expect(existsSync(step.path), step.path).toBe(false)
          } else {
            expect(step.change).toBe("updated")
            expect(readFileSync(step.path, "utf8")).not.toContain("# sbxctl completion")
          }
        }
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    }
  })

  test("CLI `sbx completion` handles scripts, setup --dry-run --json, and strict error exits", () => {
    const w = makeWorld()
    try {
      const run = (...args: string[]) =>
        spawnSync(process.execPath, [CLI, ...args], {
          cwd: w.cwd,
          encoding: "utf8",
          env: {
            PATH: process.env.PATH ?? "",
            HOME: w.home,
            SHELL: "/bin/zsh",
            SBX_CONFIG_DIR: w.configDir,
            SBX_STATE_DIR: w.stateDir,
            SBX_NO_PIN: "1",
            SBXCTL_PROG: "sbx",
          },
        })

      const zsh = run("completion", "zsh")
      expect(zsh.status).toBe(0)
      expect(zsh.stdout).toStartWith("#compdef sbx sbxctl")

      const zshJson = run("completion", "zsh", "--json")
      expect(zshJson.status).toBe(0)
      expect(JSON.parse(zshJson.stdout)).toEqual({ shell: "zsh", script: zsh.stdout })

      const dry = run("completion", "setup", "--dry-run", "--json")
      expect(dry.status).toBe(0)
      expect(JSON.parse(dry.stdout)).toMatchObject({ shell: "zsh", action: "setup", dryRun: true })

      // Strict option / shell / provider validation -> exit 2
      expect(run("completion", "unknownshell").status).toBe(2)
      expect(run("completion", "zsh", "--bogus").status).toBe(2)
      expect(run("completion", "zsh", "--provider", "modal").status).toBe(2)
      expect(run("completion", "setup", "--bogus").status).toBe(2)
      expect(run("completion", "--help").status).toBe(0)
      expect(run("completion", "setup", "--help").status).toBe(0)
      expect(run("completion", "remove", "--help").status).toBe(0)

      // Wire format check
      const wire = formatCompleteOutput({ candidates: [{ value: "sbxctl-infra", description: "control plane" }], directive: DIRECTIVE.NO_FILE_COMP })
      expect(wire).toBe("sbxctl-infra\tcontrol plane\n:4\n")
    } finally {
      w.cleanup()
    }
  })
})
