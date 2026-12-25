/**
 * Thin and blobless git cloning (`[git] clone`, `--clone`, `sbx git status`, `sbx git fetch`):
 * configuration & repo trust, real `git` guest boot/unshallow/cache/image-update scripts against
 * temporary bare remotes (with and without `uploadpack.allowFilter`), engine/CLI/bridge wiring,
 * and the in-sandbox `sbx git` helper.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Cause, Effect, Exit } from "effect"
import type { CoreSettings, GuestContribution, SandboxPlugin } from "../src/core/plugin.ts"
import { fakeProvider, type ExecScript, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-git-clone-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const REPO = resolve(import.meta.dir, "..")
const CLI = join(REPO, "src", "cli.ts")
const GUEST_CLI = join(REPO, "src", "guest", "main.ts")
const PROFILE_DIR = join(TMP, "profile")
mkdirSync(PROFILE_DIR, { recursive: true })
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const { tomlRoot, layered, profileInput } = await import("../src/core/toml.ts")
const repoTrust = await import("../src/core/repo.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { cache } = await import("../src/plugins/cache/index.ts")
const { image } = await import("../src/plugins/image/index.ts")

const BASE_BOOT = readFileSync(join(REPO, "src/plugins/base/guest/boot.sh"), "utf8")
const BASE_UNSHALLOW = readFileSync(join(REPO, "src/plugins/base/guest/post-unshallow.sh"), "utf8")
const IMAGE_UPDATE = readFileSync(join(REPO, "src/plugins/image/guest/update-repos.sh"), "utf8")
const CACHE_GUEST = cache().guest!({} as never) as GuestContribution
const CACHE_BOOT = CACHE_GUEST.steps!.find((s) => s.name === "cache" && s.kind === "boot")!.script
const CACHE_CLONE = CACHE_GUEST.files!.find((f) => f.path === "/run/sbx/cache-clone.sh")!.content
const CACHE_MIRROR = CACHE_GUEST.steps!.find((s) => s.name === "cache-mirror")!.script

const GIT_ENV = {
  PATH: process.env.PATH ?? "",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "Test Person",
  GIT_AUTHOR_EMAIL: "test@example.com",
  GIT_COMMITTER_NAME: "Test Person",
  GIT_COMMITTER_EMAIL: "test@example.com",
}

const git = (cwd: string, ...args: string[]): string => {
  const res = spawnSync("git", ["-C", cwd, "-c", "user.name=Test Person", "-c", "user.email=test@example.com", ...args], {
    encoding: "utf8",
    env: GIT_ENV,
  })
  if (res.status !== 0) throw new Error(`git ${args.join(" ")} in ${cwd} failed (${res.status}): ${res.stderr}\n${res.stdout}`)
  return res.stdout.trim()
}

interface BareWorld {
  readonly root: string
  readonly seed: string
  readonly remote: string
  readonly url: string
  readonly mirrors: string
  readonly lib: string
  readonly commits: string[]
  readonly featSha: string
  readonly tagSha: string
  readonly advance: (text: string) => string
}

/** Multi-commit, multi-branch bare remote where `history.txt` changes in every commit so historical blobs differ from HEAD. */
const makeWorld = (allowFilter = true): BareWorld => {
  const root = mkdtempSync(join(TMP, "world-"))
  const seed = join(root, "seed")
  const remote = join(root, "remote", "acme", "app.git")
  mkdirSync(seed)
  mkdirSync(join(root, "remote", "acme"), { recursive: true })
  git(seed, "init", "-q", "-b", "main")
  const commits: string[] = []
  for (const n of [1, 2, 3, 4]) {
    writeFileSync(join(seed, "history.txt"), `version ${n}\n`)
    writeFileSync(join(seed, `file${n}.txt`), `content ${n}\n`.repeat(20))
    git(seed, "add", ".")
    git(seed, "commit", "-q", "-m", `commit ${n}`)
    commits.push(git(seed, "rev-parse", "HEAD"))
  }
  const tagSha = commits[2]!
  git(seed, "tag", "v1", tagSha)

  // Second branch off commit 2
  git(seed, "checkout", "-q", "-b", "feat/other", commits[1]!)
  writeFileSync(join(seed, "other.txt"), "branch work\n")
  git(seed, "add", ".")
  git(seed, "commit", "-q", "-m", "other branch commit")
  const featSha = git(seed, "rev-parse", "HEAD")

  git(seed, "checkout", "-q", "main")
  const bare = spawnSync("git", ["clone", "-q", "--bare", seed, remote], { cwd: root, encoding: "utf8", env: GIT_ENV })
  if (bare.status !== 0) throw new Error(bare.stderr)
  git(remote, "config", "uploadpack.allowFilter", allowFilter ? "true" : "false")
  // Keep refs clean in bare remote
  git(remote, "symbolic-ref", "HEAD", "refs/heads/main")

  return {
    root,
    seed,
    remote,
    url: `file://${remote}`,
    mirrors: join(root, "mirrors"),
    lib: join(root, "lib"),
    commits,
    featSha,
    tagSha,
    advance: (text: string) => {
      git(seed, "checkout", "-q", "main")
      writeFileSync(join(seed, "history.txt"), `${text}\n`)
      git(seed, "add", ".")
      git(seed, "commit", "-q", "-m", text)
      git(seed, "push", "-q", remote, "main")
      return git(seed, "rev-parse", "main")
    },
  }
}

const runCloneBoot = (w: BareWorld, workdir: string, env: Record<string, string> = {}) => {
  const withCache = env.SBX_GIT_MIRROR_DIR !== undefined
  const cacheCloneFile = join(w.root, "cache-clone.sh")
  if (withCache) {
    writeFileSync(cacheCloneFile, CACHE_CLONE.replaceAll("/var/lib/sbx", w.lib).replaceAll("/work/", `${w.root}/work/`))
  }
  const script = `${withCache ? `${CACHE_BOOT}\n` : ""}${BASE_BOOT}`
    .replaceAll("/run/sbx/cache-clone.sh", cacheCloneFile)
    // In a sandbox the real one is there, with its own early clone.
    .replaceAll("/run/sbx/", `${w.root}/run/`)
    .replaceAll("/var/lib/sbx", w.lib)
    .replaceAll("/work/", `${w.root}/work/`)
  const done = spawnSync("bash", ["-c", `state() { echo "state: $1"; }; fail() { echo "FAILED: $1"; exit 9; }\n${script}`], {
    env: {
      ...GIT_ENV,
      HOME: join(w.root, "home"),
      SBX_REPO: w.url,
      SBX_WORKDIR: workdir,
      ...(withCache ? { SBX_CACHE_GIT_MIRRORS: "1", SBX_CACHE_DIR: w.root } : {}),
      ...env,
    },
    encoding: "utf8",
  })
  return { code: done.status ?? -1, out: done.stdout + done.stderr }
}

const runUnshallowSync = (w: BareWorld, env: Record<string, string> = {}) => {
  const log = join(w.root, "unshallow.log")
  const script = BASE_UNSHALLOW
    .replaceAll("/var/lib/sbx", w.lib)
    .replaceAll("/var/log/sbx-unshallow.log", log)
    .replace(") </dev/null >/dev/null 2>&1 &", ")")
  const done = spawnSync("bash", ["-c", script], {
    env: { ...GIT_ENV, ...env },
    encoding: "utf8",
  })
  return { code: done.status ?? -1, out: done.stdout + done.stderr, log: existsSync(log) ? readFileSync(log, "utf8") : "" }
}

const runMirror = (w: BareWorld, env: Record<string, string> = {}) => {
  const log = join(w.root, "mirror.log")
  const done = spawnSync("bash", ["-c", CACHE_MIRROR], {
    env: {
      ...GIT_ENV,
      HOME: join(w.root, "home"),
      SBX_CACHE_GIT_MIRRORS: "1",
      SBX_GIT_MIRROR_DIR: w.mirrors,
      SBX_REPO: w.url,
      SBX_CACHE_MIRROR_LOG: log,
      SBX_CACHE_MIRROR_WAIT: "1",
      SBX_CACHE_MIRROR_FRESH_SECONDS: "0",
      ...env,
    },
    encoding: "utf8",
  })
  return { code: done.status ?? -1, log: existsSync(log) ? readFileSync(log, "utf8") : "" }
}

const runUpdateRepos = (w: BareWorld, workdir: string, env: Record<string, string> = {}) => {
  const script = IMAGE_UPDATE.replaceAll("/var/lib/sbx", w.lib)
  const done = spawnSync("bash", ["-euo", "pipefail", "-c", `state() { echo "state: $1"; }\n${script}`], {
    env: {
      ...GIT_ENV,
      HOME: join(w.root, "home"),
      SBX_WORKDIR: workdir,
      ...env,
    },
    encoding: "utf8",
  })
  return { code: done.status ?? -1, out: done.stdout + done.stderr }
}

const guest = (cwd: string, ...args: string[]) => {
  const done = spawnSync(process.execPath, [GUEST_CLI, ...args], {
    cwd,
    encoding: "utf8",
    env: { ...GIT_ENV, HOME: TMP },
  })
  return { code: done.status ?? -1, stdout: done.stdout, stderr: done.stderr }
}

// ---------------------------------------------------------------- config, TOML & repo trust

describe("git.clone configuration and repo trust", () => {
  test("defaults to full, validates thin/blobless, inherits from defaults, and refuses bad values", () => {
    const loadToml = (text: string) => {
      const file = join(mkdtempSync(join(TMP, "toml-")), "config.toml")
      writeFileSync(file, text)
      return tomlRoot(file)
    }
    const root = loadToml(
      `
[defaults.ssh]
enabled = true

[defaults.git]
clone = "thin"

[profiles.a.modal]
profile = "m"

[profiles.b.modal]
profile = "m"

[profiles.b.git]
clone = "blobless"

[profiles.c.modal]
profile = "m"

[profiles.c.git]
clone = "full"
`,
    )
    expect(root.profile("a").settings.git.clone).toBe("thin")
    expect(root.profile("b").settings.git.clone).toBe("blobless")
    expect(root.profile("c").settings.git.clone).toBe("full")

    // Default when unset is "full"
    const def = loadToml('[defaults.ssh]\nenabled = true\n[profiles.p.modal]\nprofile = "m"\n')
    expect(def.profile("p").settings.git.clone).toBe("full")

    // Invalid value rejected cleanly
    expect(() =>
      loadToml('[defaults.ssh]\nenabled = true\n[profiles.bad.modal]\nprofile = "m"\n[profiles.bad.git]\nclone = "shallow"\n').profile("bad"),
    ).toThrow(/\[git\] clone/)

    expect(() =>
      profileInput("bad", layered({ profiles: { bad: { modal: { profile: "m" }, ssh: { enabled: true }, git: { clone: "treeless" as never } } } }, "bad")),
    ).toThrow(/\[git\] clone|git\.clone/)
  })

  test("repo .sbxctl/config.toml setting [profiles.app.git] clone stays sandbox-only while git.name pins trust", () => {
    const repoDir = join(TMP, "repo-trust")
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    const file = join(repoDir, ".sbxctl", "config.toml")
    writeFileSync(
      file,
      `[profiles.app]
extends = "work"
[profiles.app.git]
clone = "thin"
[defaults.git]
clone = "blobless"
`,
    )
    expect(repoTrust.pinnedBecause({ kind: "toml", root: repoDir, file })).toBeNull()

    writeFileSync(
      file,
      `[profiles.app]
extends = "work"
[profiles.app.git]
clone = "thin"
name = "Other Name"
`,
    )
    expect(repoTrust.pinnedBecause({ kind: "toml", root: repoDir, file })).toBe(
      "its profile app sets [git], which reaches beyond the sandbox",
    )
  })
})

// ---------------------------------------------------------------- guest clone, unshallow, cache, image update

describe("guest clone scripts with real git", () => {
  test("full mode clones shallow then unshallows all commits, branches, and tags", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "full" }).code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(readFileSync(join(w.lib, "unshallow-pending"), "utf8")).toBe(`${dir}\n`)

    expect(runUnshallowSync(w, { SBX_GIT_CLONE: "full" }).code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("false")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("4")
    expect(git(dir, "branch", "-r")).toContain("origin/feat/other")
    expect(git(dir, "tag", "-l")).toBe("v1")
  })

  test("thin mode clones depth=1 single-branch without promisor filter and never unshallows", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    const done = runCloneBoot(w, dir, { SBX_GIT_CLONE: "thin" })
    expect(done.code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(git(dir, "rev-parse", "HEAD")).toBe(w.commits[3]!)
    expect(spawnSync("git", ["-C", dir, "config", "--bool", "remote.origin.promisor"], { encoding: "utf8", env: GIT_ENV }).status).not.toBe(0)
    expect(git(dir, "config", "--get-all", "remote.origin.fetch")).toBe("+refs/heads/main:refs/remotes/origin/main")
    expect(git(dir, "branch", "-r")).toBe("origin/HEAD -> origin/main\n  origin/main")
    expect(git(dir, "tag", "-l")).toBe("")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)

    // Even if unshallow-pending exists, post-unshallow.sh exits early in thin mode.
    mkdirSync(w.lib, { recursive: true })
    writeFileSync(join(w.lib, "unshallow-pending"), `${dir}\n`)
    expect(runUnshallowSync(w, { SBX_GIT_CLONE: "thin" }).code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(true)
  })

  test("thin mode handles existing branch, new branch, extra repos, and preview SBX_SYNC=1 while staying shallow", () => {
    const w = makeWorld()
    const existing = join(w.root, "work", "existing")
    expect(runCloneBoot(w, existing, { SBX_GIT_CLONE: "thin", SBX_BRANCH: "feat/other" }).code).toBe(0)
    expect(git(existing, "rev-parse", "--abbrev-ref", "HEAD")).toBe("feat/other")
    expect(git(existing, "rev-parse", "HEAD")).toBe(w.featSha)
    expect(git(existing, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(existing, "rev-list", "--count", "HEAD")).toBe("1")

    const fresh = join(w.root, "work", "fresh")
    const extra = join(w.root, "work", "app-extra")
    const otherBare = join(w.root, "remote", "acme", "app-extra.git")
    expect(spawnSync("git", ["clone", "-q", "--bare", w.seed, otherBare], { cwd: w.root, encoding: "utf8", env: GIT_ENV }).status).toBe(0)

    expect(
      runCloneBoot(w, fresh, {
        SBX_GIT_CLONE: "thin",
        SBX_BRANCH: "new/topic",
        SBX_EXTRA_REPOS: `file://${otherBare}#feat/other`,
      }).code,
    ).toBe(0)
    expect(git(fresh, "rev-parse", "--abbrev-ref", "HEAD")).toBe("new/topic")
    expect(git(fresh, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(extra, "rev-parse", "--abbrev-ref", "HEAD")).toBe("feat/other")
    expect(git(extra, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)

    // Preview sync (SBX_SYNC=1) on thin clone advances to new head without deepening history.
    const appDir = join(w.root, "work", "preview")
    expect(runCloneBoot(w, appDir, { SBX_GIT_CLONE: "thin", SBX_BRANCH: "main" }).code).toBe(0)
    const nextHead = w.advance("version 5")
    expect(runCloneBoot(w, appDir, { SBX_GIT_CLONE: "thin", SBX_BRANCH: "main", SBX_SYNC: "1" }).code).toBe(0)
    expect(git(appDir, "rev-parse", "HEAD")).toBe(nextHead)
    expect(git(appDir, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(appDir, "rev-list", "--count", "HEAD")).toBe("1")
  })

  test("blobless mode degrades cleanly when remote disables uploadpack.allowFilter", () => {
    const w = makeWorld(false)
    const dir = join(w.root, "work", "app")
    const done = runCloneBoot(w, dir, { SBX_GIT_CLONE: "blobless" })
    expect(done.code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("false")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("4")
    expect(git(dir, "tag", "-l")).toBe("")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)
  })

  test("blobless mode fetches full single-branch commit history and lazily fetches historical blobs on read", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "blobless" }).code).toBe(0)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("false")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("4")
    expect(git(dir, "config", "--bool", "remote.origin.promisor")).toBe("true")
    expect(git(dir, "config", "--get", "remote.origin.partialclonefilter")).toBe("blob:none")
    expect(git(dir, "branch", "-r")).toBe("origin/HEAD -> origin/main\n  origin/main")
    expect(git(dir, "tag", "-l")).toBe("")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)

    // Historical blobs for history.txt (versions 1..3) are initially missing.
    const missingBefore = git(dir, "rev-list", "--objects", "--all", "--missing=print")
      .split("\n")
      .filter((l) => l.startsWith("?"))
    expect(missingBefore.length).toBeGreaterThanOrEqual(3)

    // Reading commit 1's version of history.txt lazily fetches that blob via promisor.
    expect(git(dir, "show", `${w.commits[0]}:history.txt`)).toBe("version 1")
    const missingAfter = git(dir, "rev-list", "--objects", "--all", "--missing=print")
      .split("\n")
      .filter((l) => l.startsWith("?"))
    expect(missingAfter.length).toBeLessThan(missingBefore.length)

    // post-unshallow.sh is also a no-op for blobless mode.
    mkdirSync(w.lib, { recursive: true })
    writeFileSync(join(w.lib, "unshallow-pending"), `${dir}\n`)
    expect(runUnshallowSync(w, { SBX_GIT_CLONE: "blobless" }).code).toBe(0)
    expect(git(dir, "tag", "-l")).toBe("")
  })

  test("cache plugin uses mirror and dissociates cleanly in both thin and blobless modes", () => {
    for (const mode of ["thin", "blobless"] as const) {
      const w = makeWorld()
      expect(runMirror(w).log).toContain(": made")
      const dir = join(w.root, "work", "app")
      const done = runCloneBoot(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors, SBX_GIT_CLONE: mode })
      expect(done.code).toBe(0)
      expect(done.out).toContain("with the mirror")
      expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)
      if (mode === "thin") {
        expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")
        expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
        expect(spawnSync("git", ["-C", dir, "config", "--bool", "remote.origin.promisor"], { encoding: "utf8", env: GIT_ENV }).status).not.toBe(0)
      } else {
        expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("false")
        expect(git(dir, "rev-list", "--count", "HEAD")).toBe("4")
        expect(git(dir, "config", "--bool", "remote.origin.promisor")).toBe("true")
      }
      // Remove mirror and verify clone is self-contained
      rmSync(w.mirrors, { recursive: true, force: true })
      expect(git(dir, "fsck", "--no-dangling")).toBe("")
    }
  })

  test("image update-repos.sh keeps thin clones shallow and handles switching to another branch with tracking", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "thin" }).code).toBe(0)
    expect(git(dir, "rev-parse", "HEAD")).toBe(w.commits[3]!)

    // Advance main and update in thin mode
    const nextMain = w.advance("version 5")
    expect(runUpdateRepos(w, dir, { SBX_GIT_CLONE: "thin" }).code).toBe(0)
    expect(git(dir, "rev-parse", "HEAD")).toBe(nextMain)
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(existsSync(join(w.lib, "unshallow-pending"))).toBe(false)

    // Switch to feat/other from a single-branch thin clone: tracking and refspec added without duplicates
    expect(runUpdateRepos(w, dir, { SBX_GIT_CLONE: "thin", SBX_BRANCH: "feat/other" }).code).toBe(0)
    expect(git(dir, "rev-parse", "--abbrev-ref", "HEAD")).toBe("feat/other")
    expect(git(dir, "rev-parse", "HEAD")).toBe(w.featSha)
    expect(git(dir, "rev-parse", "--abbrev-ref", "@{u}")).toBe("origin/feat/other")
    expect(git(dir, "rev-parse", "--is-shallow-repository")).toBe("true")

    // Re-running does not duplicate remote.origin.fetch entries
    expect(runUpdateRepos(w, dir, { SBX_GIT_CLONE: "thin", SBX_BRANCH: "feat/other" }).code).toBe(0)
    const refspecs = git(dir, "config", "--get-all", "remote.origin.fetch").split("\n")
    expect(refspecs.filter((r) => r === "+refs/heads/feat/other:refs/remotes/origin/feat/other")).toHaveLength(1)
  })
})

// ---------------------------------------------------------------- engine, CLI, image bake, bridge

describe("engine, CLI, image bake, and bridge wiring for --clone", () => {
  const settings: CoreSettings = {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 24,
    idleMinutes: 30,
    keepSnapshots: 2,
    git: { name: "Test Person", email: "test@example.com", clone: "full" },
    welcome: { enabled: false, prompt: "" },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  }

  const run = <A>(effect: Effect.Effect<A, unknown>): Promise<A> => Effect.runPromise(effect)
  const refused = async (effect: Effect.Effect<unknown, unknown>): Promise<string> => {
    const exit = await Effect.runPromiseExit(effect)
    if (Exit.isSuccess(exit)) throw new Error("expected refusal")
    return (Cause.squash(exit.cause) as Error).message
  }

  test("plan, up, repos --add, and image bake --clone pass and persist git clone mode", async () => {
    const provider: FakeProvider = fakeProvider({
      name: "fake",
      exec: (cmd) => {
        if (cmd.includes("cat /run/sbx/state")) return { stdout: "ready\n" }
        if (cmd.includes("setup-done")) return { stdout: "done\n0 2026-12-16T00:00:00Z\n" }
        if (cmd.includes("clean.sh")) return { stdout: "baked\n", code: 0 }
        return undefined
      },
    })
    const store = new Store(":memory:")
    const pluginList: SandboxPlugin[] = [image()]
    const engine = await Effect.runPromise(
      makeEngine(
        { name: "work", base: "work", dir: PROFILE_DIR, provider: provider.definition, plugins: pluginList, settings, shared: false, source: "" },
        store,
      ).pipe(Effect.provide(provider.layer)),
    )

    // plan honors clone override
    const p = await run(engine.plan("web", { clone: "thin" }))
    expect(p.guest.env.SBX_GIT_CLONE).toBe("thin")

    // up persists clone and writes SBX_GIT_CLONE into /run/sbx/env
    await run(engine.up("web", { repo: "acme/app", clone: "thin", open: false }))
    expect(store.get("web")?.plugins.core?.clone).toBe("thin")
    expect(provider.instances[0]!.files.get("/run/sbx/env")!.content).toContain("SBX_GIT_CLONE='thin'")

    // Adding a repo to the awake sandbox uses thin clone flags
    await run(engine.repos("web", ["acme/other"], []))
    const cloneExec = provider.instances[0]!.execs.find((e) => e.command.includes("acme/other"))?.stdin ?? ""
    expect(cloneExec).toContain("--depth=1 --single-branch --no-tags")
    expect(cloneExec).not.toContain("--filter=blob:none")

    // Invalid clone rejected
    expect(await refused(engine.plan("web2", { clone: "bogus" as never }))).toContain("thin")
    expect(await refused(engine.up("web2", { clone: "bogus" as never, open: false }))).toContain("thin")

    // image bake --clone thin passes SBX_GIT_CLONE='thin' to scratch sandbox
    const imgPlugin = engine.plugins.find((pl) => pl.id === "image")!
    const bakeCmd = imgPlugin.commands!.find((c) => c.name === "image bake")!
    await bakeCmd.run(engine.commandContext(imgPlugin), { values: { repo: ["acme/app"], clone: "thin", json: true }, positionals: [] })
    expect(provider.instances.at(-1)!.files.get("/run/sbx/env")!.content).toContain("SBX_GIT_CLONE='thin'")
    await expect(bakeCmd.run(engine.commandContext(imgPlugin), { values: { clone: "bogus" }, positionals: [] })).rejects.toThrow("thin")
  })

  test("CLI up/plan validate --clone and print non-default clone in plan", () => {
    const dir = mkdtempSync(join(TMP, "cli-clone-"))
    const cfg = join(dir, "config")
    const st = join(dir, "state")
    mkdirSync(cfg, { recursive: true })
    writeFileSync(
      join(cfg, "sbxctl.config.ts"),
      `import { defineConfig } from "sbxctl"\n` +
        `import { localProvider } from ${JSON.stringify(join(REPO, "test/bridge-local-provider.ts"))}\n` +
        `export default defineConfig({\n` +
        `  profiles: { local: { provider: localProvider({ baseDir: ${JSON.stringify(join(dir, "provider"))} }), plugins: [] } },\n` +
        `})\n`,
    )
    const env = { PATH: process.env.PATH ?? "", HOME: dir, SBX_CONFIG_DIR: cfg, SBX_STATE_DIR: st, SBX_NO_PIN: "1", SBX_REPO: "off" }
    const planJson = spawnSync(process.execPath, [CLI, "plan", "web", "--clone", "thin", "--json"], { cwd: dir, env, encoding: "utf8" })
    expect(planJson.status).toBe(0)
    expect(JSON.parse(planJson.stdout).guest.env.SBX_GIT_CLONE).toBe("thin")

    const planHuman = spawnSync(process.execPath, [CLI, "plan", "web", "--clone", "blobless"], { cwd: dir, env, encoding: "utf8" })
    expect(planHuman.status).toBe(0)
    expect(planHuman.stdout).toContain("(clone: blobless)")

    const bad = spawnSync(process.execPath, [CLI, "up", "web", "--clone", "bogus"], { cwd: dir, env, encoding: "utf8" })
    expect(bad.status).toBe(1)
    expect(bad.stderr).toContain('--clone is "full", "thin" or "blobless"')
  })

  test("bridge sandbox.up forwards clone and rejects invalid clone", async () => {
    const dir = mkdtempSync(join(TMP, "bridge-clone-"))
    const cfg = join(dir, "config")
    const st = join(dir, "state")
    mkdirSync(cfg, { recursive: true })
    writeFileSync(
      join(cfg, "sbxctl.config.ts"),
      `import { defineConfig } from "sbxctl"\n` +
        `import { localProvider } from ${JSON.stringify(join(REPO, "test/bridge-local-provider.ts"))}\n` +
        `export default defineConfig({\n` +
        `  profiles: { local: { provider: localProvider({ baseDir: ${JSON.stringify(join(dir, "provider"))} }), plugins: [] } },\n` +
        `})\n`,
    )
    const proc: ChildProcessWithoutNullStreams = spawn(process.execPath, [CLI, "bridge", "--stdio"], {
      cwd: dir,
      stdio: ["pipe", "pipe", "pipe"],
      env: { PATH: process.env.PATH ?? "", HOME: dir, SBX_CONFIG_DIR: cfg, SBX_STATE_DIR: st, SBX_NO_PIN: "1", SBX_REPO: "off" },
    })
    let nextId = 1
    let buf = ""
    const pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>()
    proc.stdout.on("data", (chunk) => {
      buf += String(chunk)
      for (;;) {
        const nl = buf.indexOf("\n")
        if (nl < 0) break
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (!line) continue
        const msg = JSON.parse(line)
        const w = pending.get(msg.id)
        if (!w) continue
        pending.delete(msg.id)
        if (msg.error) w.reject(new Error(msg.error.message))
        else w.resolve(msg.result)
      }
    })
    const call = (method: string, params: Record<string, unknown>) =>
      new Promise<any>((res, rej) => {
        const id = nextId++
        pending.set(id, { resolve: res, reject: rej })
        proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
      })
    try {
      const up = await call("sandbox.up", { name: "b1", clone: "thin" })
      expect(up.sandbox.status).toBe("awake")
      await expect(call("sandbox.up", { name: "b2", clone: "bogus" })).rejects.toThrow("clone")
    } finally {
      proc.stdin.end()
      await new Promise((r) => proc.on("close", r))
    }
    const checkStore = new Store(join(st, "state.db"))
    try {
      expect(checkStore.get("b1")?.plugins.core?.clone).toBe("thin")
    } finally {
      checkStore.close()
    }
  })
})

// ---------------------------------------------------------------- in-sandbox `sbx git status|fetch`

describe("guest sbx git status and sbx git fetch", () => {
  test("sbx git status and incremental lazy fetch (branch checkout, deepen, tags, all-branches, unshallow, blobs)", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "thin" }).code).toBe(0)

    // 1. Initial status of thin clone
    const s0Res = guest(dir, "git", "status", "--json")
    expect(s0Res.code).toBe(0)
    const s0 = JSON.parse(s0Res.stdout)
    expect(s0).toMatchObject({
      branch: "main",
      shallow: true,
      promisor: false,
      partialFilter: null,
      commits: 1,
      allBranches: false,
      remoteBranches: ["main"],
      tags: [],
    })
    expect(s0.fetchRefspecs).toEqual(["+refs/heads/main:refs/remotes/origin/main"])

    // 2. Fetching nonexistent branch fails and does not pollute remote.origin.fetch
    const missingBranch = guest(dir, "git", "fetch", "no-such-branch", "--json")
    expect(missingBranch.code).toBe(1)
    expect(git(dir, "config", "--get-all", "remote.origin.fetch")).toBe("+refs/heads/main:refs/remotes/origin/main")

    // 3. Deepen by 2 commits while remaining shallow (on single-branch main: 1 -> 3 commits)
    const deepenRes = guest(dir, "git", "fetch", "--deepen", "2", "--json")
    expect(deepenRes.code).toBe(0)
    const deepenDoc = JSON.parse(deepenRes.stdout)
    expect(deepenDoc.shallow).toBe(true)
    expect(deepenDoc.commits).toBe(3)
    expect(git(dir, "show", `${w.commits[1]}:history.txt`)).toBe("version 2")

    // 4. Fetch tags
    const tagsRes = guest(dir, "git", "fetch", "--tags", "--json")
    expect(tagsRes.code).toBe(0)
    expect(JSON.parse(tagsRes.stdout).tags).toEqual(["v1"])

    // 5. Lazy branch fetch + checkout, without duplicating refspecs on repeat
    const branchRes = guest(dir, "git", "fetch", "feat/other", "--checkout", "--json")
    expect(branchRes.code).toBe(0)
    const branchDoc = JSON.parse(branchRes.stdout)
    expect(branchDoc.branch).toBe("feat/other")
    expect(branchDoc.checkedOut).toBe("feat/other")
    expect(branchDoc.fetchedBranches).toEqual(["feat/other"])
    expect(git(dir, "rev-parse", "--abbrev-ref", "@{u}")).toBe("origin/feat/other")
    expect(guest(dir, "git", "fetch", "feat/other", "-c", "--json").code).toBe(0)
    const specsAfter = git(dir, "config", "--get-all", "remote.origin.fetch").split("\n")
    expect(specsAfter.filter((s) => s === "+refs/heads/feat/other:refs/remotes/origin/feat/other")).toHaveLength(1)

    // 6. On a fresh thin clone with an unpushed local commit, --all-branches keeps shallow & preserves local commit
    const w2 = makeWorld()
    const dir2 = join(w2.root, "work", "app")
    expect(runCloneBoot(w2, dir2, { SBX_GIT_CLONE: "thin" }).code).toBe(0)
    writeFileSync(join(dir2, "local.txt"), "local edit\n")
    git(dir2, "add", ".")
    git(dir2, "commit", "-q", "-m", "local work")
    const localSha = git(dir2, "rev-parse", "HEAD")

    const allBrRes = guest(dir2, "git", "fetch", "--all-branches", "--json")
    expect(allBrRes.code).toBe(0)
    const allBrDoc = JSON.parse(allBrRes.stdout)
    expect(allBrDoc.shallow).toBe(true)
    expect(allBrDoc.allBranches).toBe(true)
    expect(allBrDoc.remoteBranches).toEqual(["feat/other", "main"])
    expect(git(dir2, "rev-parse", "HEAD")).toBe(localSha)

    // 7. Unshallow fetches full commit graph on tracked branches
    const unshallowRes = guest(dir2, "git", "fetch", "--unshallow", "--json")
    expect(unshallowRes.code).toBe(0)
    const unshallowDoc = JSON.parse(unshallowRes.stdout)
    expect(unshallowDoc.shallow).toBe(false)
    expect(unshallowDoc.commits).toBe(5) // 4 upstream commits + 1 local commit

    // 8. On a blobless clone, --blobs materializes all missing historical blobs
    const w3 = makeWorld()
    const dir3 = join(w3.root, "work", "app")
    expect(runCloneBoot(w3, dir3, { SBX_GIT_CLONE: "blobless" }).code).toBe(0)
    const b0 = JSON.parse(guest(dir3, "git", "status", "--json").stdout)
    expect(b0).toMatchObject({ shallow: false, promisor: true, partialFilter: "blob:none", commits: 4 })

    const missingBefore = git(dir3, "rev-list", "--objects", "--all", "--missing=print")
      .split("\n")
      .filter((l) => l.startsWith("?"))
    expect(missingBefore.length).toBeGreaterThanOrEqual(3)

    const blobsRes = guest(dir3, "git", "fetch", "--blobs", "--json")
    expect(blobsRes.code).toBe(0)
    const missingAfter = git(dir3, "rev-list", "--objects", "--all", "--missing=print")
      .split("\n")
      .filter((l) => l.startsWith("?"))
    expect(missingAfter).toEqual([])
  })

  test("strict CLI option validation exits 2 on bad flags, invalid numbers, or bad combinations", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "thin" }).code).toBe(0)

    for (const badArgs of [
      ["git", "bogus"],
      ["git", "status", "extra"],
      ["git", "fetch", "--nope"],
      ["git", "fetch", "--deepen", "0"],
      ["git", "fetch", "--depth", "-1"],
      ["git", "fetch", "--unshallow", "--deepen", "2"],
      ["git", "fetch", "--checkout"],
      ["git", "fetch", "--all-branches", "main"],
    ]) {
      const res = guest(dir, ...badArgs)
      expect(res.code, `args: ${badArgs.join(" ")}`).toBe(2)
      expect(res.stdout).toBe("")
    }
  })

  test("guest `sbx commands --json` and `--dir` resolve works from outside the git directory", () => {
    const w = makeWorld()
    const dir = join(w.root, "work", "app")
    expect(runCloneBoot(w, dir, { SBX_GIT_CLONE: "thin" }).code).toBe(0)

    const outside = guest(TMP, "git", "status", "--dir", dir, "--json")
    expect(outside.code).toBe(0)
    expect(JSON.parse(outside.stdout).dir).toBe(dir)

    const cmds = guest(TMP, "commands", "--json")
    expect(cmds.code).toBe(0)
    const names = (JSON.parse(cmds.stdout).commands as Array<{ name: string }>).map((c) => c.name)
    expect(names).toContain("git status")
    expect(names).toContain("git fetch")
  })
})

describe("git after a snapshot is restored", () => {
  test("files with new inodes and change times are not read again, a changed one is seen", () => {
    const dir = mkdtempSync(join(TMP, "restored-"))
    const conf = join(dir, "gitconfig")
    const git = (cwd: string, ...args: string[]) => {
      const done = spawnSync("git", args, { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_SYSTEM: conf, GIT_CONFIG_GLOBAL: "/dev/null" } })
      expect(done.stderr).toBe("")
      return done.stdout.trim()
    }
    writeFileSync(conf, "")
    const repo = join(dir, "repo")
    mkdirSync(repo)
    git(repo, "init", "-q")
    writeFileSync(join(repo, "a.txt"), "one\n")
    // Older than the index: git reads a file written in the index's own second whatever the settings.
    spawnSync("touch", ["-t", "202601010000", join(repo, "a.txt")])
    git(repo, "add", "a.txt")
    const restored = join(dir, "restored")
    spawnSync("cp", ["-Rp", repo, restored])
    // diff-files compares without refreshing the index: what it names, git would read again.
    expect(git(restored, "diff-files", "--name-only")).toBe("a.txt")

    const script = readFileSync(join(REPO, "src/plugins/base/guest/git.sh"), "utf8").replaceAll("/etc/gitconfig", conf)
    for (let boot = 0; boot < 2; boot++) spawnSync("bash", ["-c", script])
    expect(readFileSync(conf, "utf8")).toBe("[core]\n\tcheckStat = minimal\n\ttrustctime = false\n")
    expect(git(restored, "diff-files", "--name-only")).toBe("")
    writeFileSync(join(restored, "a.txt"), "two\n")
    expect(git(restored, "diff", "--name-only")).toBe("a.txt")
  })
})
