/**
 * Volumes and the cache plugin.
 *
 * - The engine: plugins' volumes are folded into the sandbox spec, and what cannot be mounted is
 *   refused with the plugins named.
 * - The providers: what each makes of a mount. Docker's is read off the arguments a stand-in
 *   `docker` was run with; Modal, exe.dev, and Nitro refuse volumes (and `[cache]`).
 * - The plugin: its volume, environment and steps, and how `config.toml` turns it on.
 * - The scripts, run for real under this machine's bash with the real git: the base plugin's clone
 *   with and without a mirror (sourced inside `# sbx-parallel: boot`), against a bare repo in a temp
 *   directory, and the mirror step including automatic repacking.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Effect, Exit } from "effect"
import type { Capability, GuestContribution, SandboxPlugin, VolumeMountSpec } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest } from "../src/core/provider.ts"
import { ALL_CAPABILITIES, fakeProvider, type FakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-cache-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { makeEngine } = await import("../src/core/engine.ts")
const { account } = await import("../src/core/shared.ts")
const { Store } = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const repo = await import("../src/core/repo.ts")
const { cache, cacheSubPath, pkgCacheEnv } = await import("../src/plugins/cache/index.ts")
const { dockerLocal, volumeArgs } = await import("../src/providers/docker/index.ts")
const { modal } = await import("../src/providers/modal/index.ts")

const PROFILE_DIR = join(TMP, "profile")
mkdirSync(PROFILE_DIR)
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const SETTINGS = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
  git: { name: "Test Person", email: "test@example.com" }, welcome: { enabled: false, prompt: "" },
  repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}

const making = (plugins: ReadonlyArray<SandboxPlugin>, provider: FakeProvider, store = new Store(":memory:")) =>
  makeEngine({ name: "test", base: "test", dir: PROFILE_DIR, provider: provider.definition, plugins, settings: SETTINGS, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer))

const engineOf = (plugins: ReadonlyArray<SandboxPlugin>, capabilities: ReadonlyArray<Capability> = ALL_CAPABILITIES, store = new Store(":memory:")) =>
  Effect.runPromise(making(plugins, fakeProvider({ capabilities }), store))

const refused = async (effect: Effect.Effect<unknown, unknown>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect)
  if (Exit.isSuccess(exit)) throw new Error("expected a refusal, but it went through")
  const error = Cause.squash(exit.cause)
  if (!(error instanceof SbxError)) throw error
  return error.message
}

const mounting = (id: string, ...volumes: VolumeMountSpec[]): SandboxPlugin => ({ id, kind: "tool", sandbox: () => ({ volumes }) })

// ---------------------------------------------------------------- the engine

describe("volumes in the engine", () => {
  test("what the plugins mount is folded into one spec, in their order, and given to the provider", async () => {
    const provider = fakeProvider()
    const engine = await Effect.runPromise(
      making([mounting("one", { name: "data", mountPath: "/mnt/data/" }), mounting("two", { name: "models", mountPath: "/mnt/models", readOnly: true, subPath: "users/ada" })], provider),
    )
    const volumes = [{ name: "data", mountPath: "/mnt/data" }, { name: "models", mountPath: "/mnt/models", readOnly: true, subPath: "users/ada" }]
    expect((await Effect.runPromise(engine.plan("box"))).spec.volumes).toEqual(volumes)
    await Effect.runPromise(engine.up("box", { open: false }))
    expect(provider.requests[0]!.spec.volumes).toEqual(volumes)
  })

  test("a sandbox without volumes has none in its spec", async () => {
    const engine = await engineOf([{ id: "plain", kind: "tool", sandbox: () => ({ env: { A: "1" } }) }])
    expect("volumes" in (await Effect.runPromise(engine.plan("box"))).spec).toBe(false)
  })

  test("two plugins mounting at one path are refused, both named", async () => {
    const engine = await engineOf([mounting("one", { name: "data", mountPath: "/mnt/shared" }), mounting("two", { name: "other", mountPath: "/mnt/shared/" })])
    expect(await refused(engine.plan("box"))).toBe(
      "profile test: the one plugin and the two plugin both mount a volume at /mnt/shared (data and other); give one of them another path",
    )
    // Nothing is created for such a profile either.
    expect(await refused(engine.up("box", { open: false }))).toContain("both mount a volume at /mnt/shared")
    const twice = await engineOf([mounting("one", { name: "a", mountPath: "/mnt/x" }, { name: "b", mountPath: "/mnt/x" })])
    expect(await refused(twice.plan("box"))).toBe("profile test: the one plugin mounts two volumes at /mnt/x (a and b); give one of them another path")
  })

  test("one volume in two places is fine: the same name, different paths", async () => {
    const engine = await engineOf([mounting("one", { name: "data", mountPath: "/mnt/a", subPath: "a" }), mounting("two", { name: "data", mountPath: "/mnt/b", subPath: "b" })])
    expect((await Effect.runPromise(engine.plan("box"))).spec.volumes).toHaveLength(2)
  })

  test("a name, a path or a sub-path that could mean something else to a provider is refused", async () => {
    const said = async (volume: VolumeMountSpec) => refused((await engineOf([mounting("odd", volume)])).plan("box"))
    expect(await said({ name: "a:b", mountPath: "/mnt/a" })).toContain('names a volume "a:b"')
    expect(await said({ name: "", mountPath: "/mnt/a" })).toContain("a volume's name is letters, digits, dots, dashes and underscores")
    expect(await said({ name: "data", mountPath: "mnt/a" })).toContain("a mount path is an absolute path in the sandbox")
    expect(await said({ name: "data", mountPath: "/mnt/a:ro" })).toContain("a mount path is an absolute path in the sandbox")
    expect(await said({ name: "data", mountPath: "/mnt/../etc" })).toContain("a mount path is an absolute path in the sandbox")
    expect(await said({ name: "data", mountPath: "/mnt/a", subPath: "../other" })).toContain('mounts "../other" of volume data: a sub-path is a directory in the volume')
    expect(await said({ name: "data", mountPath: "/mnt/a", subPath: "/users/ada" })).toContain("a sub-path is a directory in the volume")
    expect(await said({ name: "data", mountPath: "/mnt/a", subPath: "users/a,b" })).toContain("a sub-path is a directory in the volume")
  })

  test("a provider without volumes: a plugin that requires them is refused the usual way, and one that only mounts is refused too", async () => {
    const without = ALL_CAPABILITIES.filter((c) => c !== "volumes")
    expect(await refused(making([cache()], fakeProvider({ name: "exe", capabilities: without })))).toBe('profile test: the cache plugin needs "volumes", which the exe provider doesn\'t have')
    const engine = await Effect.runPromise(making([mounting("quiet", { name: "data", mountPath: "/mnt/a" })], fakeProvider({ name: "nitro", capabilities: without })))
    expect(await refused(engine.plan("box"))).toBe('profile test: the quiet plugin mounts a volume, which the nitro provider doesn\'t have ("volumes")')
  })
})

// ---------------------------------------------------------------- local Docker

/** A `docker` that records what it was run with and answers as an engine of version `api` would. */
const fakeDocker = (api: string) => {
  const dir = mkdtempSync(join(TMP, "docker-"))
  const log = join(dir, "calls")
  const cli = join(dir, "docker")
  writeFileSync(
    cli,
    `#!/usr/bin/env bash
printf '%s\\n' "$*" >> '${log}'
case "$1" in
  version) echo '${api}' ;;
  image) exit 0 ;;
  inspect) exit 1 ;;
  run) echo container-1 ;;
esac
`,
  )
  chmodSync(cli, 0o755)
  return { cli, calls: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []) }
}

const request = (volumes: ReadonlyArray<VolumeMountSpec>): CreateRequest => ({
  name: "sbx-box", image: { spec: { base: "debian", steps: [] } }, command: ["sleep", "infinity"],
  spec: { env: { A: "1" }, egress: [], sidecars: [], volumes }, cpu: 1, memoryMiB: 512, timeoutSeconds: 60,
})

const createOn = (cli: string, volumes: ReadonlyArray<VolumeMountSpec>) =>
  Effect.gen(function* () {
    const provider = yield* SandboxProvider
    return yield* provider.create(request(volumes), { announceBuild: () => {} })
  }).pipe(Effect.provide(dockerLocal({ command: cli }).layer))

describe("volumes on local Docker", () => {
  test("a volume is a named Docker volume: -v name:path, with :ro for a read-only one", () => {
    expect(volumeArgs([{ name: "data", mountPath: "/mnt/data" }, { name: "models", mountPath: "/mnt/models", readOnly: true }])).toEqual(["-v", "data:/mnt/data", "-v", "models:/mnt/models:ro"])
    expect(volumeArgs([])).toEqual([])
  })

  test("a sub-path is a volume-subpath mount", () => {
    expect(volumeArgs([{ name: "cache", mountPath: "/mnt/cache", subPath: "users/ada" }])).toEqual(["--mount", "type=volume,src=cache,dst=/mnt/cache,volume-subpath=users/ada"])
    expect(volumeArgs([{ name: "cache", mountPath: "/mnt/cache", subPath: "users/ada", readOnly: true }])).toEqual(["--mount", "type=volume,src=cache,dst=/mnt/cache,volume-subpath=users/ada,readonly"])
  })

  test("it has the capability, and a container is started with its volumes", async () => {
    const docker = fakeDocker("1.57")
    const capabilities = await Effect.runPromise(Effect.gen(function* () { return (yield* SandboxProvider).capabilities }).pipe(Effect.provide(dockerLocal({ command: docker.cli }).layer)))
    expect(capabilities.has("volumes")).toBe(true)
    await Effect.runPromise(createOn(docker.cli, [{ name: "data", mountPath: "/mnt/data" }]))
    const started = docker.calls().find((c) => c.startsWith("run -d"))!
    expect(started).toContain(" -e A=1 -v data:/mnt/data ")
    // Nothing is asked of Docker for a volume mounted whole.
    expect(docker.calls().some((c) => c.startsWith("version"))).toBe(false)
  })

  test("a sub-path is made in the volume first, since Docker mounts only one that is there", async () => {
    const docker = fakeDocker("1.57")
    await Effect.runPromise(createOn(docker.cli, [{ name: "cache", mountPath: "/mnt/cache", subPath: "users/ada" }]))
    const calls = docker.calls()
    const made = calls.findIndex((c) => c.startsWith("run --rm") && c.includes("-v cache:/sbx-volume") && c.endsWith("-p /sbx-volume/users/ada"))
    const started = calls.findIndex((c) => c.startsWith("run -d") && c.includes("--mount type=volume,src=cache,dst=/mnt/cache,volume-subpath=users/ada"))
    expect(made).toBeGreaterThan(-1)
    expect(started).toBeGreaterThan(made)
  })

  test("a Docker too old to mount a sub-path says so, and starts nothing", async () => {
    const docker = fakeDocker("1.43")
    const message = await refused(createOn(docker.cli, [{ name: "cache", mountPath: "/mnt/cache", subPath: "users/ada" }]))
    expect(message).toBe("docker: mounting one directory of a volume (users/ada of cache) needs Docker Engine 26 or later; this one speaks API 1.43. Update Docker, or mount the whole volume")
    expect(docker.calls().some((c) => c.startsWith("run"))).toBe(false)
  })

  test("exec forwards stdin and streams stdout chunks via onStdout", async () => {
    const dir = mkdtempSync(join(TMP, "docker-stream-"))
    const cli = join(dir, "docker")
    writeFileSync(
      cli,
      `#!/usr/bin/env bash
case "$1" in
  image) exit 0 ;;
  inspect) exit 1 ;;
  run) echo container-stream ;;
  exec)
    body=$(cat)
    printf 'chunk-1:%s\\n' "$body"
    sleep 0.05
    printf 'chunk-2\\n'
    ;;
esac
`,
    )
    chmodSync(cli, 0o755)
    const instance = await Effect.runPromise(createOn(cli, []))
    const chunks: string[] = []
    const res = await Effect.runPromise(instance.exec("ignored", { stdin: "hi", onStdout: (text) => void chunks.push(text) }))
    expect(res).toEqual({ code: 0, stdout: "chunk-1:hi\nchunk-2\n", stderr: "" })
    expect(chunks.join("")).toBe("chunk-1:hi\nchunk-2\n")
    expect(chunks.length).toBeGreaterThanOrEqual(2)
  })
})

// ---------------------------------------------------------------- Modal

describe("Modal rejects subPath volumes and [cache]", () => {
  test("Modal provider has volumes and mounts.s3 but no volumes.subPath capability, so it refuses [cache]", async () => {
    const def = modal({ profile: "m" })
    const provider = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
    expect(provider.capabilities.has("volumes")).toBe(true)
    expect(provider.capabilities.has("mounts.s3")).toBe(true)
    expect(provider.capabilities.has("volumes.subPath")).toBe(false)
    expect(await refused(makeEngine({ name: "m", base: "m", dir: PROFILE_DIR, provider: def, plugins: [cache()], settings: SETTINGS, shared: false, source: "" }, new Store(":memory:")).pipe(Effect.provide(def.layer)))).toBe(
      'profile m: the cache plugin needs "volumes.subPath", which the modal provider doesn\'t have',
    )
  })
})

// ---------------------------------------------------------------- the plugin

describe("the cache plugin", () => {
  const me = account()

  test("mounts the maker's own part of the volume, and points the package managers at it", async () => {
    const engine = await engineOf([cache({ volume: "team-cache", mountPath: "/cache/" })])
    const plan = await Effect.runPromise(engine.plan("box", { repo: "acme/app" }))
    expect(plan.spec.volumes).toEqual([{ name: "team-cache", mountPath: "/cache", subPath: `users/${me}` }])
    expect(plan.spec.env).toMatchObject({
      SBX_CACHE_DIR: "/cache", UV_CACHE_DIR: "/cache/pkg/uv", UV_LINK_MODE: "copy", PIP_CACHE_DIR: "/cache/pkg/pip", npm_config_cache: "/cache/pkg/npm",
      pnpm_config_store_dir: "/cache/pkg/pnpm", BUN_INSTALL_CACHE_DIR: "/cache/pkg/bun", GOMODCACHE: "/cache/pkg/go/mod",
    })
    // Go's build cache holds compiled output, and cargo's home holds programs: neither is shared.
    expect(plan.spec.env.GOCACHE).toBeUndefined()
    expect(plan.spec.env.CARGO_HOME).toBeUndefined()
    expect(plan.guest.env).toMatchObject({ SBX_GIT_MIRROR_DIR: "/cache/git", SBX_CACHE_GIT_MIRRORS: "1", SBX_CACHE_PKG: "1" })
    expect(plan.guest.files).toEqual(expect.arrayContaining(["/run/sbx/boot.d/22-cache.sh", "/run/sbx/cache-clone.sh", "/run/sbx/post.d/07-cache-mirror.sh", "/run/sbx/stop.d/45-cache.sh", "/run/sbx/person.d/cache.sh"]))
    // Mirror cloning does not block 22-cache.sh: 22-cache.sh only creates dirs, while 60-repos.sh (# sbx-parallel: boot) sources /run/sbx/cache-clone.sh.
    expect(CACHE_BOOT).not.toContain("git clone")
    expect(BASE_BOOT.startsWith("# sbx-parallel: boot")).toBe(true)
    expect(BASE_BOOT).toContain(". /run/sbx/cache-clone.sh")
  })

  test("the defaults: volume sbx-cache at /mnt/sbx-cache, for a provider that has volumes", () => {
    const plugin = cache()
    expect(plugin).toMatchObject({ id: "cache", kind: "tool", requires: ["volumes", "volumes.subPath"] })
    expect(pkgCacheEnv("/mnt/sbx-cache").UV_CACHE_DIR).toBe("/mnt/sbx-cache/pkg/uv")
    expect(() => cache({ mountPath: "relative/path" })).toThrow("mount_path is an absolute path")
  })

  test("nothing of the image and nothing run from the volume", () => {
    const plugin = cache()
    // No layer: turning it on rebuilds nothing, and no tool is added to unpack programs with.
    expect(plugin.image).toBeUndefined()
    const guest = plugin.guest!({} as never) as GuestContribution
    const scripts = [...guest.steps!.map((s) => s.script), ...guest.files!.map((f) => f.content)].join("\n")
    for (const word of ["/usr/local/bin", "tar ", "zstd", "chmod +x", "t3"]) expect(scripts).not.toContain(word)
  })

  test("each person's sandboxes mount a part of their own, whoever wakes them", async () => {
    const store = new Store(":memory:")
    store.create("hers", "test", null, null, "/work/work", { owner: "Grace Hopper", kind: "dev" })
    const engine = await engineOf([cache()], ALL_CAPABILITIES, store)
    // Planned from this machine, by someone else: it is still Grace's sandbox, and her part.
    expect((await Effect.runPromise(engine.plan("hers"))).spec.volumes).toEqual([{ name: "sbx-cache", mountPath: "/mnt/sbx-cache", subPath: "users/grace-hopper" }])
    expect((await Effect.runPromise(engine.plan("mine"))).spec.volumes![0]!.subPath).toBe(`users/${me}`)
    // The account name is what goes in the path: nothing a person is called can leave `users/`.
    expect(cacheSubPath("../../etc")).toBe("users/etc")
    expect(cacheSubPath("root")).toBe("users/u-root")
    expect(cacheSubPath("")).toBe(`users/${me}`)
  })

  test("without mirrors no repo is cloned with one; without package caches no manager is redirected", async () => {
    const noMirrors = await engineOf([cache({ gitMirrors: false })])
    const plan = await Effect.runPromise(noMirrors.plan("box"))
    expect(plan.guest.env.SBX_GIT_MIRROR_DIR).toBeUndefined()
    expect(plan.guest.files).not.toContain("/run/sbx/cache-clone.sh")
    expect(plan.guest.files).not.toContain("/run/sbx/post.d/07-cache-mirror.sh")
    expect(plan.spec.env.UV_CACHE_DIR).toBe("/mnt/sbx-cache/pkg/uv")

    const noPkg = await Effect.runPromise((await engineOf([cache({ pkgCaches: false })])).plan("box"))
    expect(Object.keys(noPkg.spec.env).filter((k) => /cache|GOMOD|UV_/i.test(k))).toEqual(["SBX_CACHE_DIR"])
    expect(noPkg.guest.files).not.toContain("/run/sbx/person.d/cache.sh")
    expect(noPkg.guest.env.SBX_GIT_MIRROR_DIR).toBe("/mnt/sbx-cache/git")
  })

  test("a profile without the plugin has no mirror directory: the clone step is as it always was", async () => {
    const plan = await Effect.runPromise((await engineOf([])).plan("box"))
    expect(plan.guest.env.SBX_GIT_MIRROR_DIR).toBeUndefined()
    expect(plan.spec.volumes).toBeUndefined()
  })

  test("before a sleep or a removal, what was written is handed to the volume", async () => {
    const provider = fakeProvider()
    const engine = await Effect.runPromise(making([cache()], provider))
    await Effect.runPromise(engine.up("box", { open: false }))
    await Effect.runPromise(engine.rm("box", { force: true }))
    const sync = provider.timeline.findIndex((l) => l.includes("sync -f /mnt/sbx-cache"))
    expect(sync).toBeGreaterThan(-1)
    expect(provider.timeline.findIndex((l) => l.startsWith("terminate"))).toBeGreaterThan(sync)
  })

  test("doctor says where the cache is and whose part is yours", async () => {
    const findings = await Effect.runPromise((await engineOf([cache()])).doctor)
    expect(findings.find((f) => f.label.startsWith("cache:"))).toEqual({
      level: "info",
      label: `cache: volume sbx-cache at /mnt/sbx-cache, each person's sandboxes in a part of their own (yours: users/${me}); package managers and git mirrors`,
    })
  })
})

describe("[cache] in config.toml", () => {
  const BASE = '[profiles.a.modal]\nprofile = "dev"\n[profiles.a.ssh]\nenabled = true\n'
  let files = 0
  const profile = (text: string) => {
    const path = join(TMP, `config-${++files}.toml`)
    writeFileSync(path, text)
    return tomlRoot(path).profile("a")
  }

  test("off unless turned on, and its settings reach the plugin", async () => {
    expect(profile(BASE).plugins.map((p) => p.id)).not.toContain("cache")
    const on = profile(`${BASE}[profiles.a.cache]\nenabled = true\nvolume = "team"\nmount_path = "/cache"\ngit_mirrors = false\n`)
    expect(on.plugins.map((p) => p.id)).toContain("cache")
    const engine = await Effect.runPromise(makeEngine({ ...on, dir: PROFILE_DIR, plugins: on.plugins.filter((p) => p.id === "cache") }, new Store(":memory:")).pipe(Effect.provide(fakeProvider().layer)))
    const plan = await Effect.runPromise(engine.plan("box"))
    expect(plan.spec.volumes).toEqual([{ name: "team", mountPath: "/cache", subPath: `users/${account()}` }])
    expect(plan.guest.env.SBX_GIT_MIRROR_DIR).toBeUndefined()
    expect(plan.spec.env.UV_CACHE_DIR).toBe("/cache/pkg/uv")
  })

  test("a mount path that is no path is the section's error", () => {
    expect(() => profile(`${BASE}[profiles.a.cache]\nenabled = true\nmount_path = "cache"\n`)).toThrow('profile a: [cache] mount_path is an absolute path in the sandbox, not "cache"')
  })

  test("a repo's config that sets [cache] is trusted only as it is: the volume is outside the sandbox", () => {
    expect(repo.SANDBOX_ONLY).not.toContain("cache")
    expect(repo.SANDBOX_ONLY_KEYS.cache).toBeUndefined()
    const dir = join(TMP, "repo-config")
    mkdirSync(join(dir, ".sbxctl"), { recursive: true })
    const file = join(dir, ".sbxctl", "config.toml")
    writeFileSync(file, '[profiles.app]\nextends = "work"\n[profiles.app.cache]\nenabled = true\n')
    expect(repo.pinnedBecause({ kind: "toml", file } as never)).toBe("its profile app sets [cache], which reaches beyond the sandbox")
  })
})

// ---------------------------------------------------------------- the scripts, for real

const BASE_BOOT = readFileSync(join(import.meta.dir, "../src/plugins/base/guest/boot.sh"), "utf8")
const guestOf = cache().guest!({} as never) as GuestContribution
const MIRROR_STEP = guestOf.steps!.find((s) => s.name === "cache-mirror")!.script
/** The cache plugin's boot step (dir setup) and its mirror clone helper sourced inside 60-repos.sh. */
const CACHE_BOOT = guestOf.steps!.find((s) => s.name === "cache" && s.kind === "boot")!.script
const CACHE_CLONE = guestOf.files!.find((f) => f.path === "/run/sbx/cache-clone.sh")!.content

const git = (cwd: string, ...args: string[]) => {
  const done = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main", ...args], { cwd, encoding: "utf8" })
  if (done.status !== 0) throw new Error(`git ${args.join(" ")}: ${done.stderr}`)
  return done.stdout.trim()
}

/** A world for the scripts: a remote with a few commits, and directories that stand in for the sandbox's. */
const world = () => {
  const root = mkdtempSync(join(TMP, "world-"))
  const seed = join(root, "seed")
  const remote = join(root, "remote", "acme", "app.git")
  mkdirSync(seed)
  mkdirSync(join(root, "remote", "acme"), { recursive: true })
  git(seed, "init", "-q")
  for (const n of [1, 2, 3]) {
    writeFileSync(join(seed, `file${n}.txt`), `content ${n}\n`.repeat(200))
    git(seed, "add", ".")
    git(seed, "commit", "-q", "-m", `commit ${n}`)
  }
  git(root, "clone", "-q", "--bare", seed, remote)
  return {
    root, seed, remote, url: `file://${remote}`, mirrors: join(root, "mirrors"), lib: join(root, "lib"),
    /** Add a commit to the remote; returns it. */
    advance: (text: string) => {
      writeFileSync(join(seed, "more.txt"), text)
      git(seed, "add", ".")
      git(seed, "commit", "-q", "-m", text)
      git(seed, "push", "-q", remote, "HEAD:main")
      return git(seed, "rev-parse", "HEAD")
    },
  }
}
type World = ReturnType<typeof world>

/**
 * The boot steps that clone, as the runner sources them, in order: the cache plugin's (22) when
 * the profile has it, here when a mirror directory is given, then the base plugin's (60), which
 * is the one on main, unchanged. The sandbox's own directories are moved under the world.
 */
const cloneStep = (w: World, workdir: string, given: Record<string, string> = {}) => {
  const withCache = given.SBX_GIT_MIRROR_DIR !== undefined
  const env = withCache ? { SBX_CACHE_GIT_MIRRORS: "1", SBX_CACHE_DIR: w.root, ...given } : given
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
    env: { PATH: process.env.PATH ?? "", HOME: join(w.root, "home"), GIT_CONFIG_NOSYSTEM: "1", SBX_REPO: w.url, SBX_WORKDIR: workdir, ...env },
    encoding: "utf8",
  })
  return { code: done.status, out: done.stdout + done.stderr }
}

/** The cache plugin's mirror step, waited for. */
const mirrorStep = (w: World, env: Record<string, string> = {}) => {
  const log = join(w.root, "mirror.log")
  const done = spawnSync("bash", ["-c", MIRROR_STEP], {
    env: { PATH: process.env.PATH ?? "", HOME: join(w.root, "home"), GIT_CONFIG_NOSYSTEM: "1", SBX_CACHE_GIT_MIRRORS: "1", SBX_GIT_MIRROR_DIR: w.mirrors, SBX_REPO: w.url, SBX_CACHE_MIRROR_LOG: log, SBX_CACHE_MIRROR_WAIT: "1", SBX_CACHE_MIRROR_FRESH_SECONDS: "0", ...env },
    encoding: "utf8",
  })
  return { code: done.status, log: existsSync(log) ? readFileSync(log, "utf8") : "" }
}

/** A mirror's directory name for the world's remote, by the rule both scripts follow. */
const mirrorOf = (w: World) => join(w.mirrors, `${w.remote.replace(/\.git$/, "").replace(/[^A-Za-z0-9.-]+/g, "_")}.git`)

describe("the clone, with the cache plugin's step before the base plugin's", () => {
  test("the scripts are valid bash", () => {
    for (const script of [BASE_BOOT, ...guestOf.steps!.map((s) => s.script), ...guestOf.files!.map((f) => f.content)]) {
      expect(spawnSync("bash", ["-n"], { input: script, encoding: "utf8" }).stderr).toBe("")
    }
  })

  test("without a mirror directory it clones as it always did: shallow, one branch, from the remote", () => {
    const w = world()
    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir)
    expect(done.code).toBe(0)
    expect(done.out).not.toContain("mirror")
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(git(dir, "remote", "get-url", "origin")).toBe(w.url)
    expect(readFileSync(join(w.lib, "unshallow-pending"), "utf8")).toBe(`${dir}\n`)
  })

  test("the repos after the main one, each on its branch: one the remote has, one it lacks (made), and its default", () => {
    const w = world()
    git(w.seed, "push", "-q", w.remote, "HEAD:refs/heads/dev")
    const other = join(w.root, "remote", "acme", "other.git")
    const third = join(w.root, "remote", "acme", "third.git")
    git(w.root, "clone", "-q", "--bare", w.seed, other)
    git(w.root, "clone", "-q", "--bare", w.seed, third)
    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir, { SBX_EXTRA_REPOS: `file://${other}#dev file://${third}#brand-new file://${w.remote}` })
    expect(done.code).toBe(0)
    expect(git(join(w.root, "work", "other"), "rev-parse", "--abbrev-ref", "HEAD")).toBe("dev")
    expect(git(join(w.root, "work", "third"), "rev-parse", "--abbrev-ref", "HEAD")).toBe("brand-new")
    // One whose directory is the main repo's is the main repo: left alone.
    expect(git(dir, "rev-parse", "--abbrev-ref", "HEAD")).toBe("main")
    // With the cache plugin's step first, the same, and nothing breaks without mirrors.
    const w2 = world()
    git(w2.root, "clone", "-q", "--bare", w2.seed, join(w2.root, "remote", "acme", "lib.git"))
    mkdirSync(w2.mirrors)
    expect(cloneStep(w2, join(w2.root, "work", "app"), { SBX_GIT_MIRROR_DIR: w2.mirrors, SBX_EXTRA_REPOS: `file://${w2.root}/remote/acme/lib.git#topic` }).code).toBe(0)
    expect(git(join(w2.root, "work", "lib"), "rev-parse", "--abbrev-ref", "HEAD")).toBe("topic")
  })

  test("with a mirror directory that has no mirror of the repo, the same", () => {
    const w = world()
    mkdirSync(w.mirrors)
    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(done.code).toBe(0)
    expect(done.out).not.toContain("with the mirror")
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
  })

  test("the mirror step makes a bare mirror under the name the clone step looks for, and the clone uses it and then stands alone", () => {
    const w = world()
    expect(mirrorStep(w).log).toContain(": made")
    expect(readdirSync(w.mirrors).filter((n) => !n.startsWith("."))).toEqual([mirrorOf(w).split("/").pop()!])
    expect(git(mirrorOf(w), "rev-parse", "main")).toBe(git(w.remote, "rev-parse", "main"))

    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(done.code).toBe(0)
    expect(done.out).toContain(`cloning ${w.url} with the mirror ${mirrorOf(w)}`)
    expect(done.out).not.toContain("without the mirror")
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
    // Still today's shallow clone of one branch, of the real remote.
    expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1")
    expect(git(dir, "remote", "get-url", "origin")).toBe(w.url)
    expect(git(dir, "config", "--get-all", "remote.origin.fetch")).toBe("+refs/heads/main:refs/remotes/origin/main")
    // It borrows nothing afterwards: with the mirror gone, everything is still there.
    expect(existsSync(join(dir, ".git", "objects", "info", "alternates"))).toBe(false)
    rmSync(w.mirrors, { recursive: true })
    expect(git(dir, "fsck", "--no-dangling")).toBe("")
    expect(readFileSync(join(dir, "file3.txt"), "utf8")).toStartWith("content 3")
  })

  test("a mirror that is behind costs nothing but time: the clone is at the remote's head", () => {
    const w = world()
    mirrorStep(w)
    const head = w.advance("after the mirror was made")
    expect(git(mirrorOf(w), "rev-parse", "main")).not.toBe(head)
    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(done.out).toContain("with the mirror")
    expect(git(dir, "rev-parse", "HEAD")).toBe(head)
    expect(readFileSync(join(dir, "more.txt"), "utf8")).toBe("after the mirror was made")
    expect(git(dir, "fsck", "--no-dangling")).toBe("")
    // And the mirror step brings the mirror up to date for the next one.
    expect(mirrorStep(w).log).toContain(": fetched")
    expect(git(mirrorOf(w), "rev-parse", "main")).toBe(head)
  })

  test("a mirror whose branch says something else than the remote is not believed", () => {
    const w = world()
    mirrorStep(w)
    // Someone moved the mirror's branch to a commit the remote never had.
    const stray = join(w.root, "stray")
    git(w.root, "clone", "-q", "-b", "main", mirrorOf(w), stray)
    writeFileSync(join(stray, "planted.txt"), "not from the remote\n")
    git(stray, "add", ".")
    git(stray, "commit", "-q", "-m", "planted")
    git(stray, "push", "-q", "origin", "HEAD:main")
    const dir = join(w.root, "work", "app")
    cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
    expect(existsSync(join(dir, "planted.txt"))).toBe(false)
  })

  test("a broken mirror is cloned without: the clone is whole and at the remote's head", () => {
    const w = world()
    mirrorStep(w)
    const objects = join(mirrorOf(w), "objects")
    // Every object in it is garbage now, loose or packed.
    const walk = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]))
    for (const file of walk(objects)) {
      chmodSync(file, 0o644)
      writeFileSync(file, "garbage")
    }
    const dir = join(w.root, "work", "app")
    const done = cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(done.code).toBe(0)
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
    expect(git(dir, "fsck", "--no-dangling")).toBe("")
    expect(existsSync(join(dir, ".git", "objects", "info", "alternates"))).toBe(false)
  })

  test("something that only looks like a mirror is passed over", () => {
    const w = world()
    mkdirSync(join(mirrorOf(w), "objects"), { recursive: true })
    writeFileSync(join(mirrorOf(w), "HEAD"), "ref: refs/heads/main\n")
    const dir = join(w.root, "work", "app")
    expect(cloneStep(w, dir, { SBX_GIT_MIRROR_DIR: w.mirrors }).code).toBe(0)
    expect(git(dir, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
  })

  test("a branch is cloned through the mirror too, and one the remote doesn't have is still made from the default branch", () => {
    const w = world()
    git(w.seed, "checkout", "-q", "-b", "feature")
    writeFileSync(join(w.seed, "feature.txt"), "on the branch\n")
    git(w.seed, "add", ".")
    git(w.seed, "commit", "-q", "-m", "feature")
    git(w.seed, "push", "-q", w.remote, "feature")
    git(w.seed, "checkout", "-q", "main")
    mirrorStep(w)

    const there = join(w.root, "work", "there")
    expect(cloneStep(w, there, { SBX_GIT_MIRROR_DIR: w.mirrors, SBX_BRANCH: "feature" }).out).toContain("with the mirror")
    expect(git(there, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "feature"))
    expect(git(there, "rev-parse", "--abbrev-ref", "HEAD")).toBe("feature")

    const fresh = join(w.root, "work", "fresh")
    const done = cloneStep(w, fresh, { SBX_GIT_MIRROR_DIR: w.mirrors, SBX_BRANCH: "not-there-yet" })
    expect(done.code).toBe(0)
    expect(git(fresh, "rev-parse", "--abbrev-ref", "HEAD")).toBe("not-there-yet")
    expect(git(fresh, "rev-parse", "HEAD")).toBe(git(w.remote, "rev-parse", "main"))
  })

  test("a remote that can't be cloned still fails the boot, mirror or not", () => {
    const w = world()
    mirrorStep(w)
    rmSync(w.remote, { recursive: true })
    const done = cloneStep(w, join(w.root, "work", "app"), { SBX_GIT_MIRROR_DIR: w.mirrors })
    expect(done.code).toBe(9)
    expect(done.out).toContain("FAILED: git clone")
  })

  test("a repo with an account in its URL has the same mirror as without", () => {
    const name = (url: string) => spawnSync("bash", ["-c", `${CACHE_CLONE.slice(CACHE_CLONE.indexOf("_cache_mirror_of() {"), CACHE_CLONE.indexOf("# _cache_clone URL"))}\nmkdir -p "$SBX_GIT_MIRROR_DIR/$2/objects"; touch "$SBX_GIT_MIRROR_DIR/$2/HEAD"; _cache_mirror_of "$1"`, "_", url, "github.com_acme_app.git"], {
      env: { PATH: process.env.PATH ?? "", SBX_GIT_MIRROR_DIR: join(TMP, "names") },
      encoding: "utf8",
    }).stdout
    const expected = join(TMP, "names", "github.com_acme_app.git")
    for (const url of ["https://github.com/acme/app", "https://github.com/acme/app.git", "git@github.com:acme/app.git", "ssh://git@github.com/acme/app.git", "https://x-access-token@github.com/acme/app/"]) {
      expect(name(url)).toBe(expected)
    }
    expect(name("https://github.com/acme/other")).toBe("")
  })
})

describe("the mirror step (plugins/cache/guest/post-mirror.sh)", () => {
  test("does nothing when mirrors are off or there is nowhere to keep them", () => {
    const w = world()
    expect(mirrorStep(w, { SBX_CACHE_GIT_MIRRORS: "0" }).log).toBe("")
    expect(existsSync(w.mirrors)).toBe(false)
    expect(mirrorStep(w, { SBX_GIT_MIRROR_DIR: "" }).code).toBe(0)
  })

  test("mirrors the profile's other repos too, branches only", () => {
    const w = world()
    git(w.seed, "tag", "v1")
    git(w.seed, "push", "-q", w.remote, "v1")
    const other = world()
    const done = mirrorStep(w, { SBX_EXTRA_REPOS: other.url })
    expect(done.log.match(/: made/g)).toHaveLength(2)
    expect(git(mirrorOf(w), "for-each-ref", "--format=%(refname)")).toBe("refs/heads/main")
  })

  test("a repo that can't be reached leaves no half-made mirror, and no lock", () => {
    const w = world()
    const done = mirrorStep(w, { SBX_REPO: `file://${w.root}/nowhere.git` })
    expect(done.code).toBe(0)
    expect(done.log).toContain("could not be made")
    expect(readdirSync(w.mirrors)).toEqual([])
  })

  test("while another sandbox is at a mirror, this one leaves it alone", () => {
    const w = world()
    mkdirSync(join(w.mirrors, `.lock-${mirrorOf(w).split("/").pop()!.replace(/\.git$/, "")}`), { recursive: true })
    expect(mirrorStep(w).log).toContain("another sandbox is at it")
    expect(existsSync(mirrorOf(w))).toBe(false)
  })

  test("a mirror that can no longer be fetched into, though the remote answers, is removed to be made anew", () => {
    const w = world()
    mirrorStep(w)
    w.advance("something new to fetch")
    rmSync(join(mirrorOf(w), "objects"), { recursive: true })
    writeFileSync(join(mirrorOf(w), "objects"), "not a directory")
    expect(mirrorStep(w).log).toContain("removed")
    expect(existsSync(mirrorOf(w))).toBe(false)
    expect(mirrorStep(w).log).toContain(": made")
    expect(git(mirrorOf(w), "rev-parse", "main")).toBe(git(w.remote, "rev-parse", "main"))
  })

  test("a mirror with multiple packs or loose object dirs is automatically repacked and cleaned up", () => {
    const w = world()
    const init = mirrorStep(w)
    let logLen = init.log.length
    // Force incremental fetches to write separate packfiles (as multi-commit upstream updates do).
    git(mirrorOf(w), "config", "fetch.unpackLimit", "1")
    for (const label of ["second fetch", "third fetch", "fourth fetch"]) {
      w.advance(label)
      const res = mirrorStep(w, { SBX_CACHE_MIRROR_REPACK_PACKS: "10", SBX_CACHE_MIRROR_REPACK_LOOSE: "100" })
      expect(res.log.slice(logLen)).toContain(": fetched")
      logLen = res.log.length
    }
    const packCountBefore = readdirSync(join(mirrorOf(w), "objects", "pack")).filter((n) => n.endsWith(".pack")).length
    expect(packCountBefore).toBeGreaterThanOrEqual(3)

    // Now allow repack at threshold=3
    w.advance("fourth fetch triggers repack")
    const repacked = mirrorStep(w, { SBX_CACHE_MIRROR_REPACK_PACKS: "3", SBX_CACHE_MIRROR_REPACK_LOOSE: "100" })
    expect(repacked.log).toContain(": repacked (was ")
    const packsAfter = readdirSync(join(mirrorOf(w), "objects", "pack")).filter((n) => n.endsWith(".pack"))
    expect(packsAfter).toHaveLength(1)
    const looseDirs = readdirSync(join(mirrorOf(w), "objects")).filter((n) => /^[0-9a-f]{2}$/.test(n))
    expect(looseDirs).toEqual([])
    expect(git(mirrorOf(w), "fsck", "--no-dangling")).toBe("")

    // Subsequent run below threshold does not redundantly repack
    const next = mirrorStep(w, { SBX_CACHE_MIRROR_REPACK_PACKS: "3", SBX_CACHE_MIRROR_REPACK_LOOSE: "100" })
    const nextEntry = next.log.slice(repacked.log.length)
    expect(nextEntry).toContain(": fetched")
    expect(nextEntry).not.toContain(": repacked")

    // Also verify loose-object-dir threshold triggers repack and prunes loose dirs
    git(mirrorOf(w), "config", "--unset", "fetch.unpackLimit")
    w.advance("loose objects")
    const looseTriggered = mirrorStep(w, { SBX_CACHE_MIRROR_REPACK_PACKS: "100", SBX_CACHE_MIRROR_REPACK_LOOSE: "2" })
    expect(looseTriggered.log.slice(next.log.length)).toContain(": repacked")
    expect(readdirSync(join(mirrorOf(w), "objects")).filter((n) => /^[0-9a-f]{2}$/.test(n))).toEqual([])
  })
})
