/**
 * Customizable first-boot welcome: built-in starter scripts, core `welcome` plugin, Rex/T3
 * welcome.d drop-in helpers, real bash + Rex execution of all starters & custom scripts,
 * CLI commands (`sbx welcome starters|show|set|unset|run`), and control-plane forwarding.
 */
import { keepProfile } from "./people.ts"
import { catalogSnapshot, readCatalog } from "../src/core/stored-profiles.ts"
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { resolveProfile, rootFromInput } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import { readPersonSettings } from "../src/core/person-settings.ts"
import type { GuestContribution, ProfileContext, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
import { fileState } from "../src/state/file.ts"
import { Effect } from "effect"
import { fakeProvider } from "./fake-provider.ts"
import { rex } from "../src/plugins/rex/index.ts"
import { t3 } from "../src/plugins/t3/index.ts"
import {
  MAX_WELCOME_SCRIPT_BYTES,
  resolveWelcome,
  STARTER_NAMES,
  STARTERS,
  starterByName,
  validateWelcomeScript,
  validateWelcomeStarter,
  welcome,
  welcomeFiles,
} from "../src/plugins/welcome/index.ts"
import { withSetting } from "../src/core/toml.ts"

const SRC = join(import.meta.dir, "..", "src")
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-welcome-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const makeCtx = (opts: {
  profileDir?: string
  enabled?: boolean
  prompt?: string
  starter?: string
  script?: string
  extraStarters?: ProfileContext["registry"]["welcomeStarters"]
} = {}): SandboxContext => ({
  profile: { name: "work", base: "work", dir: opts.profileDir ?? join(TMP, "empty-profile"), providerDir: join(TMP, "empty-profile"), flags: "-p work" },
  settings: {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 24,
    idleMinutes: 30,
    keepSnapshots: 1,
    git: { name: "", email: "" },
    welcome: {
      enabled: opts.enabled ?? true,
      prompt: opts.prompt ?? "hello world",
      ...(opts.starter !== undefined ? { starter: opts.starter } : {}),
      ...(opts.script !== undefined ? { script: opts.script } : {}),
    },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  },
  provider: {
    name: "fake",
    description: "fake",
    app: "fake",
    capabilities: new Set(),
    hasSecret: async () => false,
    putSecret: async () => {},
    readSecret: async () => ({}),
    identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
  },
  registry: {
    agents: [],
    sessionSources: [],
    mcpServers: [],
    lends: [],
    forwards: [],
    clientPorts: [],
    edge: { domains: [], hosts: [], secrets: [], exchanges: [] },
    ...(opts.extraStarters ? { welcomeStarters: opts.extraStarters } : {}),
  },
  say: () => {},
  sandbox: { name: "dev", repo: null, branch: null, workdir: "/work/app", repos: ["app"], extraRepos: [], firstBoot: true, kind: "dev", owner: "alice" },
  state: { get: () => ({}), set: () => {} },
  local: { get: () => ({}), set: () => {} },
  planning: false,
})

// ---------------------------------------------------------------- starter catalog & validation

describe("welcome starters & validation", () => {
  test("every built-in starter has metadata and valid bash syntax", () => {
    expect(STARTERS.length).toBeGreaterThanOrEqual(7)
    expect(new Set(STARTER_NAMES).size).toBe(STARTER_NAMES.length)
    expect(STARTER_NAMES).toContain("default")
    for (const s of STARTERS) {
      expect(s.summary.length).toBeGreaterThan(10)
      expect(s.layout.trim().length).toBeGreaterThan(5)
      expect(s.script).toStartWith("#!/usr/bin/env bash\n")
      const check = spawnSync("bash", ["-n"], { input: s.script, encoding: "utf8" })
      expect(check.status, `${s.name}: ${check.stderr}`).toBe(0)
    }
  })

  test("validateWelcomeStarter and validateWelcomeScript reject invalid input", () => {
    expect(validateWelcomeStarter("default")).toBe("default")
    expect(validateWelcomeStarter("editor-focus")).toBe("editor-focus")
    expect(validateWelcomeStarter("")).toBe("default")
    expect(() => validateWelcomeStarter("nope")).toThrow(/welcome\.starter must be one of/)
    expect(() => validateWelcomeStarter(123)).toThrow(/welcome\.starter must be one of/)

    expect(validateWelcomeScript("#!/usr/bin/env bash\necho hi\n")).toBe("#!/usr/bin/env bash\necho hi\n")
    expect(() => validateWelcomeScript(42)).toThrow(/welcome\.script must be a shell script string/)
    expect(() => validateWelcomeScript("a".repeat(MAX_WELCOME_SCRIPT_BYTES + 1))).toThrow(/max/)
  })

  test("withSetting cleanly updates and unsets hand-edited multi-line TOML strings", () => {
    const initial = '[profiles.work.welcome]\nscript = """\n#!/usr/bin/env bash\necho hello\n"""\nprompt = "hi"\n'
    const replaced = withSetting(initial, "work", "welcome.script", JSON.stringify("#!/usr/bin/env bash\necho new\n"))
    expect(replaced).toContain('script = "#!/usr/bin/env bash\\necho new\\n"')
    expect(replaced).toContain('prompt = "hi"')
    expect(replaced).not.toContain('"""')

    const unset = withSetting(initial, "work", "welcome.script", undefined)
    expect(unset).not.toContain("script")
    expect(unset).toContain('prompt = "hi"')
  })
})

// ---------------------------------------------------------------- core welcome plugin resolution

describe("welcome core plugin", () => {
  test("precedence: welcome.script > <profileDir>/welcome.sh > non-default starter > default (allows repo .sbxctl/welcome.sh)", () => {
    const dir = join(TMP, "prof-prec")
    mkdirSync(dir, { recursive: true })

    // 1. Default: does NOT override a trusted repo's .sbxctl/welcome.sh
    const r1 = resolveWelcome({}, dir)
    expect(r1).toMatchObject({ source: "starter", starter: "default", overridesRepo: false })
    const g1 = welcome().guest!(makeCtx({ profileDir: dir })) as GuestContribution
    expect(g1.files!.map((f) => f.path).sort()).toEqual(["/run/sbx/run-welcome.sh", "/run/sbx/welcome-lib.sh", "/run/sbx/welcome/starter.sh"])
    expect(g1.steps!.map((s) => `${s.kind}:${s.order}:${s.name}`)).toEqual(["post:20:welcome"])

    // 2. Non-default starter overrides repo .sbxctl/welcome.sh
    const r2 = resolveWelcome({ starter: "editor-focus" }, dir)
    expect(r2).toMatchObject({ source: "starter", starter: "editor-focus", overridesRepo: true })
    const g2 = welcome().guest!(makeCtx({ profileDir: dir, starter: "editor-focus" })) as GuestContribution
    expect(g2.files!.some((f) => f.path === "/run/sbx/welcome/custom.sh" && f.content === starterByName("editor-focus")!.script)).toBe(true)

    // 3. Local <profileDir>/welcome.sh beats starter
    const localFile = join(dir, "welcome.sh")
    writeFileSync(localFile, "#!/usr/bin/env bash\necho local-file\n")
    const r3 = resolveWelcome({ starter: "editor-focus" }, dir)
    expect(r3).toMatchObject({ source: "file", file: localFile, overridesRepo: true, script: "#!/usr/bin/env bash\necho local-file\n" })

    // 4. Inline welcome.script beats local file and starter
    const r4 = resolveWelcome({ starter: "editor-focus", script: "#!/usr/bin/env bash\necho inline\n" }, dir)
    expect(r4).toMatchObject({ source: "script", overridesRepo: true, script: "#!/usr/bin/env bash\necho inline\n" })

    // 5. Plugin-registered extra starter works via registry.welcomeStarters
    const customStarter = { name: "custom-plugin", summary: "from plugin", layout: "x", script: "#!/usr/bin/env bash\necho plugin\n" }
    const wf = welcomeFiles(makeCtx({ profileDir: join(TMP, "no-dir"), starter: "custom-plugin", extraStarters: [customStarter] }))
    expect(wf.resolved).toMatchObject({ source: "starter", starter: "custom-plugin", script: customStarter.script })
  })

  test("plugin-registered starters resolve through config + makeEngine, while unknown starters fail after register", async () => {
    const customStarter = { name: "pair-programming", summary: "plugin starter", layout: "A | B", script: "#!/usr/bin/env bash\necho pair\n" }
    const pluginWithStarter: SandboxPlugin = {
      id: "pair-layout",
      kind: "tool",
      register: (ctx) => {
        ctx.registry.welcomeStarters?.push(customStarter)
      },
    }
    const provider = fakeProvider().definition

    // Valid plugin-registered starter succeeds through resolveProfile + makeEngine
    const goodRoot = rootFromInput("test", {
      profiles: {
        work: { provider, plugins: [pluginWithStarter], welcome: { enabled: true, starter: "pair-programming" } },
      },
    })
    const goodProfile = goodRoot.profile("work")
    expect(goodProfile.settings.welcome.starter).toBe("pair-programming")
    const eng = await Effect.runPromise(makeEngine(goodProfile, new Store(":memory:")).pipe(Effect.provide(provider.layer)))
    expect(welcomeFiles(eng.context).resolved).toMatchObject({ source: "starter", starter: "pair-programming", script: customStarter.script })

    // Unknown starter with a registering plugin fails cleanly in makeEngine with both built-ins and plugin starters listed
    const badProfile = resolveProfile("work", { provider, plugins: [pluginWithStarter], welcome: { enabled: true, starter: "nonexistent-layout" } })
    const exit = await Effect.runPromiseExit(makeEngine(badProfile, new Store(":memory:")).pipe(Effect.provide(provider.layer)))
    expect(exit._tag).toBe("Failure")
    expect(String(exit)).toContain("pair-programming")
  })

  test("doctor reports disabled, starter, local file, and custom script", () => {
    const plugin = welcome()
    expect(plugin.doctor!(makeCtx({ enabled: false }))).toEqual([{ level: "info", label: "welcome: disabled (welcome.enabled = false)" }])
    expect(plugin.doctor!(makeCtx({ starter: "workbench" }))).toEqual([
      { level: "info", label: 'welcome: starter "workbench" (`sbx welcome starters` lists built-in layouts)' },
    ])
    expect(plugin.doctor!(makeCtx({ script: "echo hi" }))).toEqual([
      { level: "info", label: "welcome: custom script (welcome.script) (`sbx welcome starters` lists built-in layouts)" },
    ])
  })

  test("t3 plugin contributes /run/sbx/welcome.d/20-t3.sh helper", () => {
    const guest = t3().guest!(makeCtx()) as GuestContribution
    const helper = guest.files!.find((f) => f.path === "/run/sbx/welcome.d/20-t3.sh")
    expect(helper).toBeDefined()
    expect(helper!.content).toContain("sbx_t3_thread()")
    expect(spawnSync("bash", ["-n"], { input: helper!.content, encoding: "utf8" }).status).toBe(0)
  })
})

// ---------------------------------------------------------------- real bash + real Rex guest execution

const hasRex = spawnSync("which", ["rex"], { encoding: "utf8" }).status === 0

describe("guest welcome runner & starters (real bash execution)", () => {
  const rexDir = join(TMP, "rex-server")
  mkdirSync(rexDir, { recursive: true })
  const rexSock = join(rexDir, "server.sock")
  let rexProc: ReturnType<typeof spawn> | undefined

  const ensureRexServer = async (): Promise<boolean> => {
    if (!hasRex) return false
    if (rexProc && existsSync(rexSock)) return true
    rexProc = spawn("rex", ["server", "run", "--listen", rexSock, "--state-dir", join(rexDir, "state")], { stdio: "ignore" })
    for (let i = 0; i < 80; i++) {
      if (existsSync(rexSock)) return true
      await Bun.sleep(50)
    }
    return existsSync(rexSock)
  }

  afterAll(() => {
    if (rexProc) {
      rexProc.kill("SIGTERM")
      rexProc = undefined
    }
  })

  let runCount = 0
  /** Build an isolated fake sandbox filesystem and run `run-welcome.sh` for real. */
  const setupGuest = (opts: {
    session: string
    starter?: string
    customScript?: string
    withRexHelper?: boolean
    agents?: Array<{ id: string; name: string; command: string }>
    editorCommand?: string
    editorLabel?: string
    welcomeEnabled?: boolean
    welcomePrompt?: string
    ownSetup?: string
    repoWelcomeScript?: string
    extraRepos?: string[]
  }) => {
    const root = join(TMP, `guest-${++runCount}`)
    const runSbx = join(root, "run-sbx")
    const varLib = join(root, "var-lib")
    const varLog = join(root, "var-log")
    const work = join(root, "work")
    const workdir = join(work, "app")
    mkdirSync(join(runSbx, "welcome"), { recursive: true })
    mkdirSync(join(runSbx, "welcome.d"), { recursive: true })
    mkdirSync(varLib, { recursive: true })
    mkdirSync(varLog, { recursive: true })
    mkdirSync(workdir, { recursive: true })
    const repoDirs = [workdir]
    for (const extra of opts.extraRepos ?? []) {
      const d = join(work, extra)
      mkdirSync(d, { recursive: true })
      repoDirs.push(d)
    }

    const relocate = (text: string) =>
      text
        .replaceAll("/run/sbx", runSbx)
        .replaceAll("/var/lib/sbx", varLib)
        .replaceAll("/var/log", varLog)

    const { files } = welcomeFiles(
      makeCtx({
        profileDir: join(root, "no-profile-file"),
        starter: opts.starter ?? "default",
        ...(opts.customScript !== undefined ? { script: opts.customScript } : {}),
      }),
    )
    for (const f of files) {
      const target = relocate(f.path)
      mkdirSync(join(target, ".."), { recursive: true })
      writeFileSync(target, relocate(f.content), { mode: parseInt(f.mode ?? "644", 8) })
    }
    if (opts.withRexHelper !== false) {
      const rexGuest = rex().guest!(makeCtx()) as GuestContribution
      const helper = rexGuest.files!.find((f) => f.path === "/run/sbx/welcome.d/10-rex.sh")!
      writeFileSync(join(runSbx, "welcome.d", "10-rex.sh"), relocate(helper.content), { mode: 0o644 })
    }
    writeFileSync(join(runSbx, "agents.json"), JSON.stringify(opts.agents ?? []))
    if (opts.repoWelcomeScript !== undefined) {
      mkdirSync(join(workdir, ".sbxctl"), { recursive: true })
      writeFileSync(join(workdir, ".sbxctl", "welcome.sh"), opts.repoWelcomeScript)
    }

    const envLines = [
      `SBX_NAME=${JSON.stringify(opts.session)}`,
      `SBX_WORKDIR=${JSON.stringify(workdir)}`,
      `SBX_REPO_DIRS=${JSON.stringify(repoDirs.join(" "))}`,
      `SBX_WELCOME=${opts.welcomeEnabled === false ? "0" : "1"}`,
      `SBX_WELCOME_PROMPT=${JSON.stringify(opts.welcomePrompt ?? "hello world")}`,
      `SBX_WELCOME_STARTER=${JSON.stringify(opts.starter ?? "default")}`,
      `SBX_WELCOME_SOURCE=${JSON.stringify(opts.customScript ? "custom script (welcome.script)" : `starter (${opts.starter ?? "default"})`)}`,
      `SBX_OWN_SETUP=${JSON.stringify(opts.ownSetup ?? "")}`,
      ...(opts.editorCommand ? [`SBX_EDITOR_COMMAND=${JSON.stringify(opts.editorCommand)}`, `SBX_EDITOR_LABEL=${JSON.stringify(opts.editorLabel ?? "nvim")}`] : []),
    ]
    writeFileSync(join(varLib, "sbx.env"), `${envLines.join("\n")}\n`)

    const run = (args: string[] = [], extraEnv: Record<string, string> = {}) => {
      const res = spawnSync("bash", [join(runSbx, "run-welcome.sh"), ...args], {
        encoding: "utf8",
        env: {
          PATH: process.env.PATH ?? "",
          HOME: root,
          ...(hasRex && existsSync(rexSock) ? { REX_SERVER: `unix://${rexSock}` } : {}),
          ...extraEnv,
        },
      })
      const log = existsSync(join(varLog, "sbx-welcome.log")) ? readFileSync(join(varLog, "sbx-welcome.log"), "utf8") : ""
      return { code: res.status, stdout: res.stdout, stderr: res.stderr, log }
    }
    return { root, runSbx, varLib, varLog, workdir, run }
  }

  const rexBlocks = (session: string): string[] => {
    const out = spawnSync("rex", ["block", "ls", "-s", session], {
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", REX_SERVER: `unix://${rexSock}` },
    })
    return out.stdout
      .split("\n")
      .slice(1)
      .map((line) => line.trim().split(/\s+/)[3])
      .filter((label): label is string => Boolean(label))
  }

  const rexWindows = (session: string): string[] => {
    const out = spawnSync("rex", ["window", "ls", "-s", session], {
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "", REX_SERVER: `unix://${rexSock}` },
    })
    return out.stdout
      .split("\n")
      .slice(1)
      .map((line) => line.trim().split(/\s+/)[1])
      .filter((label): label is string => Boolean(label))
  }

  test("all 7 built-in starters build the expected Rex sessions, windows, and panes", async () => {
    if (!(await ensureRexServer())) return
    const agents = [
      { id: "codex", name: "Codex", command: "sleep 30 #" },
      { id: "claude", name: "Claude", command: "sleep 30 #" },
      { id: "opencode", name: "OpenCode", command: "sleep 30 #" },
    ]
    const editorCommand = "sleep 30"

    // 1. default
    {
      const g = setupGuest({ session: "w-default", starter: "default", agents: agents.slice(0, 2), editorCommand, editorLabel: "nvim" })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      expect(rexBlocks("w-default").sort()).toEqual(["claude", "codex", "nvim"])
      expect(readFileSync(join(g.varLib, "rex-agent-panes"), "utf8").trim().split("\n")).toEqual(["codex", "claude"])
      // Second run without --force is a no-op (marker exists)
      const second = g.run()
      expect(second.code).toBe(0)
      expect(second.log.split("===== sbx welcome").length - 1).toBe(1)
    }

    // 2. editor-focus
    {
      const g = setupGuest({ session: "w-editor", starter: "editor-focus", agents: agents.slice(0, 2), editorCommand, editorLabel: "nvim" })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      expect(rexBlocks("w-editor").sort()).toEqual(["codex", "nvim", "shell"])
      expect(readFileSync(join(g.varLib, "rex-agent-panes"), "utf8").trim()).toBe("codex")
    }

    // 3. agent-shell
    {
      const g = setupGuest({ session: "w-agent-shell", starter: "agent-shell", agents: agents.slice(0, 2), editorCommand, editorLabel: "nvim" })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      expect(rexBlocks("w-agent-shell").sort()).toEqual(["codex", "shell"])
    }

    // 4. agents-only
    {
      const g = setupGuest({ session: "w-agents-only", starter: "agents-only", agents, editorCommand, editorLabel: "nvim" })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      expect(rexBlocks("w-agents-only").sort()).toEqual(["claude", "codex", "opencode"])
    }

    // 5. multi-window (with two repos)
    {
      const g = setupGuest({ session: "w-multi", starter: "multi-window", agents: agents.slice(0, 2), editorCommand, editorLabel: "nvim", extraRepos: ["api"] })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      expect(rexWindows("w-multi")).toEqual(["editor", "agents", "shell"])
      expect(rexBlocks("w-multi").sort()).toEqual(["api", "app", "claude", "codex", "nvim"])
    }

    // 6. workbench
    {
      const g = setupGuest({ session: "w-workbench", starter: "workbench", agents: agents.slice(0, 1), editorCommand, editorLabel: "nvim" })
      const res = g.run()
      expect(res.code, res.log).toBe(0)
      const blocks = rexBlocks("w-workbench").sort()
      expect(blocks.length).toBe(4)
      expect(blocks).toContain("nvim")
      expect(blocks).toContain("codex")
      expect(blocks).toContain("shell")
    }

    // 7. clean-shell + --reset rebuilds an existing session cleanly
    {
      const g = setupGuest({ session: "w-reset", starter: "default", agents: agents.slice(0, 1), editorCommand, editorLabel: "nvim" })
      expect(g.run().code).toBe(0)
      expect(rexBlocks("w-reset").sort()).toEqual(["codex", "nvim"])

      // Switch script to clean-shell and run with --reset
      writeFileSync(join(g.runSbx, "welcome", "custom.sh"), starterByName("clean-shell")!.script, { mode: 0o700 })
      const rebuilt = g.run(["--reset"])
      expect(rebuilt.code, rebuilt.log).toBe(0)
      expect(rebuilt.log).toContain("killed existing rex session w-reset")
      expect(rexBlocks("w-reset")).toEqual(["shell"])
    }
  }, 20_000)

  test("trusted repo .sbxctl/welcome.sh runs only when trusted and not overridden by custom script", () => {
    const marker = join(TMP, "repo-welcome-ran")
    const repoScript = `#!/usr/bin/env bash\necho "repo:$SBX_WELCOME_PROMPT" > ${JSON.stringify(marker)}\n`

    // Untrusted repo: .sbxctl/welcome.sh is NOT run
    const untrusted = setupGuest({ session: "r-untrusted", withRexHelper: false, ownSetup: "", repoWelcomeScript: repoScript })
    expect(untrusted.run().code).toBe(0)
    expect(existsSync(marker)).toBe(false)
    expect(untrusted.run(["--force"]).log).toContain("no rex server")

    // Trusted repo: .sbxctl/welcome.sh runs
    const trusted = setupGuest({ session: "r-trusted", withRexHelper: false, ownSetup: "app", repoWelcomeScript: repoScript, welcomePrompt: "from-env" })
    const res = trusted.run()
    expect(res.code, res.log).toBe(0)
    expect(readFileSync(marker, "utf8").trim()).toBe("repo:from-env")

    // Custom script overrides trusted repo's .sbxctl/welcome.sh
    const customMarker = join(TMP, "custom-overrode-repo")
    const overridden = setupGuest({
      session: "r-overridden",
      withRexHelper: false,
      ownSetup: "app",
      repoWelcomeScript: repoScript,
      customScript: `#!/usr/bin/env bash\necho "custom:$SBX_WELCOME_PROMPT" > ${JSON.stringify(customMarker)}\n`,
      welcomePrompt: "initial",
    })
    expect(overridden.run().code).toBe(0)
    expect(readFileSync(customMarker, "utf8").trim()).toBe("custom:initial")

    // Forced re-run honors passed-in SBX_WELCOME_PROMPT over stale sbx.env
    expect(overridden.run(["--force"], { SBX_WELCOME_PROMPT: "updated-prompt" }).code).toBe(0)
    expect(readFileSync(customMarker, "utf8").trim()).toBe("custom:updated-prompt")
  })

  test("SBX_WELCOME=0 skips first boot, --force runs anyway, and non-bash shebang scripts work cleanly", () => {
    const out = join(TMP, "non-bash-out")
    const script = `#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path(${JSON.stringify(out)}).write_text("py:" + os.environ.get("SBX_NAME", ""))\n`
    const g = setupGuest({ session: "py-box", withRexHelper: false, welcomeEnabled: false, customScript: script })

    // First boot with SBX_WELCOME=0: skipped
    expect(g.run().code).toBe(0)
    expect(existsSync(out)).toBe(false)

    // Forced run executes python3 script even if non-executable
    chmodSync(join(g.runSbx, "welcome", "custom.sh"), 0o644)
    const forced = g.run(["--force"])
    expect(forced.code, forced.log).toBe(0)
    expect(readFileSync(out, "utf8")).toBe("py:py-box")
  })
})

// ---------------------------------------------------------------- CLI end-to-end tests

describe("sbx welcome CLI", () => {
  const home = join(TMP, "cli-home")
  const config = join(home, "config")
  mkdirSync(config, { recursive: true })
  const GOOD = 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n'
  const sbx = (args: string[], opts: { configDir?: string; input?: string } = {}) => {
    const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
      cwd: home,
      encoding: "utf8",
      ...(opts.input !== undefined ? { input: opts.input } : {}),
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
        SBX_CONFIG_DIR: opts.configDir ?? config,
        SBX_STATE_DIR: join(opts.configDir ?? config, "state"),
        SBX_NO_PIN: "1",
        SBX_REPO: "off",
        SBXCTL_PROG: "sbx",
      },
    })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
  }

  test("starters and show STARTER work without any configuration", () => {
    const empty = join(TMP, "no-config-dir")
    mkdirSync(empty, { recursive: true })

    const starters = sbx(["welcome", "starters", "--json"], { configDir: empty })
    expect(starters.code).toBe(0)
    expect(starters.json().starters.map((s: { name: string }) => s.name)).toEqual([...STARTER_NAMES])

    const human = sbx(["welcome", "starters"], { configDir: empty })
    expect(human.code).toBe(0)
    expect(human.stdout).toContain("editor-focus")
    expect(human.stdout).toContain("clean-shell")

    const shown = sbx(["welcome", "show", "editor-focus"], { configDir: empty })
    expect(shown.code).toBe(0)
    expect(shown.stdout).toBe(starterByName("editor-focus")!.script)

    const shownJson = sbx(["welcome", "show", "workbench", "--json"], { configDir: empty })
    expect(shownJson.code).toBe(0)
    expect(shownJson.json()).toMatchObject({ source: "built-in", starter: "workbench", script: starterByName("workbench")!.script })

    expect(sbx(["welcome", "show", "nope"], { configDir: empty }).code).toBe(1)
    expect(sbx(["welcome", "starters", "--bogus"], { configDir: empty }).code).toBe(2)
    expect(sbx(["welcome", "starters", "--provider", "modal"], { configDir: empty }).code).toBe(2)
  })

  test("set (--starter, --file, --stdin), show, unset, and profile set validation", () => {
    writeFileSync(join(config, "config.toml"), GOOD)

    // Default active welcome
    expect(sbx(["welcome", "show", "--json"]).json()).toMatchObject({
      profile: "work",
      enabled: true,
      source: "starter",
      starter: "default",
      overridesRepo: false,
      script: starterByName("default")!.script,
    })

    // Set starter
    const setStarter = sbx(["welcome", "set", "--starter", "editor-focus", "--json"])
    expect(setStarter.code, setStarter.stderr).toBe(0)
    expect(setStarter.json()).toMatchObject({ profile: "work", mode: "starter", starter: "editor-focus", changed: true })
    expect(sbx(["welcome", "set", "--starter", "editor-focus", "--json"]).json().changed).toBe(false)
    expect(sbx(["welcome", "show", "--json"]).json()).toMatchObject({ source: "starter", starter: "editor-focus", overridesRepo: true })

    // Set custom script via --file
    const customPath = join(home, "my-welcome.sh")
    const customBody = "#!/usr/bin/env bash\nsbx_log 'custom from file'\n"
    writeFileSync(customPath, customBody)
    const setFile = sbx(["welcome", "set", "--file", customPath, "--json"])
    expect(setFile.code, setFile.stderr).toBe(0)
    expect(setFile.json()).toMatchObject({ profile: "work", mode: "script", changed: true })
    expect(sbx(["welcome", "show"]).stdout).toBe(customBody)
    expect(sbx(["welcome", "show", "--json"]).json()).toMatchObject({ source: "script", script: customBody })
    expect(sbx(["config", "check", "--json"]).json().ok).toBe(true)

    // Set custom script via --stdin
    const stdinBody = "#!/usr/bin/env bash\nsbx_log 'from stdin'\n"
    const setStdin = sbx(["welcome", "set", "--stdin", "--json"], { input: stdinBody })
    expect(setStdin.code, setStdin.stderr).toBe(0)
    expect(sbx(["welcome", "show"]).stdout).toBe(stdinBody)

    // Setting a starter clears custom welcome.script so the starter actually takes effect
    const backToStarter = sbx(["welcome", "set", "--starter", "clean-shell", "--json"])
    expect(backToStarter.code, backToStarter.stderr).toBe(0)
    expect(backToStarter.json()).toMatchObject({ mode: "starter", starter: "clean-shell", changed: true })
    expect(sbx(["welcome", "show", "--json"]).json()).toMatchObject({ source: "starter", starter: "clean-shell", script: starterByName("clean-shell")!.script })

    // Unset clears both
    const unset = sbx(["welcome", "unset", "--json"])
    expect(unset.code, unset.stderr).toBe(0)
    expect(unset.json()).toMatchObject({ profile: "work", changed: true, unset: ["welcome.script", "welcome.starter"] })
    expect(sbx(["welcome", "unset", "--json"]).json().changed).toBe(false)
    expect(readFileSync(join(config, "config.toml"), "utf8")).toBe(GOOD)

    // Validation errors
    expect(sbx(["welcome", "set"]).code).toBe(1)
    expect(sbx(["welcome", "set", "--starter", "default", "--stdin"], { input: "x" }).code).toBe(1)
    expect(sbx(["welcome", "set", "--starter", "bogus"]).code).toBe(1)
    expect(sbx(["welcome", "set", "--stdin"], { input: "   \n" }).code).toBe(1)
    expect(sbx(["welcome", "set", "--file", join(home, "missing.sh")]).code).toBe(1)
    expect(sbx(["profile", "set", "work", "welcome.starter", "bogus"]).code).toBe(1)
    expect(sbx(["welcome", "set", "--starter", "default", "--team"]).code).toBe(1)
  }, 15_000)

  test("welcome run uploads welcome files + plugin helpers and invokes --force or --reset", () => {
    const dir = join(TMP, "welcome-run-cli")
    mkdirSync(dir, { recursive: true })
    const record = join(dir, "execs.jsonl")
    writeFileSync(
      join(dir, "sbxctl.config.ts"),
      `import { appendFileSync } from "node:fs"\n` +
        `import { defineConfig, rex, SandboxProvider } from "sbxctl"\n` +
        `import { Effect, Layer } from ${JSON.stringify(import.meta.resolve("effect"))}\n` +
        `import { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}\n` +
        `const p = fakeProvider()\n` +
        `const base = Effect.runSync(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(p.definition.layer)))\n` +
        `const layer = Layer.succeed(SandboxProvider, {\n` +
        `  ...base,\n` +
        `  find: (id) => Effect.map(base.find(id), (found) => found ?? (id === "sb-1" ? {\n` +
        `    id,\n` +
        `    exec: (command, opts) => Effect.sync(() => {\n` +
        `      appendFileSync(${JSON.stringify(record)}, JSON.stringify({ command, stdin: opts?.stdin ?? null }) + "\\n")\n` +
        `      if (command.includes("/var/log/sbx-welcome.log")) return { code: 0, stdout: "===== sbx welcome\\n[welcome] custom ok\\n===== exit 0\\n", stderr: "" }\n` +
        `      if (command.includes("/run/sbx/run-welcome.sh") && process.env.TEST_FAIL_WELCOME === "1") return { code: 7, stdout: "", stderr: "" }\n` +
        `      return { code: 0, stdout: "", stderr: "" }\n` +
        `    }),\n` +
        `    alive: Effect.succeed(true),\n` +
        `    snapshot: Effect.succeed("im-1"),\n` +
        `    terminate: Effect.void,\n` +
        `    tunnelUrl: () => Effect.die("unused"),\n` +
        `    connectToken: () => Effect.die("unused"),\n` +
        `    sidecarExec: () => Effect.die("unused"),\n` +
        `  } : null)),\n` +
        `})\n` +
        `export default defineConfig({ profiles: { test: { provider: { ...p.definition, layer }, plugins: [rex({ app: false })], welcome: { enabled: true, prompt: "yo", starter: "editor-focus" } } } })\n`,
    )
    const runWith = (args: string[], extraEnv: Record<string, string> = {}) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
        cwd: home,
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx", ...extraEnv },
      })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
    }

    expect(runWith(["up", "api", "--no-open", "--json"]).code).toBe(0)
    const ran = runWith(["welcome", "run", "api", "--reset", "--json"])
    expect(ran.code, ran.stderr).toBe(0)
    expect(ran.json()).toEqual({
      sandbox: "api",
      profile: "test",
      code: 0,
      source: "starter",
      starter: "editor-focus",
      reset: true,
      log: "===== sbx welcome\n[welcome] custom ok\n===== exit 0",
    })
    const execs = readFileSync(record, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { command: string; stdin: string | null })
    const upload = execs.find((e) => e.command === "bash -s")!
    expect(upload.stdin).toContain("/run/sbx/welcome-lib.sh")
    expect(upload.stdin).toContain("/run/sbx/run-welcome.sh")
    expect(upload.stdin).toContain("/run/sbx/welcome/custom.sh")
    expect(upload.stdin).toContain("/run/sbx/welcome.d/10-rex.sh")
    const invoke = execs.find((e) => e.command.includes("/run/sbx/run-welcome.sh ") && !e.command.startsWith("rm "))!
    expect(invoke.command).toContain("--reset")
    expect(invoke.command).toContain("SBX_WELCOME_STARTER='editor-focus'")

    // Non-zero exit fails with exit 1 and nothing on stdout
    const failed = runWith(["welcome", "run", "api", "--json"], { TEST_FAIL_WELCOME: "1" })
    expect(failed.code).toBe(1)
    expect(failed.stdout).toBe("")
    expect(failed.stderr).toContain("welcome on api failed (exit 7)")
  }, 15_000)

  test("control-plane served mode: personal vs --team welcome settings and inheriting/overriding team script", async () => {
    const srv = join(TMP, "served-welcome")
    const srvCfg = join(srv, "config")
    const srvState = join(srv, "state")
    mkdirSync(srvCfg, { recursive: true })
    mkdirSync(srvState, { recursive: true })
    const dbPath = join(srvState, "state.sqlite")
    writeFileSync(
      join(srvCfg, "config.toml"),
      [
        "[defaults.modal]",
        'profile = "m"',
        "[defaults.ssh]",
        "enabled = true",
        "[defaults.state]",
        'provider = "file"',
        `path = ${JSON.stringify(dbPath)}`,
      ].join("\n") + "\n",
    )
    await keepProfile(dbPath, "team", { sandbox: { cpu: 2 } }, "alice")
    // What the control plane hands each command it runs: what is kept there now.
    let snapshot = catalogSnapshot(srv, await readCatalog(fileState({ path: dbPath })))
    const runServed = (args: string[], opts: { user: string; admin?: boolean; input?: string; personSettings?: Record<string, unknown> }) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
        cwd: home,
        encoding: "utf8",
        ...(opts.input !== undefined ? { input: opts.input } : {}),
        env: {
          PATH: process.env.PATH ?? "",
          HOME: home,
          SBX_CONFIG_DIR: srvCfg,
          SBX_STATE_DIR: srvState,
          SBX_NO_PIN: "1",
          SBX_REPO: "off",
          SBXCTL_PROG: "sbx",
          SBX_SERVED: "1",
          SBX_STORED_PROFILES: snapshot,
          SBX_USER: opts.user,
          ...(opts.admin ? { SBX_PERSON_ADMIN: "1" } : {}),
          ...(opts.personSettings ? { SBX_PERSON_SETTINGS: JSON.stringify({ profile: "team", sections: opts.personSettings }) } : {}),
        },
      })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
    }

    // Non-admin cannot set --team
    const denied = runServed(["welcome", "set", "--starter", "workbench", "--team"], { user: "bob", admin: false })
    expect(denied.code).toBe(1)
    expect(denied.stderr).toContain("only they or an admin")

    // Admin sets team custom script
    const teamScript = "#!/usr/bin/env bash\necho team-welcome\n"
    const setTeam = runServed(["welcome", "set", "--stdin", "--team", "--json"], { user: "alice", admin: true, input: teamScript })
    expect(setTeam.code, setTeam.stderr).toBe(0)
    expect(setTeam.json()).toMatchObject({ profile: "team", mode: "script", changed: true, kept: "control plane", layer: "profile" })

    snapshot = catalogSnapshot(srv, await readCatalog(fileState({ path: dbPath })))

    // Regular user sees team script by default
    const bobDefault = runServed(["welcome", "show", "--json"], { user: "bob", admin: false })
    expect(bobDefault.code, bobDefault.stderr).toBe(0)
    expect(bobDefault.json()).toMatchObject({ source: "script", script: teamScript })

    // Regular user picks a starter personally -> writes welcome.starter AND clears inherited team script with welcome.script = ""
    const bobStarter = runServed(["welcome", "set", "--starter", "editor-focus", "--json"], { user: "bob", admin: false })
    expect(bobStarter.code, bobStarter.stderr).toBe(0)
    expect(bobStarter.json()).toMatchObject({ profile: "team", mode: "starter", starter: "editor-focus", changed: true, kept: "control plane" })
    expect(bobStarter.json().layer).toBeUndefined()

    const stateStore = fileState({ path: dbPath })
    expect(await readPersonSettings(stateStore, "team", "bob")).toEqual({ welcome: { starter: "editor-focus", script: "" } })

    // Re-selecting the same starter is idempotent AND preserves welcome.script = "" masking the team script
    const bobSame = runServed(["welcome", "set", "--starter", "editor-focus", "--json"], {
      user: "bob",
      admin: false,
      personSettings: { welcome: { starter: "editor-focus", script: "" } },
    })
    expect(bobSame.code, bobSame.stderr).toBe(0)
    expect(bobSame.json()).toMatchObject({ changed: false })
    expect(await readPersonSettings(stateStore, "team", "bob")).toEqual({ welcome: { starter: "editor-focus", script: "" } })

    // Switching to another starter also preserves welcome.script = "" masking the team script
    const bobSwitch = runServed(["welcome", "set", "--starter", "workbench", "--json"], {
      user: "bob",
      admin: false,
      personSettings: { welcome: { starter: "editor-focus", script: "" } },
    })
    expect(bobSwitch.code, bobSwitch.stderr).toBe(0)
    expect(bobSwitch.json()).toMatchObject({ starter: "workbench", changed: true })
    expect(await readPersonSettings(stateStore, "team", "bob")).toEqual({ welcome: { starter: "workbench", script: "" } })

    // With Bob's persisted personal settings applied over team settings, Bob gets workbench (not team script!)
    const bobShown = runServed(["welcome", "show", "--json"], {
      user: "bob",
      admin: false,
      personSettings: (await readPersonSettings(stateStore, "team", "bob")) as Record<string, unknown>,
    })
    expect(bobShown.code, bobShown.stderr).toBe(0)
    expect(bobShown.json()).toMatchObject({ source: "starter", starter: "workbench", script: starterByName("workbench")!.script })

    // Bob unsets personal welcome settings cleanly
    const bobUnset = runServed(["welcome", "unset", "--json"], { user: "bob", admin: false })
    expect(bobUnset.code, bobUnset.stderr).toBe(0)
    expect(bobUnset.json()).toMatchObject({ profile: "team", changed: true, kept: "control plane" })
    expect(await readPersonSettings(stateStore, "team", "bob")).toEqual({})
  }, 15_000)

  test("control-plane forwarding: client `sbx welcome set --file` uploads local script to `sbx serve`", async () => {
    const srvDir = join(TMP, "cp-server")
    const cliDir = join(TMP, "cp-client")
    mkdirSync(srvDir, { recursive: true })
    mkdirSync(cliDir, { recursive: true })
    const dbPath = join(srvDir, "state.sqlite")
    writeFileSync(
      join(srvDir, "config.toml"),
      [
        'default_profile = "cp"',
        "[profiles.cp.modal]",
        'profile = "m"',
        "[profiles.cp.ssh]",
        "enabled = true",
        "[profiles.cp.state]",
        'provider = "file"',
        `path = ${JSON.stringify(dbPath)}`,
      ].join("\n") + "\n",
    )

    // Start a real `sbx serve` process on an ephemeral loopback port
    const serverProc = spawn(process.execPath, [join(SRC, "cli.ts"), "serve", "--host", "127.0.0.1", "--port", "0"], {
      cwd: home,
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
        SBX_CONFIG_DIR: srvDir,
        SBX_STATE_DIR: join(srvDir, "state"),
        SBX_NO_PIN: "1",
        SBX_REPO: "off",
        SBXCTL_PROG: "sbx",
      },
      stdio: ["ignore", "pipe", "pipe"],
    })
    let url = ""
    let stderrBuf = ""
    serverProc.stderr.on("data", (chunk: Buffer) => {
      stderrBuf += chunk.toString("utf8")
      const match = /http:\/\/127\.0\.0\.1:\d+/.exec(stderrBuf)
      if (match) url = match[0]
    })
    try {
      for (let i = 0; i < 100 && !url; i++) await Bun.sleep(50)
      expect(url, `serve did not print URL: ${stderrBuf}`).toStartWith("http://127.0.0.1:")

      writeFileSync(
        join(cliDir, "config.toml"),
        [
          'default_profile = "cp"',
          "[profiles.cp.modal]",
          'profile = "m"',
          "[profiles.cp.control]",
          `url = ${JSON.stringify(url)}`,
          "[profiles.cp.ssh]",
          "enabled = true",
        ].join("\n") + "\n",
      )
      const localScriptPath = join(cliDir, "local-laptop-welcome.sh")
      const scriptText = "#!/usr/bin/env bash\nsbx_log 'uploaded from laptop'\n"
      writeFileSync(localScriptPath, scriptText)

      const setRes = sbx(["welcome", "set", "--file", localScriptPath, "--json"], { configDir: cliDir })
      expect(setRes.code, setRes.stderr).toBe(0)
      // Single-user `sbx serve` (without [auth]) writes on the server's config.toml, proving the client's local --file was forwarded over stdin.
      expect(setRes.json()).toMatchObject({ profile: "cp", mode: "script", changed: true, file: join(srvDir, "config.toml") })

      const showRes = sbx(["welcome", "show", "--json"], { configDir: cliDir })
      expect(showRes.code, showRes.stderr).toBe(0)
      expect(showRes.json()).toMatchObject({ profile: "cp", source: "script", script: scriptText })

      const unsetRes = sbx(["welcome", "unset", "--json"], { configDir: cliDir })
      expect(unsetRes.code, unsetRes.stderr).toBe(0)
      expect(unsetRes.json()).toMatchObject({ profile: "cp", changed: true, file: join(srvDir, "config.toml") })
    } finally {
      serverProc.kill("SIGTERM")
    }
  }, 20_000)
})
