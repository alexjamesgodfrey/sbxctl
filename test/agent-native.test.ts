/**
 * sbxctl is driven by coding agents as much as by people (AGENTS.md). These tests are what keeps
 * that true as it grows: they fail when a command, a TUI action or a setting is added without
 * its part for agents.
 *
 * - every command is in the table the help is made from (src/commands.ts), and handled
 * - every command that reads something prints it as JSON
 * - everything the TUI does or reads is a command an agent can run
 * - the guide (`sbx skill show`) names every command, every plugin command and every setting
 *
 * The last part runs the real CLI on a scratch configuration; nothing reaches a provider.
 */
import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { COMMANDS, helpText, usageText } from "../src/commands.ts"
import { sandboxReport } from "../src/core/report.ts"
import { meantSetting } from "../src/core/check.ts"
import { ABOUT, BEYOND_DEFAULTS, defaultKeys, SETTABLE } from "../src/core/settings.ts"
import { layered, MACHINE_ONLY, profileInput } from "../src/core/toml.ts"
import { guide, guideAbout, READABLE, TOPICS } from "../src/skill/index.ts"
import { STUB } from "../src/skill/install.ts"
import { newProfile, newSandbox, profileActions, sandboxActions, type Action } from "../src/tui/actions.ts"
import { profiles, sandboxes } from "../src/tui/fixtures.ts"

const SRC = join(import.meta.dir, "..", "src")
const source = (file: string) => readFileSync(join(SRC, file), "utf8")
const GUIDE = guide()!
const CONFIG_GUIDE = guide("config")!
/** Every option of every command, the plugins' commands, the sandbox's own sbx and the TUI's keys. */
const COMMANDS_GUIDE = guide("commands")!

/** The longest command name these arguments start with. */
const commandOf = (args: ReadonlyArray<string>) =>
  COMMANDS.filter((c) => c.name.split(" ").every((word, i) => args[i] === word)).sort((a, b) => b.name.length - a.name.length)[0]

describe("the command table", () => {
  test("names each command once, and the help lists them all", () => {
    const names = COMMANDS.map((c) => c.name)
    expect(new Set(names).size).toBe(names.length)
    const help = helpText("sbx")
    for (const c of COMMANDS) expect(help, c.name).toContain(`  ${c.name}${c.args ? ` ${c.args}` : ""}`)
  })

  test("is what the CLI handles: no command without a row, no row without a command", () => {
    const handled = new Set<string>()
    for (const file of ["cli.ts", "cli-main.ts"]) {
      for (const [, name] of source(file).matchAll(/\bcommand === "([a-z][a-z-]*)"/g)) handled.add(name!)
      for (const [, name] of source(file).matchAll(/^ {4}case "([a-z_-]+)":/gm)) handled.add(name!)
    }
    // Not for people: the ssh plugin's own, one the CLI runs on itself, and what a control plane
    // and the machines that use a profile through one ask of each other (control/server.ts).
    for (const internal of ["ssh-proxy", "ssh-forward", "_export-secret", "help", "_records", "_instance", "_provider", "_image", "_connect", "_secret"]) handled.delete(internal)
    const listed = new Set(COMMANDS.map((c) => c.name.split(" ")[0]!))
    expect([...handled].sort()).toEqual([...listed].sort())
  })

  test("help for the first words of several commands is those commands' alone", () => {
    const help = usageText("sbx", ["team", "email"])
    expect(help).toStartWith("usage: sbx team email ...\n")
    expect(help.trim().split("\n").slice(1).map((line) => line.trim().split(" ").slice(0, 3).join(" "))).toEqual(["team email add", "team email rm"])
    // Words that begin nothing: all of the first one's, as before.
    expect(usageText("sbx", ["team", "nope"])).toContain("team merge")
  })

  test("a command that reads prints JSON, and says so in its usage", () => {
    // What these print is text by nature: logs, and the guide itself.
    const text = ["logs", "skill show"]
    for (const c of COMMANDS) {
      if (c.effect === "read" && !text.includes(c.name)) expect(c.json, `${c.name} reads something: give it --json`).not.toBe("no")
      expect(c.args.includes("--json"), `${c.name}: --json in its usage`).toBe(c.json === "flag")
    }
  })
})

describe("the TUI", () => {
  const actions: Action[] = [
    ...sandboxes().flatMap((sandbox) => sandboxActions(sandbox).flatMap((action) => [action, ...(action.forced ? [action.forced] : [])])),
    ...profiles().profiles.flatMap(profileActions),
    newSandbox(profiles(), [])!,
    newProfile([], () => []),
  ]

  test("does nothing an agent cannot: every action is a command", () => {
    expect(actions.length).toBeGreaterThan(10)
    for (const action of actions) {
      const args = action.command((action.asks ?? []).map(() => "x"))
      expect(commandOf(args), `${action.id}: sbx ${args.join(" ")}`).toBeDefined()
    }
  })

  test("reads nothing an agent cannot: each thing it reads is a command with --json", () => {
    // What the TUI gets from outside (TuiDeps in src/tui/app.ts), and the command that gives an
    // agent the same. A new one needs a command of its own, and a row here.
    const reads: Record<string, string | null> = {
      loadSandboxes: "ls",
      loadProfiles: "profile ls",
      check: "ls",
      inspect: "inspect",
      run: null, // runs the commands themselves
      now: null, // the clock
    }
    const deps = /export interface TuiDeps \{([\s\S]*?)\n\}/.exec(source("tui/app.ts"))![1]!
    const members = [...deps.matchAll(/^ {2}(\w+)\??\(/gm)].map((m) => m[1]!)
    expect(members.sort()).toEqual(Object.keys(reads).sort())
    for (const name of Object.values(reads)) if (name) expect(COMMANDS.find((c) => c.name === name)?.json, name).toBe("flag")
    // The TUI's own read of a sandbox goes through that command, not around it.
    expect(source("tui/live.ts")).toContain('"inspect", name, "--json"')
  })

  test("has every key's command in the guide", () => {
    const table = COMMANDS_GUIDE.slice(COMMANDS_GUIDE.indexOf("## What a person does in `sbx tui`"))
    for (const action of actions) {
      expect(table, `the guide's TUI table has no row for ${action.key} (${action.label})`).toContain(`\`${action.key}\``)
      const command = commandOf(action.command((action.asks ?? []).map(() => "x")))!
      expect(table, `${action.label}: sbx ${command.name}`).toContain(`sbx ${command.name}`)
    }
  })
})

describe("the guide", () => {
  test("names every command", () => {
    // The guide's index names each, in a line; `sbx skill show commands` gives every option.
    for (const c of COMMANDS) expect(GUIDE, `the guide does not mention \`sbx ${c.name}\``).toContain(`sbx ${c.name}`)
    for (const c of COMMANDS) expect(COMMANDS_GUIDE, `\`sbx skill show commands\` does not mention \`sbx ${c.name}\``).toContain(`sbx ${c.name}`)
  })

  test("names every command the built-in plugins and providers add", () => {
    // A profile with every plugin that has commands: both networks cannot be on at once.
    const all = (network: "ssh" | "tailscale") =>
      profileInput(
        "p",
        layered(
          {
            profiles: {
              p: {
                modal: { profile: "m" },
                [network]: { enabled: true, tailnet: "example.ts.net" },
                github: { enabled: true },
                aws: { enabled: true },
                models: { openai_base_url: "https://proxy.example/v1", key_secret: "k" },
                codex: { auth: "api-key" },
                codex_app: { enabled: network === "ssh" },
                browse: { enabled: network === "ssh" },
                board: { enabled: true },
                sandbox: { docker: true },
                image: { enabled: true },
                sessions: { enabled: true },
                telemetry: { enabled: true },
              },
            },
          },
          "p",
        ),
      )
    const commands = [...all("ssh").plugins!, ...all("tailscale").plugins!].flatMap((plugin) => (plugin ? (plugin.commands ?? []) : [])).filter((c) => !c.internal)
    // And those a provider adds to a profile that asks for them (nitro's `sbx reserve`).
    const provided = profileInput("p", layered({ profiles: { p: { nitro: { region: "us-west-2", reserve: 1 }, ssh: { enabled: true } } } }, "p")).provider!.commands ?? []
    expect(provided.length).toBeGreaterThan(0)
    const names = [...new Set([...commands, ...provided].map((c) => c.name))]
    expect(names.length).toBeGreaterThan(10)
    for (const name of names) expect(COMMANDS_GUIDE, `\`sbx skill show commands\` does not mention \`sbx ${name}\``).toContain(`sbx ${name}`)
  })

  test("says what `sbx ls --json` holds", () => {
    // Every field in `sbx skill show commands`; the statuses, and where to find the rest, in the guide.
    const fields = COMMANDS_GUIDE.slice(COMMANDS_GUIDE.indexOf("## A sandbox as JSON"), COMMANDS_GUIDE.indexOf("## The gateway"))
    for (const key of Object.keys(sandboxReport(sandboxes()[0]!))) expect(fields, key).toContain(`\`${key}\``)
    const section = GUIDE.slice(GUIDE.indexOf("`sbx ls --json` prints"), GUIDE.indexOf("## Commands"))
    for (const status of ["awake", "asleep", "new", "crashed"]) expect(section, status).toContain(`| \`${status}\` |`)
    expect(section).toContain('`sbx skill show commands`, "A sandbox as JSON"')
  })

  test("is short enough to be read whole in one tool call", () => {
    // Agents' tools cut a command's output at about 30,000 characters.
    expect(GUIDE.length).toBeLessThan(READABLE + 1_000)
    // The long topics print what is in them, and their parts one at a time.
    for (const topic of Object.keys(TOPICS)) if (!["guide", "commands", "config"].includes(topic)) expect(TOPICS[topic]!().length, topic).toBeLessThan(29_000)
  })

  test("a long topic is read in parts, each short enough", () => {
    expect(guideAbout("config", ["sleep.keep_awake"])).toContain("| `keep_awake` |")
    expect(guideAbout("config", ["what stays with the person"])).toContain("**Credentials.**")
    expect(guideAbout("commands", ["webhook", "add"])).toContain("sbx webhook add NAME")
    expect(guideAbout("config", ["nothingcalledthis"])).toBe("")
    for (const section of new Set(Object.keys(ABOUT).map((key) => key.split(".")[0]!))) expect(guideAbout("config", [section])!.length, section).toBeLessThan(29_000)
  })

  test("only points at topics that exist, and the installed stub at the guide", () => {
    for (const text of [...Object.keys(TOPICS).map((topic) => guide(topic)!), STUB]) {
      for (const [, topic] of text.matchAll(/sbx skill show ([a-z]+)/g)) expect(Object.keys(TOPICS), topic).toContain(topic!)
    }
    expect(STUB).toContain("`sbx skill show`")
    expect(Object.keys(TOPICS)).toEqual(["guide", "commands", "profiles", "schedules", "webhooks", "images", "config"])
    // Each topic is named in the guide, where an agent learns it is there.
    for (const topic of Object.keys(TOPICS)) if (topic !== "guide") expect(GUIDE, topic).toContain(`| \`${topic}\` |`)
  })

  test("has no placeholder left in it", () => {
    for (const topic of Object.keys(TOPICS)) expect(guide(topic)).not.toMatch(/\{\{|\}\}|undefined/)
  })

  test("is installed into agents by `sbx skill setup` and by nothing else", () => {
    // Writing into a coding agent's own configuration is for a person to ask for. No other
    // command, no plugin and no install script does it; `sbx doctor` only reads the state.
    const files = [...new Bun.Glob("**/*.ts").scanSync(SRC)].filter((file) => !file.startsWith("skill/"))
    const using = files.filter((file) => /skill\/(install|index)\.ts/.test(source(file))).sort()
    expect(using).toEqual(["cli-main.ts", "cli.ts"])
    expect([...source("cli-main.ts").matchAll(/.*skill\/install\.ts.*/g)].map(([line]) => line.trim())).toEqual(['const { status } = await import("./skill/install.ts")'])
    expect([...source("cli.ts").matchAll(/.*skill\/index\.ts.*/g)].every(([line]) => /command === "(skill|version|--version)"/.test(line))).toBe(true)
    const scripts = JSON.parse(readFileSync(join(SRC, "..", "package.json"), "utf8")).scripts ?? {}
    for (const hook of ["preinstall", "install", "postinstall", "prepare"]) expect(scripts[hook], hook).toBeUndefined()
    expect(GUIDE).toContain("only when the person asked for it")
    // Suggested, though: to a person who reads the help, and by an agent that is asked.
    expect(helpText("sbx")).toContain("`sbx skill setup`, once per machine")
    expect(GUIDE).toContain("Suggest it, once, when they ask")
  })
})

describe("the settings", () => {
  test("each has a line saying what it is for, and nothing is described that does not exist", () => {
    expect(Object.keys(ABOUT).sort()).toEqual([...defaultKeys(), ...BEYOND_DEFAULTS].sort())
    for (const [key, about] of Object.entries(ABOUT)) expect(about.length, key).toBeGreaterThan(10)
  })

  test("are all in the configuration guide, with their defaults", () => {
    for (const key of Object.keys(ABOUT)) {
      const [section] = key.split(".")
      expect(CONFIG_GUIDE, key).toContain(`### [${section}]`)
      expect(CONFIG_GUIDE, key).toContain(`| \`${key.slice(section!.length + 1)}\` |`)
    }
    expect(CONFIG_GUIDE).toContain("| `memory` | `8192` |")
    expect(CONFIG_GUIDE).toContain("| `ignore` | `[]` |")
  })

  test("what is yours to set in a shared profile is something `profile set` knows", () => {
    for (const key of MACHINE_ONLY) expect(SETTABLE, key).toContain(key)
    for (const key of MACHINE_ONLY) expect(CONFIG_GUIDE, key).toContain(`\`${key}\``)
  })

  test("a mistyped one is answered with the one that was meant, not with one that only looks alike", () => {
    expect(meantSetting("sandbox.memroy", SETTABLE)).toBe(" Did you mean sandbox.memory?")
    expect(meantSetting("sandbox.mem", SETTABLE)).toBe(" Did you mean sandbox.memory?")
    expect(meantSetting("slep.idle_minutes", SETTABLE)).toBe(" Did you mean sleep.idle_minutes?")
    expect(meantSetting("sandbox.app", SETTABLE)).toBe("")
    // Two settings are not alike for being in sections with similar names.
    expect(meantSetting("repo.app", SETTABLE)).not.toContain("rex.app")
    // The right key in no section at all: said with the section it belongs to.
    expect(meantSetting("docker", SETTABLE)).toBe(" Did you mean sandbox.docker?")
    // ... unless two sections have one of that name (sandbox.memory, edge.memory).
    expect(meantSetting("memory", SETTABLE)).toBe("")
    expect(meantSetting("share", SETTABLE)).toBe(" Did you mean shared?")
  })
})

describe("the CLI, as an agent runs it", () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "sbx-agent-")))
  const config = join(home, "config")
  mkdirSync(config)
  const write = (text: string) => writeFileSync(join(config, "config.toml"), text)
  const GOOD = 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.sandbox]\nrepo = "acme/app"\n'
  write(GOOD)
  const env = { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" }
  const exitOf = (...args: string[]) => Bun.spawn([process.execPath, join(SRC, "cli.ts"), ...args], { cwd: home, env, stdin: "ignore", stdout: "ignore", stderr: "ignore" }).exited
  const sbx = (...args: string[]) => {
    const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], { cwd: home, encoding: "utf8", env })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
  }

  test("what it is and where things are need no configuration", () => {
    expect(sbx("version", "--json").json()).toMatchObject({ name: "sbxctl", version: expect.any(String) })
    expect(sbx("config", "path", "--json").json()).toEqual({
      configDir: config, configToml: join(config, "config.toml"), files: [{ path: join(config, "config.toml"), kind: "toml", whose: "yours" }],
      stateDir: join(home, "state"), profilesDir: join(config, "profiles"),
    })
    const shown = sbx("skill", "show")
    expect(shown.code).toBe(0)
    expect(shown.stdout).toBe(GUIDE)
    expect(sbx("skill", "show", "config", "--all").stdout).toBe(CONFIG_GUIDE)
    expect(sbx("skill", "show", "nope").code).toBe(2)
  })

  test("the sandboxes and the profiles are JSON on stdout, and nothing else is", () => {
    const ls = sbx("ls", "--json")
    expect(ls.code).toBe(0)
    expect(ls.json()).toEqual({ sandboxes: [] })
    const listed = sbx("profile", "ls", "--json")
    expect(listed.json()).toEqual({
      defaultProfile: "work",
      profiles: [{ name: "work", provider: "Modal m/dev", providers: [{ name: "modal", description: "Modal m/dev" }], plugins: ["ssh", "codex", "claude", "antigravity", "lazyvim", "t3", "rex", "sleep"], defaultRepo: "acme/app", sandboxes: 0 }],
    })
    expect(sbx("preview", "ls", "--json", "--local").code).not.toBe(0) // an option that does not exist is refused, not ignored
  })

  test("every command is listed, with the ones the profile's plugins add", () => {
    const { commands, profile, pluginCommands } = sbx("commands", "--json").json()
    expect(commands).toEqual(JSON.parse(JSON.stringify(COMMANDS)))
    expect(profile).toBe("work")
    expect(pluginCommands.map((c: { name: string }) => c.name)).toContain("ssh")
    expect(pluginCommands.find((c: { name: string }) => c.name === "ssh-proxy")).toBeUndefined()
    expect(sbx("commands").stdout).toContain("from profile work's plugins\n  ssh NAME [-- COMMAND...]")
  })

  test("a setting's line says what it is for", () => {
    const { sections } = sbx("profile", "settings", "work", "--json").json()
    const memory = sections.find((s: { name: string }) => s.name === "sandbox").entries.find((e: { key: string }) => e.key === "memory")
    // `setting` is the name `profile set` takes: what an agent looks a setting up by.
    expect(memory).toEqual({ setting: "sandbox.memory", key: "memory", value: 8192, from: "default", changeable: true, about: ABOUT["sandbox.memory"] })
  })

  test("config check says what is wrong before anything is made from it", () => {
    expect(sbx("config", "check", "--json").json()).toMatchObject({ ok: true, defaultProfile: "work", profiles: [{ name: "work", ok: true }], problems: [] })

    write(`${GOOD}memroy = 16384\n\n[profiles.work.slep]\nidle_minutes = 5\n\n[profiles.work.repo.app]\npanes = []\npane = []\n\n[profiles.lab.tailscale]\nenabled = true\n`)
    const report = sbx("config", "check", "--json")
    expect(report.code).toBe(1)
    const { ok, problems, profiles: checked } = report.json()
    expect(ok).toBe(false)
    expect(checked).toEqual([{ name: "work", ok: true }, { name: "lab", ok: false, error: expect.stringContaining("needs Modal credentials") }])
    expect(problems.map((p: { level: string; setting?: string; profile?: string }) => [p.level, p.profile, p.setting])).toEqual([
      ["warning", "work", "sandbox.memroy"],
      ["warning", "work", "slep"],
      ["warning", "work", "repo.app.pane"],
      ["error", "lab", undefined],
    ])
    expect(problems[0].message).toContain("Did you mean memory?")
    expect(problems[1].message).toContain("Did you mean sleep?")
    expect(sbx("config", "check").stdout).toContain("not ok")

    // A setting written by a name it had before still works, so it is not one of them.
    write(`${GOOD.replace('profile = "m"\n', 'profile = "m"\naws_profile = "me"\n')}\n[profiles.work.agents]\ncodex = false\n\n[profiles.work.models]\ncodex_auth = "api-key"\n\n[profiles.work.editor]\nnvim = false\n`)
    expect(sbx("config", "check", "--json").json().problems.map((p: { setting?: string }) => p.setting)).toEqual(["editor.nvim"])

    write("default_profile = \n")
    expect(sbx("config", "check", "--json").json().problems[0]).toMatchObject({ level: "error", message: expect.stringContaining("is not valid TOML") })

    write(GOOD.replace('"work"', '"wrok"'))
    expect(sbx("config", "check", "--json").json().problems).toEqual([{ level: "error", setting: "default_profile", message: "default_profile names wrok, and there is no such profile (there is work)" }])
    write(GOOD)
  })

  test("a repo's config that is not trusted is said, and is not a problem with the configuration", () => {
    const repo = join(home, "repo")
    mkdirSync(join(repo, ".sbxctl"), { recursive: true })
    spawnSync("git", ["init", "-q", repo])
    writeFileSync(join(repo, ".sbxctl", "config.toml"), '[profiles.app]\nextends = "work"\n')
    const inRepo = (...args: string[]) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], { cwd: repo, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: config, SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" } })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr }
    }
    const report = JSON.parse(inRepo("config", "check", "--json").stdout)
    expect(report.ok).toBe(true)
    expect(report.files[1]).toEqual({ path: join(repo, ".sbxctl", "config.toml"), kind: "toml", whose: "repo", trust: "new" })
    expect(JSON.parse(inRepo("profile", "ls", "--json").stdout).untrusted).toBe(join(repo, ".sbxctl", "config.toml"))
    // What makes or changes something stops, and says whose turn it is.
    const up = inRepo("up", "x", "--no-open", "--json")
    expect(up.code).toBe(1)
    expect(up.stdout).toBe("")
    expect(up.stderr).toContain("this machine has not been told to trust")
    // What says how to drive sbx never does.
    expect(inRepo("skill", "show").code).toBe(0)
    expect(inRepo("commands", "--json").code).toBe(0)
    expect(inRepo("version", "--json").code).toBe(0)
  })

  test("profile set keeps every file it changes: two changes in one instant, two copies", () => {
    const { readdirSync, rmSync } = require("node:fs") as typeof import("node:fs")
    const copies = () => readdirSync(config).filter((file) => file.startsWith("config.toml.bak-"))
    for (const copy of copies()) rmSync(join(config, copy))
    expect(sbx("profile", "set", "work", "sandbox.cpu", "2").code).toBe(0)
    expect(sbx("profile", "set", "work", "sandbox.cpu", "8").code).toBe(0)
    expect(copies().length).toBe(2)
    expect(copies().map((copy) => readFileSync(join(config, copy), "utf8")).sort()).toEqual([GOOD, `${GOOD}cpu = 2\n`].sort())
    for (const copy of copies()) rmSync(join(config, copy))
    write(GOOD)
  })

  test("profile set says what it did as JSON, and whether anything changed", () => {
    const set = sbx("profile", "set", "work", "sandbox.memory", "16384", "--json")
    const { copy, ...rest } = set.json()
    expect(rest).toEqual({ profile: "work", setting: "sandbox.memory", value: 16384, changed: true, file: join(config, "config.toml") })
    expect(readFileSync(copy, "utf8")).toBe(GOOD)
    expect(sbx("profile", "set", "--json", "work", "sandbox.memory", "16384").json()).toEqual({ profile: "work", setting: "sandbox.memory", value: 16384, changed: false, file: join(config, "config.toml") })
    expect(sbx("profile", "unset", "work", "sandbox.memory", "--json").json()).toMatchObject({ setting: "sandbox.memory", value: null, changed: true })
    expect(readFileSync(join(config, "config.toml"), "utf8")).toBe(GOOD)
  })

  test("an option a command does not have is refused, not passed over", () => {
    // Each of these would otherwise look as if it had worked, with nothing to read.
    for (const args of [["setup", "x"], ["pair", "x"], ["logs", "x"], ["trust"], ["profile", "ls"], ["config", "path"], ["skill", "status"], ["version"], ["commands"]]) {
      const r = sbx(...args, "--jsno")
      expect(r.code, args.join(" ")).toBe(2)
      expect(r.stdout, args.join(" ")).toBe("")
    }
    // Before the `--` of `run` there is the sandbox and nothing of the command's.
    expect(sbx("run", "x", "--jsno", "--", "true").code).toBe(2)
    expect(sbx("run", "--jsno", "x", "--", "true").code).toBe(2)
    expect(sbx("run", "--cwd", "/work", "x", "true").code).toBe(1)
    expect(sbx("run", "x", "--timeout", "0", "--", "true").code).toBe(1)
    expect(sbx("run", "x", "--timeout", "abc", "--", "true").code).toBe(1)
    expect(sbx("run", "x", "--cwd", "", "--", "true").code).toBe(1)
    // `run` is the one that takes any words: they are the command for the sandbox.
    for (const c of COMMANDS.filter((c) => c.json === "no" && c.effect === "change" && c.name !== "run")) {
      const r = sbx(...c.name.split(" "), "x", "--json")
      expect(r.code, `${c.name} --json`).toBe(2)
    }
  })

  test("profile set refuses a setting that does not exist instead of writing one that does nothing", () => {
    const refused = sbx("profile", "set", "work", "sandbox.memroy", "16384")
    expect(refused.code).toBe(1)
    expect(refused.stderr).toContain("there is no setting sandbox.memroy. Did you mean sandbox.memory?")
    expect(readFileSync(join(config, "config.toml"), "utf8")).toBe(GOOD)

    // One that is already in the file is listed as unknown, and `unset` takes it out.
    write(`${GOOD}memroy = 1\n`)
    const sandbox = sbx("profile", "settings", "work", "--json").json().sections.find((s: { name: string }) => s.name === "sandbox")
    expect(sandbox.entries.filter((e: { unknown?: boolean }) => e.unknown).map((e: { key: string }) => e.key)).toEqual(["memroy"])
    expect(sbx("profile", "settings", "work").stdout).toMatch(/memroy = 1 +yours {2}\(not a setting sbx knows: ignored\)/)
    expect(sbx("profile", "unset", "work", "sandbox.memroy").code).toBe(0)
    expect(readFileSync(join(config, "config.toml"), "utf8")).toBe(GOOD)

    // Every setting can be named: ones with a digit in them, and a repo's own table.
    expect(sbx("profile", "set", "work", "t3.app", "false").code).toBe(0)
    expect(sbx("profile", "set", "work", "sandbox.t3_version", "0.9.1").code).toBe(0)
    expect(sbx("profile", "set", "work", "repo.app", '{ panes = [{ label = "dev", command = "./dev.sh" }] }').code).toBe(0)
    expect(sbx("profile", "set", "work", "sleep.load", "--", "-1").code).toBe(0)
    const written = readFileSync(join(config, "config.toml"), "utf8")
    expect(written).toContain("[profiles.work.t3]\napp = false\n")
    expect(written).toContain('t3_version = "0.9.1"')
    expect(written).toContain('[profiles.work.repo]\napp = { panes = [{ label = "dev", command = "./dev.sh" }] }')
    expect(written).toContain("load = -1")
    expect(sbx("config", "check", "--json").json().ok).toBe(true)
    // What `profile set` can't reach says where it is written instead.
    expect(sbx("profile", "set", "work", "mcp.servers.linear.url", "https://x.example/mcp").stderr).toContain("mcp.servers is a table of tables: write [profiles.work.mcp.servers.linear] in the file itself")
    // A mistyped key with a dash in it can still be taken out.
    write(`${GOOD}idle-minutes = 5\n`)
    expect(sbx("profile", "unset", "work", "sandbox.idle-minutes").code).toBe(0)
    expect(readFileSync(join(config, "config.toml"), "utf8")).toBe(GOOD)

    expect(sbx("profile", "set", "work", "sandbox.ports", '[{ name = "web", port = 3000 }]').code).toBe(0)
    expect(sbx("profile", "set", "work", "state.provider", "aws").code).toBe(0)
    expect(readFileSync(join(config, "config.toml"), "utf8")).toContain('ports = [{ name = "web", port = 3000 }]')
    expect(sbx("config", "check", "--json").json().ok).toBe(true)
    write(GOOD)
  })

  test("making, stopping and removing a sandbox each print their result as JSON, and nothing else on stdout", () => {
    // A configuration of its own, as code, on the tests' in-memory provider. Each run of the CLI
    // is a new process with a new provider, so the instance `up` made is gone for the next one.
    const dir = join(home, "lifecycle")
    mkdirSync(dir)
    writeFileSync(
      join(dir, "sbxctl.config.ts"),
      `import { defineConfig } from "sbxctl"\nimport { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}\nexport default defineConfig({ profiles: { test: { provider: fakeProvider().definition, plugins: [] } } })\n`,
    )
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], { cwd: home, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" } })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr }
    }
    const up = run("up", "api", "--no-open", "--json")
    expect(up.code).toBe(0)
    expect(JSON.parse(up.stdout)).toEqual({ sandbox: expect.objectContaining({ name: "api", profile: "test", status: "awake", workdir: "/work/work" }), urls: [] })
    // What `up` prints for people is still said, on stderr.
    expect(up.stderr).toContain("api: sb-1")
    expect(Object.keys(JSON.parse(up.stdout).sandbox)).toEqual(Object.keys(JSON.parse(run("ls", "--local", "--json").stdout).sandboxes[0]))
    expect(JSON.parse(run("sleep", "api", "--json").stdout).sandbox.name).toBe("api")
    const removed = run("rm", "api", "--json")
    expect(JSON.parse(removed.stdout)).toEqual({ removed: ["api"] })
    expect(JSON.parse(run("ls", "--local", "--json").stdout)).toEqual({ sandboxes: [] })
    // Without --json, as before: what people read is on stdout.
    expect(run("up", "web", "--no-open").stdout).toContain("web: sb-1")
    // Several repos, and its repos read and changed as JSON.
    const many = run("up", "multi", "--repo", "acme/web", "--repo", "acme/api#fix", "--no-open", "--json")
    expect(JSON.parse(many.stdout).sandbox).toMatchObject({ repo: "https://github.com/acme/web", repos: ["https://github.com/acme/api#fix"], workdir: "/work/web" })
    expect(JSON.parse(run("repos", "multi", "--json").stdout)).toEqual({ sandbox: "multi", repo: "https://github.com/acme/web", own: ["https://github.com/acme/api#fix"], repos: ["https://github.com/acme/api#fix"] })
    const dropped = run("repos", "multi", "--rm", "api", "--add", "acme/docs", "--json")
    expect(JSON.parse(dropped.stdout)).toMatchObject({ own: ["https://github.com/acme/docs"], added: ["https://github.com/acme/docs"], removed: ["https://github.com/acme/api#fix"] })
    const plan = JSON.parse(run("plan", "later", "--repo", "acme/web", "--repo", "acme/api", "--json").stdout)
    expect([plan.repo, plan.repos]).toEqual(["https://github.com/acme/web", ["https://github.com/acme/api"]])
  })

  test("run options (--cwd, --timeout, --stdin) and up --wait-setup work end-to-end through the CLI", () => {
    const dir = join(home, "run-and-wait")
    mkdirSync(dir)
    writeFileSync(
      join(dir, "sbxctl.config.ts"),
      `import { defineConfig, SandboxProvider } from "sbxctl"\n` +
        `import { Effect, Layer } from ${JSON.stringify(import.meta.resolve("effect"))}\n` +
        `import { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}\n` +
        `const p = fakeProvider({ exec: (cmd) => {\n` +
        `  if (cmd.includes("/run/sbx/setup-done")) return { stdout: "done\\n" + (process.env.TEST_SETUP_EXIT ?? "0") + "\\n" }\n` +
        `  if (cmd.includes("/var/log/sbx-setup.log")) return { stdout: "setup line 1\\n" }\n` +
        `} })\n` +
        `const base = Effect.runSync(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(p.definition.layer)))\n` +
        `const layer = Layer.succeed(SandboxProvider, {\n` +
        `  ...base,\n` +
        `  find: (id) => Effect.map(base.find(id), (found) => found ?? (id === "sb-1" ? {\n` +
        `    id,\n` +
        `    exec: (command, opts) => Effect.sync(() => {\n` +
        `      const out = JSON.stringify({ cmd: command, stdin: opts?.stdin ?? null, timeout: opts?.timeoutSeconds ?? null }) + "\\n"\n` +
        `      opts?.onStdout?.(out)\n` +
        `      return { code: 0, stdout: out, stderr: "" }\n` +
        `    }),\n` +
        `    alive: Effect.succeed(true),\n` +
        `    snapshot: Effect.succeed("im-1"),\n` +
        `    terminate: Effect.void,\n` +
        `    tunnelUrl: () => Effect.die("unused"),\n` +
        `    connectToken: () => Effect.die("unused"),\n` +
        `    sidecarExec: () => Effect.die("unused"),\n` +
        `  } : null)),\n` +
        `})\n` +
        `export default defineConfig({ profiles: { test: { provider: { ...p.definition, layer }, plugins: [] } } })\n`,
    )
    const runWith = (args: string[], opts: { input?: string; setupExit?: string } = {}) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
        cwd: home, encoding: "utf8",
        ...(opts.input !== undefined ? { input: opts.input } : {}),
        env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", ...(opts.setupExit ? { TEST_SETUP_EXIT: opts.setupExit } : {}) },
      })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr }
    }

    const upOk = runWith(["up", "api", "--wait-setup", "--no-open", "--json"])
    expect(upOk.code).toBe(0)
    expect(upOk.stderr).toContain("waiting for setup scripts on api")
    expect(upOk.stderr).toContain("setup scripts succeeded")
    expect(JSON.parse(upOk.stdout).sandbox.status).toBe("awake")

    const upFail = runWith(["up", "bad", "--wait-setup", "--no-open", "--json"], { setupExit: "4" })
    expect(upFail.code).toBe(1)
    expect(upFail.stdout).toBe("")
    expect(upFail.stderr).toContain("setup scripts failed (exit 4)")

    // Options after NAME and before NAME both locate the sandbox and forward cwd/timeout/stdin.
    const r1 = runWith(["run", "api", "--cwd", "/work/app", "--timeout", "42", "--stdin", "--", "probe-echo --flag"], { input: "hello stdin\n" })
    expect(r1.code).toBe(0)
    expect(JSON.parse(r1.stdout)).toEqual({ cmd: "cd '/work/app' || exit $?\nprobe-echo --flag", stdin: "hello stdin\n", timeout: 42 })

    const r2 = runWith(["run", "--cwd", "/work/other", "--timeout", "15", "api", "--", "probe-echo", "two words"])
    expect(r2.code).toBe(0)
    expect(JSON.parse(r2.stdout)).toEqual({ cmd: "cd '/work/other' || exit $?\n'probe-echo' 'two words'", stdin: null, timeout: 15 })
  })

  test("a profile with several providers: a new sandbox goes where it is asked to, and a command finds it there by itself", () => {
    const dir = join(home, "several")
    mkdirSync(dir)
    writeFileSync(
      join(dir, "sbxctl.config.ts"),
      `import { defineConfig } from "sbxctl"\nimport { fakeProvider } from ${JSON.stringify(join(import.meta.dir, "fake-provider.ts"))}\n` +
        `const one = fakeProvider({ name: "one", description: "Fake one" }).definition\nconst two = fakeProvider({ name: "two", description: "Fake two" }).definition\n` +
        `export default defineConfig({ profiles: { test: { provider: one, providers: [two], plugins: [] }, other: { provider: one, plugins: [] } } })\n`,
    )
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], { cwd: home, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: dir, SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" } })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr, json: <T = any>(): T => JSON.parse(r.stdout) as T }
    }
    const listed = () => Object.fromEntries((run("ls", "--local", "--json").json().sandboxes as Array<{ name: string; provider: string; status: string }>).map((s) => [s.name, `${s.status} on ${s.provider}`]))

    // The configuration says which there are, its own first.
    const profile = run("profile", "ls", "--json").json().profiles[0]
    expect(profile).toMatchObject({ provider: "Fake one", providers: [{ name: "one", description: "Fake one" }, { name: "two", description: "Fake two" }] })
    expect(run("profile", "ls").stdout).toContain("Fake one (or two)")

    // Nothing is made on a provider the profile does not have.
    const nope = run("up", "a", "--provider", "three", "--no-open", "--json")
    expect([nope.code, nope.stdout, nope.stderr]).toEqual([1, "", 'sbx: profile test has no provider called "three": --provider is one or two\n'])
    expect(run("plan", "a", "--json").json().provider).toBe("Fake one")
    expect(run("plan", "a", "--provider", "two", "--json").json().provider).toBe("Fake two")

    expect(run("up", "a", "--no-open", "--json").json().sandbox).toMatchObject({ name: "a", provider: "one" })
    expect(run("up", "b", "--provider", "two", "--no-open", "--json").json().sandbox).toMatchObject({ name: "b", provider: "two" })
    expect(listed()).toEqual({ a: "awake on one", b: "awake on two" })
    expect(run("ls", "--local").stdout).toMatch(/NAME +PROFILE +ON +STATUS[^\n]*\na +test +one +awake[^\n]*\nb +test +two +awake/)

    // Later commands need no --provider, and one that names another provider is refused.
    expect(run("plan", "b", "--json").json().provider).toBe("Fake two")
    // (Each run is a new process, where the fake's instance is gone: what matters is which provider was asked.)
    expect(run("sleep", "b", "--json").json().sandbox).toMatchObject({ name: "b", provider: "two" })
    const moved = run("up", "b", "--provider", "one", "--no-open")
    expect([moved.code, moved.stderr]).toEqual([1, "sbx: b runs on two, not one: a sandbox stays on the provider it was made on\n"])
    expect(run("up", "b", "--provider", "two", "--no-open", "--json").json().sandbox).toMatchObject({ provider: "two", status: "awake" })

    // The profile is checked on each; whether it is ready is about its own.
    const doctor = run("doctor", "--json")
    expect(doctor.json()).toMatchObject({ profile: "test", provider: "Fake one", ready: true, otherProviders: [{ name: "two", provider: "Fake two", ready: true, findings: [{ level: "ok", label: "Fake two: credentials work" }] }] })
    expect(run("doctor").stdout).toContain("with --provider two: Fake two\n  ok   Fake two: credentials work\n")
    const only = run("doctor", "--provider", "two", "--json").json()
    expect([only.provider, only.otherProviders]).toEqual(["Fake two", undefined])

    // Several at once, each through its own.
    // One of another profile too; with -p, one that is not of it is refused before any is removed.
    expect(run("up", "c", "-p", "other", "--no-open", "--json").json().sandbox).toMatchObject({ name: "c", profile: "other" })
    const mixed = run("rm", "a", "c", "-p", "test", "--force")
    expect([mixed.code, mixed.stderr]).toEqual([1, "sbx: c belongs to profile other, not test\n"])
    expect(Object.keys(listed())).toEqual(["a", "b", "c"])
    expect(run("rm", "a", "b", "c", "--force", "--json").json()).toEqual({ removed: ["a", "b", "c"] })
    expect(listed()).toEqual({})

    // A command that is about no provider refuses the option.
    const ls = run("ls", "--provider", "two")
    expect([ls.code, ls.stderr]).toEqual([2, expect.stringContaining("sbx: ls takes no --provider")])
  })

  test("--help on a command says how that command is used", async () => {
    const settings = sbx("profile", "settings", "--help").stdout
    expect(settings).toStartWith("usage: sbx profile settings NAME [--json]\n  every setting, where it comes from, and which are yours to change\n")
    // The fields of its --json, which are guessed when nothing says them.
    expect(settings).toMatch(/--json prints .*sections: \[\{ name, entries: \[\{ setting, key, value, from/)
    expect(sbx("ls", "--help").stdout).toMatch(/--json prints .*\{ sandboxes: \[\{ name, profile, status: "new"\|"awake"/)
    expect(sbx("up", "-h").stdout).toStartWith("usage: sbx up NAME [--no-open] [--repo URL]")
    expect(sbx("profile", "--help").stdout).toContain("  profile set NAME SECTION.KEY VALUE [--team] [--json]")
    // Every command, a few at a time: one after another they take longer than a test may.
    // Some 100 starts of sbx: 8 s on a quiet runner, over 15 on a busy one.
    const waiting = [...COMMANDS]
    const helped = async () => {
      for (let c = waiting.shift(); c; c = waiting.shift()) expect(await exitOf(...c.name.split(" "), "--help"), c.name).toBe(0)
    }
    await Promise.all(Array.from({ length: 8 }, helped))
    // A plugin's command too, without running it.
    const plugin = (JSON.parse(sbx("commands", "--json").stdout).pluginCommands as Array<{ name: string; summary: string }>)[0]!
    const help = sbx(...plugin.name.split(" "), "--help")
    expect([help.code, help.stdout]).toEqual([0, expect.stringContaining(`usage: sbx ${plugin.name}`)])
    expect(help.stdout).toContain(plugin.summary)
    // What follows the `--` of `run`, or its sandbox, is the sandbox's own.
    expect(sbx("run", "x", "--", "ls", "--help").stderr).toContain("no sandbox named x")
    expect(sbx("run", "--help").stdout).toBe("usage: sbx run NAME [--cwd DIR] [--timeout SECONDS] [--env K=V] [--user USER] [--stdin] -- COMMAND...\n  run a command in a sandbox (stdout streams as it runs; --env sets environment variables, --user runs as USER, --stdin forwards standard input)\n")
    expect(sbx("run", "x", "--cwd", "/work", "--help", "--", "ls").stdout).toStartWith("usage: sbx run NAME [--cwd DIR]")
    // After the sandbox's name without `--`: still sbx's help, and a dash-word that is not run's is refused.
    expect(sbx("run", "x", "--help").stdout).toStartWith("usage: sbx run NAME [--cwd DIR]")
    const odd = sbx("run", "x", "-la")
    expect([odd.code, odd.stderr]).toEqual([2, "sbx: -la is not an option of run here: its options go before --, and a command that starts with a dash goes after it (sbx run NAME [--cwd DIR] [--timeout SECONDS] [--env K=V] [--user USER] [--stdin] -- COMMAND...)\n"])
    // An option it does not have: the command's usage, not advice about dashes.
    expect(sbx("ls", "--jsno").stderr).toBe("sbx: Unknown option '--jsno'\nusage: sbx ls [--tag KEY[=VALUE]] [--local] [--ephemeral] [--all] [--json]\n  all sandboxes, every profile (shared ones: everyone's); hides ephemeral ones unless --ephemeral (only ephemeral) or --all (both); with --tag only those that have the tag KEY, or have it as VALUE (several: all of them)\n")
  }, 60_000)

  test("a command that does not exist exits 2 and says what there is", () => {
    const unknown = sbx("lss")
    expect(unknown.code).toBe(2)
    expect(unknown.stderr).toBe('sbx: unknown command "lss". Did you mean ls? `sbx commands` lists every command, with those of profile work\'s plugins\n')
    expect(unknown.stdout).toBe("")
    // As a shell does when a variable holding a whole command line is not split.
    expect(sbx("ls --json").stderr).toContain("It was given as one word")
    const option = sbx("ls", "--jsno")
    expect(option.code).toBe(2)
    expect(option.stdout).toBe("")
    // A command of a plugin the profile has not turned on says which setting turns it on.
    const off = sbx("image", "bake")
    expect(off.code).toBe(2)
    expect(off.stderr).toBe("sbx: `sbx image` comes with the image plugin, which is off in profile work: `sbx profile set work image.enabled true` turns it on, which is the person's decision\n")
  })
})

describe("a plugin's command and --help", () => {
  test("-h after -- is the sandbox's command, not a request for help", () => {
    const home = mkdtempSync(join(tmpdir(), "sbx-dash-h-"))
    mkdirSync(join(home, "config"))
    writeFileSync(join(home, "config", "config.toml"), '[profiles.work.modal]\nprofile = "m"\n[profiles.work.ssh]\nenabled = true\n')
    const sbx = (...args: string[]) =>
      spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], { cwd: home, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" } })
    const ran = sbx("ssh", "api", "--no-wake", "--", "df", "-h", "/")
    expect(ran.stdout).not.toContain("usage:")
    expect(ran.stderr).toContain("api")
    expect(ran.status).not.toBe(0)
    expect(sbx("ssh", "--help").stdout).toContain("usage: sbx ssh NAME [-- COMMAND...] [--no-wake]")
  })
})
