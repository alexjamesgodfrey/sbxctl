/**
 * The sleep plugin: its options, the rule that runs inside the sandbox (verdict.sh, on top of the
 * core's activity report), and the broker's side of it for `sbx reap`.
 *
 * The shell scripts are run for real, under this machine's bash, against a temp directory that
 * stands in for /run/sbx and /var/lib/sbx.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Activity, Capability, GuestContribution, Instance, ProfileContext, SandboxContext } from "../src/core/plugin.ts"
import { sleep, type SleepOptions } from "../src/plugins/sleep/index.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-sleep-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const CORE = join(import.meta.dir, "../src/core/guest")
const PLUGIN = join(import.meta.dir, "../src/plugins/sleep/guest")
const has = (tool: string, ...args: string[]) => spawnSync(tool, args, { stdio: "ignore" }).status === 0

const context = (capabilities: ReadonlyArray<Capability> = ["snapshots", "snapshots.onExit"], settings = { idleMinutes: 30, timeoutHours: 24 }) =>
  ({ settings, provider: { name: "fake", capabilities: new Set(capabilities) }, sandbox: { name: "api" }, registry: { agents: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } } }) as unknown as SandboxContext
const guest = (options: SleepOptions = {}, ctx = context()) => sleep(options).guest!(ctx) as GuestContribution

// ---------------------------------------------------------------- options

describe("options", () => {
  test("by default: the profile's idle time, nothing left out, and a sandbox that sleeps by itself", () => {
    const g = guest()
    expect(g.env).toEqual({
      SBX_SLEEP_IDLE_SECONDS: "1800",
      SBX_SLEEP_IGNORE: "",
      SBX_SLEEP_LIFETIME_SECONDS: String(24 * 3600 - 40 * 60),
      SBX_SLEEP_CHECK_SECONDS: "60",
      SBX_SLEEP_SELF: "1",
    })
    expect(g.files!.map((f) => [f.path, f.mode])).toEqual([["/run/sbx/sleep/verdict.sh", "700"], ["/run/sbx/sleep/watchdog.sh", "700"]])
    expect(g.steps!.map((s) => `${s.kind}:${s.name}`)).toEqual(["post:sleep"])
    // The watchdog is started detached, or it would end with the boot's own steps.
    expect(g.steps![0]!.script).toContain("setsid nohup /run/sbx/sleep/watchdog.sh")
  })

  test("its own idle time, sources to leave out, and how often to check", () => {
    const g = guest({ idleMinutes: 7.5, ignore: ["pane:dev", "tty:*"], checkSeconds: 20 })
    expect(g.env).toMatchObject({ SBX_SLEEP_IDLE_SECONDS: "450", SBX_SLEEP_IGNORE: "pane:dev tty:*", SBX_SLEEP_CHECK_SECONDS: "20" })
  })

  test("a sandbox only sleeps by itself where exiting leaves a snapshot, and when allowed to", () => {
    expect(guest({}, context(["snapshots"])).env!.SBX_SLEEP_SELF).toBe("0")
    expect(guest({ self: false }).env!.SBX_SLEEP_SELF).toBe("0")
  })

  test("it goes before the broker would at the lifetime limit, also with a short lifetime", () => {
    expect(guest({}, context(undefined, { idleMinutes: 30, timeoutHours: 1 })).env!.SBX_SLEEP_LIFETIME_SECONDS).toBe(String(3600 - 900))
  })

  test("load and conditions of your own become probes", () => {
    const g = guest({ load: 1.5, keepAwake: [{ name: "training", command: "pgrep -f train.py" }] })
    const probes = g.steps!.filter((s) => s.kind === "activity")
    expect(probes.map((s) => s.name)).toEqual(["training", "load"])
    expect(probes[0]!.script).toContain("if (\npgrep -f train.py\n) >/dev/null 2>&1; then echo busy; fi")
    expect(probes[1]!.script).toContain("$2 + 0 >= 1.5")
  })

  test("a condition of your own says busy exactly while its command succeeds", () => {
    const [yes, no] = guest({ keepAwake: [{ name: "yes", command: "echo noise; true" }, { name: "no", command: "exit 3" }] }).steps!.filter((s) => s.kind === "activity")
    expect(spawnSync("bash", ["-c", yes!.script], { encoding: "utf8" }).stdout).toBe("busy\n")
    expect(spawnSync("bash", ["-c", no!.script], { encoding: "utf8" }).stdout).toBe("")
  })

  test("what makes no sense is refused when the profile is read", () => {
    expect(() => sleep({ ignore: ["pane dev"] })).toThrow('sleep: can\'t ignore "pane dev"')
    expect(() => sleep({ ignore: ["*"] })).toThrow("can't ignore")
    expect(() => sleep({ keepAwake: [{ name: "Bad Name", command: "true" }] })).toThrow("keepAwake needs a name")
    expect(() => sleep({ keepAwake: [{ name: "empty", command: "  " }] })).toThrow("keepAwake needs a name")
    expect(() => sleep({ checkSeconds: 1 })).toThrow("checkSeconds is at least 5")
  })

  test("doctor and `sbx up` say who does the sleeping", () => {
    const say = (options: SleepOptions, ctx: ProfileContext) => [(sleep(options).doctor!(ctx) as unknown as Array<{ label: string }>)[0]!.label, (sleep(options).info!(ctx as SandboxContext, {} as Instance) as string[])[0]]
    expect(say({ ignore: ["pane:dev"] }, context())).toEqual([
      "sleep: after 30m without use (not counting pane:dev); sandboxes put themselves to sleep",
      "sleeps by itself after 30m without use (not counting pane:dev)",
    ])
    expect(say({}, context(["snapshots"]))).toEqual([
      "sleep: after 30m without use, by `sbx reap` on this host (fake doesn't snapshot an instance when it exits)",
      "sleeps after 30m without use, when `sbx reap` runs on this host",
    ])
    expect(say({ self: false }, context())[0]).toBe("sleep: after 30m without use, by `sbx reap` on this host")
  })
})

// ---------------------------------------------------------------- the rule, inside the sandbox

/** A stand-in for the sandbox's /run/sbx and /var/lib/sbx, with `script` moved to it. */
let roots = 0
const sandboxRoot = () => {
  const root = join(TMP, `root-${++roots}`)
  mkdirSync(join(root, "run/activity.d"), { recursive: true })
  mkdirSync(join(root, "var"), { recursive: true })
  return root
}
const moved = (path: string, root: string) => readFileSync(path, "utf8").replaceAll("/run/sbx", join(root, "run")).replaceAll("/var/lib/sbx", join(root, "var"))
const now = () => Math.floor(Date.now() / 1000)

describe("the rule", () => {
  /** Run verdict.sh against a report (lines of activity.sh), `awake` seconds after the boot. */
  const verdict = (report: string[], options: { idle?: number; ignore?: string; life?: number; awake?: number; root?: string } = {}) => {
    const root = options.root ?? sandboxRoot()
    writeFileSync(join(root, "run/activity.sh"), `#!/bin/bash\ncat <<'REPORT'\n${report.join("\n")}\nREPORT\n`)
    chmodSync(join(root, "run/activity.sh"), 0o755)
    writeFileSync(join(root, "run/booted"), String(now() - (options.awake ?? 7200)))
    const env = { PATH: process.env.PATH ?? "", SBX_SLEEP_IDLE_SECONDS: String(options.idle ?? 1800), SBX_SLEEP_IGNORE: options.ignore ?? "", SBX_SLEEP_LIFETIME_SECONDS: String(options.life ?? 0) }
    const done = spawnSync("bash", ["-c", moved(join(PLUGIN, "verdict.sh"), root)], { env, encoding: "utf8" })
    expect(done.stderr).toBe("")
    const [state, seconds, source] = done.stdout.trim().split(" ")
    return { state, seconds: Number(seconds), source, root }
  }
  const near = (seconds: number, expected: number) => expect(Math.abs(seconds - expected)).toBeLessThanOrEqual(3)

  test("something in use right now: busy, whatever else is old", () => {
    expect(verdict([`claude ${now() - 9000}`, "t3 busy", `pane:dev ${now() - 5000}`])).toMatchObject({ state: "busy", seconds: 0, source: "t3" })
  })

  test("not unused for long enough: idle, counted from the most recent use", () => {
    const v = verdict([`claude ${now() - 9000}`, `pane:dev ${now() - 600}`, `t3 ${now() - 1200}`])
    expect(v).toMatchObject({ state: "idle", source: "pane:dev" })
    near(v.seconds, 600)
  })

  test("unused for the idle time: sleep", () => {
    const v = verdict([`claude ${now() - 9000}`, `pane:dev ${now() - 1900}`])
    expect(v).toMatchObject({ state: "sleep", source: "pane:dev" })
    near(v.seconds, 1900)
    expect(verdict([`pane:dev ${now() - 200}`], { idle: 180 }).state).toBe("sleep")
    expect(verdict([`pane:dev ${now() - 100}`], { idle: 180 }).state).toBe("idle")
  })

  test("waking it counts as using it: nothing reported means unused since the boot", () => {
    const fresh = verdict([`claude ${now() - 9000}`], { awake: 120 })
    expect(fresh).toMatchObject({ state: "idle", source: "woke" })
    near(fresh.seconds, 120)
    expect(verdict([], { awake: 4000 })).toMatchObject({ state: "sleep", source: "woke" })
  })

  test("sources that are left out don't count, by name or by a prefix with *", () => {
    const report = ["pane:dev busy", `pane:logs ${now() - 10}`, `tty:4 ${now() - 20}`, `claude ${now() - 2500}`]
    expect(verdict(report)).toMatchObject({ state: "busy", source: "pane:dev" })
    expect(verdict(report, { ignore: "pane:dev" })).toMatchObject({ state: "idle", source: "pane:logs" })
    expect(verdict(report, { ignore: "pane:* tty:4" })).toMatchObject({ state: "sleep", source: "claude" })
    // A name is not a prefix unless it says so.
    expect(verdict(report, { ignore: "pane tty" })).toMatchObject({ state: "busy", source: "pane:dev" })
  })

  test("what was busy counts as used until the moment it stopped", () => {
    const first = verdict(["t3 busy"])
    expect(first.state).toBe("busy")
    // T3 has nothing running any more and nothing else was touched for hours: still freshly used.
    const after = verdict([`claude ${now() - 9000}`], { root: first.root })
    expect(after).toMatchObject({ state: "idle", source: "t3" })
    near(after.seconds, 0)
  })

  test("close to the provider's lifetime limit it is time to sleep, even when busy", () => {
    const v = verdict(["t3 busy"], { life: 3600, awake: 3700 })
    expect(v).toMatchObject({ state: "lifetime", source: "-" })
    near(v.seconds, 3700)
    expect(verdict(["t3 busy"], { life: 3600, awake: 3500 }).state).toBe("busy")
  })

  test("a clock that is off or a line that makes no sense doesn't keep it awake", () => {
    const v = verdict([`claude ${now() + 86_400}`, "t3 soon", "garbage", `codex ${now() - 2000}`])
    expect(v).toMatchObject({ state: "sleep", source: "codex" })
  })
})

// ---------------------------------------------------------------- the activity report (core)

describe.skipIf(!has("timeout", "1", "true"))("the activity report", () => {
  const report = (probes: Record<string, string>, env: Record<string, string> = {}) => {
    const root = sandboxRoot()
    for (const [name, script] of Object.entries(probes)) writeFileSync(join(root, "run/activity.d", `${name}.sh`), script)
    writeFileSync(join(root, "var/sbx.env"), "SBX_NAME=api\n")
    const done = spawnSync("bash", ["-c", moved(join(CORE, "activity.sh"), root)], { env: { PATH: process.env.PATH ?? "", ...env }, encoding: "utf8" })
    // This machine's own terminals are sources too, where it has any.
    return done.stdout.trim().split("\n").filter((line) => line && !line.startsWith("tty:"))
  }

  test("a probe's `busy` or epoch is reported under the probe's name", () => {
    expect(report({ t3: "echo busy", claude: "echo 1700000000" })).toEqual(["claude 1700000000", "t3 busy"])
  })

  test("a probe that knows several things names each, and may say which terminal it is about", () => {
    expect(report({ rex: 'echo "pane:dev 1700000000 /dev/pts/3"; echo "pane:logs busy /dev/pts/4"; echo "pane:other 1700000001"' })).toEqual([
      "pane:dev 1700000000", "pane:logs busy", "pane:other 1700000001",
    ])
  })

  test("a probe with nothing to say, one that fails and one that prints nonsense are left out", () => {
    expect(report({ quiet: "true", broken: "echo oops >&2; exit 1", odd: "echo soon; echo 'x y z'; echo 12ab", fine: "echo 1700000000" })).toEqual(["fine 1700000000"])
  })

  test("probes see the sandbox's settings, whoever asks", () => {
    expect(report({ named: '[ "$SBX_NAME" = api ] && echo busy' })).toEqual(["named busy"])
  })

  test.skipIf(!has("stat", "-c", "%X", "/"))("a terminal a probe has named is not also reported as an anonymous one", () => {
    const root = sandboxRoot()
    mkdirSync(join(root, "pts"))
    for (const n of ["0", "1"]) writeFileSync(join(root, "pts", n), "")
    writeFileSync(join(root, "run/activity.d/rex.sh"), `echo "pane:dev 1700000000 ${join(root, "pts/1")}"\n`)
    const script = moved(join(CORE, "activity.sh"), root).replaceAll("/dev/pts", join(root, "pts"))
    const lines = spawnSync("bash", ["-c", script], { encoding: "utf8" }).stdout.trim().split("\n")
    expect(lines.map((l) => l.split(" ")[0]).sort()).toEqual(["pane:dev", "tty:0"])
  })
})

// ---------------------------------------------------------------- the broker's side

describe("what it tells `sbx reap`", () => {
  /** An instance whose rule prints `verdict`, with these settings and a watchdog last seen `silent` seconds ago. */
  const asked = (verdict: string, settings = "1 1800 60 20", code = 0) => {
    const commands: string[] = []
    const instance = { id: "sb-1", tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }), exec: async (command: string) => (commands.push(command), { code, stdout: `${verdict}\n${settings}\n`, stderr: "" }) } as Instance
    return Promise.resolve(sleep().activity!(context(), instance)).then((answer) => ({ answer: answer as Activity, commands }))
  }

  test("it asks the rule inside the sandbox, so both sides decide by the same settings", async () => {
    const { commands } = await asked("busy 0 t3")
    expect(commands).toHaveLength(1)
    expect(commands[0]).toStartWith("/run/sbx/sleep/verdict.sh && ")
  })

  test("in use, or not unused for long enough: it stays awake, and says why", async () => {
    expect((await asked("busy 0 t3")).answer).toEqual({ verdict: "busy", note: "in use (t3)" })
    expect((await asked("idle 95 pane:dev")).answer).toEqual({ verdict: "busy", note: "last used 2m ago (pane:dev); sleeps after 30m without use" })
  })

  test("a sandbox that sleeps by itself is given the time to do so", async () => {
    expect((await asked("sleep 1830 pane:dev")).answer).toEqual({ verdict: "busy", note: "unused for 31m (pane:dev); it is putting itself to sleep" })
    // Well past its chance: the broker does it.
    expect((await asked("sleep 2100 pane:dev")).answer).toEqual({ verdict: "idle", note: "idle 35m" })
  })

  test("one that can't, or whose watchdog is gone, is slept by the broker as soon as it is idle", async () => {
    expect((await asked("sleep 1830 pane:dev", "0 1800 60 20")).answer).toEqual({ verdict: "idle", note: "idle 31m" })
    expect((await asked("sleep 1830 pane:dev", "1 1800 60 400")).answer).toEqual({ verdict: "idle", note: "idle 31m" })
  })

  test("at the lifetime limit likewise", async () => {
    expect((await asked("lifetime 84000 -")).answer).toEqual({ verdict: "busy", note: "at its lifetime limit; it is putting itself to sleep" })
    expect((await asked("lifetime 84000 -", "0 1800 60 20")).answer).toEqual({ verdict: "idle", note: "lifetime limit" })
  })

  test("a sandbox that can't be asked (a dead shell, a rule that fails) gets no opinion", async () => {
    expect((await asked("", "", 127)).answer).toBeNull()
    expect((await asked("what", "1 1800 60 20")).answer).toBeNull()
  })
})

// ---------------------------------------------------------------- the watchdog

describe.skipIf(!has("timeout", "1", "true"))("the watchdog", () => {
  /** Run the watchdog against a rule that always prints `verdict`, until it acts or `ms` pass. */
  const watch = (verdict: string, self: "0" | "1", ms = 2500) => {
    const root = sandboxRoot()
    mkdirSync(join(root, "run/sleep"), { recursive: true })
    mkdirSync(join(root, "log"))
    writeFileSync(join(root, "run/sleep/verdict.sh"), `#!/bin/bash\necho "${verdict}"\n`, { mode: 0o755 })
    writeFileSync(join(root, "run/sleep.sh"), `#!/bin/bash\necho "$1" > '${join(root, "slept")}'\n`, { mode: 0o755 })
    const script = moved(join(PLUGIN, "watchdog.sh"), root).replaceAll("/var/log", join(root, "log")).replace('sleep "${SBX_SLEEP_CHECK_SECONDS:-60}"', "sleep 0.2")
    const env = { PATH: process.env.PATH ?? "", SBX_SLEEP_IDLE_SECONDS: "1800", SBX_SLEEP_IGNORE: "pane:dev", SBX_SLEEP_CHECK_SECONDS: "60", SBX_SLEEP_SELF: self }
    spawnSync("timeout", [String(ms / 1000), "bash", "-c", script], { env, encoding: "utf8" })
    return {
      slept: existsSync(join(root, "slept")) ? readFileSync(join(root, "slept"), "utf8").trim() : null,
      log: readFileSync(join(root, "log/sbx-sleep.log"), "utf8").trim().split("\n").map((line) => line.replace(/^\S+ /, "")),
      heartbeat: existsSync(join(root, "run/sleep/heartbeat")),
    }
  }

  test("when it is time, a sandbox that may sleep by itself does, with the reason", () => {
    const { slept, log } = watch("sleep 1920 pane:logs", "1")
    expect(slept).toBe("idle 32m (last use: pane:logs)")
    expect(log).toEqual(["watching: sleeps after 30m without use, not counting pane:dev", "idle 32m (last use: pane:logs)"])
  })

  test("one that may not only notes it, once, and leaves the sleeping to the broker", () => {
    const { slept, log, heartbeat } = watch("sleep 1920 pane:logs", "0", 1500)
    expect(slept).toBeNull()
    expect(log).toEqual(["watching: sleeps after 30m without use, not counting pane:dev; the broker's `sbx reap` does the sleeping", "idle 32m (last use: pane:logs)"])
    expect(heartbeat).toBe(true)
  })

  test("while in use it notes what by, once, and stays", () => {
    const { slept, log } = watch("busy 0 t3", "1", 1500)
    expect(slept).toBeNull()
    expect(log.slice(1)).toEqual(["in use: t3"])
  })

  test("the lifetime limit is a reason of its own", () => {
    expect(watch("lifetime 84000 -", "1").slept).toBe("lifetime limit (awake 1400m)")
  })
})
