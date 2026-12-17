/**
 * The sleep plugin: its options, the rule that runs inside the sandbox (verdict.sh, on top of the
 * core's activity report), and the watchdog that acts on it.
 *
 * The shell scripts are run for real, under this machine's bash, against a temp directory that
 * stands in for /run/sbx and /var/lib/sbx.
 */
import { Database } from "bun:sqlite"
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Instance, ProfileContext, SandboxContext } from "../src/core/plugin.ts"
import { sleep, type SleepOptions } from "../src/plugins/sleep/index.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-sleep-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const CORE = join(import.meta.dir, "../src/core/guest")
const PLUGIN = join(import.meta.dir, "../src/plugins/sleep/guest")
const has = (tool: string, ...args: string[]) => spawnSync(tool, args, { stdio: "ignore" }).status === 0

const context = (settings = { idleMinutes: 30, timeoutHours: 24 }) =>
  ({ settings, provider: { name: "fake", capabilities: new Set(["snapshots"]) }, sandbox: { name: "api" }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } } }) as unknown as SandboxContext
const guest = (options: SleepOptions = {}, ctx = context()) => sleep(options).guest!(ctx) as GuestContribution

// ---------------------------------------------------------------- options

describe("options", () => {
  test("by default: the profile's idle time and nothing left out", () => {
    const g = guest()
    expect(g.env).toEqual({
      SBX_SLEEP_IDLE_SECONDS: "1800",
      SBX_SLEEP_IGNORE: "",
      SBX_SLEEP_LIFETIME_SECONDS: String(24 * 3600 - 40 * 60),
      SBX_SLEEP_CHECK_SECONDS: "60",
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

  test("it goes before the provider's lifetime limit, also with a short lifetime", () => {
    expect(guest({}, context({ idleMinutes: 30, timeoutHours: 1 })).env!.SBX_SLEEP_LIFETIME_SECONDS).toBe(String(3600 - 900))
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

  test("doctor and `sbx up` say when it sleeps", () => {
    const say = (options: SleepOptions, ctx: ProfileContext) => [(sleep(options).doctor!(ctx) as unknown as Array<{ label: string }>)[0]!.label, (sleep(options).info!(ctx as SandboxContext, {} as Instance) as string[])[0]]
    expect(say({ ignore: ["pane:dev"] }, context())).toEqual([
      "sleep: after 30m without use (not counting pane:dev); sandboxes put themselves to sleep",
      "sleeps by itself after 30m without use (not counting pane:dev)",
    ])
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
  const verdict = (report: string[], options: { idle?: number; ignore?: string; life?: number; awake?: number; root?: string; args?: string[] } = {}) => {
    const root = options.root ?? sandboxRoot()
    writeFileSync(join(root, "run/activity.sh"), `#!/bin/bash\ncat <<'REPORT'\n${report.join("\n")}\nREPORT\n`)
    chmodSync(join(root, "run/activity.sh"), 0o755)
    writeFileSync(join(root, "run/booted"), String(now() - (options.awake ?? 7200)))
    const env = { PATH: process.env.PATH ?? "", SBX_SLEEP_IDLE_SECONDS: String(options.idle ?? 1800), SBX_SLEEP_IGNORE: options.ignore ?? "", SBX_SLEEP_LIFETIME_SECONDS: String(options.life ?? 0) }
    const done = spawnSync("bash", ["-c", moved(join(PLUGIN, "verdict.sh"), root), "verdict.sh", ...(options.args ?? [])], { env, encoding: "utf8" })
    expect(done.stderr).toBe("")
    const [state, seconds, source] = done.stdout.trim().split(" ")
    return { state, seconds: Number(seconds), source, root, stdout: done.stdout }
  }
  const near = (seconds: number, expected: number) => expect(Math.abs(seconds - expected)).toBeLessThanOrEqual(3)

  test("for `sbx activity`, what was in use comes first, then the answer", () => {
    // One reading of the clock: the script takes a moment, and a second may tick over meanwhile.
    const used = now() - 9000
    expect(verdict([`claude ${used}`, "t3 busy"], { args: ["--sources"] }).stdout).toBe(`claude ${used}\nt3 busy\nverdict: busy 0 t3 1800\n`)
  })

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

// ---------------------------------------------------------------- an agent's probe

const addProc = (root: string, pid: number, args: string[], statState = "S", ppid = 1, ttyNr = 0) => {
  mkdirSync(join(root, "proc", String(pid)), { recursive: true })
  writeFileSync(join(root, "proc", String(pid), "cmdline"), `${args.join("\0")}\0`)
  writeFileSync(join(root, "proc", String(pid), "stat"), `${pid} (proc) ${statState} ${ppid} 1 1 ${ttyNr}`)
}
const cleanProbeEnv = (root: string, extra: Record<string, string> = {}) => {
  const {
    XDG_DATA_HOME: _xd,
    XDG_STATE_HOME: _xs,
    OPENCODE_DATA_DIR: _od,
    SBX_ACTIVITY_PROC_ROOT: _pr,
    ...rest
  } = process.env
  return { ...rest, SBX_ACTIVITY_PROC_ROOT: join(root, "proc"), ...extra }
}

// GNU find's -printf, which a sandbox has; a Mac's own find doesn't.
describe.skipIf(!has("find", "/", "-maxdepth", "0", "-printf", ""))("Codex's probe", () => {
  const probe = (sessions: Record<string, number>, procs: Array<{ pid: number; args: string[]; state?: string }> = []) => {
    const root = sandboxRoot()
    for (const [path, at] of Object.entries(sessions)) {
      mkdirSync(join(root, path, ".."), { recursive: true })
      writeFileSync(join(root, path), "")
      utimesSync(join(root, path), at, at)
    }
    for (const p of procs) addProc(root, p.pid, p.args, p.state)
    const script = readFileSync(join(import.meta.dir, "../src/plugins/codex/guest/activity.sh"), "utf8").replace(/\/(root|home)\//g, (_m, dir) => `${root}/${dir}/`)
    return spawnSync("bash", ["-c", script], { env: cleanProbeEnv(root), encoding: "utf8" }).stdout
  }

  test("the newest session counts, the sandbox's own or a person's (an app that runs Codex as them)", () => {
    const [own, person] = ["root/.codex/sessions/2026/12/04/rollout-a.jsonl", "home/alice/.codex/sessions/2026/12/04/rollout-b.jsonl"]
    expect(probe({ [own]: 1_700_000_500 })).toBe("1700000500\n")
    expect(probe({ [person]: 1_700_000_900 })).toBe("1700000900\n")
    expect(probe({ [own]: 1_700_000_500, [person]: 1_700_000_900, "home/bob/.codex/sessions/rollout-c.jsonl": 1_700_000_700 })).toBe("1700000900\n")
    expect(probe({ [own]: 1_700_000_900, [person]: 1_700_000_500 })).toBe("1700000900\n")
    // Only sessions: a person's other files say nothing about Codex.
    expect(probe({ "home/alice/.codex/config.toml": 1_700_000_900, "home/alice/notes.jsonl": 1_700_000_900 })).toBe("")
  })

  test.skipIf(!has("python3", "--version"))("headless `codex exec` says busy while bare `codex`, help flags, and zombies do not", () => {
    expect(probe({}, [{ pid: 101, args: ["codex", "--model", "gpt-5", "-c", "k=v", "exec", "fix bug"] }])).toBe("busy\n")
    expect(probe({}, [{ pid: 102, args: ["codex"] }])).toBe("")
    expect(probe({}, [{ pid: 103, args: ["codex", "--help"] }])).toBe("")
    expect(probe({}, [{ pid: 104, args: ["codex", "exec", "--help"] }])).toBe("")
    expect(probe({}, [{ pid: 105, args: ["codex", "exec", "task"], state: "Z" }])).toBe("")
  })
})

describe("Claude's probe", () => {
  test("scans both /root/.claude/projects and /home/*/.claude/projects", () => {
    const script = readFileSync(join(import.meta.dir, "../src/plugins/claude/guest/activity.sh"), "utf8")
    expect(script).toContain("/root/.claude/projects")
    expect(script).toContain("/home/*/.claude/projects")
  })
})

describe.skipIf(!has("find", "/", "-maxdepth", "0", "-printf", ""))("Claude's probe execution", () => {
  const probeClaude = (sessions: Record<string, number>, procs: Array<{ pid: number; args: string[]; state?: string }> = []) => {
    const root = sandboxRoot()
    for (const [path, at] of Object.entries(sessions)) {
      mkdirSync(join(root, path, ".."), { recursive: true })
      writeFileSync(join(root, path), "")
      utimesSync(join(root, path), at, at)
    }
    for (const p of procs) addProc(root, p.pid, p.args, p.state)
    const script = readFileSync(join(import.meta.dir, "../src/plugins/claude/guest/activity.sh"), "utf8").replace(/\/(root|home)\//g, (_m, dir) => `${root}/${dir}/`)
    return spawnSync("bash", ["-c", script], { env: cleanProbeEnv(root), encoding: "utf8" }).stdout
  }

  test("finds newest transcript across root and SSH user homes", () => {
    expect(
      probeClaude({
        "root/.claude/projects/p/a.jsonl": 1_700_000_400,
        "home/alice/.claude/projects/p/b.jsonl": 1_700_000_850,
      }),
    ).toBe("1700000850\n")
  })

  test.skipIf(!has("python3", "--version"))("headless `claude -p/--print` says busy while bare `claude`, help flags, and zombies do not", () => {
    expect(probeClaude({}, [{ pid: 201, args: ["claude", "-p", "fix bug"] }])).toBe("busy\n")
    expect(probeClaude({}, [{ pid: 202, args: ["claude", "--print", "fix bug"] }])).toBe("busy\n")
    expect(probeClaude({}, [{ pid: 203, args: ["claude"] }])).toBe("")
    expect(probeClaude({}, [{ pid: 204, args: ["claude", "-p", "--help"] }])).toBe("")
    expect(probeClaude({}, [{ pid: 205, args: ["claude", "--print"], state: "Z" }])).toBe("")
  })
})

describe.skipIf(!has("python3", "--version"))("OpenCode's probe", () => {
  const runProbe = (root: string, env: Record<string, string> = {}) => {
    const script = readFileSync(join(import.meta.dir, "../src/plugins/opencode/guest/activity.sh"), "utf8").replace(/\/(root|home)\//g, (_m, dir) => `${root}/${dir}/`)
    const done = spawnSync("bash", ["-c", script], { env: cleanProbeEnv(root, env), encoding: "utf8" })
    expect(done.status).toBe(0)
    return done.stdout
  }
  const runProbeAsync = async (root: string, env: Record<string, string> = {}) => {
    const script = readFileSync(join(import.meta.dir, "../src/plugins/opencode/guest/activity.sh"), "utf8").replace(/\/(root|home)\//g, (_m, dir) => `${root}/${dir}/`)
    const child = spawn("bash", ["-c", script], { env: cleanProbeEnv(root, env), stdio: ["ignore", "pipe", "pipe"] })
    let out = ""
    child.stdout.setEncoding("utf8")
    child.stdout.on("data", (chunk: string) => {
      out += chunk
    })
    const code = await new Promise<number | null>((resolve, reject) => {
      child.on("error", reject)
      child.on("close", resolve)
    })
    expect(code).toBe(0)
    return out
  }

  test("prints nothing when no database exists or only non-session metadata has been written", () => {
    const missingRoot = sandboxRoot()
    expect(runProbe(missingRoot)).toBe("")

    const root = sandboxRoot()
    const dbPath = join(root, "root/.local/share/opencode/opencode.db")
    mkdirSync(join(dbPath, ".."), { recursive: true })
    const db = new Database(dbPath)
    db.exec(`
      CREATE TABLE kv (key TEXT PRIMARY KEY, time_updated INTEGER);
      CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT, time_active INTEGER);
      CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_created INTEGER, time_updated INTEGER, time_busy INTEGER);
      CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      CREATE TABLE session_part (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      INSERT INTO kv VALUES ('models-dev:v4:catalog', 1700000900000);
      INSERT INTO project VALUES ('p1', '/work/app', 1700000900000);
    `)
    db.close()
    utimesSync(dbPath, 1_700_000_900, 1_700_000_900)
    expect(runProbe(root)).toBe("")
  })

  test("reads v2 session/message/part timestamps including uncheckpointed WAL rows without touching mtimes", () => {
    const root = sandboxRoot()
    const dbPath = join(root, "root/.local/share/opencode/opencode.db")
    mkdirSync(join(dbPath, ".."), { recursive: true })
    const db = new Database(dbPath)
    db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE kv (key TEXT PRIMARY KEY, time_updated INTEGER);
      CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_created INTEGER, time_updated INTEGER, time_busy INTEGER);
      CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      CREATE TABLE session_part (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      INSERT INTO kv VALUES ('models-dev:v4:catalog', 1700000999000);
      INSERT INTO session_v2 VALUES ('s1', 1700000100000, 1700000200000, 1700000250000);
      INSERT INTO session_message VALUES ('m1', 's1', 1700000300000, 1700000300000);
    `)
    // Keep the WAL writer open so this newer row lives only in -wal while the probe runs.
    db.exec("INSERT INTO session_part VALUES ('pt1', 's1', 1700000500000, 1700000550000);")

    const oldSec = 1_600_000_000
    // Track .db and .db-wal (not -shm, which SQLite readers map shared for wal-index state).
    const trackedFiles = [dbPath, `${dbPath}-wal`].filter((file) => existsSync(file))
    for (const file of trackedFiles) utimesSync(file, oldSec, oldSec)
    const beforeMtimes = trackedFiles.map((file) => statSync(file).mtimeMs)

    try {
      expect(runProbe(root)).toBe("1700000550\n")
      expect(trackedFiles.map((file) => statSync(file).mtimeMs)).toEqual(beforeMtimes)
    } finally {
      db.close()
    }
  })

  test("picks the newest session across root and SSH user homes, including v1 tables", () => {
    const root = sandboxRoot()
    const rootDb = join(root, "root/.local/share/opencode/opencode.db")
    const aliceDb = join(root, "home/alice/.local/share/opencode/opencode.db")
    mkdirSync(join(rootDb, ".."), { recursive: true })
    mkdirSync(join(aliceDb, ".."), { recursive: true })

    const db1 = new Database(rootDb)
    db1.exec(`
      CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_created INTEGER, time_updated INTEGER);
      INSERT INTO session_v2 VALUES ('s1', 1700000300000, 1700000400000);
    `)
    db1.close()

    const db2 = new Database(aliceDb)
    db2.exec(`
      CREATE TABLE session (id TEXT PRIMARY KEY, time_created INTEGER, time_updated INTEGER);
      CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      CREATE TABLE part (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER);
      INSERT INTO session VALUES ('s2', 1700000450000, 1700000500000);
      INSERT INTO part VALUES ('p1', 's2', 1700000800000, 1700000850000);
    `)
    db2.close()

    expect(runProbe(root)).toBe("1700000850\n")
  })

  test("checks service*.json /api/session/active with Basic auth, ignores empty/dead/non-loopback, reads channel dbs & OPENCODE_DATA_DIR, and detects headless `opencode run`", async () => {
    let responseBody = JSON.stringify({ ses_1: { status: "busy" } })
    const server = createServer((req, res) => {
      if (req.headers.authorization !== `Basic ${Buffer.from("opencode:secret-pass").toString("base64")}`) {
        res.statusCode = 401
        res.end("unauthorized")
        return
      }
      res.setHeader("content-type", "application/json")
      res.end(responseBody)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
    const addr = server.address() as { port: number }
    try {
      const activeRoot = sandboxRoot()
      addProc(activeRoot, 301, ["opencode", "serve", "--service"])
      mkdirSync(join(activeRoot, "root/.local/state/opencode"), { recursive: true })
      writeFileSync(
        join(activeRoot, "root/.local/state/opencode/service-beta.json"),
        JSON.stringify({ url: `http://127.0.0.1:${addr.port}`, pid: 301, password: "secret-pass" }),
      )
      expect(await runProbeAsync(activeRoot)).toBe("busy\n")

      // Empty {} / [] / {"data": {}} / {"data": []} means idle server (never keeps sandbox awake)
      responseBody = "{}"
      expect(await runProbeAsync(activeRoot)).toBe("")
      responseBody = "[]"
      expect(await runProbeAsync(activeRoot)).toBe("")
      responseBody = JSON.stringify({ data: {} })
      expect(await runProbeAsync(activeRoot)).toBe("")
      responseBody = JSON.stringify({ data: [] })
      expect(await runProbeAsync(activeRoot)).toBe("")

      // OpenCode 2 wrapped {"data": {...}} non-empty means busy
      responseBody = JSON.stringify({ data: { ses_1: { type: "running" } } })
      expect(await runProbeAsync(activeRoot)).toBe("busy\n")

      // Active response on dead PID or non-loopback URL is ignored
      responseBody = JSON.stringify([{ id: "ses_2" }])
      writeFileSync(
        join(activeRoot, "root/.local/state/opencode/service-beta.json"),
        JSON.stringify({ url: `http://127.0.0.1:${addr.port}`, pid: 99999, password: "secret-pass" }),
      )
      expect(await runProbeAsync(activeRoot)).toBe("")
      writeFileSync(
        join(activeRoot, "root/.local/state/opencode/service-beta.json"),
        JSON.stringify({ url: `http://example.com:${addr.port}`, pid: 301, password: "secret-pass" }),
      )
      expect(await runProbeAsync(activeRoot)).toBe("")
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }

    // Channel DB (opencode-beta.db) and OPENCODE_DATA_DIR are discovered
    const dbRoot = sandboxRoot()
    const channelDbPath = join(dbRoot, "root/.local/share/opencode/opencode-beta.db")
    mkdirSync(join(channelDbPath, ".."), { recursive: true })
    const cdb = new Database(channelDbPath)
    cdb.exec("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_updated INTEGER); INSERT INTO session_v2 VALUES ('s1', 1700001234000);")
    cdb.close()
    expect(runProbe(dbRoot)).toBe("1700001234\n")

    const customDir = join(dbRoot, "custom-opencode")
    mkdirSync(customDir, { recursive: true })
    const customDb = new Database(join(customDir, "opencode.db"))
    customDb.exec("CREATE TABLE session_v2 (id TEXT PRIMARY KEY, time_updated INTEGER); INSERT INTO session_v2 VALUES ('s2', 1700002222000);")
    customDb.close()
    expect(runProbe(dbRoot, { OPENCODE_DATA_DIR: customDir })).toBe("1700002222\n")

    // Headless `opencode run` vs idle daemons / bare TUI / help flags
    const procRun = sandboxRoot()
    addProc(procRun, 401, ["opencode", "-m", "openai/gpt-5", "run", "ship it"])
    expect(runProbe(procRun)).toBe("busy\n")

    for (const idleArgs of [["opencode"], ["opencode", "serve", "--service"], ["opencode", "session", "list"], ["opencode", "run", "--help"]]) {
      const idleRoot = sandboxRoot()
      addProc(idleRoot, 402, idleArgs)
      expect(runProbe(idleRoot)).toBe("")
    }
  })
})

describe.skipIf(!has("python3", "--version"))("Antigravity's probe", () => {
  const runAntigravity = (
    root: string,
    opts: {
      booted?: number
      rootId?: string
      membersMtime?: number
      members?: Record<string, unknown>
      subagents?: Record<string, { record: Record<string, unknown>; mtime?: number }>
      parentMessages?: Record<string, unknown>
      childMessages?: Record<string, Record<string, unknown>>
      tasks?: Record<string, number>
      conversationSteps?: Array<{ idx: number; payload: string }>
      procs?: Array<{ pid: number; args: string[]; state?: string; ppid?: number; ttyNr?: number }>
    } = {},
  ) => {
    const rootId = opts.rootId ?? "conv1"
    const acpRoot = join(root, "root/.t3/userdata/providers/antigravity/p1/antigravity-acp")
    const brainRoot = join(acpRoot, "brain")
    if (opts.booted !== undefined) {
      mkdirSync(join(root, "run/sbx"), { recursive: true })
      writeFileSync(join(root, "run/sbx/booted"), `${opts.booted}\n`)
    }
    if (opts.members !== undefined) {
      const membersPath = join(brainRoot, rootId, ".system_generated/swarm/members.json")
      mkdirSync(join(membersPath, ".."), { recursive: true })
      writeFileSync(membersPath, JSON.stringify({ members: opts.members }))
      if (opts.membersMtime !== undefined) utimesSync(membersPath, opts.membersMtime, opts.membersMtime)
    }
    for (const [childId, entry] of Object.entries(opts.subagents ?? {})) {
      const subPath = join(brainRoot, rootId, ".system_generated/subagents", `${childId}.json`)
      mkdirSync(join(subPath, ".."), { recursive: true })
      writeFileSync(subPath, JSON.stringify(entry.record))
      if (entry.mtime !== undefined) utimesSync(subPath, entry.mtime, entry.mtime)
    }
    for (const [name, msg] of Object.entries(opts.parentMessages ?? {})) {
      const msgPath = join(brainRoot, rootId, ".system_generated/messages", `${name}.json`)
      mkdirSync(join(msgPath, ".."), { recursive: true })
      writeFileSync(msgPath, JSON.stringify(msg))
      if (opts.membersMtime !== undefined) utimesSync(msgPath, opts.membersMtime, opts.membersMtime)
    }
    for (const [childId, msgs] of Object.entries(opts.childMessages ?? {})) {
      for (const [name, msg] of Object.entries(msgs)) {
        const msgPath = join(brainRoot, childId, ".system_generated/messages", `${name}.json`)
        mkdirSync(join(msgPath, ".."), { recursive: true })
        writeFileSync(msgPath, JSON.stringify(msg))
        if (opts.membersMtime !== undefined) utimesSync(msgPath, opts.membersMtime, opts.membersMtime)
      }
    }
    for (const [taskName, mtime] of Object.entries(opts.tasks ?? {})) {
      const taskPath = join(brainRoot, rootId, ".system_generated/tasks", taskName)
      mkdirSync(join(taskPath, ".."), { recursive: true })
      writeFileSync(taskPath, "task log\n")
      utimesSync(taskPath, mtime, mtime)
    }
    if (opts.conversationSteps !== undefined) {
      const dbPath = join(acpRoot, "conversations", `${rootId}.db`)
      mkdirSync(join(dbPath, ".."), { recursive: true })
      const db = new Database(dbPath)
      db.exec("CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_payload BLOB)")
      const stmt = db.prepare("INSERT INTO steps (idx, step_payload) VALUES (?, ?)")
      for (const step of opts.conversationSteps) stmt.run(step.idx, Buffer.from(step.payload))
      db.close()
      const dbMtime = opts.membersMtime ?? 1_700_000_000
      utimesSync(dbPath, dbMtime, dbMtime)
    }
    for (const p of opts.procs ?? []) addProc(root, p.pid, p.args, p.state, p.ppid, p.ttyNr)
    const script = readFileSync(join(import.meta.dir, "../src/plugins/antigravity/guest/activity.sh"), "utf8").replace(/\/(root|home|run\/sbx)\//g, (_m, sub) => `${root}/${sub}/`)
    return spawnSync("bash", ["-c", script], { env: cleanProbeEnv(root), encoding: "utf8" }).stdout
  }

  test("active non-parked swarm member with live `agy` process says busy; parked, stopped, stale, or dead says mtime", () => {
    const busyRoot = sandboxRoot()
    expect(
      runAntigravity(busyRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        members: { worker1: { phase: "working", desired_state: "running" } },
        procs: [{ pid: 501, args: ["agy", "acp"] }],
      }),
    ).toBe("busy\n")

    // Real agy uppercase RUNNING/working swarm member alongside coordinator(mentions) -> busy
    const upperBusyRoot = sandboxRoot()
    expect(
      runAntigravity(upperBusyRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        members: {
          coordinator: { conversation_id: "conv1", role: "coordinator", wake_mode: "mentions" },
          worker1: { conversation_id: "w1", role: "worker", phase: "RUNNING", wake_mode: "working" },
        },
        procs: [{ pid: 501, args: ["agy", "acp"] }],
      }),
    ).toBe("busy\n")

    for (const member of [
      { phase: "working", wake_mode: "mentions" },
      { phase: "RUNNING", wake_mode: "mentions" },
      { desired_state: "running", wake_mode: "anything" },
      { desired_state: "stopped", phase: "working" },
      { desired_state: "STOPPED", phase: "RUNNING" },
      { phase: "KILLED" },
      { killed: true, phase: "working" },
      { phase: "waiting" },
    ]) {
      const parkedRoot = sandboxRoot()
      const out = runAntigravity(parkedRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_200,
        members: { worker1: member },
        procs: [{ pid: 502, args: ["agy", "acp"] }],
      })
      expect(out).not.toBe("busy\n")
      if (has("find", "/", "-maxdepth", "0", "-printf", "")) expect(out).toBe("1700000200\n")
    }

    // Stale members.json from before current boot -> not busy
    const staleRoot = sandboxRoot()
    expect(
      runAntigravity(staleRoot, {
        booted: 1_700_000_500,
        membersMtime: 1_700_000_100,
        members: { worker1: { phase: "working" } },
        procs: [{ pid: 503, args: ["agy", "acp"] }],
      }),
    ).not.toBe("busy\n")

    // Dead / missing agy process -> not busy
    const deadRoot = sandboxRoot()
    expect(
      runAntigravity(deadRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        members: { worker1: { phase: "working" } },
      }),
    ).not.toBe("busy\n")
  })

  test("tracks detached subagents via SUBAGENT_STATE_ALIVE + parent/child inboxes without letting parked swarm workers leak", () => {
    // Unreported SUBAGENT_STATE_ALIVE child -> busy
    const unreportedRoot = sandboxRoot()
    expect(
      runAntigravity(unreportedRoot, {
        booted: 1_700_000_000,
        subagents: { child1: { record: { conversationId: "child1", state: "SUBAGENT_STATE_ALIVE" }, mtime: 1_700_000_100 } },
        procs: [{ pid: 511, args: ["agy", "acp"] }],
      }),
    ).toBe("busy\n")

    // Reported directly in parent inbox -> not busy
    const reportedRoot = sandboxRoot()
    expect(
      runAntigravity(reportedRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        subagents: { child1: { record: { conversationId: "child1", state: "SUBAGENT_STATE_ALIVE" }, mtime: 1_700_000_100 } },
        parentMessages: {
          m1: { sender: "child1", timestamp: "2026-01-01T00:05:00.000Z" },
        },
        procs: [{ pid: 512, args: ["agy", "acp"] }],
      }),
    ).not.toBe("busy\n")

    // Reported via system "has gone idle" notice (sourceMetadata.conversationId) -> not busy
    const idleNoticeRoot = sandboxRoot()
    expect(
      runAntigravity(idleNoticeRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        subagents: { child1: { record: { conversationId: "child1", state: "SUBAGENT_STATE_ALIVE" }, mtime: 1_700_000_100 } },
        parentMessages: {
          m1: { sender: "system", sourceMetadata: { conversationId: "child1" }, timestamp: "2026-01-01T00:05:00Z" },
        },
        procs: [{ pid: 513, args: ["agy", "acp"] }],
      }),
    ).not.toBe("busy\n")

    // Re-instructed in child inbox after parent report -> busy again
    const reinstrRoot = sandboxRoot()
    expect(
      runAntigravity(reinstrRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_100,
        subagents: { child1: { record: { conversationId: "child1", state: "SUBAGENT_STATE_ALIVE" }, mtime: 1_700_000_100 } },
        parentMessages: {
          m1: { sender: "child1", timestamp: "2026-01-01T00:05:00Z" },
        },
        childMessages: {
          child1: { m2: { sender: "conv1", timestamp: "2026-01-01T00:06:00Z" } },
        },
        procs: [{ pid: 514, args: ["agy", "acp"] }],
      }),
    ).toBe("busy\n")

    // Parked swarm worker in members.json whose subagents/<childId>.json still says SUBAGENT_STATE_ALIVE -> NOT busy
    const parkedSwarmRoot = sandboxRoot()
    expect(
      runAntigravity(parkedSwarmRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_150,
        members: { worker1: { conversation_id: "w1", role: "worker", phase: "RUNNING", wake_mode: "mentions" } },
        subagents: { w1: { record: { conversationId: "w1", state: "SUBAGENT_STATE_ALIVE" }, mtime: 1_700_000_150 } },
        procs: [{ pid: 515, args: ["agy", "acp"] }],
      }),
    ).not.toBe("busy\n")
  })

  test("detects active non-daemon background run_command tasks via task logs and PTY children without false positives", () => {
    // Active non-daemon task-630.log + live agy PTY child -> busy
    const activeRoot = sandboxRoot()
    expect(
      runAntigravity(activeRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_050,
        tasks: { "task-630.log": 1_700_000_100 },
        conversationSteps: [{ idx: 630, payload: '{"CommandLine":"bun test","IsDaemon":false}' }],
        procs: [
          { pid: 521, args: ["agy", "acp"] },
          { pid: 621, args: ["python3", "/run/sbx/board/mcp.py"], ppid: 521, ttyNr: 0 },
          { pid: 622, args: ["bash", "-c", "bun test"], ppid: 521, ttyNr: 34816 },
        ],
      }),
    ).toBe("busy\n")

    // Only idle MCP children (ttyNr = 0) -> NOT busy (e.g. killed/cancelled task)
    const mcpOnlyRoot = sandboxRoot()
    const mcpOnlyOut = runAntigravity(mcpOnlyRoot, {
      booted: 1_700_000_000,
      membersMtime: 1_700_000_050,
      tasks: { "task-630.log": 1_700_000_100 },
      conversationSteps: [{ idx: 630, payload: '{"CommandLine":"bun test","IsDaemon":false}' }],
      procs: [
        { pid: 522, args: ["agy", "acp"] },
        { pid: 623, args: ["python3", "/run/sbx/board/mcp.py"], ppid: 522, ttyNr: 0 },
      ],
    })
    expect(mcpOnlyOut).not.toBe("busy\n")
    if (has("find", "/", "-maxdepth", "0", "-printf", "")) expect(mcpOnlyOut).toBe("1700000100\n")

    // Completed task-630 (sender "<rootId>/task-630" in messages/) -> NOT busy even with a live PTY child
    const completedRoot = sandboxRoot()
    expect(
      runAntigravity(completedRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_050,
        tasks: { "task-630.log": 1_700_000_100 },
        parentMessages: {
          m1: { sender: "conv1/task-630", timestamp: new Date(1_700_000_110 * 1000).toISOString() },
        },
        procs: [
          { pid: 523, args: ["agy", "acp"] },
          { pid: 624, args: ["bash", "-c", "sleep 1"], ppid: 523, ttyNr: 34816 },
        ],
      }),
    ).not.toBe("busy\n")

    // Daemon task-631 (step payload has "IsDaemon":true) -> NOT busy even with live PTY child
    const daemonRoot = sandboxRoot()
    expect(
      runAntigravity(daemonRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_050,
        tasks: { "task-631.log": 1_700_000_100 },
        conversationSteps: [{ idx: 631, payload: '{"CommandLine":"vite dev","IsDaemon":true}' }],
        procs: [
          { pid: 524, args: ["agy", "acp"] },
          { pid: 625, args: ["bash", "-c", "vite dev"], ppid: 524, ttyNr: 34816 },
        ],
      }),
    ).not.toBe("busy\n")

    // Task predating or equal to system server-restart stop notice -> NOT busy
    const restartedRoot = sandboxRoot()
    expect(
      runAntigravity(restartedRoot, {
        booted: 1_700_000_000,
        membersMtime: 1_700_000_050,
        tasks: { "task-632.log": 1_700_000_100 },
        parentMessages: {
          m1: {
            sender: "system",
            content: "[Notice] All your subagents and background tasks have been stopped due to server restart.",
            timestamp: new Date(1_700_000_200 * 1000).toISOString(),
          },
        },
        procs: [
          { pid: 525, args: ["agy", "acp"] },
          { pid: 626, args: ["bash", "-c", "other"], ppid: 525, ttyNr: 34816 },
        ],
      }),
    ).not.toBe("busy\n")
  })
})

// ---------------------------------------------------------------- the watchdog

describe.skipIf(!has("timeout", "1", "true"))("the watchdog", () => {
  /** Run the watchdog against a rule that always prints `verdict`, until it acts or `ms` pass. */
  const watch = (verdict: string, ms = 2500) => {
    const root = sandboxRoot()
    mkdirSync(join(root, "run/sleep"), { recursive: true })
    mkdirSync(join(root, "log"))
    writeFileSync(join(root, "run/sleep/verdict.sh"), `#!/bin/bash\necho "${verdict}"\n`, { mode: 0o755 })
    writeFileSync(join(root, "run/sleep.sh"), `#!/bin/bash\necho "$1" > '${join(root, "slept")}'\n`, { mode: 0o755 })
    const script = moved(join(PLUGIN, "watchdog.sh"), root).replaceAll("/var/log", join(root, "log")).replace('sleep "${SBX_SLEEP_CHECK_SECONDS:-60}"', "sleep 0.2")
    const env = { PATH: process.env.PATH ?? "", SBX_SLEEP_IDLE_SECONDS: "1800", SBX_SLEEP_IGNORE: "pane:dev", SBX_SLEEP_CHECK_SECONDS: "60" }
    spawnSync("timeout", [String(ms / 1000), "bash", "-c", script], { env, encoding: "utf8" })
    return {
      slept: existsSync(join(root, "slept")) ? readFileSync(join(root, "slept"), "utf8").trim() : null,
      log: readFileSync(join(root, "log/sbx-sleep.log"), "utf8").trim().split("\n").map((line) => line.replace(/^\S+ /, "")),
    }
  }

  test("when it is time, the sandbox puts itself to sleep, with the reason", () => {
    const { slept, log } = watch("sleep 1920 pane:logs")
    expect(slept).toBe("idle 32m (last use: pane:logs)")
    expect(log).toEqual(["watching: sleeps after 30m without use, not counting pane:dev", "idle 32m (last use: pane:logs)"])
  })

  test("while in use it notes what by, once, and stays", () => {
    const { slept, log } = watch("busy 0 t3", 1500)
    expect(slept).toBeNull()
    expect(log.slice(1)).toEqual(["in use: t3"])
  })

  test("the lifetime limit is a reason of its own", () => {
    expect(watch("lifetime 84000 -").slept).toBe("lifetime limit (awake 1400m)")
  })
})

describe("the watchdog exit on cleanup", () => {
  test("exits cleanly without log errors when /run/sbx/sleep/verdict.sh is removed", async () => {
    const root = sandboxRoot()
    mkdirSync(join(root, "run/sleep"), { recursive: true })
    mkdirSync(join(root, "log"))
    writeFileSync(join(root, "run/sleep/verdict.sh"), "#!/bin/bash\necho \"busy 0 t3\"\n", { mode: 0o755 })
    writeFileSync(join(root, "run/sleep.sh"), "#!/bin/bash\ntrue\n", { mode: 0o755 })
    const script = moved(join(PLUGIN, "watchdog.sh"), root).replaceAll("/var/log", join(root, "log")).replace('sleep "${SBX_SLEEP_CHECK_SECONDS:-60}"', "sleep 0.1")
    const env = { PATH: process.env.PATH ?? "", SBX_SLEEP_IDLE_SECONDS: "1800", SBX_SLEEP_IGNORE: "pane:dev", SBX_SLEEP_CHECK_SECONDS: "60" }
    const proc = spawn("bash", ["-c", script], { env, stdio: "ignore" })
    try {
      const logPath = join(root, "log/sbx-sleep.log")
      const deadline = Date.now() + 3000
      while (!existsSync(logPath) || !readFileSync(logPath, "utf8").includes("watching:")) {
        if (Date.now() > deadline) throw new Error("timed out waiting for watchdog startup log")
        await new Promise((r) => setTimeout(r, 15))
      }
      rmSync(join(root, "run/sleep"), { recursive: true, force: true })
      const code = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("watchdog did not exit after verdict.sh removal")), 3000)
        proc.once("close", (c) => {
          clearTimeout(timer)
          resolve(c)
        })
      })
      expect(code).toBe(0)
      const log = readFileSync(logPath, "utf8")
      expect(log).not.toContain("No such file or directory")
      expect(log).not.toContain("verdict.sh")
    } finally {
      proc.kill("SIGKILL")
    }
  })
})
