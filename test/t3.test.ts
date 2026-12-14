/** The T3 plugin's probe for whether its threads are in use, and its removal guard. */
import { Database } from "bun:sqlite"
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { CommandContext, GuestContribution, Instance, PluginState, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { withRequestContext } from "../src/core/context.ts"
import { sandboxReport } from "../src/core/report.ts"
import type { Sandbox } from "../src/core/state.ts"
import { reportT3SleepStatus } from "../src/guest/t3.ts"
import { autoVersion, buildT3ImageStep, DEFAULT_RELEASE_BASE_URL, parseSleepThreads, t3 } from "../src/plugins/t3/index.ts"

const guest = (plugin: SandboxPlugin) => plugin.guest!({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }, sandbox: { name: "api" } } as never) as GuestContribution

const ctx = { sandbox: { name: "api", workdir: "/work/app", repos: ["app"], repo: null, branch: null, firstBoot: false }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } } } as unknown as SandboxContext

/** An instance whose `t3 thread list` prints `threads` (or fails when given null). */
const instance = (threads: unknown[] | null): Instance => ({
  id: "sb-1",
  exec: async () => (threads === null ? { code: 1, stdout: "", stderr: "t3 is down" } : { code: 0, stdout: JSON.stringify(threads), stderr: "" }),
  tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
})

// The probe runs inside the sandbox; here it runs under this machine's bash and jq, against a
// `t3` that prints what the test gives each project.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-t3-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const hasJq = spawnSync("jq", ["--version"]).status === 0
const hasPython = spawnSync("python3", ["--version"]).status === 0

describe.skipIf(!hasJq)("the activity probe", () => {
  const probe = (guest(t3()).steps ?? []).find((s) => s.kind === "activity")!
  let run = 0
  const rewrite = (script: string, dir: string) =>
    script.replace(/\/(root|home|run\/sbx)\//g, (_m, sub) => `${dir}/${sub}/`)
  /** What the probe prints when `t3 thread list` answers with `projects[<dir>]` (absent: it fails). */
  const probed = (projects: Record<string, unknown[]>, repoDirs = "") => {
    const dir = join(TMP, `run-${++run}`)
    mkdirSync(join(dir, "bin"), { recursive: true })
    for (const [project, threads] of Object.entries(projects)) writeFileSync(join(dir, `${project.replaceAll("/", "_")}.json`), JSON.stringify(threads))
    // t3 thread list --json --project DIR --base-dir /root/.t3
    writeFileSync(join(dir, "bin/t3"), `#!/bin/bash\necho "$5" >> '${dir}/asked'\ncat "${dir}/$(echo "$5" | tr / _).json" 2>/dev/null || { echo "No T3 Code project matches"; exit 1; }\n`, { mode: 0o755 })
    const done = spawnSync("bash", ["-c", rewrite(probe.script, dir)], {
      env: { PATH: `${join(dir, "bin")}:${process.env.PATH}`, SBX_WORKDIR: "/work/app", SBX_REPO_DIRS: repoDirs, SBX_ACTIVITY_PROC_ROOT: join(dir, "proc") },
      encoding: "utf8",
    })
    return { out: done.stdout.trim(), asked: existsSync(join(dir, "asked")) ? readFileSync(join(dir, "asked"), "utf8").trim().split("\n") : [] }
  }
  const createT3Db = (dbPath: string, wal = false) => {
    mkdirSync(join(dbPath, ".."), { recursive: true })
    const db = new Database(dbPath)
    if (wal) db.exec("PRAGMA journal_mode = WAL;")
    db.exec(`
      CREATE TABLE orchestration_v2_projection_threads (
        thread_id TEXT PRIMARY KEY,
        project_id TEXT,
        title TEXT,
        default_provider TEXT,
        runtime_mode TEXT,
        interaction_mode TEXT,
        active_provider_thread_id TEXT,
        created_at TEXT,
        updated_at TEXT,
        archived_at TEXT,
        deleted_at TEXT,
        payload_json TEXT,
        provider_instance_id TEXT,
        fork_run_ids_json TEXT
      );
      CREATE TABLE orchestration_v2_projection_runs (
        run_id TEXT PRIMARY KEY,
        thread_id TEXT,
        ordinal INTEGER,
        provider TEXT,
        provider_thread_id TEXT,
        status TEXT,
        requested_at TEXT,
        completed_at TEXT,
        payload_json TEXT,
        provider_instance_id TEXT
      );
      CREATE TABLE orchestration_v2_projection_subagents (
        subagent_id TEXT PRIMARY KEY,
        thread_id TEXT,
        run_id TEXT,
        parent_node_id TEXT,
        provider TEXT,
        provider_thread_id TEXT,
        child_thread_id TEXT,
        origin TEXT,
        status TEXT,
        started_at TEXT,
        completed_at TEXT,
        updated_at TEXT,
        payload_json TEXT,
        driver TEXT,
        provider_instance_id TEXT,
        completion_delivery_state TEXT
      );
      CREATE TABLE orchestration_v2_projection_provider_threads (
        provider_thread_id TEXT PRIMARY KEY,
        thread_id TEXT,
        owner_node_id TEXT,
        provider TEXT,
        provider_session_id TEXT,
        status TEXT,
        first_run_ordinal INTEGER,
        last_run_ordinal INTEGER,
        updated_at TEXT,
        payload_json TEXT
      );
      CREATE TABLE workflow_runs (
        run_id TEXT PRIMARY KEY,
        workflow TEXT,
        version INTEGER,
        engine_tag TEXT,
        idempotency_key TEXT,
        title TEXT,
        status TEXT,
        detail TEXT,
        result_json TEXT,
        pauses TEXT,
        started_at TEXT,
        updated_at TEXT,
        ended_at TEXT,
        input_json TEXT,
        parent_run_id TEXT,
        parent_wait TEXT,
        held INTEGER,
        engine_pruned_at TEXT
      );
      CREATE TABLE orchestration_v2_projection_turn_items (
        turn_item_id TEXT PRIMARY KEY,
        thread_id TEXT,
        run_id TEXT,
        node_id TEXT,
        provider_thread_id TEXT,
        provider_turn_id TEXT,
        parent_item_id TEXT,
        ordinal INTEGER,
        type TEXT,
        status TEXT,
        updated_at TEXT,
        payload_json TEXT,
        inline_work_output INTEGER
      );
      CREATE TABLE orchestration_v2_projection_provider_turns (
        provider_turn_id TEXT PRIMARY KEY,
        thread_id TEXT,
        provider_thread_id TEXT,
        node_id TEXT,
        run_attempt_id TEXT,
        ordinal INTEGER,
        status TEXT,
        started_at TEXT,
        completed_at TEXT,
        payload_json TEXT
      );
      CREATE TABLE scheduled_tasks (
        task_id TEXT PRIMARY KEY,
        title TEXT,
        prompt TEXT,
        enabled INTEGER,
        schedule_json TEXT,
        created_at TEXT,
        updated_at TEXT,
        last_run_status TEXT
      );
      CREATE TABLE projection_threads (
        thread_id TEXT PRIMARY KEY,
        updated_at TEXT,
        deleted_at TEXT
      );
      CREATE TABLE projection_thread_sessions (
        session_id TEXT PRIMARY KEY,
        thread_id TEXT,
        status TEXT
      );
    `)
    return db
  }
  const addT3Proc = (dir: string, pid: number, args: string[], statState = "S") => {
    mkdirSync(join(dir, "proc", String(pid)), { recursive: true })
    writeFileSync(join(dir, "proc", String(pid), "cmdline"), `${args.join("\0")}\0`)
    writeFileSync(join(dir, "proc", String(pid), "stat"), `${pid} (t3) ${statState} 1 1 1 0`)
  }
  const runSqlite = (dir: string) => {
    mkdirSync(join(dir, "bin"), { recursive: true })
    writeFileSync(join(dir, "bin/t3"), `#!/bin/bash\necho called >> '${dir}/cli-called'\nexit 1\n`, { mode: 0o755 })
    chmodSync(join(dir, "bin/t3"), 0o755)
    const done = spawnSync("bash", ["-c", rewrite(probe.script, dir)], {
      env: { PATH: `${join(dir, "bin")}:${process.env.PATH}`, SBX_WORKDIR: "/work/app", SBX_REPO_DIRS: "", SBX_ACTIVITY_PROC_ROOT: join(dir, "proc") },
      encoding: "utf8",
    })
    expect(done.status).toBe(0)
    return { out: done.stdout.trim(), cliCalled: existsSync(join(dir, "cli-called")) }
  }
  const markAlive = (dir: string, base: string, pid: number, usePidFile = false) => {
    mkdirSync(join(dir, "proc", String(pid)), { recursive: true })
    if (usePidFile) {
      mkdirSync(join(dir, "run/sbx"), { recursive: true })
      writeFileSync(join(dir, "run/sbx/t3-serve.pid"), `${pid}\n`)
    } else {
      mkdirSync(join(dir, base, "userdata"), { recursive: true })
      writeFileSync(join(dir, base, "userdata/server-runtime.json"), JSON.stringify({ pid }))
    }
  }

  test("it reports under the plugin's name", () => {
    expect(probe.name).toBe("t3")
  })

  test("a running thread means busy", () => {
    expect(probed({ "/work/app": [{ status: "running", updatedAt: "2026-01-01T00:00:00.000Z" }] }).out).toBe("busy")
  })

  test("so does a thread with pending background tasks", () => {
    expect(probed({ "/work/app": [{ status: "completed", pendingBackgroundTasks: [{ id: "task" }], updatedAt: "2026-01-01T00:00:00.000Z" }] }).out).toBe("busy")
  })

  test("an empty list of pending tasks is not busy: the last change counts, as an epoch second", () => {
    const threads = [
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-01T10:00:00.123Z" },
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-02T10:00:00Z" },
    ]
    expect(probed({ "/work/app": threads }).out).toBe(String(Date.parse("2026-01-02T10:00:00Z") / 1000))
  })

  test("every repo's project is asked once, and one that isn't a project doesn't spoil the rest", () => {
    const result = probed(
      { "/work/app": [{ status: "completed", updatedAt: "2026-01-01T00:00:00Z" }], "/work/tools": [{ status: "running" }] },
      "/work/app /work/tools /work/notes",
    )
    expect(result.asked).toEqual(["/work/app", "/work/tools", "/work/notes"])
    expect(result.out).toBe("busy")
  })

  test("no threads, or a server that can't be asked: nothing to say", () => {
    expect(probed({ "/work/app": [] }).out).toBe("")
    expect(probed({}).out).toBe("")
  })

  test("CLI fallback treats waiting/preparing/starting/queued/blockedOnThreadWait and PR watch as busy", () => {
    for (const status of ["preparing", "starting", "queued", "waiting", "blockedOnThreadWait"]) {
      expect(probed({ "/work/app": [{ status, updatedAt: "2026-01-01T00:00:00Z" }] }).out).toBe("busy")
    }
    expect(probed({ "/work/app": [{ status: "completed", pullRequests: [{ watching: true }], updatedAt: "2026-01-01T00:00:00Z" }] }).out).toBe("busy")
    expect(probed({ "/work/app": [{ status: "completed", pullRequests: [{ watching: false }], updatedAt: "2026-01-02T00:00:00Z" }] }).out).toBe(String(Date.parse("2026-01-02T00:00:00Z") / 1000))
  })

  test.skipIf(!hasPython)("SQLite probe detects active runs (preparing/starting/running/waiting/queued) with live server and ignores queueHeld", () => {
    for (const status of ["preparing", "starting", "running", "waiting", "queued"]) {
      const dir = join(TMP, `run-${++run}`)
      markAlive(dir, "root/.t3", 2001)
      const db = createT3Db(join(dir, "root/.t3/userdata/statev2.sqlite"))
      db.exec(`
        INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json) VALUES ('t1', '2026-01-01T00:00:00Z', '{}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, requested_at, payload_json) VALUES ('r1', 't1', 1, '${status}', '2026-01-01T00:00:00Z', '{}');
      `)
      db.close()
      expect(runSqlite(dir)).toEqual({ out: "busy", cliCalled: false })
    }

    // queueHeld=true does not hold the sandbox busy, and falls back to ISO epoch without spawning t3 CLI.
    const heldDir = join(TMP, `run-${++run}`)
    markAlive(heldDir, "root/.t3", 2002)
    const heldDb = createT3Db(join(heldDir, "root/.t3/userdata/statev2.sqlite"))
    heldDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json) VALUES ('t1', '2026-01-02T00:00:00Z', '{}');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, requested_at, payload_json) VALUES ('r1', 't1', 1, 'queued', '2026-01-03T00:00:00Z', '{"queueHeld":true}');
    `)
    heldDb.close()
    expect(runSqlite(heldDir)).toEqual({ out: String(Date.parse("2026-01-03T00:00:00Z") / 1000), cliCalled: false })
  })

  test.skipIf(!hasPython)("SQLite probe detects active subagents, background tasks, PR watches, and workflow runs", () => {
    // Subagents (pending, running, waiting)
    for (const status of ["pending", "running", "waiting"]) {
      const dir = join(TMP, `run-${++run}`)
      markAlive(dir, "root/.t3", 2101)
      const db = createT3Db(join(dir, "root/.t3/userdata/statev2.sqlite"))
      db.exec(`
        INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-01T00:00:00Z');
        INSERT INTO orchestration_v2_projection_subagents (subagent_id, thread_id, status) VALUES ('sa1', 't1', '${status}');
      `)
      db.close()
      expect(runSqlite(dir)).toEqual({ out: "busy", cliCalled: false })
    }

    // Pending background tasks: holding vs needsUserAction / non-awaited cron
    const bgHolding = join(TMP, `run-${++run}`)
    markAlive(bgHolding, "root/.t3", 2102, true) // /run/sbx/t3-serve.pid fallback
    const bgDb = createT3Db(join(bgHolding, "root/.t3/userdata/statev2.sqlite"))
    bgDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-01T00:00:00Z');
      INSERT INTO orchestration_v2_projection_provider_threads (provider_thread_id, thread_id, payload_json)
      VALUES ('pt1', 't1', '{"pendingBackgroundTasks":[{"kind":"subagent","needsUserAction":false}]}');
    `)
    bgDb.close()
    expect(runSqlite(bgHolding)).toEqual({ out: "busy", cliCalled: false })

    const bgIgnored = join(TMP, `run-${++run}`)
    markAlive(bgIgnored, "root/.t3", 2103)
    const bgIgnoredDb = createT3Db(join(bgIgnored, "root/.t3/userdata/statev2.sqlite"))
    bgIgnoredDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-02T00:00:00Z');
      INSERT INTO orchestration_v2_projection_provider_threads (provider_thread_id, thread_id, payload_json)
      VALUES ('pt1', 't1', '{"pendingBackgroundTasks":[{"kind":"subagent","needsUserAction":true},{"kind":"cron","awaited":false}]}');
    `)
    bgIgnoredDb.close()
    expect(runSqlite(bgIgnored)).toEqual({ out: String(Date.parse("2026-01-02T00:00:00Z") / 1000), cliCalled: false })

    // PR watches: open watch is busy; merged/closed watch is idle
    const prOpen = join(TMP, `run-${++run}`)
    markAlive(prOpen, "root/.t3", 2104)
    const prOpenDb = createT3Db(join(prOpen, "root/.t3/userdata/statev2.sqlite"))
    prOpenDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json)
      VALUES ('t1', '2026-01-01T00:00:00Z', '{"pullRequests":[{"watch":{"intervalMs":5000},"snapshot":{"state":"open"}}]}');
    `)
    prOpenDb.close()
    expect(runSqlite(prOpen)).toEqual({ out: "busy", cliCalled: false })

    const prMerged = join(TMP, `run-${++run}`)
    markAlive(prMerged, "root/.t3", 2105)
    const prMergedDb = createT3Db(join(prMerged, "root/.t3/userdata/statev2.sqlite"))
    prMergedDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json)
      VALUES ('t1', '2026-01-04T00:00:00Z', '{"pullRequests":[{"watch":{"intervalMs":5000},"snapshot":{"state":"merged"}}]}');
    `)
    prMergedDb.close()
    expect(runSqlite(prMerged)).toEqual({ out: String(Date.parse("2026-01-04T00:00:00Z") / 1000), cliCalled: false })

    // Workflow runs: unended non-held running/waiting is busy; held or ended is idle
    const wfActive = join(TMP, `run-${++run}`)
    markAlive(wfActive, "root/.t3", 2106)
    const wfActiveDb = createT3Db(join(wfActive, "root/.t3/userdata/statev2.sqlite"))
    wfActiveDb.exec(`
      INSERT INTO workflow_runs (run_id, workflow, status, held, updated_at, ended_at)
      VALUES ('wf1', 'demo', 'waiting', 0, '2026-01-01T00:00:00Z', NULL);
    `)
    wfActiveDb.close()
    expect(runSqlite(wfActive)).toEqual({ out: "busy", cliCalled: false })

    const wfHeld = join(TMP, `run-${++run}`)
    markAlive(wfHeld, "root/.t3", 2107)
    const wfHeldDb = createT3Db(join(wfHeld, "root/.t3/userdata/statev2.sqlite"))
    wfHeldDb.exec(`
      INSERT INTO workflow_runs (run_id, workflow, status, held, updated_at, ended_at)
      VALUES ('wf1', 'demo', 'running', 1, '2026-01-05T00:00:00Z', NULL);
    `)
    wfHeldDb.close()
    expect(runSqlite(wfHeld)).toEqual({ out: String(Date.parse("2026-01-05T00:00:00Z") / 1000), cliCalled: false })
  })

  test.skipIf(!hasPython)("SQLite probe handles dead server PID, deleted/archived threads, uncheckpointed WAL without touching mtimes, and /home/*/.t3", () => {
    // Dead server PID -> stale running row reports epoch instead of busy
    const deadDir = join(TMP, `run-${++run}`)
    mkdirSync(join(deadDir, "root/.t3/userdata"), { recursive: true })
    writeFileSync(join(deadDir, "root/.t3/userdata/server-runtime.json"), JSON.stringify({ pid: 99999 }))
    const deadDb = createT3Db(join(deadDir, "root/.t3/userdata/statev2.sqlite"))
    deadDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-06T00:00:00Z');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at) VALUES ('r1', 't1', 1, 'running', '2026-01-07T00:00:00Z');
    `)
    deadDb.close()
    expect(runSqlite(deadDir)).toEqual({ out: String(Date.parse("2026-01-07T00:00:00Z") / 1000), cliCalled: false })

    // Deleted and archived threads do not hold busy
    const archDir = join(TMP, `run-${++run}`)
    markAlive(archDir, "root/.t3", 2201)
    const archDb = createT3Db(join(archDir, "root/.t3/userdata/statev2.sqlite"))
    archDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, deleted_at) VALUES ('t_del', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r_del', 't_del', 1, 'running');
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, archived_at) VALUES ('t_arch', '2026-01-08T00:00:00Z', '2026-01-08T00:00:00Z');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r_arch', 't_arch', 1, 'running');
    `)
    archDb.close()
    expect(runSqlite(archDir)).toEqual({ out: String(Date.parse("2026-01-08T00:00:00Z") / 1000), cliCalled: false })

    // Uncheckpointed WAL rows stay visible without mutating .sqlite or .sqlite-wal mtimes
    const walDir = join(TMP, `run-${++run}`)
    markAlive(walDir, "root/.t3", 2202)
    const walDbPath = join(walDir, "root/.t3/userdata/statev2.sqlite")
    const walDb = createT3Db(walDbPath, true)
    walDb.exec("INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json) VALUES ('t1', '2026-01-01T00:00:00Z', '{}');")
    walDb.exec("INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r1', 't1', 1, 'running');")
    const oldSec = 1_600_000_000
    const tracked = [walDbPath, `${walDbPath}-wal`].filter((f) => existsSync(f))
    for (const f of tracked) utimesSync(f, oldSec, oldSec)
    const before = tracked.map((f) => statSync(f).mtimeMs)
    try {
      expect(runSqlite(walDir)).toEqual({ out: "busy", cliCalled: false })
      expect(tracked.map((f) => statSync(f).mtimeMs)).toEqual(before)
    } finally {
      walDb.close()
    }

    // Multi-user: /home/alice/.t3 active work is detected too
    const homeDir = join(TMP, `run-${++run}`)
    markAlive(homeDir, "home/alice/.t3", 2203)
    const homeDb = createT3Db(join(homeDir, "home/alice/.t3/userdata/statev2.sqlite"))
    homeDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at, payload_json) VALUES ('t1', '2026-01-01T00:00:00Z', '{}');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r1', 't1', 1, 'running');
    `)
    homeDb.close()
    expect(runSqlite(homeDir)).toEqual({ out: "busy", cliCalled: false })
  })

  test.skipIf(!hasPython)("SQLite probe detects active turn_items, scheduled_tasks, legacy sessions, missing-thread runs, and custom --base-dir servers", () => {
    // Active turn items: subagent, non-persistent/non-daemon dynamic_tool, completionWake/awaited command_execution -> busy;
    // persistent/daemon dynamic_tool, unawaited command_execution, and rolled_back run item -> idle.
    for (const [tiType, status, payload, runStatus, expected] of [
      ["subagent", "running", "{}", "completed", "busy"],
      ["dynamic_tool", "waiting", '{"input":{"persistent":false}}', "completed", "busy"],
      ["dynamic_tool", "running", '{"input":{"DurationSeconds":300}}', "completed", "busy"],
      ["command_execution", "running", '{"completionWake":"always"}', "completed", "busy"],
      ["command_execution", "running", '{"awaited":true}', "completed", "busy"],
      ["dynamic_tool", "running", '{"input":{"persistent":true}}', "completed", String(Date.parse("2026-01-09T00:00:00Z") / 1000)],
      ["dynamic_tool", "running", '{"input":{"IsDaemon":true}}', "completed", String(Date.parse("2026-01-09T00:00:00Z") / 1000)],
      ["command_execution", "running", '{"awaited":false}', "completed", String(Date.parse("2026-01-09T00:00:00Z") / 1000)],
      ["command_execution", "running", "{}", "completed", String(Date.parse("2026-01-09T00:00:00Z") / 1000)],
      ["subagent", "running", "{}", "rolled_back", String(Date.parse("2026-01-09T00:00:00Z") / 1000)],
    ] as const) {
      const dir = join(TMP, `run-${++run}`)
      markAlive(dir, "root/.t3", 2301)
      const db = createT3Db(join(dir, "root/.t3/userdata/statev2.sqlite"))
      db.exec(`
        INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-01T00:00:00Z');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at) VALUES ('r1', 't1', 1, '${runStatus}', '2026-01-02T00:00:00Z');
        INSERT INTO orchestration_v2_projection_turn_items (turn_item_id, thread_id, run_id, type, status, updated_at, payload_json)
        VALUES ('ti1', 't1', 'r1', '${tiType}', '${status}', '2026-01-09T00:00:00.250Z', '${payload}');
      `)
      db.close()
      expect(runSqlite(dir)).toEqual({ out: expected, cliCalled: false })
    }

    // Scheduled tasks
    const schedBusy = join(TMP, `run-${++run}`)
    markAlive(schedBusy, "root/.t3", 2302)
    const schedBusyDb = createT3Db(join(schedBusy, "root/.t3/userdata/statev2.sqlite"))
    schedBusyDb.exec(`INSERT INTO scheduled_tasks (task_id, last_run_status, updated_at) VALUES ('st1', 'running', '2026-01-01T00:00:00Z');`)
    schedBusyDb.close()
    expect(runSqlite(schedBusy)).toEqual({ out: "busy", cliCalled: false })

    const schedIdle = join(TMP, `run-${++run}`)
    markAlive(schedIdle, "root/.t3", 2303)
    const schedIdleDb = createT3Db(join(schedIdle, "root/.t3/userdata/statev2.sqlite"))
    schedIdleDb.exec(`
      INSERT INTO orchestration_v2_projection_provider_turns (provider_turn_id, started_at, completed_at) VALUES ('pturn1', '2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z');
      INSERT INTO scheduled_tasks (task_id, last_run_status, updated_at) VALUES ('st1', 'succeeded', '2026-01-01T00:00:00Z');
    `)
    schedIdleDb.close()
    expect(runSqlite(schedIdle)).toEqual({ out: String(Date.parse("2026-01-10T00:00:00Z") / 1000), cliCalled: false })

    // Legacy v1 projection_thread_sessions
    const legBusy = join(TMP, `run-${++run}`)
    markAlive(legBusy, "root/.t3", 2304)
    const legBusyDb = createT3Db(join(legBusy, "root/.t3/userdata/statev2.sqlite"))
    legBusyDb.exec(`
      INSERT INTO projection_threads (thread_id, updated_at, deleted_at) VALUES ('lt1', '2026-01-01T00:00:00Z', NULL);
      INSERT INTO projection_thread_sessions (session_id, thread_id, status) VALUES ('ls1', 'lt1', 'running');
    `)
    legBusyDb.close()
    expect(runSqlite(legBusy)).toEqual({ out: "busy", cliCalled: false })

    const legDeleted = join(TMP, `run-${++run}`)
    markAlive(legDeleted, "root/.t3", 2305)
    const legDeletedDb = createT3Db(join(legDeleted, "root/.t3/userdata/statev2.sqlite"))
    legDeletedDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-11T00:00:00Z');
      INSERT INTO projection_threads (thread_id, updated_at, deleted_at) VALUES ('lt1', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z');
      INSERT INTO projection_thread_sessions (session_id, thread_id, status) VALUES ('ls1', 'lt1', 'running');
    `)
    legDeletedDb.close()
    expect(runSqlite(legDeleted)).toEqual({ out: String(Date.parse("2026-01-11T00:00:00Z") / 1000), cliCalled: false })

    // Custom --base-dir discovered purely via SBX_ACTIVITY_PROC_ROOT (no server-runtime.json, no t3-serve.pid)
    const customDir = join(TMP, `run-${++run}`)
    const customBase = join(customDir, "custom-t3-base")
    addT3Proc(customDir, 2306, ["/opt/t3/t3", "serve", "--host", "127.0.0.1", "--base-dir", customBase])
    const customDb = createT3Db(join(customBase, "userdata/statev2.sqlite"))
    customDb.exec(`
      INSERT INTO orchestration_v2_projection_threads (thread_id, updated_at) VALUES ('t1', '2026-01-01T00:00:00Z');
      INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r1', 't1', 1, 'running');
    `)
    customDb.close()
    expect(runSqlite(customDir)).toEqual({ out: "busy", cliCalled: false })

    // Active run with missing thread row (LEFT JOIN -> busy)
    const orphanDir = join(TMP, `run-${++run}`)
    markAlive(orphanDir, "root/.t3", 2307)
    const orphanDb = createT3Db(join(orphanDir, "root/.t3/userdata/statev2.sqlite"))
    orphanDb.exec(`INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status) VALUES ('r1', 'missing-thread', 1, 'running');`)
    orphanDb.close()
    expect(runSqlite(orphanDir)).toEqual({ out: "busy", cliCalled: false })
  })
})

describe("the agents T3 runs", () => {
  const agents = [
    { id: "codex", name: "Codex", command: "codex -m gpt-x", model: "gpt-x" },
    { id: "claude", name: "Claude", command: "claude" },
    // One T3 has no provider for, and one named like something every object has.
    { id: "aider", name: "Aider", command: "aider" },
    { id: "toString", name: "Odd", command: "odd" },
  ]
  const made = (plugin: SandboxPlugin, list: unknown[]) =>
    plugin.guest!({ registry: { agents: list, mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }, sandbox: { name: "api" } } as never) as GuestContribution
  const listed = (contribution: GuestContribution) => JSON.parse(contribution.files!.find((f) => f.path === "/run/sbx/t3/agents.json")!.content)

  test("T3 knows its own provider for each agent by the agent's id; an agent says nothing about T3", () => {
    const contribution = made(t3(), agents)
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("codex claudeAgent")
    expect(listed(contribution)).toEqual([
      { name: "Codex", provider: "codex", model: "gpt-x" },
      { name: "Claude", provider: "claudeAgent" },
    ])
  })

  test("the first-boot threads are off unless asked for", () => {
    expect(made(t3(), agents).env!.SBX_WELCOME_THREADS).toBe("0")
    expect(made(t3({ welcomeThreads: true }), agents).env!.SBX_WELCOME_THREADS).toBe("1")
  })

  test("an agent T3 has no provider for gets none, and no first-boot thread", () => {
    const contribution = made(t3(), [agents[2]])
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("")
    expect(listed(contribution)).toEqual([])
    // The first-boot step reads T3's own list, not the registry's.
    const welcome = contribution.steps!.find((s) => s.name === "t3-welcome")!.script
    expect(welcome).toContain("/run/sbx/t3/agents.json")
    expect(welcome).not.toContain("t3Provider")
  })

  test("a profile can say which of T3's providers runs an agent of its own", () => {
    const contribution = made(t3({ providers: { aider: "opencode", claude: "opencode" } }), agents)
    expect(contribution.env!.SBX_T3_PROVIDERS).toBe("codex opencode")
    expect(listed(contribution).map((a: { name: string; provider: string }) => `${a.name}:${a.provider}`)).toEqual(["Codex:codex", "Claude:opencode", "Aider:opencode"])
  })
})

describe("the removal guard", () => {
  const guard = (handle: Instance | null) => Promise.resolve(t3().beforeRemove!(ctx, handle))

  test("an asleep sandbox can't be checked: removing it goes ahead and says what is kept", async () => {
    const said: string[] = []
    expect(await Promise.resolve(t3().beforeRemove!({ ...ctx, say: (m: string) => void said.push(m) }, null))).toBeNull()
    expect(said[0]).toStartWith("api is asleep, so its threads weren't checked.")
    expect(said[0]).toContain("`sbx up api` first")
  })

  test("unarchived threads are named", async () => {
    expect(await guard(instance([{ threadId: "t1", title: "Fix login", archivedAt: null }]))).toContain('"Fix login"')
  })

  test("with every thread archived, removal goes ahead", async () => {
    expect(await guard(instance([{ threadId: "t1", title: "Fix login", archivedAt: "2026-01-01T00:00:00Z" }]))).toBeNull()
  })
})

describe("[t3] app = false", () => {
  test("T3 Code on this machine is left alone: no pairing, no links, even on a first boot", async () => {
    const execs: string[] = []
    const inst = { ...instance([]), exec: async (command: string) => (execs.push(command), { code: 0, stdout: "", stderr: "" }) } as Instance
    let paired: unknown = "untouched"
    const local = { get: () => ({}), set: (patch: Record<string, unknown>) => void (paired = patch.paired) }
    await t3({ app: false }).ready!({ ...ctx, local } as unknown as SandboxContext, inst, { pair: true, open: true })
    expect(execs).toEqual([])
    expect(paired).toBe("untouched")
    // The sandbox still runs its T3 server.
    expect(((await t3({ app: false }).guest!(ctx)) as GuestContribution).steps!.some((s) => s.kind === "boot" && s.name === "t3")).toBe(true)
  })

  test("t3.image() bakes standalone release runtime + wrapper + sqlite template and open:false skips desktopSessions", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const step = plugin.image!({} as never)[0]!
    expect(step.id).toBe("t3")
    expect(step.order).toBe(40)
    const cmd = step.commands[0]!
    expect(cmd).toContain("SHA256SUMS")
    expect(cmd).toContain('"/opt/t3/runtime/versions/0.1.20"')
    expect(cmd).toContain("/usr/local/bin/t3")
    expect(cmd).toContain("/opt/t3/template/statev2-0.1.20.sqlite")
    expect(cmd).toContain("chmod -R a+rX /opt/t3")
    expect(cmd).not.toContain('rm -rf "$dest/client"')

    const stripped = buildT3ImageStep({ version: "0.1.20", stripClient: true, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })
    expect(stripped.commands[0]!).toContain('rm -rf "$dest/client"')
    expect(stripped.commands[0]!).toContain("client/index.html")

    const unpinned = t3({}, { desktopVersion: () => "" })
    expect(unpinned.image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && t3 --version"])
    // "auto" follows the app here only to a version upstream releases; a fork's gets the latest.
    expect(autoVersion("0.1.20", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.20")
    expect(autoVersion("0.1.9-nightly.20261111.4515", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-nightly.20261111.4515")
    expect(autoVersion("0.1.9-preview.20261111.4511", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-preview.20261111.4511")
    expect(autoVersion("0.1.15-s3.4", DEFAULT_RELEASE_BASE_URL)).toBe("")
    expect(autoVersion("0.1.15-s3.4", "https://releases.example.com/fork")).toBe("0.1.15-s3.4")
    expect(t3({}, { desktopVersion: () => "0.1.15-s3.4" }).image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && t3 --version"])

    expect(() => t3({ version: "bad version" })).toThrow(/invalid version/)
    expect(() => t3({ releaseBaseUrl: "https://bad url" })).toThrow(/invalid releaseBaseUrl/)
    expect(() => buildT3ImageStep({ version: "../evil", stripClient: false, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })).toThrow(/invalid version/)

    // Verify Dockerfile RUN bash -c script has zero single quotes, passes bash -n, and emits exact /usr/local/bin/t3 wrapper.
    const match = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(cmd)
    expect(match).not.toBeNull()
    const inner = match![1]!
    expect(spawnSync("bash", ["-n"], { input: inner, encoding: "utf8" }).status).toBe(0)
    for (const script of ["boot.sh", "post-project.sh", "stop.sh", "activity.sh"]) {
      expect(spawnSync("bash", ["-n", join(import.meta.dir, `../src/plugins/t3/guest/${script}`)], { encoding: "utf8" }).status).toBe(0)
    }
    const wrapperLine = inner.split("; ").find((part) => part.includes("> /usr/local/bin/t3"))!
    const wrapperOut = join(TMP, "wrapper-t3")
    const ran = spawnSync("sh", ["-c", `bash -euo pipefail -c '${wrapperLine.replace("/usr/local/bin/t3", wrapperOut)}'`], { encoding: "utf8" })
    expect(ran.status).toBe(0)
    expect(readFileSync(wrapperOut, "utf8")).toBe('#!/bin/sh\nexec /opt/t3/runtime/versions/0.1.20/t3 "$@"\n')

    const execs: string[] = []
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => {
        execs.push(command)
        return { code: 0, stdout: "Pairing URL: http://127.0.0.1:3773/pair#token=ABC\n", stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const local = { get: () => ({}), set: () => {} }
    await plugin.ready!({ ...ctx, local, say: () => {} } as unknown as SandboxContext, inst, { pair: true, open: false })
    expect(execs.some((c) => c.includes("auth session list"))).toBe(false)
    expect(execs.some((c) => c.includes(" pair "))).toBe(true)
  })

  test("bootEvent('t3:ready') starts t3 pair early and ready() reuses it without a second exec", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const execs: string[] = []
    const said: string[] = []
    let pairedVal: unknown
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => {
        execs.push(command)
        return { code: 0, stdout: "Pairing URL: http://127.0.0.1:3773/pair#token=EARLY\n", stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const local = { get: () => ({}), set: (patch: Record<string, unknown>) => void (pairedVal = patch.paired) }
    const sctx = { ...ctx, local, say: (m: string) => void said.push(m) } as unknown as SandboxContext
    await plugin.bootEvent!(sctx, inst, "t3:ready", { pair: true, open: false })
    expect(execs).toHaveLength(1)
    await plugin.ready!(sctx, inst, { pair: true, open: false })
    expect(execs).toHaveLength(1)
    expect(pairedVal).toBe(false)
  })
})

// The aws plugin trusts the edge's current CA in the background on every wake, holding
// /run/sbx/aws-edge-wait while it does. T3's server reads the CA bundle once, so it must start after
// that (#82). Here the boot step's wait and the restart it falls back on run under this machine's bash.
describe("T3 and the edge CA", () => {
  const GUEST = join(import.meta.dir, "../src/plugins/t3/guest")
  const BOOT = readFileSync(join(GUEST, "boot.sh"), "utf8")
  const CA_WATCH = readFileSync(join(GUEST, "ca-watch.sh"), "utf8")
  let run = 0
  const world = () => {
    const root = join(TMP, `edge-${++run}`)
    mkdirSync(join(root, "run"), { recursive: true })
    writeFileSync(join(root, "bundle.crt"), "old CA\n")
    return root
  }
  const moved = (script: string, root: string) =>
    script.replaceAll("/run/sbx", join(root, "run")).replaceAll("/etc/ssl/certs/ca-certificates.crt", join(root, "bundle.crt"))
  const waitFn = BOOT.slice(BOOT.indexOf("t3_wait_edge() {"), BOOT.indexOf("\n}\n", BOOT.indexOf("t3_wait_edge() {")) + 3)
  /** Runs the boot step's wait with a bound of `seconds`: its exit code and how long it took. */
  const waited = async (root: string, seconds: number) => {
    const t0 = performance.now()
    const proc = Bun.spawn(["bash", "-c", `${moved(waitFn, root)}\nt3_wait_edge ${seconds}`])
    const code = await proc.exited
    return { code, ms: performance.now() - t0 }
  }
  const alive = (pid: number) => { try { process.kill(pid, 0); return true } catch { return false } }
  const until = async (ok: () => boolean, ms = 3000) => { for (const t0 = Date.now(); Date.now() - t0 < ms && !ok();) await Bun.sleep(20) }

  test("the T3 server, and its install from GitHub, start only after the wait", () => {
    expect(waitFn).toStartWith("t3_wait_edge() {")
    const waitAt = BOOT.indexOf("if ! t3_wait_edge 60; then")
    expect(waitAt).toBeGreaterThan(0)
    expect(waitAt).toBeLessThan(BOOT.indexOf("setsid bash -c"))
    expect(BOOT.indexOf("t3_wait_edge || true")).toBeLessThan(BOOT.indexOf("curl -fsSL"))
    // Restarted only when it had to start before the CA was settled, by the script shipped with it.
    expect(BOOT).toContain('[ "$T3_EDGE_LATE" = 1 ] && setsid bash /run/sbx/t3/ca-watch.sh "$T3_CA_SUM"')
    expect(BOOT.indexOf("ca-watch.sh")).toBeGreaterThan(BOOT.indexOf("touch /run/sbx/t3-healthy"))
    expect(guest(t3()).files!.find((f) => f.path === "/run/sbx/t3/ca-watch.sh")!.content).toBe(CA_WATCH)
    expect(spawnSync("bash", ["-n"], { input: CA_WATCH, encoding: "utf8" }).status).toBe(0)
    // dockerd reads the bundle once too (ECR pulls go through the edge).
    const docker = readFileSync(join(import.meta.dir, "../src/plugins/docker/guest/boot.sh"), "utf8")
    expect(docker.indexOf("/run/sbx/aws-edge-wait")).toBeGreaterThan(0)
    expect(docker.indexOf("/run/sbx/aws-edge-wait")).toBeLessThan(docker.indexOf("/run/sbx/docker.sh start"))
  })

  test("without the aws plugin, or once the CA is settled, there is no wait", async () => {
    const { code, ms } = await waited(world(), 60)
    expect(code).toBe(0)
    expect(ms).toBeLessThan(1000)
  })

  test("while the CA is refreshed, T3 waits until it is done", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    setTimeout(() => rmSync(join(root, "run/aws-edge-wait")), 400)
    const { code, ms } = await waited(root, 60)
    expect(code).toBe(0)
    expect(ms).toBeGreaterThanOrEqual(400)
    expect(ms).toBeLessThan(5000)
  })

  test("the wait is bounded, and says it gave up", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { code, ms } = await waited(root, 1)
    expect(code).toBe(1)
    expect(ms).toBeGreaterThanOrEqual(900)
    expect(ms).toBeLessThan(5000)
  })

  /** A stand-in T3 server, ca-watch.sh started with the bundle's sum from when it started. */
  const watched = (root: string) => {
    const server = Bun.spawn(["sleep", "30"])
    writeFileSync(join(root, "run/t3-serve.pid"), `${server.pid}\n`)
    const sum = spawnSync("bash", ["-c", `cksum < ${join(root, "bundle.crt")}`], { encoding: "utf8" }).stdout.trim()
    const watcher = Bun.spawn(["bash", "-c", moved(CA_WATCH, root), "_", sum], { stdout: "pipe" })
    return { server, watcher }
  }

  test("T3 started too early is restarted once the CA it holds turns out stale", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { server, watcher } = watched(root)
    try {
      await Bun.sleep(300)
      expect(alive(server.pid)).toBe(true)   // not while the refresh still runs
      writeFileSync(join(root, "bundle.crt"), "new CA\n")
      rmSync(join(root, "run/aws-edge-wait"))
      expect(await watcher.exited).toBe(0)
      await until(() => !alive(server.pid))
      expect(alive(server.pid)).toBe(false)
      expect(await new Response(watcher.stdout).text()).toContain("the edge CA changed after t3 started; restarting t3")
    } finally { server.kill() }
  })

  test("T3 started too early is left alone when the CA did not change", async () => {
    const root = world()
    writeFileSync(join(root, "run/aws-edge-wait"), "")
    const { server, watcher } = watched(root)
    try {
      setTimeout(() => rmSync(join(root, "run/aws-edge-wait")), 200)
      expect(await watcher.exited).toBe(0)
      expect(alive(server.pid)).toBe(true)
    } finally { server.kill() }
  })
})

describe.skipIf(!hasPython)("pre-sleep T3 thread status snapshot", () => {
  const SCRIPT = join(import.meta.dir, "../src/plugins/t3/guest/sleep-status.py")

  const createSchema = (dbPath: string) => {
    const db = new Database(dbPath)
    db.exec(`
      CREATE TABLE orchestration_v2_projection_threads (
        thread_id TEXT PRIMARY KEY,
        project_id TEXT,
        title TEXT,
        default_provider TEXT,
        runtime_mode TEXT,
        interaction_mode TEXT,
        active_provider_thread_id TEXT,
        created_at TEXT,
        updated_at TEXT,
        archived_at TEXT,
        deleted_at TEXT,
        payload_json TEXT,
        provider_instance_id TEXT,
        fork_run_ids_json TEXT
      );
      CREATE TABLE orchestration_v2_projection_runs (
        run_id TEXT PRIMARY KEY,
        thread_id TEXT,
        ordinal INTEGER,
        provider TEXT,
        provider_thread_id TEXT,
        status TEXT,
        requested_at TEXT,
        completed_at TEXT,
        payload_json TEXT,
        provider_instance_id TEXT
      );
      CREATE TABLE orchestration_v2_projection_runtime_requests (
        runtime_request_id TEXT PRIMARY KEY,
        thread_id TEXT,
        node_id TEXT,
        provider_turn_id TEXT,
        kind TEXT,
        status TEXT,
        created_at TEXT,
        resolved_at TEXT,
        payload_json TEXT
      );
      CREATE TABLE orchestration_v2_projection_provider_threads (
        provider_thread_id TEXT PRIMARY KEY,
        thread_id TEXT,
        owner_node_id TEXT,
        provider TEXT,
        provider_session_id TEXT,
        status TEXT,
        first_run_ordinal INTEGER,
        last_run_ordinal INTEGER,
        updated_at TEXT,
        payload_json TEXT
      );
      CREATE TABLE orchestration_v2_projection_subagents (
        subagent_id TEXT PRIMARY KEY,
        thread_id TEXT,
        run_id TEXT,
        parent_node_id TEXT,
        provider TEXT,
        provider_thread_id TEXT,
        child_thread_id TEXT,
        origin TEXT,
        status TEXT,
        started_at TEXT,
        completed_at TEXT,
        updated_at TEXT,
        payload_json TEXT,
        driver TEXT,
        provider_instance_id TEXT,
        completion_delivery_state TEXT
      );
      CREATE TABLE orchestration_v2_projection_turn_items (
        turn_item_id TEXT PRIMARY KEY,
        thread_id TEXT,
        run_id TEXT,
        node_id TEXT,
        provider_thread_id TEXT,
        provider_turn_id TEXT,
        parent_item_id TEXT,
        ordinal INTEGER,
        type TEXT,
        status TEXT,
        updated_at TEXT,
        payload_json TEXT,
        inline_work_output INTEGER
      );
    `)
    return db
  }

  test("sleep-status.py classifies completed, paused, approval, input, failed, limited, and excludes archived/subagent threads", () => {
    const dbPath = join(TMP, "sleep-status.sqlite")
    const db = createSchema(dbPath)
    try {
      db.exec(`
        -- 1. Completed thread
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-done', '2026-12-13T08:00:00Z', '2026-12-13T09:05:00Z', '{"lineage":{"relationshipToParent":null,"sideChat":false}}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at)
        VALUES ('r-done', 'th-done', 1, 'completed', '2026-12-13T09:04:00Z');

        -- 2. Running mid-turn -> paused
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-running', '2026-12-13T08:00:00Z', '2026-12-13T09:04:00Z', '{"lineage":{}}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status)
        VALUES ('r-run', 'th-running', 1, 'running');

        -- 3. Completed run with awaited background work -> paused
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-bg', '2026-12-13T08:00:00Z', '2026-12-13T09:03:00Z', '{"lineage":{}}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at)
        VALUES ('r-bg', 'th-bg', 1, 'completed', '2026-12-13T09:02:00Z');
        INSERT INTO orchestration_v2_projection_provider_threads (provider_thread_id, thread_id, payload_json)
        VALUES ('pt-bg', 'th-bg', '{"pendingBackgroundTasks":[{"kind":"command","awaited":true}]}');

        -- 4. Pending user_input runtime request -> input
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-input', '2026-12-13T08:00:00Z', '2026-12-13T09:02:00Z', '{}');
        INSERT INTO orchestration_v2_projection_runtime_requests (runtime_request_id, thread_id, kind, status)
        VALUES ('rq-1', 'th-input', 'user_input', 'pending');

        -- 5. Pending approval request + ignored auth_refresh -> approval
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-approval', '2026-12-13T08:00:00Z', '2026-12-13T09:01:00Z', '{}');
        INSERT INTO orchestration_v2_projection_runtime_requests (runtime_request_id, thread_id, kind, status)
        VALUES ('rq-2', 'th-approval', 'exec_approval', 'pending'), ('rq-3', 'th-approval', 'auth_refresh', 'pending');

        -- 6. Failed run without usage_limit -> failed
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-failed', '2026-12-13T08:00:00Z', '2026-12-13T09:00:00Z', '{}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at)
        VALUES ('r-fail', 'th-failed', 1, 'failed', '2026-12-13T08:59:00Z');

        -- 7. Failed run with usage_limit error -> limited
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-limited', '2026-12-13T08:00:00Z', '2026-12-13T08:58:00Z', '{}');
        INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, status, completed_at)
        VALUES ('r-lim', 'th-limited', 1, 'failed', '2026-12-13T08:57:00Z');
        INSERT INTO orchestration_v2_projection_turn_items (turn_item_id, thread_id, run_id, type, status, payload_json)
        VALUES ('ti-lim', 'th-limited', 'r-lim', 'error', 'failed', '{"failure":{"class":"usage_limit"}}');

        -- Excluded: archived, deleted, subagent, sideChat
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, archived_at, payload_json)
        VALUES ('th-arch', '2026-12-13T08:00:00Z', '2026-12-13T09:10:00Z', '2026-12-13T09:10:00Z', '{}');
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, deleted_at, payload_json)
        VALUES ('th-del', '2026-12-13T08:00:00Z', '2026-12-13T09:10:00Z', '2026-12-13T09:10:00Z', '{}');
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-sub', '2026-12-13T08:00:00Z', '2026-12-13T09:10:00Z', '{"lineage":{"relationshipToParent":"subagent"}}');
        INSERT INTO orchestration_v2_projection_threads (thread_id, created_at, updated_at, payload_json)
        VALUES ('th-side', '2026-12-13T08:00:00Z', '2026-12-13T09:10:00Z', '{"lineage":{"sideChat":true}}');
      `)
    } finally {
      db.close()
    }

    const res = spawnSync("python3", [SCRIPT, dbPath], { encoding: "utf8" })
    expect(res.status).toBe(0)
    expect(JSON.parse(res.stdout)).toEqual([
      { threadId: "th-done", status: "completed", updatedAt: "2026-12-13T09:05:00Z", completedAt: "2026-12-13T09:04:00Z" },
      { threadId: "th-running", status: "paused", updatedAt: "2026-12-13T09:04:00Z" },
      { threadId: "th-bg", status: "paused", updatedAt: "2026-12-13T09:03:00Z" },
      { threadId: "th-input", status: "input", updatedAt: "2026-12-13T09:02:00Z" },
      { threadId: "th-approval", status: "approval", updatedAt: "2026-12-13T09:01:00Z" },
      { threadId: "th-failed", status: "failed", updatedAt: "2026-12-13T09:00:00Z", completedAt: "2026-12-13T08:59:00Z" },
      { threadId: "th-limited", status: "limited", updatedAt: "2026-12-13T08:58:00Z", completedAt: "2026-12-13T08:57:00Z" },
    ])

    // Missing DB degrades to [] with exit 0.
    const missing = spawnSync("python3", [SCRIPT, join(TMP, "does-not-exist.sqlite")], { encoding: "utf8" })
    expect(missing.status).toBe(0)
    expect(JSON.parse(missing.stdout)).toEqual([])
  })

  test("t3 _sleep-status, beforeSleep, reportT3SleepStatus, and sandboxReport handle sleepThreads", async () => {
    expect(
      parseSleepThreads([
        { threadId: "t1", status: "paused", updatedAt: "2026-12-13T09:00:00Z" },
        { threadId: "t1", status: "completed", updatedAt: "2026-12-13T09:01:00Z" },
        { threadId: "bad", status: "bogus", updatedAt: "2026-12-13T09:00:00Z" },
        { threadId: "bad-time", status: "completed", updatedAt: "not-a-date" },
      ]),
    ).toEqual([{ threadId: "t1", status: "paused", updatedAt: "2026-12-13T09:00:00Z" }])

    const state: Record<string, unknown> = {}
    const stateBox: PluginState = { get: () => state, set: (patch) => Object.assign(state, patch) }
    const plugin = t3()
    const sleepCmd = plugin.commands!.find((c) => c.name === "t3 _sleep-status")!
    const stdout: string[] = []
    await withRequestContext(
      {
        env: { SBX_SANDBOX_CALLER: JSON.stringify({ profile: "dev", sandbox: "api", owner: "cole" }) },
        stdin: JSON.stringify({
          threads: [{ threadId: "t1", status: "completed", updatedAt: "2026-12-13T09:05:00Z", completedAt: "2026-12-13T09:04:00Z" }],
        }),
        stdout,
        stderr: [],
      },
      () =>
        Promise.resolve(
          sleepCmd.run(
            {
              profile: { name: "dev" },
              say: () => {},
              updateState: async (_name: string, _what: string, fn: (sb: any, s: PluginState) => any) =>
                await fn({ name: "api", status: "awake" }, stateBox),
            } as unknown as CommandContext,
            { values: { json: true }, positionals: [] },
          ),
        ),
    )
    expect(JSON.parse(stdout.join(""))).toEqual({ ok: true, count: 1 })
    expect(state.sleepThreads).toEqual([
      { threadId: "t1", status: "completed", updatedAt: "2026-12-13T09:05:00Z", completedAt: "2026-12-13T09:04:00Z" },
    ])

    // beforeSleep captures sleepThreads even if `t3 thread list` fails.
    const beforeState: Record<string, unknown> = {}
    await plugin.beforeSleep!(
      {
        sandbox: { name: "api", workdir: "/work/app" },
        state: { get: () => beforeState, set: (patch: Record<string, unknown>) => Object.assign(beforeState, patch) },
      } as unknown as SandboxContext,
      {
        id: "sb-1",
        exec: async (command: string) => {
          if (command.includes("sleep-status.py")) {
            return { code: 0, stdout: '[{"threadId":"t2","status":"paused","updatedAt":"2026-12-13T09:10:00Z"}]', stderr: "" }
          }
          return { code: 1, stdout: "", stderr: "t3 down" }
        },
      } as unknown as Instance,
    )
    expect(beforeState.sleepThreads).toEqual([{ threadId: "t2", status: "paused", updatedAt: "2026-12-13T09:10:00Z" }])

    // reportT3SleepStatus posts captured threads to control plane when reachable, and skips when unreachable.
    const posted: Array<{ command: string; stdin?: string }> = []
    let scriptRan = 0
    await reportT3SleepStatus({
      config: () => ({ v: 1, version: "0.5.47", commit: "", profile: "dev", sandbox: "api", owner: "cole", bootId: "b1", repo: null, branch: null, workdir: "/work/app", api: "https://sbx.example.com" }),
      reachable: () => ({ ok: false, why: "no token" }),
      exists: () => true,
      runScript: () => {
        scriptRan += 1
        return { ok: true, stdout: "[]" }
      },
      ask: (async () => {
        posted.push({ command: "unexpected" })
        return { ok: true }
      }) as typeof import("../src/guest/api.ts").ask,
    })
    expect(scriptRan).toBe(0)
    expect(posted).toEqual([])

    await reportT3SleepStatus({
      config: () => ({ v: 1, version: "0.5.47", commit: "", profile: "dev", sandbox: "api", owner: "cole", bootId: "b1", repo: null, branch: null, workdir: "/work/app", api: "https://sbx.example.com" }),
      reachable: () => ({ ok: true, token: "test-token" }),
      exists: () => true,
      runScript: () => ({ ok: true, stdout: '[{"threadId":"t3","status":"completed","updatedAt":"2026-12-13T09:12:00Z"}]' }),
      ask: (async (_cfg: unknown, command: string, _args: ReadonlyArray<string>, _opts?: Record<string, unknown>, stdin?: string) => {
        posted.push({ command, ...(stdin !== undefined ? { stdin } : {}) })
        return { ok: true }
      }) as typeof import("../src/guest/api.ts").ask,
    })
    expect(posted).toEqual([
      {
        command: "t3 _sleep-status",
        stdin: JSON.stringify({ threads: [{ threadId: "t3", status: "completed", updatedAt: "2026-12-13T09:12:00Z" }] }),
      },
    ])

    // sandboxReport emits sleepThreads ONLY while status === "asleep".
    const baseSandbox: Sandbox = {
      name: "api",
      profile: "dev",
      repo: null,
      branch: null,
      workdir: "/work/app",
      status: "awake",
      instanceId: "i-1",
      snapshotId: null,
      snapshotHistory: [],
      createdAt: 1000,
      wokeAt: 1000,
      sleptAt: null,
      plugins: { t3: { sleepThreads: beforeState.sleepThreads } },
      kind: "dev",
      owner: "cole",
      rev: 1,
    }
    expect(sandboxReport(baseSandbox).sleepThreads).toBeUndefined()
    expect(sandboxReport({ ...baseSandbox, status: "asleep", sleptAt: 2000 }).sleepThreads).toEqual([
      { threadId: "t2", status: "paused", updatedAt: "2026-12-13T09:10:00Z" },
    ])
  })
})
