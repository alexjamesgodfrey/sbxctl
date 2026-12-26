/** The T3 plugin's probe for whether its threads are in use, and its removal guard. */
import { Database } from "bun:sqlite"
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { parseEnv } from "node:util"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Instance, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { STATE_DIR } from "../src/core/host.ts"
import { autoVersion, buildT3ImageStep, DEFAULT_RELEASE_BASE_URL, T3_WARM_STEP, t3 } from "../src/plugins/t3/index.ts"

const guest = (plugin: SandboxPlugin) => plugin.guest!({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }, sandbox: { name: "api" } } as never) as GuestContribution

const ctx = { sandbox: { name: "api", workdir: "/work/app", repos: ["app"], repo: null, branch: null, firstBoot: false }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } } } as unknown as SandboxContext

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
    plugin.guest!({ registry: { agents: list, mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }, sandbox: { name: "api" } } as never) as GuestContribution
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
    expect(cmd).toContain("chmod -R a+rX /opt/t3")
    expect(cmd).not.toContain('rm -rf "$dest/client"')

    // Warmed up in a layer of its own, after every agent's: what it finds out about them is kept.
    const warm = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(T3_WARM_STEP.commands[0]!)![1]!
    expect(spawnSync("bash", ["-n"], { input: warm, encoding: "utf8" }).status).toBe(0)
    expect(warm).toContain("/opt/t3/template/statev2-$ver.sqlite")
    expect(warm).toContain("caches/codex-local-probe.json /opt/t3/template/caches/")
    // Before T3 looks at it: an image keeps whole seconds, and T3 remembers the file's time.
    expect(warm.indexOf("touch -d @$(stat -c %Y $codex) $codex")).toBeGreaterThan(0)
    expect(warm.indexOf("touch -d @")).toBeLessThan(warm.indexOf("$t3 serve"))

    const stripped = buildT3ImageStep({ version: "0.1.20", stripClient: true, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })
    expect(stripped.commands[0]!).toContain('rm -rf "$dest/client"')
    expect(stripped.commands[0]!).toContain("client/index.html")

    const unpinned = t3({}, { desktopVersion: () => "" })
    expect(unpinned.image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && rm -rf /root/.npm && t3 --version"])
    // "auto" follows the app here only to a version upstream releases; a fork's gets the latest.
    expect(autoVersion("0.1.20", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.20")
    expect(autoVersion("0.1.9-nightly.20261111.4515", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-nightly.20261111.4515")
    expect(autoVersion("0.1.9-preview.20261111.4511", DEFAULT_RELEASE_BASE_URL)).toBe("0.1.9-preview.20261111.4511")
    expect(autoVersion("0.1.15-s3.4", DEFAULT_RELEASE_BASE_URL)).toBe("")
    expect(autoVersion("0.1.15-s3.4", "https://releases.example.com/fork")).toBe("0.1.15-s3.4")
    expect(autoVersion("0.1.16-s3.8", "https://downloads.bpafreereceipts.com/desktop", { fromS3: true })).toBe("0.1.16-s3.8")
    expect(autoVersion("0.1.16", "https://downloads.bpafreereceipts.com/desktop", { fromS3: true })).toBe("")
    expect(autoVersion("0.1.15-nightly.20261207.5864", "https://downloads.bpafreereceipts.com/desktop", { fromS3: true })).toBe("")
    expect(t3({}, { desktopVersion: () => "0.1.15-s3.4" }).image!({} as never)[0]!.commands).toEqual(["RUN npm i -g t3 && rm -rf /root/.npm && t3 --version"])

    // Unpinned image on a custom release feed resolves version from latest-linux*.yml with zero single quotes.
    const customFeedStep = buildT3ImageStep({ version: "", stripClient: false, releaseBaseUrl: "https://downloads.bpafreereceipts.com/desktop" })
    const customFeedMatch = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(customFeedStep.commands[0]!)
    expect(customFeedMatch).not.toBeNull()
    expect(spawnSync("bash", ["-n"], { input: customFeedMatch![1]!, encoding: "utf8" }).status).toBe(0)
    expect(customFeedMatch![1]!).toContain("latest-linux.yml")
    expect(customFeedMatch![1]!).toContain("latest-linux-arm64.yml")
    expect(customFeedMatch![1]!).toContain("SHA256SUMS")
    expect(customFeedMatch![1]!).toContain("/opt/t3/release-base-url")
    expect(customFeedMatch![1]!).not.toContain("npm i -g t3")

    expect(() => t3({ version: "bad version" })).toThrow(/invalid version/)
    expect(() => t3({ releaseBaseUrl: "https://bad url" })).toThrow(/invalid releaseBaseUrl/)
    expect(() => buildT3ImageStep({ version: "../evil", stripClient: false, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })).toThrow(/invalid version/)

    // Verify Dockerfile RUN bash -c script has zero single quotes, passes bash -n, and emits exact /usr/local/bin/t3 wrapper.
    const match = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(cmd)
    expect(match).not.toBeNull()
    const inner = match![1]!
    expect(spawnSync("bash", ["-n"], { input: inner, encoding: "utf8" }).status).toBe(0)
    for (const script of ["boot.sh", "post-project.sh", "stop.sh", "ca-watch.sh", "activity.sh"]) {
      expect(spawnSync("bash", ["-n", join(import.meta.dir, `../src/plugins/t3/guest/${script}`)], { encoding: "utf8" }).status).toBe(0)
    }
    const bootScript = readFileSync(join(import.meta.dir, "../src/plugins/t3/guest/boot.sh"), "utf8")
    const stopScript = readFileSync(join(import.meta.dir, "../src/plugins/t3/guest/stop.sh"), "utf8")
    expect(bootScript).toContain("__service-launcher")
    expect(bootScript).toContain("/root/.t3/service.env")
    expect(bootScript).toContain("/root/.t3/runtime/service-state.json")
    expect(stopScript).toContain("t3 __service-launcher")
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

  test("SBX_T3_WANT_PAIR is only 1 on firstBoot when app is enabled and not unattended", async () => {
    const mk = (sandboxOver: Record<string, unknown>, opts = {}) =>
      (t3(opts, { desktopVersion: () => "" }).guest!({
        ...ctx,
        sandbox: { ...ctx.sandbox, ...sandboxOver },
      } as unknown as SandboxContext) as GuestContribution).env!.SBX_T3_WANT_PAIR

    expect(mk({ firstBoot: true })).toBe("1")
    expect(mk({ firstBoot: false })).toBe("0")
    expect(mk({ firstBoot: true, unattended: true })).toBe("0")
    expect(mk({ firstBoot: true }, { app: false })).toBe("0")
  })

  test("L3: t3/guest/boot.sh parses Pairing URL without trailing newline and omits t3-pair-url when SBX_STREAM_FD is set", () => {
    const bootSh = readFileSync(join(import.meta.dir, "../src/plugins/t3/guest/boot.sh"), "utf8")
    const blockStart = bootSh.indexOf('if [ "${SBX_T3_WANT_PAIR:-1}" = "1" ]')
    const blockEnd = bootSh.indexOf('\nevent "t3:ready"')
    expect(blockStart).toBeGreaterThan(-1)
    expect(blockEnd).toBeGreaterThan(blockStart)
    const snippet = bootSh.slice(blockStart, blockEnd)

    const dir = mkdtempSync(join(TMP, "l3-"))
    const logPath = join(dir, "t3.log")
    const pairPath = join(dir, "t3-pair-url")
    const streamOut = join(dir, "stream.out")
    // Write Pairing URL WITHOUT trailing newline.
    writeFileSync(logPath, "starting\nPairing URL: https://t3.example/pair#tok=abc")
    const relocated = snippet.replaceAll("/var/log/t3.log", logPath).replaceAll("/run/sbx/t3-pair-url", pairPath)

    // 1. With SBX_STREAM_FD set, streams P:... and does NOT create t3-pair-url on disk.
    const rStream = spawnSync("bash", ["-c", `unset T3CODE_RELAY_URL\nexport SBX_T3_WANT_PAIR=1\nexec 7>"${streamOut}"\nSBX_STREAM_FD=7\nlog_off=1\nsecret_event() { printf 'P:%s\\n' "$1" >&"$SBX_STREAM_FD"; }\n${relocated}\nexec 7>&-`], { encoding: "utf8" })
    expect(rStream.status).toBe(0)
    expect(readFileSync(streamOut, "utf8").trim()).toBe("P:https://t3.example/pair#tok=abc")
    expect(existsSync(pairPath)).toBe(false)

    // 2. With SBX_STREAM_FD unset, falls back to writing mode-600 t3-pair-url.
    const rFile = spawnSync("bash", ["-c", `unset T3CODE_RELAY_URL SBX_STREAM_FD\nexport SBX_T3_WANT_PAIR=1\nlog_off=1\n${relocated}`], { encoding: "utf8" })
    expect(rFile.status).toBe(0)
    expect(readFileSync(pairPath, "utf8").trim()).toBe("https://t3.example/pair#tok=abc")
  })

  test("beforeSleep archives t3 thread transcripts with bounded concurrency (max 4 in-flight)", async () => {
    const plugin = t3({ version: "0.1.20" }, { desktopVersion: () => "0.1.20" })
    const threads = Array.from({ length: 8 }, (_, i) => ({ threadId: `th-${i}` }))
    const sandboxName = `before-sleep-conc-${process.pid}`
    const archiveDir = join(STATE_DIR, "archive", sandboxName)
    let inFlight = 0
    let maxInFlight = 0
    const inst: Instance = {
      id: "sb-sleep",
      exec: async (command: string) => {
        if (command.startsWith("t3 thread list ")) {
          return { code: 0, stdout: JSON.stringify(threads), stderr: "" }
        }
        inFlight += 1
        maxInFlight = Math.max(maxInFlight, inFlight)
        await new Promise((r) => setTimeout(r, 15))
        inFlight -= 1
        const match = /t3 thread show '([^']+)'/.exec(command)
        return { code: 0, stdout: `transcript:${match?.[1] ?? "unknown"}`, stderr: "" }
      },
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    try {
      await plugin.beforeSleep!({ ...ctx, sandbox: { ...ctx.sandbox, name: sandboxName } } as unknown as SandboxContext, inst)
      expect(maxInFlight).toBe(4)
      expect(JSON.parse(readFileSync(join(archiveDir, "threads.json"), "utf8"))).toHaveLength(8)
      for (const th of threads) {
        expect(readFileSync(join(archiveDir, `${th.threadId}.txt`), "utf8")).toBe(`transcript:${th.threadId}`)
      }
    } finally {
      rmSync(archiveDir, { recursive: true, force: true })
    }
  })
})

// What sleeping saves of T3's threads. The guest's script runs here under this machine's python3,
// against a database with the tables it reads and a `t3` that prints threads from it as T3 does.
describe.skipIf(!hasPython)("the transcripts a sleep saves", () => {
  const FAKE = `#!/usr/bin/env python3
import json, os, sqlite3, sys
home = sys.argv[sys.argv.index("--base-dir") + 1]
open(home + "/asked", "a").write(sys.argv[2] + " " + sys.argv[3] + "\\n")
if os.path.exists(home + "/down"): sys.exit("t3 is down")
db = sqlite3.connect(home + "/userdata/statev2.sqlite")
P = "orchestration_v2_projection_"
def state(i):
    runs = [s for (s,) in db.execute(f"SELECT status FROM {P}runs WHERE thread_id = ? ORDER BY rowid", (i,))]
    return runs[-1] if runs else "idle"
if sys.argv[2] == "list":
    print(json.dumps([{"threadId": i, "title": t, "status": state(i), "updatedAt": u} for i, t, u in db.execute(f"SELECT thread_id, title, updated_at FROM {P}threads WHERE deleted_at IS NULL")]))
else:
    i = sys.argv[3]
    print(db.execute(f"SELECT title FROM {P}threads WHERE thread_id = ?", (i,)).fetchone()[0]); print(i, state(i))
    if os.path.exists(home + "/during"): exec(open(home + "/during").read())
    source = json.loads(db.execute(f"SELECT payload_json FROM {P}threads WHERE thread_id = ?", (i,)).fetchone()[0])["lineage"]["parentThreadId"]
    for (p,) in db.execute(f"SELECT payload_json FROM {P}turn_items WHERE thread_id IN (?, ?) AND type LIKE '%_message' ORDER BY ordinal", (i, source)): print("\\n[user]\\n" + json.loads(p)["text"])
    if os.path.exists(home + "/noisy"): print("a warning", file=sys.stderr)  # before the rest: python prints that when it ends
`
  let run = 0
  const world = (threads = 3) => {
    const home = join(TMP, `transcripts-${++run}`)
    const bin = join(home, "bin")
    mkdirSync(join(home, "userdata"), { recursive: true })
    mkdirSync(bin)
    writeFileSync(join(bin, "t3"), FAKE, { mode: 0o755 })
    const db = new Database(join(home, "userdata/statev2.sqlite"))
    db.exec(`PRAGMA journal_mode = WAL;
      CREATE TABLE effect_sql_migrations (migration_id INTEGER);
      INSERT INTO effect_sql_migrations VALUES (182);
      CREATE TABLE orchestration_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, aggregate_kind TEXT, stream_id TEXT);
      CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, title TEXT, updated_at TEXT, deleted_at TEXT, payload_json TEXT);
      CREATE TABLE orchestration_v2_projection_runs (run_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, payload_json TEXT);
      CREATE TABLE orchestration_v2_projection_run_attempts (attempt_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
      CREATE TABLE orchestration_v2_projection_runtime_requests (runtime_request_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
      CREATE TABLE orchestration_v2_projection_messages (message_id TEXT PRIMARY KEY, thread_id TEXT, streaming INTEGER, payload_json TEXT);
      CREATE TABLE orchestration_v2_projection_turn_items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, node_id TEXT, parent_item_id TEXT, ordinal INTEGER, type TEXT, status TEXT, updated_at TEXT, payload_json TEXT);`)
    const add = (id: string, parent: string | null = null) => {
      db.run("INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, 'same time', NULL, ?)", [id, `title of ${id}`, JSON.stringify({ lineage: { parentThreadId: parent }, forkedFrom: null })])
      db.run("INSERT INTO orchestration_v2_projection_runs VALUES (?, ?, 'completed', '{}')", [`run-${id}`, id])
      db.run("INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, 0, '{}')", [`message-${id}`, id])
      db.run("INSERT INTO orchestration_v2_projection_turn_items VALUES (?, ?, ?, NULL, NULL, 1, 'user_message', 'completed', 'same time', ?)", [`item-${id}`, id, `run-${id}`, JSON.stringify({ text: `hello ${id} é漢😀` })])
    }
    for (let i = 0; i < threads; i++) add(`th-${i}`)
    const name = `transcripts-${process.pid}-${run}`
    const dir = join(STATE_DIR, "archive", name)
    /** One sleep; what it asked `t3 thread show` for. `alter` stands for what goes wrong on the way. */
    const slept = async (alter: (command: string, result: { code: number; stdout: string; stderr: string }) => { code: number; stdout: string; stderr: string } = (_c, r) => r) => {
      rmSync(join(home, "asked"), { force: true })
      const inst = {
        exec: async (command: string) => {
          const proc = Bun.spawn(["bash", "-c", command.replaceAll("/root/.t3", home)], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, stdout: "pipe", stderr: "pipe" })
          const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited])
          return alter(command, { code, stdout, stderr })
        },
      } as unknown as Instance
      await t3().beforeSleep!({ ...ctx, sandbox: { ...ctx.sandbox, name } } as unknown as SandboxContext, inst)
      return readFileSync(join(home, "asked"), "utf8").split("\n").filter((l) => l.startsWith("show ")).map((l) => l.slice(5)).sort()
    }
    const said = (id: string, text: string) => db.run("UPDATE orchestration_v2_projection_turn_items SET payload_json = ? WHERE turn_item_id = ?", [JSON.stringify({ text }), `item-${id}`])
    const file = (id: string) => join(dir, `${id}.txt`)
    return { home, db, add, dir, slept, said, file, read: (id: string) => readFileSync(file(id), "utf8"), done: () => { db.close(); rmSync(dir, { recursive: true, force: true }) } }
  }
  const ALL = ["th-0", "th-1", "th-2"]

  test("a second sleep reads only the threads that changed, whatever their times say", async () => {
    const w = world()
    try {
      expect(await w.slept()).toEqual(ALL)
      expect(w.read("th-1")).toBe("title of th-1\nth-1 completed\n\n[user]\nhello th-1 é漢😀\n")
      expect(await w.slept()).toEqual([])
      w.said("th-1", "edited") // its updatedAt stays, and is the other threads' too
      expect(await w.slept()).toEqual(["th-1"])
      expect(w.read("th-1")).toContain("edited")
      w.db.run("UPDATE orchestration_v2_projection_threads SET title = 'renamed', updated_at = '1999' WHERE thread_id = 'th-2'") // back in time
      expect(await w.slept()).toEqual(["th-2"])
      expect(w.read("th-2")).toContain("renamed")
      w.db.run("DELETE FROM orchestration_v2_projection_turn_items WHERE thread_id = 'th-0'")
      expect(await w.slept()).toEqual(["th-0"])
      expect(w.read("th-0")).not.toContain("hello")
      expect(await w.slept()).toEqual([])
    } finally {
      w.done()
    }
  })

  test("one that runs, streams or is a fork is always read", async () => {
    const w = world()
    try {
      w.add("fork", "th-2")
      w.db.run("UPDATE orchestration_v2_projection_runs SET status = 'running' WHERE thread_id = 'th-0'")
      w.db.run("UPDATE orchestration_v2_projection_messages SET streaming = 1 WHERE thread_id = 'th-1'")
      await w.slept()
      expect(await w.slept()).toEqual(["fork", "th-0", "th-1"])
      w.said("th-2", "said where the fork came from")
      await w.slept()
      expect(w.read("fork")).toContain("said where the fork came from")
    } finally {
      w.done()
    }
  })

  test("one that changed while it was read is read again", async () => {
    const w = world(1)
    try {
      writeFileSync(join(w.home, "during"), `db.execute(f"UPDATE {P}threads SET title = 'new title'"); db.commit()`)
      await w.slept()
      expect(w.read("th-0")).toContain("title of th-0") // printed before the change
      rmSync(join(w.home, "during"))
      expect(await w.slept()).toEqual(["th-0"])
      expect(w.read("th-0")).toContain("new title")
      // Changed before it was printed, and back again after: it is as it was, and what was saved is not.
      w.db.run("INSERT INTO orchestration_events (aggregate_kind, stream_id) VALUES ('thread', 'th-0')")
      const there = `db.execute(f"UPDATE {P}runs SET status = 'running'"); db.execute("INSERT INTO orchestration_events (aggregate_kind, stream_id) VALUES ('thread', 'th-0')"); db.commit(); print(state(i))`
      writeFileSync(join(w.home, "during"), `${there}\ndb.execute(f"UPDATE {P}runs SET status = 'completed'"); db.commit()`)
      await w.slept()
      expect(w.read("th-0")).toContain("running")
      rmSync(join(w.home, "during"))
      expect(await w.slept()).toEqual(["th-0"])
      expect(w.read("th-0")).not.toContain("running")
    } finally {
      w.done()
    }
  })

  test("a saved file that is gone, empty, cut short or not ours is written again, and so is all when the record can't be used", async () => {
    const w = world()
    try {
      await w.slept()
      const whole = w.read("th-0")
      for (const text of [null, "", whole.slice(0, -3), "something else"]) {
        if (text === null) rmSync(w.file("th-0"))
        else writeFileSync(w.file("th-0"), text)
        expect(await w.slept()).toEqual(["th-0"])
        expect(w.read("th-0")).toBe(whole)
      }
      const record = join(w.dir, ".saved.json")
      const good = JSON.parse(readFileSync(record, "utf8"))
      for (const text of [null, "", "{half", "null", JSON.stringify({ ...good, format: 0 }), JSON.stringify({ ...good, threads: null })]) {
        if (text === null) rmSync(record)
        else writeFileSync(record, text)
        expect(await w.slept()).toEqual(ALL)
      }
      expect(await w.slept()).toEqual([])
      w.db.run("INSERT INTO effect_sql_migrations VALUES (183)") // another T3, which may print them differently
      expect(await w.slept()).toEqual(ALL)
      writeFileSync(join(w.home, "bin/t3"), `${FAKE}# another release\n`)
      expect(await w.slept()).toEqual(ALL)
      expect(readdirSync(w.dir).filter((f) => f.endsWith(".tmp"))).toEqual([])
    } finally {
      w.done()
    }
  })

  test("a database this doesn't know, or no python3: every thread is read, as ever", async () => {
    const w = world()
    try {
      await w.slept()
      const noPython = (command: string, r: { code: number; stdout: string; stderr: string }) => (command.startsWith("python3") ? { code: 127, stdout: "", stderr: "" } : r)
      expect(await w.slept(noPython)).toEqual(ALL)
      w.db.run("DROP TABLE orchestration_v2_projection_run_attempts")
      w.said("th-0", "still saved")
      expect(await w.slept()).toEqual(ALL)
      expect(w.read("th-0")).toContain("still saved")
    } finally {
      w.done()
    }
  })

  test("output that lost something on its way is asked for the way it always was, and not remembered", async () => {
    const w = world(1)
    try {
      writeFileSync(join(w.home, "noisy"), "")
      const lossy = (command: string, r: { code: number; stdout: string; stderr: string }) => (command.startsWith("python3") && command.includes("'show'") ? { ...r, stdout: r.stdout.slice(0, -20) } : r)
      expect(await w.slept(lossy)).toEqual(["th-0", "th-0"])
      expect(w.read("th-0")).toBe("a warning\ntitle of th-0\nth-0 completed\n\n[user]\nhello th-0 é漢😀\n")
      expect(await w.slept()).toEqual(["th-0"])
      expect(w.read("th-0")).toStartWith("a warning\n")
    } finally {
      w.done()
    }
  })

  test("T3 down, or a sleep cut off in the middle: what was saved stays, and the next sleep makes it right", async () => {
    const w = world()
    try {
      await w.slept()
      const before = ALL.map(w.read)
      writeFileSync(join(w.home, "down"), "")
      expect(await w.slept()).toEqual([])
      expect(ALL.map(w.read)).toEqual(before)
      rmSync(join(w.home, "down"))
      for (const id of ALL) w.said(id, `later ${id}`)
      let shows = 0
      await expect(w.slept((command, r) => {
        if (command.includes("'show'") && ++shows === 2) throw new Error("the connection dropped")
        return r
      })).rejects.toThrow("the connection dropped")
      expect(await w.slept()).toEqual(ALL)
      for (const id of ALL) expect(w.read(id)).toContain(`later ${id}`)
      expect(await w.slept()).toEqual([])
    } finally {
      w.done()
    }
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

describe.skipIf(!hasPython || !hasJq)("T3 service-launcher boot helpers", () => {
  const GUEST = join(import.meta.dir, "../src/plugins/t3/guest")
  const BOOT = readFileSync(join(GUEST, "boot.sh"), "utf8")
  const helperFns = BOOT.slice(BOOT.indexOf("t3_wait_edge() {"), BOOT.indexOf("\nT3_DEFAULT_BASE="))

  test("t3_ver_newer compares semver within the same release track and never across tracks", () => {
    const checkNewer = (a: string, b: string) =>
      spawnSync("bash", ["-c", `${helperFns}\nt3_ver_newer "$1" "$2"`, "_", a, b], { encoding: "utf8" }).status === 0

    expect(checkNewer("0.1.16-s3.10", "0.1.16-s3.8")).toBe(true)
    expect(checkNewer("0.1.17-s3.1", "0.1.16-s3.99")).toBe(true)
    expect(checkNewer("0.1.16-s3.8", "0.1.16-s3.8")).toBe(false)
    expect(checkNewer("0.1.16-s3.8", "0.1.16-s3.10")).toBe(false)
    expect(checkNewer("0.1.15-nightly.20261207.5864", "0.1.16-s3.8")).toBe(false)
    expect(checkNewer("0.1.16-s3.8", "0.1.15-nightly.20261207.5864")).toBe(false)
    expect(checkNewer("0.1.17", "0.1.16")).toBe(true)
  })

  test("t3_write_service_env preserves user variables and emits valid service.env lines", () => {
    const dir = join(TMP, "service-env-test")
    mkdirSync(join(dir, "t3"), { recursive: true })
    writeFileSync(join(dir, "t3/service.env"), "# keep comment\nCUSTOM_FOO=bar\nT3CODE_HOST=0.0.0.0\nT3CODE_RELEASE_BASE_URL=https://stale\n")
    const moved = helperFns.replaceAll("/root/.t3", join(dir, "t3"))
    const res = spawnSync(
      "bash",
      [
        "-c",
        `${moved}
T3_HOST=127.0.0.1
T3_TAILSCALE_SERVE=true
T3CODE_SERVER_BROWSER_SANDBOX=0
T3CODE_ENVIRONMENT_LABEL='sbx "dev"'
T3CODE_RELAY_URL='https://relay.example.com'
T3_CUSTOM_FEED=1
T3_BASE='https://downloads.bpafreereceipts.com/desktop'
t3_write_service_env`,
      ],
      { encoding: "utf8" },
    )
    expect(res.status).toBe(0)
    const content = readFileSync(join(dir, "t3/service.env"), "utf8")
    expect(content).toContain("# keep comment\nCUSTOM_FOO=bar\n")
    expect(content).not.toContain("T3CODE_HOST=0.0.0.0")
    expect(content).not.toContain("https://stale")
    expect(parseEnv(content)).toMatchObject({
      CUSTOM_FOO: "bar",
      T3CODE_HOST: "127.0.0.1",
      T3CODE_PORT: "3773",
      T3CODE_NO_BROWSER: "true",
      T3CODE_TAILSCALE_SERVE: "true",
      T3CODE_SERVER_BROWSER_SANDBOX: "0",
      T3CODE_ENVIRONMENT_LABEL: 'sbx "dev"',
      T3CODE_RELAY_URL: "https://relay.example.com",
      T3CODE_RELEASE_BASE_URL: "https://downloads.bpafreereceipts.com/desktop",
    })
  })
})
