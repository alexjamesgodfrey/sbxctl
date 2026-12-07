/** The T3 plugin's probe for whether its threads are in use, and its removal guard. */
import { afterAll, describe, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { GuestContribution, Instance, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { buildT3ImageStep, DEFAULT_RELEASE_BASE_URL, t3 } from "../src/plugins/t3/index.ts"

const guest = (plugin: SandboxPlugin) => plugin.guest!({ registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }, sandbox: { name: "api" } } as never) as GuestContribution

const ctx = { sandbox: { name: "api", workdir: "/work/app", repos: ["app"], repo: null, branch: null, firstBoot: false }, registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } } } as unknown as SandboxContext

/** An instance whose `t3 thread list` prints `threads` (or fails when given null). */
const instance = (threads: unknown[] | null): Instance => ({
  id: "sb-1",
  exec: async () => (threads === null ? { code: 1, stdout: "", stderr: "t3 is down" } : { code: 0, stdout: JSON.stringify(threads), stderr: "" }),
  tunnelUrl: async () => "", connectToken: async () => ({ url: "", token: "" }), sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
})

// The probe runs inside the sandbox; here it runs under this machine's bash and python3 against
// SQLite databases under a temp base directory.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-t3-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const createV2ActivitySchema = (db: Database) => {
  db.exec(`
    CREATE TABLE orchestration_v2_projection_runs (run_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, requested_at TEXT, completed_at TEXT);
    CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, updated_at TEXT, deleted_at TEXT, payload_json TEXT);
    CREATE TABLE orchestration_v2_projection_provider_threads (provider_thread_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, updated_at TEXT, payload_json TEXT);
    CREATE TABLE orchestration_v2_projection_runtime_requests (runtime_request_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, created_at TEXT, resolved_at TEXT);
    CREATE TABLE orchestration_v2_projection_provider_turns (provider_turn_id TEXT PRIMARY KEY, thread_id TEXT, status TEXT, started_at TEXT, completed_at TEXT);
    CREATE TABLE orchestration_v2_projection_turn_items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, type TEXT, status TEXT, updated_at TEXT);
    CREATE TABLE projection_threads (thread_id TEXT PRIMARY KEY, updated_at TEXT, latest_user_message_at TEXT, deleted_at TEXT);
    CREATE TABLE projection_thread_sessions (thread_id TEXT PRIMARY KEY, status TEXT, active_turn_id TEXT);
  `)
}

describe("the activity probe", () => {
  const activityScript = join(import.meta.dir, "../src/plugins/t3/guest/activity.sh")
  const probe = (guest(t3()).steps ?? []).find((s) => s.kind === "activity")!
  const runProbe = (baseDirs: string, extraEnv: Record<string, string> = {}) =>
    spawnSync("bash", ["-c", probe.script], {
      encoding: "utf8",
      env: { ...process.env, SBX_T3_BASE_DIRS: baseDirs, ...extraEnv },
    })
  const epoch = (iso: string) => String(Math.floor(Date.parse(iso) / 1000))

  test("it reports under the plugin's name and passes bash syntax check", () => {
    expect(probe.name).toBe("t3")
    expect(spawnSync("bash", ["-n", activityScript], { encoding: "utf8" }).status).toBe(0)
  })

  test("missing or empty DB outputs nothing and exits 0", () => {
    const missing = runProbe(join(TMP, "missing-base"))
    expect(missing.status).toBe(0)
    expect(missing.stdout).toBe("")

    const emptyBase = join(TMP, "probe-empty")
    mkdirSync(join(emptyBase, "userdata"), { recursive: true })
    const db = new Database(join(emptyBase, "userdata", "statev2.sqlite"))
    createV2ActivitySchema(db)
    db.close()

    const empty = runProbe(emptyBase)
    expect(empty.status).toBe(0)
    expect(empty.stdout).toBe("")
  })

  test("gates busy on live t3 serve, excludes waiting/deleted/unawaited work, and ignores metadata-only thread updates", async () => {
    const baseDir = join(TMP, "probe-v2")
    const userdataDir = join(baseDir, "userdata")
    mkdirSync(userdataDir, { recursive: true })
    const db = new Database(join(userdataDir, "statev2.sqlite"))
    createV2ActivitySchema(db)

    // Non-work orchestration_v2_projection_threads.updated_at (e.g. auto-settle / PR sync) is ignored;
    // latest run/turn/item timestamp on non-deleted threads is returned instead.
    db.exec(`
      INSERT INTO orchestration_v2_projection_threads VALUES ('t1', '2026-12-07T09:00:00Z', NULL, '{}');
      INSERT INTO orchestration_v2_projection_threads VALUES ('t-del', '2026-12-07T10:00:00Z', '2026-12-07T10:00:00Z', '{}');
      INSERT INTO orchestration_v2_projection_runs VALUES ('r1', 't1', 'completed', '2026-12-07T04:00:00Z', '2026-12-07T04:30:00Z');
      INSERT INTO orchestration_v2_projection_provider_turns VALUES ('pt1', 't1', 'completed', '2026-12-07T04:01:00Z', '2026-12-07T04:29:00Z');
      INSERT INTO orchestration_v2_projection_turn_items VALUES ('ti1', 't1', 'assistant_message', 'completed', '2026-12-07T04:31:00Z');
      INSERT INTO orchestration_v2_projection_turn_items VALUES ('ti-del', 't-del', 'assistant_message', 'completed', '2026-12-07T08:00:00Z');
    `)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T04:31:00Z"))

    // Active running run on non-deleted thread -> busy.
    db.exec(`INSERT INTO orchestration_v2_projection_runs VALUES ('r2', 't1', 'running', '2026-12-07T05:10:00Z', NULL);`)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    // Active running run on deleted thread -> NOT busy.
    db.exec(`UPDATE orchestration_v2_projection_runs SET status = 'completed', completed_at = '2026-12-07T05:12:00Z' WHERE run_id = 'r2';`)
    db.exec(`INSERT INTO orchestration_v2_projection_runs VALUES ('r-del', 't-del', 'running', '2026-12-07T08:30:00Z', NULL);`)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:12:00Z"))

    // Active running run blocked on pending runtime request -> NOT busy; includes runtime_requests.created_at.
    db.exec(`INSERT INTO orchestration_v2_projection_runs VALUES ('r3', 't1', 'running', '2026-12-07T05:15:00Z', NULL);`)
    db.exec(`INSERT INTO orchestration_v2_projection_runtime_requests VALUES ('rr1', 't1', 'pending', '2026-12-07T05:16:00Z', NULL);`)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:16:00Z"))

    // Thread A blocked on pending runtime request + Thread B with unblocked running run -> busy.
    db.exec(`
      INSERT INTO orchestration_v2_projection_threads VALUES ('t2', '2026-12-07T05:20:00Z', NULL, '{}');
      INSERT INTO orchestration_v2_projection_runs VALUES ('r4', 't2', 'running', '2026-12-07T05:20:00Z', NULL);
    `)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    // Resolved runtime request while run is running -> busy.
    db.exec(`UPDATE orchestration_v2_projection_runs SET status = 'completed', completed_at = '2026-12-07T05:21:00Z' WHERE run_id = 'r4';`)
    db.exec(`UPDATE orchestration_v2_projection_runtime_requests SET status = 'resolved', resolved_at = '2026-12-07T05:22:00Z' WHERE runtime_request_id = 'rr1';`)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    db.exec(`UPDATE orchestration_v2_projection_runs SET status = 'completed', completed_at = '2026-12-07T05:21:30Z' WHERE run_id = 'r3';`)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:22:00Z"))

    // orchestration_v2_projection_provider_threads.pendingBackgroundTasks filtering.
    db.exec(`
      INSERT INTO orchestration_v2_projection_provider_threads VALUES ('pth-1', 't1', 'idle', '2026-12-07T05:22:00Z', '{"pendingBackgroundTasks":[{"taskId":"sub-1","kind":"subagent"}]}');
    `)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    db.exec(`UPDATE orchestration_v2_projection_provider_threads SET payload_json = '{"pendingBackgroundTasks":[{"taskId":"bg-1","kind":"background_task"}]}' WHERE provider_thread_id = 'pth-1';`)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    db.exec(`UPDATE orchestration_v2_projection_provider_threads SET payload_json = '{"pendingBackgroundTasks":[{"taskId":"cmd-wait","kind":"command","awaited":true}]}' WHERE provider_thread_id = 'pth-1';`)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")

    // Unawaited command (dev server), unawaited monitor, awaited PR watch -> NOT busy.
    db.exec(`UPDATE orchestration_v2_projection_provider_threads SET payload_json = '{"pendingBackgroundTasks":[{"taskId":"cmd-dev","kind":"command"},{"taskId":"mon-1","kind":"monitor"},{"taskId":"pull-request-watch:github.com/org/repo#1","kind":"monitor","awaited":true}]}' WHERE provider_thread_id = 'pth-1';`)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:22:00Z"))

    // Subagent on deleted thread -> NOT busy.
    db.exec(`INSERT INTO orchestration_v2_projection_provider_threads VALUES ('pth-del', 't-del', 'idle', '2026-12-07T08:00:00Z', '{"pendingBackgroundTasks":[{"taskId":"sub-del","kind":"subagent"}]}');`)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:22:00Z"))

    // Legacy projection_thread_sessions & projection_threads.
    db.exec(`
      INSERT INTO projection_threads VALUES ('legacy-live', '2026-12-07T09:50:00Z', '2026-12-07T05:25:00Z', NULL);
      INSERT INTO projection_threads VALUES ('legacy-del', '2026-12-07T09:55:00Z', '2026-12-07T09:55:00Z', '2026-12-07T09:55:00Z');
      INSERT INTO projection_thread_sessions VALUES ('legacy-live', 'idle', 'stale-turn-id');
      INSERT INTO projection_thread_sessions VALUES ('legacy-del', 'starting', 'turn-del');
    `)
    expect(runProbe(baseDir).stdout.trim()).toBe(epoch("2026-12-07T05:25:00Z"))

    db.exec(`UPDATE projection_thread_sessions SET status = 'running' WHERE thread_id = 'legacy-live';`)
    expect(runProbe(baseDir).stdout.trim()).toBe("busy")
    db.exec(`UPDATE projection_thread_sessions SET status = 'idle' WHERE thread_id = 'legacy-live';`)

    // Process liveness gating (SBX_T3_ACTIVITY_CHECK_PROC=1).
    db.exec(`INSERT INTO orchestration_v2_projection_runs VALUES ('r-proc', 't1', 'running', '2026-12-07T05:30:00Z', NULL);`)
    expect(runProbe(baseDir, { SBX_T3_ACTIVITY_CHECK_PROC: "1" }).stdout.trim()).toBe(epoch("2026-12-07T05:30:00Z"))

    const runtimePath = join(userdataDir, "server-runtime.json")
    writeFileSync(runtimePath, JSON.stringify({ pid: 999999 }))
    expect(runProbe(baseDir, { SBX_T3_ACTIVITY_CHECK_PROC: "1" }).stdout.trim()).toBe(epoch("2026-12-07T05:30:00Z"))

    const dummy = spawn(
      "python3",
      ["-c", "import time; time.sleep(10)", "serve", "--host", "127.0.0.1", "--port", "3773", "--base-dir", baseDir],
      { stdio: "ignore" },
    )
    try {
      expect(dummy.pid).toBeGreaterThan(0)
      writeFileSync(runtimePath, JSON.stringify({ pid: dummy.pid }))
      await Bun.sleep(50)
      expect(runProbe(baseDir, { SBX_T3_ACTIVITY_CHECK_PROC: "1" }).stdout.trim()).toBe("busy")
    } finally {
      dummy.kill("SIGKILL")
      db.close()
    }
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

    expect(() => t3({ version: "bad version" })).toThrow(/invalid version/)
    expect(() => t3({ releaseBaseUrl: "https://bad url" })).toThrow(/invalid releaseBaseUrl/)
    expect(() => buildT3ImageStep({ version: "../evil", stripClient: false, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL })).toThrow(/invalid version/)

    // Verify Dockerfile RUN bash -c script has zero single quotes, passes bash -n, and emits exact /usr/local/bin/t3 wrapper.
    const match = /^RUN bash -euo pipefail -c '([^']*)'$/.exec(cmd)
    expect(match).not.toBeNull()
    const inner = match![1]!
    expect(spawnSync("bash", ["-n"], { input: inner, encoding: "utf8" }).status).toBe(0)
    for (const script of ["boot.sh", "ensure.sh", "person.sh", "post-project.sh", "stop.sh", "activity.sh"]) {
      expect(spawnSync("bash", ["-n", join(import.meta.dir, `../src/plugins/t3/guest/${script}`)], { encoding: "utf8" }).status).toBe(0)
    }
    for (const py of ["launch.py", "sessions.py"]) {
      expect(spawnSync("python3", ["-m", "py_compile", join(import.meta.dir, `../src/plugins/t3/guest/${py}`)], { encoding: "utf8" }).status).toBe(0)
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

describe("[t3] per_person = true", () => {
  const perPersonPlugin = (opts: { prestart?: boolean; app?: boolean } = {}) =>
    t3({ version: "0.1.20", perPerson: true, ...opts }, { desktopVersion: () => "0.1.20" })

  test("keeps plugin id 't3', requires ssh, omits clientPorts, and shares the exact same image layer", () => {
    const shared = t3({ version: "0.1.20", stripClient: true }, { desktopVersion: () => "0.1.20" })
    const own = t3({ version: "0.1.20", stripClient: true, perPerson: true }, { desktopVersion: () => "0.1.20" })
    expect(own.id).toBe("t3")
    expect(own.kind).toBe("client")
    expect(own.needs).toEqual(["ssh"])
    expect(own.image!({} as never)).toEqual(shared.image!({} as never))

    const reg = { agents: [], sessionSources: [] as Array<{ harness: string; command: string }>, mcpServers: [], lends: [], forwards: [], clientPorts: [] as Array<{ name: string; port: number }>, edge: { domains: [], hosts: [], secrets: [] } }
    own.register!( { registry: reg } as never )
    expect(reg.clientPorts).toEqual([])
    expect(reg.sessionSources).toEqual([{ harness: "t3", command: "python3 /run/sbx/sessions.d/t3.py" }])
  })

  test("contributes t3-ensure, launch.py (755), zz-t3.sh, stop, post-project, activity, and sessions.py", () => {
    const plugin = perPersonPlugin({ prestart: true })
    const g = guest(plugin)
    expect(g.env).toMatchObject({
      SBX_T3_VERSION: "0.1.20",
      SBX_T3_PER_PERSON: "1",
      SBX_T3_PRESTART: "1",
      SBX_T3_STRIP_CLIENT: "0",
    })
    expect(g.files!.find((f) => f.path === "/run/sbx/t3/launch.py")?.mode).toBe("755")
    expect(g.files!.some((f) => f.path === "/run/sbx/person.d/zz-t3.sh")).toBe(true)
    expect(g.files!.some((f) => f.path === "/run/sbx/sessions.d/t3.py")).toBe(true)
    expect(g.steps!.map((s) => `${s.kind}:${s.order ?? ""}:${s.name}`)).toEqual([
      "boot:25:t3-ensure",
      "stop:10:t3",
      "post:5:t3-project",
      "activity::t3",
    ])
    const offPrestart = guest(perPersonPlugin({ prestart: false }))
    expect(offPrestart.env!.SBX_T3_PRESTART).toBe("0")
  })

  test("bootEvent and ready skip pairing/t3confirm and print the SSH connection hint on first boot or --pair", async () => {
    const plugin = perPersonPlugin()
    const execs: string[] = []
    const said: string[] = []
    const inst: Instance = {
      id: "sb-1",
      exec: async (command: string) => (execs.push(command), { code: 0, stdout: "", stderr: "" }),
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => ({ code: 0, stdout: "", stderr: "" }),
    }
    const sctx = {
      ...ctx,
      sandbox: { ...ctx.sandbox, firstBoot: true },
      registry: {
        ...ctx.registry,
        network: { kind: "ssh", hostname: (n: string) => n, url: async () => "", ssh: { host: (n: string) => `sbx-${n}`, noWakeHost: (n: string) => `sbx-${n}.nowake` } },
      },
      local: { get: () => ({}), set: () => {} },
      say: (m: string) => void said.push(m),
    } as unknown as SandboxContext
    await plugin.bootEvent!(sctx, inst, "t3:ready", { pair: true, open: true })
    await plugin.ready!(sctx, inst, { pair: false, open: true })
    expect(execs).toEqual([])
    expect(said).toHaveLength(1)
    expect(said[0]).toContain("sbx-api")
    expect(said[0]).toContain("sbx-api.nowake")
    expect(said[0]).toContain("Settings → Environments → Add environment → SSH")

    said.length = 0
    await perPersonPlugin({ app: false }).ready!(sctx, inst, { pair: true, open: true })
    expect(said).toEqual([])
  })

  test("beforeRemove checks per-person threads and refuses when unarchived threads exist", async () => {
    const plugin = perPersonPlugin()
    const refused = await plugin.beforeRemove!(
      ctx,
      instance([{ baseDir: "/home/alice/.t3", thread: { threadId: "t1", title: "Alice work", archivedAt: null } }]),
    )
    expect(refused).toContain('"Alice work"')
    expect(
      await plugin.beforeRemove!(
        ctx,
        instance([{ baseDir: "/home/alice/.t3", thread: { threadId: "t1", title: "Alice work", archivedAt: "2026-12-01T00:00:00Z" } }]),
      ),
    ).toBeNull()
  })

  test("launch.py spawns detached t3 serve with env vars and avoids colliding loopback ports", async () => {
    const launchScript = join(import.meta.dir, "../src/plugins/t3/guest/launch.py")
    const workDir = realpathSync(mkdtempSync(join(TMP, "launch-")))
    const fakeHome = join(workDir, "home")
    const workdir = join(workDir, "work")
    const envFile1 = join(workDir, "test1.env")
    const envFile2 = join(workDir, "test2.env")
    const fakeT3 = join(workDir, "t3")
    const pidFile1 = join(workDir, "ssh-launch", "sbx-boot-1.pid")
    const logFile1 = join(workDir, "ssh-launch", "sbx-boot-1.log")
    const outDir1 = join(workDir, "out1")
    const outDir2 = join(workDir, "out2")
    mkdirSync(fakeHome, { recursive: true })
    mkdirSync(workdir, { recursive: true })
    mkdirSync(outDir1, { recursive: true })
    mkdirSync(outDir2, { recursive: true })

    const baseEnv = [
      "# comment line",
      "SBX_NAME=demo-box",
      `SBX_WORKDIR=${workdir}`,
      "QUOTED_SPACES=hello world 'with' \"quotes\"",
      "PATH=/usr/local/bin:/usr/bin:/bin",
    ]
    writeFileSync(envFile1, [...baseEnv, `TEST_OUT_DIR=${outDir1}`].join("\n"))
    writeFileSync(envFile2, [...baseEnv, `TEST_OUT_DIR=${outDir2}`].join("\n"))
    writeFileSync(
      fakeT3,
      `#!/usr/bin/env python3
import os, sys, time
out_dir = os.environ["TEST_OUT_DIR"]
with open(os.path.join(out_dir, "args.txt"), "w") as f:
    f.write("\\n".join(sys.argv[1:]))
with open(os.path.join(out_dir, "env.txt"), "w") as f:
    f.write(f"CWD={os.getcwd()}\\n")
    for k in ("HOME", "USER", "T3CODE_NO_BROWSER", "T3CODE_SERVER_BROWSER_SANDBOX", "T3CODE_ENVIRONMENT_LABEL", "QUOTED_SPACES"):
        f.write(f"{k}={os.environ.get(k, '')}\\n")
print("Token: STARTUP123", flush=True)
time.sleep(0.05)
`,
    )
    chmodSync(fakeT3, 0o755)

    const user = process.env.USER || spawnSync("id", ["-un"], { encoding: "utf8" }).stdout.trim()
    const res1 = spawnSync("python3", [launchScript, user, fakeHome, envFile1, fakeT3, join(fakeHome, ".t3"), pidFile1, logFile1], {
      encoding: "utf8",
    })
    expect(res1.status).toBe(0)
    expect(existsSync(pidFile1)).toBe(true)
    const spawnedPid = Number(readFileSync(pidFile1, "utf8").trim())
    expect(Number.isInteger(spawnedPid) && spawnedPid > 0).toBe(true)

    for (let i = 0; i < 40 && !existsSync(join(outDir1, "env.txt")); i++) await Bun.sleep(25)
    const args1 = readFileSync(join(outDir1, "args.txt"), "utf8").trim().split("\n")
    expect(args1.slice(0, 3)).toEqual(["serve", "--host", "127.0.0.1"])
    expect(args1[3]).toBe("--port")
    const port1 = Number(args1[4])
    expect(port1).toBeGreaterThanOrEqual(3773)
    expect(args1.slice(5)).toEqual(["--base-dir", join(fakeHome, ".t3")])

    const capturedEnv = readFileSync(join(outDir1, "env.txt"), "utf8")
    expect(capturedEnv).toContain(`CWD=${workdir}`)
    expect(capturedEnv).toContain("T3CODE_NO_BROWSER=1")
    expect(capturedEnv).toContain("T3CODE_SERVER_BROWSER_SANDBOX=0")
    expect(capturedEnv).toContain("T3CODE_ENVIRONMENT_LABEL=demo-box")
    expect(capturedEnv).toContain("QUOTED_SPACES=hello world 'with' \"quotes\"")

    for (let i = 0; i < 40 && !readFileSync(logFile1, "utf8").includes("Token: STARTUP123"); i++) await Bun.sleep(25)
    expect(readFileSync(logFile1, "utf8")).toContain("Token: STARTUP123")

    // Hold port1 with a real listening socket and ensure a second launch picks a different free port.
    const blocker = createServer()
    await new Promise<void>((resolve) => blocker.listen(port1, "127.0.0.1", () => resolve()))
    try {
      const pidFile2 = join(workDir, "ssh-launch", "sbx-boot-2.pid")
      const logFile2 = join(workDir, "ssh-launch", "sbx-boot-2.log")
      const res2 = spawnSync("python3", [launchScript, user, fakeHome, envFile2, fakeT3, join(fakeHome, ".t3"), pidFile2, logFile2], {
        encoding: "utf8",
      })
      expect(res2.status).toBe(0)
      for (let i = 0; i < 40 && !existsSync(join(outDir2, "args.txt")); i++) await Bun.sleep(25)
      const args2 = readFileSync(join(outDir2, "args.txt"), "utf8").trim().split("\n")
      const port2 = Number(args2[4])
      expect(port2).toBeGreaterThan(port1)
    } finally {
      blocker.close()
    }
  })

  test("activity.sh and sessions.py aggregate across multiple per-person base dirs", () => {
    const root = realpathSync(mkdtempSync(join(TMP, "multi-")))
    const binDir = join(root, "bin")
    const aliceBase = join(root, "home/alice/.t3")
    const bobBase = join(root, "home/bob/.t3")
    mkdirSync(binDir, { recursive: true })
    mkdirSync(join(aliceBase, "userdata"), { recursive: true })
    mkdirSync(join(bobBase, "userdata"), { recursive: true })

    writeFileSync(
      join(binDir, "t3"),
      `#!/bin/bash
cmd="$1 $2"
tid="$3"
base=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --base-dir) base="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$cmd" = "thread list" ]; then
  if [ "$base" = "${aliceBase}" ]; then
    cat "${root}/alice-threads.json"
  else
    cat "${root}/bob-threads.json"
  fi
elif [ "$cmd" = "thread show" ]; then
  echo "[user] from $base: $tid"
fi
`,
      { mode: 0o755 },
    )

    writeFileSync(join(root, "alice-threads.json"), JSON.stringify([{ threadId: "a1", title: "Alice idle", status: "completed", updatedAt: "2026-01-01T10:00:00Z" }]))
    writeFileSync(join(root, "bob-threads.json"), JSON.stringify([{ threadId: "b1", title: "Bob idle", status: "completed", updatedAt: "2026-01-02T10:00:00Z" }]))

    const aliceDb = new Database(join(aliceBase, "userdata", "statev2.sqlite"))
    createV2ActivitySchema(aliceDb)
    aliceDb.exec(`
      INSERT INTO orchestration_v2_projection_threads VALUES ('a1', '2026-01-01T10:00:00Z', NULL, '{}');
      INSERT INTO orchestration_v2_projection_runs VALUES ('ra1', 'a1', 'completed', '2026-01-01T09:50:00Z', '2026-01-01T10:00:00Z');
    `)
    aliceDb.close()

    const bobDb = new Database(join(bobBase, "userdata", "statev2.sqlite"))
    createV2ActivitySchema(bobDb)
    bobDb.exec(`
      INSERT INTO orchestration_v2_projection_threads VALUES ('b1', '2026-01-02T10:00:00Z', NULL, '{}');
      INSERT INTO orchestration_v2_projection_runs VALUES ('rb1', 'b1', 'running', '2026-12-07T09:50:00Z', NULL);
    `)

    const activityScript = join(import.meta.dir, "../src/plugins/t3/guest/activity.sh")
    const env = {
      PATH: `${binDir}:${process.env.PATH ?? ""}`,
      SBX_WORKDIR: "/work/app",
      SBX_T3_PER_PERSON: "1",
      SBX_T3_BASE_DIRS: `${aliceBase}:${bobBase}`,
    }
    expect(spawnSync("bash", [activityScript], { encoding: "utf8", env }).stdout.trim()).toBe("busy")

    bobDb.exec(`
      UPDATE orchestration_v2_projection_runs SET status = 'completed', requested_at = '2026-01-02T09:50:00Z', completed_at = '2026-01-02T10:00:00Z' WHERE run_id = 'rb1';
      UPDATE orchestration_v2_projection_threads SET updated_at = '2026-01-02T10:30:00Z' WHERE thread_id = 'b1';
    `)
    bobDb.close()
    expect(spawnSync("bash", [activityScript], { encoding: "utf8", env }).stdout.trim()).toBe(String(Date.parse("2026-01-02T10:00:00Z") / 1000))

    const sessionsScript = join(import.meta.dir, "../src/plugins/t3/guest/sessions.py")
    const exported = spawnSync("python3", [sessionsScript], { input: JSON.stringify({ a1: "2026-01-01T10:00:00Z" }), encoding: "utf8", env })
    expect(exported.status).toBe(0)
    const rows = exported.stdout.trim().split("\n").map((l) => JSON.parse(l))
    expect(rows).toEqual([
      {
        id: "b1",
        title: "Bob idle",
        updatedAt: "2026-01-02T10:00:00Z",
        createdAt: "",
        cwd: "/work/app",
        transcript: `[user] from ${bobBase}: b1\n`,
      },
    ])
  })
})
