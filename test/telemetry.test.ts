/**
 * Tests for the telemetry daemon, Program Status Protocol (OSC 7501), HMAC bearer tokens,
 * central PostgreSQL/SQLite store, control-plane endpoints, plugin lifecycle, and CLI commands.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { connect as netConnect } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import type { PspRecord } from "../src/control/psp.ts"
import type { GuestContribution } from "../src/core/plugin.ts"
import type { SqlClient } from "../src/control/telemetry-db.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-telemetry-test-")))
// Short path under /tmp for AF_UNIX sockets (107-byte sun_path limit).
const SOCK_TMP = mkdtempSync("/tmp/sbx-psp-")
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const ORIG_SECRET = process.env.SBX_TELEMETRY_SECRET
const ORIG_SECRET_FILE = process.env.SBX_TELEMETRY_SECRET_FILE
const ORIG_DB_URL = process.env.SBX_TELEMETRY_DATABASE_URL
const ORIG_DB_FILE = process.env.SBX_TELEMETRY_DATABASE_URL_FILE
delete process.env.SBX_TELEMETRY_SECRET
delete process.env.SBX_TELEMETRY_SECRET_FILE
delete process.env.SBX_TELEMETRY_DATABASE_URL
delete process.env.SBX_TELEMETRY_DATABASE_URL_FILE

const {
  PSP_MAX_APP_BYTES,
  PSP_MAX_ID_BYTES,
  PSP_MAX_MSG_BYTES,
  PSP_MAX_SEQUENCE_BYTES,
  PSP_MAX_TITLE_BYTES,
  extractOsc7501,
  formatOsc7501,
  parseOsc7501,
  summarizeAgentSessions,
} = await import("../src/control/psp.ts")
const { resolveSigningKey, signTelemetryToken, verifyTelemetryToken } = await import("../src/control/telemetry-token.ts")
const {
  detectDialect,
  openTelemetryStore,
  postgresSchemaSql,
  redactDatabaseUrl,
  resolveTelemetryDbUrl,
  sqliteSchemaSql,
  validateTelemetryPayload,
} = await import("../src/control/telemetry-db.ts")
const { telemetry } = await import("../src/plugins/telemetry/index.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { settingLayer, teamKept } = await import("../src/core/team-settings.ts")
const { pinnedBecause } = await import("../src/core/repo.ts")
const { layered, profileInput } = await import("../src/core/toml.ts")
const { fakeProvider } = await import("./fake-provider.ts")

const DAEMON_PY = join(import.meta.dir, "..", "src/plugins/telemetry/guest/daemon.py")
const EMIT_PY = join(import.meta.dir, "..", "src/plugins/telemetry/guest/emit.py")
const BOOT_SH = join(import.meta.dir, "..", "src/plugins/telemetry/guest/boot.sh")
const SRC_CLI = join(import.meta.dir, "..", "src/cli.ts")

const sendSocketRaw = (sockPath: string, payload: string | Uint8Array): Promise<string> =>
  new Promise((resolve, reject) => {
    const client = netConnect(sockPath)
    const chunks: Buffer[] = []
    client.on("connect", () => {
      client.write(payload)
      client.end()
    })
    client.on("data", (d) => chunks.push(Buffer.from(d)))
    client.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    client.on("error", reject)
  })

const pollUntil = async <T>(fn: () => Promise<T | null | false> | T | null | false, timeoutMs = 8000, stepMs = 80): Promise<T> => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const val = await fn()
    if (val) return val
    await new Promise((r) => setTimeout(r, stepMs))
  }
  throw new Error(`timed out waiting after ${timeoutMs}ms`)
}

afterAll(() => {
  if (ORIG_SECRET !== undefined) process.env.SBX_TELEMETRY_SECRET = ORIG_SECRET
  else delete process.env.SBX_TELEMETRY_SECRET
  if (ORIG_SECRET_FILE !== undefined) process.env.SBX_TELEMETRY_SECRET_FILE = ORIG_SECRET_FILE
  else delete process.env.SBX_TELEMETRY_SECRET_FILE
  if (ORIG_DB_URL !== undefined) process.env.SBX_TELEMETRY_DATABASE_URL = ORIG_DB_URL
  else delete process.env.SBX_TELEMETRY_DATABASE_URL
  if (ORIG_DB_FILE !== undefined) process.env.SBX_TELEMETRY_DATABASE_URL_FILE = ORIG_DB_FILE
  else delete process.env.SBX_TELEMETRY_DATABASE_URL_FILE
  rmSync(TMP, { recursive: true, force: true })
  rmSync(SOCK_TMP, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------
// 1. Program Status Protocol (OSC 7501)

describe("Program Status Protocol (OSC 7501)", () => {
  test("parses and formats BEL, ST, and C1 sequences across all states and metadata", () => {
    const title = "Build 🚀 café"
    const msg = "Apply 3 to add, 1 to change, 0 to destroy?"
    const encoded = formatOsc7501({
      state: "blocked",
      id: "agent/task-1",
      kind: "permission",
      progress: 42,
      app: "claude-code",
      title,
      msg,
    })
    expect(encoded.startsWith("\x1b]7501;")).toBe(true)
    expect(encoded.endsWith("\x1b\\")).toBe(true)

    const expected: PspRecord = {
      state: "blocked",
      id: "agent/task-1",
      kind: "permission",
      progress: 42,
      app: "claude-code",
      title,
      msg,
    }
    expect(parseOsc7501(encoded)).toEqual(expected)

    // BEL terminator and C1 0x9D / 0x9C envelope
    const bel = encoded.slice(0, -2) + "\x07"
    expect(parseOsc7501(bel)).toEqual(expected)
    const c1 = "\x9d7501;" + encoded.slice("\x1b]7501;".length, -2) + "\x9c"
    expect(parseOsc7501(c1)).toEqual(expected)

    for (const state of ["idle", "working", "done", "blocked", "error", "clear"] as const) {
      const seq = formatOsc7501({ state, app: "codex" })
      expect(parseOsc7501(seq)).toEqual({ state, app: "codex" })
    }
  })

  test("handles ? query and stream extraction with partial/interrupted sequences", () => {
    expect(parseOsc7501("\x1b]7501;?\x1b\\")).toBe("query")
    expect(parseOsc7501("\x1b]7501;?\x07")).toBe("query")

    const chunk =
      "noise \x1b]7501;state=working:app=claude\x1b]7501;state=working:progress=50:app=codex\x07" +
      "middle \x1b]7501;?\x1b\\ tail \x1b]7501;state=done:app=codex\x1b\\"
    const extracted = extractOsc7501(chunk)
    expect(extracted).toEqual([
      { state: "working", app: "codex", progress: 50 },
      "query",
      { state: "done", app: "codex" },
    ])
  })

  test("rejects malformed fields, invalid combinations, invalid base64, and size limit violations", () => {
    // Missing state
    expect(parseOsc7501("\x1b]7501;app=claude\x1b\\")).toBeNull()
    // Invalid state
    expect(parseOsc7501("\x1b]7501;state=sleeping\x1b\\")).toBeNull()
    // kind allowed only on blocked
    expect(parseOsc7501("\x1b]7501;state=working:kind=permission\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=idle:kind=question\x1b\\")).toBeNull()
    // progress allowed only on working / blocked and 0..100 integer
    expect(parseOsc7501("\x1b]7501;state=done:progress=50\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:progress=101\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:progress=-1\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:progress=05\x1b\\")).toBeNull()
    // id limits: max 8 segments, max 128 bytes, no .. or empty segments
    expect(parseOsc7501("\x1b]7501;state=working:id=1/2/3/4/5/6/7/8/9\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:id=a//b\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:id=a/../b\x1b\\")).toBeNull()
    expect(parseOsc7501(`\x1b]7501;state=working:id=${"a".repeat(PSP_MAX_ID_BYTES + 1)}\x1b\\`)).toBeNull()
    // app max 32 bytes
    expect(parseOsc7501(`\x1b]7501;state=working:app=${"x".repeat(PSP_MAX_APP_BYTES + 1)}\x1b\\`)).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:app=\x1b\\")).toBeNull()
    // invalid base64 / invalid UTF-8 / over byte limit
    expect(parseOsc7501("\x1b]7501;state=working:title=not!base64\x1b\\")).toBeNull()
    expect(parseOsc7501("\x1b]7501;state=working:msg=/+8=\x1b\\")).toBeNull() // invalid UTF-8 bytes 0xff 0xef
    const tooLongTitle = Buffer.from("t".repeat(PSP_MAX_TITLE_BYTES + 1)).toString("base64")
    expect(parseOsc7501(`\x1b]7501;state=working:title=${tooLongTitle}\x1b\\`)).toBeNull()
    const tooLongMsg = Buffer.from("m".repeat(PSP_MAX_MSG_BYTES + 1)).toString("base64")
    expect(parseOsc7501(`\x1b]7501;state=working:msg=${tooLongMsg}\x1b\\`)).toBeNull()
    // total sequence > 4096 bytes
    const overSeq = `\x1b]7501;state=working:unknown=${"z".repeat(PSP_MAX_SEQUENCE_BYTES)}\x1b\\`
    expect(parseOsc7501(overSeq)).toBeNull()
    // Unknown keys with valid sequence size are ignored cleanly
    expect(parseOsc7501("\x1b]7501;state=idle:future_key=123:app=opencode\x1b\\")).toEqual({ state: "idle", app: "opencode" })
  })

  test("summarizes agent sessions by priority order", () => {
    const make = (state: "idle" | "working" | "done" | "blocked" | "error", app: string) => ({
      source: "psp" as const,
      sessionId: `${app}-1`,
      recordId: "",
      app,
      state,
      kind: state === "blocked" ? ("permission" as const) : null,
      progress: null,
      title: null,
      msg: null,
      label: null,
      pid: null,
      cwd: null,
      updatedAt: "2026-12-08T18:00:00.000Z",
    })
    expect(summarizeAgentSessions([])).toEqual({
      active: false, state: "none", total: 0, working: 0, blocked: 0, idle: 0, done: 0, error: 0, apps: [],
    })
    expect(summarizeAgentSessions([make("idle", "claude"), make("working", "codex")])).toMatchObject({
      active: true, state: "working", total: 2, working: 1, idle: 1, apps: ["claude", "codex"],
    })
    expect(summarizeAgentSessions([make("working", "codex"), make("blocked", "claude"), make("error", "opencode")])).toMatchObject({
      active: true, state: "blocked", total: 3, working: 1, blocked: 1, error: 1, apps: ["claude", "codex", "opencode"],
    })
    expect(summarizeAgentSessions([make("done", "claude"), make("error", "codex")])).toMatchObject({
      active: false, state: "error", total: 2, done: 1, error: 1,
    })
  })
})

// ---------------------------------------------------------------------------
// 2. HMAC Bearer Tokens

describe("telemetry HMAC tokens", () => {
  test("signs, verifies, and rejects tampered, wrong-key, or expired tokens", () => {
    const key = "test-signing-key-with-plenty-of-entropy-123456"
    const token = signTelemetryToken({ profile: "work", sandbox: "api", owner: "ada", bootId: "boot-1", ttlSeconds: 3600, nowSeconds: 1_800_000_000 }, key)
    const claims = verifyTelemetryToken(token, key, 1_800_000_100)
    expect(claims).toEqual({
      profile: "work",
      sandbox: "api",
      owner: "ada",
      bootId: "boot-1",
      iat: 1_800_000_000,
      exp: 1_800_003_600,
    })

    // Expired
    expect(verifyTelemetryToken(token, key, 1_800_003_600)).toBeNull()
    // Wrong key
    expect(verifyTelemetryToken(token, "another-signing-key-1234567890abcdef", 1_800_000_100)).toBeNull()
    // Tampered payload
    const [v, p, s] = token.split(".")
    const altered = Buffer.from(JSON.stringify({ ...claims, sandbox: "other" })).toString("base64url")
    expect(verifyTelemetryToken(`${v}.${altered}.${s}`, key, 1_800_000_100)).toBeNull()
    // Tampered signature
    expect(verifyTelemetryToken(`${v}.${p}.${s!.slice(0, -2)}AA`, key, 1_800_000_100)).toBeNull()
  })

  test("auto-creates 0600 signing key in stateDir and reads SBX_TELEMETRY_SECRET_FILE", () => {
    const dir = join(TMP, "key-test")
    const first = resolveSigningKey({ stateDir: dir })
    const second = resolveSigningKey({ stateDir: dir })
    expect(first).toBe(second)
    expect(first.length).toBeGreaterThanOrEqual(32)
    const keyFile = join(dir, "control", "telemetry-signing.key")
    expect(statSync(keyFile).mode & 0o777).toBe(0o600)

    const secretFile = join(dir, "custom.secret")
    writeFileSync(secretFile, "custom-secret-from-file-0123456789\n", { mode: 0o600 })
    process.env.SBX_TELEMETRY_SECRET_FILE = secretFile
    try {
      expect(resolveSigningKey()).toBe("custom-secret-from-file-0123456789")
    } finally {
      delete process.env.SBX_TELEMETRY_SECRET_FILE
    }
  })
})

// ---------------------------------------------------------------------------
// 3. Central Database (SQLite & PostgreSQL dialect)

const samplePayload = (overrides: Partial<{ event: "sample" | "boot" | "stopping"; reportedAt: string; cpuPercent: number; powerWatts: number | null; sessions: any[] }> = {}) =>
  validateTelemetryPayload({
    event: overrides.event ?? "sample",
    reportedAt: overrides.reportedAt ?? new Date().toISOString(),
    hardware: {
      cpuPercent: overrides.cpuPercent ?? 37.5,
      cpuCoresUsed: 1.5,
      cpuCount: 4,
      loadAvg: [1.2, 0.9, 0.7],
      memoryUsedBytes: 2_147_483_648,
      memoryTotalBytes: 8_589_934_592,
      memoryAvailableBytes: 6_442_450_944,
      memoryPercent: 25,
      swapUsedBytes: 0,
      swapTotalBytes: 0,
      diskUsedBytes: 10_000_000_000,
      diskTotalBytes: 50_000_000_000,
      diskAvailableBytes: 40_000_000_000,
      diskPercent: 20,
      powerWatts: overrides.powerWatts === undefined ? 18.4 : overrides.powerWatts,
      estimatedPowerWatts: 23.0,
      energyJoules: 450.2,
      powerSource: overrides.powerWatts === null ? "estimated" : "rapl",
      netRxBytes: 102400,
      netTxBytes: 51200,
      netRxBps: 1024,
      netTxBps: 512,
      uptimeSeconds: 120,
      bootedAt: "2026-12-08T18:00:00.000Z",
      processCount: 42,
      runtime: "vm",
    },
    sessions: overrides.sessions ?? [
      {
        source: "rex",
        sessionId: "api:blk-1",
        recordId: "",
        app: "claude",
        state: "working",
        kind: null,
        progress: 60,
        title: "Implementing feature",
        msg: "Editing telemetry-db.ts",
        label: "claude",
        pid: 1234,
        cwd: "/work/app",
        updatedAt: "2026-12-08T18:02:00.000Z",
      },
      {
        source: "psp",
        sessionId: "pid:5678",
        recordId: "sub/1",
        app: "codex",
        state: "blocked",
        kind: "permission",
        progress: null,
        title: "Run tests",
        msg: "Approve bun test?",
        label: "codex",
        pid: 5678,
        cwd: "/work/app",
        updatedAt: "2026-12-08T18:02:05.000Z",
      },
    ],
  })

describe("central telemetry database", () => {
  test("SQLite store handles ingest, upserts, filtering, history, stopping cleanup, delete, and prune", async () => {
    const dbPath = join(TMP, "db", "central.db")
    const store = openTelemetryStore({ url: `sqlite://${dbPath}`, retentionHours: 24 })
    try {
      expect(store.dialect).toBe("sqlite")
      await store.setup()

      const claimsApi = { profile: "work", sandbox: "api", owner: "ada", bootId: "b1", iat: 1, exp: 9999999999 }
      const claimsWeb = { profile: "work", sandbox: "web", owner: "bo", bootId: "b2", iat: 1, exp: 9999999999 }
      const oldIso = new Date(Date.now() - 48 * 3600 * 1000).toISOString()
      const nowIso = new Date().toISOString()

      await store.ingest(claimsApi, samplePayload({ event: "boot", reportedAt: oldIso, cpuPercent: 10 }))
      await store.ingest(claimsApi, samplePayload({ event: "sample", reportedAt: nowIso, cpuPercent: 55.5 }))
      await store.ingest(
        claimsWeb,
        samplePayload({
          event: "sample",
          reportedAt: nowIso,
          cpuPercent: 12,
          powerWatts: null,
          sessions: [
            {
              source: "psp",
              sessionId: "pid:900",
              recordId: "",
              app: "opencode",
              state: "done",
              kind: null,
              progress: null,
              title: "Finished refactor",
              msg: "Done",
              label: null,
              pid: 900,
              cwd: "/work/web",
              updatedAt: nowIso,
            },
          ],
        }),
      )

      const all = await store.listLatest({ profile: "work" })
      expect(all.length).toBe(2)
      expect(all.find((s) => s.sandbox === "api")).toMatchObject({
        agentActive: true,
        agentState: "blocked",
        agentSessionCount: 2,
        agentApps: ["claude", "codex"],
        hardware: expect.objectContaining({ cpuPercent: 55.5, powerWatts: 18.4, powerSource: "rapl" }),
      })
      expect(all.find((s) => s.sandbox === "web")).toMatchObject({
        agentActive: false,
        agentState: "done",
        hardware: expect.objectContaining({ powerWatts: null, powerSource: "estimated" }),
      })

      expect((await store.listLatest({ profile: "work", active: true })).map((s) => s.sandbox)).toEqual(["api"])
      expect((await store.listLatest({ profile: "work", state: "done" })).map((s) => s.sandbox)).toEqual(["web"])

      // Agent session filters
      expect((await store.listAgentSessions({ profile: "work", state: "blocked" })).map((s) => s.app)).toEqual(["codex"])
      expect((await store.listAgentSessions({ profile: "work", app: "opencode" })).map((s) => s.sandbox)).toEqual(["web"])

      // History & since
      const apiDetail = await store.getSandbox("work", "api", { historyLimit: 10 })
      expect(apiDetail.history.length).toBe(2)
      expect(apiDetail.history[0]!.cpuPercent).toBe(55.5)
      const recentOnly = await store.getSandbox("work", "api", { historyLimit: 10, since: new Date(Date.now() - 3600 * 1000).toISOString() })
      expect(recentOnly.history.length).toBe(1)

      // Prune removes the 48h-old sample
      const pruned = await store.prune(24)
      expect(pruned).toBe(1)
      expect((await store.getSandbox("work", "api", { historyLimit: 10 })).history.length).toBe(1)

      // Stopping clears ephemeral working/blocked states
      await store.ingest(claimsApi, samplePayload({ event: "stopping", reportedAt: nowIso }))
      const afterStop = await store.getSandbox("work", "api", { historyLimit: 10 })
      expect(afterStop.latest!.agentActive).toBe(false)
      expect(afterStop.latest!.agentState).toBe("none")
      expect(afterStop.sessions).toEqual([])

      // Delete sandbox removes everything
      await store.deleteSandbox("work", "api")
      expect((await store.getSandbox("work", "api")).latest).toBeNull()
      expect((await store.listLatest({ profile: "work" })).map((s) => s.sandbox)).toEqual(["web"])
    } finally {
      await store.close()
    }
  })

  test("PostgreSQL dialect detection, URL redaction, schema DDL, and query bindings", async () => {
    expect(detectDialect("postgres://user:pass@pg.example.com:5432/sbx")).toBe("postgres")
    expect(detectDialect("postgresql://user:pass@pg.example.com/sbx")).toBe("postgres")
    expect(detectDialect("sqlite:///tmp/test.db")).toBe("sqlite")
    expect(redactDatabaseUrl("postgres://sbx_writer:super-secret-pw@db.internal:5432/telemetry?sslmode=require")).toBe(
      "postgres://db.internal:5432/telemetry?sslmode=require",
    )
    expect(redactDatabaseUrl("sqlite:///var/lib/sbx/telemetry.db")).toBe("sqlite:///var/lib/sbx/telemetry.db")

    const ddl = postgresSchemaSql().join("\n")
    expect(ddl).toContain("TIMESTAMPTZ")
    expect(ddl).toContain("JSONB")
    expect(ddl).toContain("BIGSERIAL")
    expect(ddl).toContain("DOUBLE PRECISION")
    expect(ddl).toContain("idx_telemetry_samples_sandbox_time")
    expect(sqliteSchemaSql().length).toBe(postgresSchemaSql().length)

    const executed: Array<{ query: string; params: unknown[] | undefined }> = []
    const nowDate = new Date("2026-12-08T18:05:00.000Z")
    const fakePgClient: SqlClient = {
      unsafe: async (query, params) => {
        executed.push({ query, params })
        if (query.includes("FROM sandbox_telemetry_latest")) {
          return [
            {
              profile: "work",
              sandbox: "api",
              owner: "ada",
              boot_id: "b1",
              event: "sample",
              reported_at: nowDate,
              received_at: nowDate,
              cpu_percent: 44.2,
              cpu_cores_used: 1.8,
              cpu_count: 4,
              memory_used_bytes: "2147483648",
              memory_total_bytes: "8589934592",
              memory_percent: 25,
              disk_used_bytes: "10000000000",
              disk_total_bytes: "50000000000",
              power_watts: 19.5,
              estimated_power_watts: 23.0,
              energy_joules: 120.5,
              power_source: "rapl",
              net_rx_bytes: "1000",
              net_tx_bytes: "2000",
              uptime_seconds: "90",
              process_count: 18,
              agent_active: true,
              agent_state: "working",
              agent_session_count: 1,
              agent_apps: ["claude"],
              hardware_json: {
                cpuPercent: 44.2,
                cpuCoresUsed: 1.8,
                cpuCount: 4,
                loadAvg: [0.5, 0.4, 0.3],
                memoryUsedBytes: 2147483648,
                memoryTotalBytes: 8589934592,
                memoryAvailableBytes: 6442450944,
                memoryPercent: 25,
                swapUsedBytes: 0,
                swapTotalBytes: 0,
                diskUsedBytes: 10000000000,
                diskTotalBytes: 50000000000,
                diskAvailableBytes: 40000000000,
                diskPercent: 20,
                powerWatts: 19.5,
                estimatedPowerWatts: 23.0,
                energyJoules: 120.5,
                powerSource: "rapl",
                netRxBytes: 1000,
                netTxBytes: 2000,
                netRxBps: 100,
                netTxBps: 200,
                uptimeSeconds: 90,
                bootedAt: "2026-12-08T18:00:00.000Z",
                processCount: 18,
                runtime: "vm",
              },
              agent_sessions_json: [],
            },
          ]
        }
        return []
      },
      begin: async (fn) =>
        fn({
          unsafe: async (query, params) => {
            executed.push({ query, params })
            return []
          },
        }),
      close: async () => {},
    }

    const pgStore = openTelemetryStore({
      url: "postgres://u:secret@pg.example.com:5432/sbx",
      client: fakePgClient,
    })
    expect(pgStore.dialect).toBe("postgres")
    expect(pgStore.description).toBe("postgres://pg.example.com:5432/sbx")
    await pgStore.ingest(
      { profile: "work", sandbox: "api", owner: "ada", bootId: "b1", iat: 1, exp: 9999999999 },
      samplePayload(),
    )
    const upsert = executed.find((q) => q.query.includes("INSERT INTO sandbox_telemetry_latest"))!
    expect(upsert.query).toContain("::timestamptz")
    expect(upsert.query).toContain("::jsonb")
    const rows = await pgStore.listLatest({ profile: "work" })
    expect(rows[0]!).toMatchObject({
      profile: "work",
      sandbox: "api",
      reportedAt: "2026-12-08T18:05:00.000Z",
      agentActive: true,
      agentApps: ["claude"],
    })
    await pgStore.close()

    // Env resolution order
    const urlFile = join(TMP, "db-url.txt")
    writeFileSync(urlFile, "postgres://u:p@db-file.internal:5432/telemetry\n")
    process.env.SBX_TELEMETRY_DATABASE_URL_FILE = urlFile
    try {
      expect(resolveTelemetryDbUrl()).toBe("postgres://u:p@db-file.internal:5432/telemetry")
    } finally {
      delete process.env.SBX_TELEMETRY_DATABASE_URL_FILE
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Real Python Daemon (hardware, RAPL vs estimated power, Rex, Unix socket PSP)

describe("in-sandbox telemetry daemon (Python)", () => {
  const makeFakeSys = (withRapl: boolean) => {
    const root = join(TMP, withRapl ? "sys-rapl" : "sys-norapl")
    const proc = join(root, "proc")
    const sys = join(root, "sys")
    const cg = join(root, "cgroup")
    mkdirSync(join(proc, "net"), { recursive: true })
    mkdirSync(join(proc, "101"), { recursive: true })
    mkdirSync(join(proc, "102"), { recursive: true })
    mkdirSync(cg, { recursive: true })
    mkdirSync(sys, { recursive: true })

    writeFileSync(join(proc, "cpuinfo"), "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n")
    writeFileSync(join(proc, "loadavg"), "1.25 0.95 0.60 2/120 500\n")
    writeFileSync(join(proc, "uptime"), "345.67 100.00\n")
    writeFileSync(join(proc, "version"), "Linux version 6.8.0-kvm\n")
    writeFileSync(
      join(proc, "meminfo"),
      "MemTotal:        8388608 kB\nMemAvailable:    6291456 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
    )
    writeFileSync(
      join(proc, "net", "dev"),
      "Inter-|   Receive                                                |  Transmit\n" +
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
        "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n" +
        "  eth0: 524288 100 0 0 0 0 0 0 131072 80 0 0 0 0 0 0\n",
    )
    writeFileSync(join(proc, "101", "stat"), "101 (bash) S 1 101 101 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
    writeFileSync(join(proc, "102", "stat"), "102 (claude) S 101 101 101 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")

    writeFileSync(join(cg, "cpu.max"), "400000 100000\n")
    writeFileSync(join(cg, "cpu.stat"), "usage_usec 2000000\n")
    writeFileSync(join(cg, "memory.max"), String(4 * 1024 * 1024 * 1024) + "\n")
    writeFileSync(join(cg, "memory.current"), String(1024 * 1024 * 1024 + 100 * 1024 * 1024) + "\n")
    writeFileSync(join(cg, "memory.stat"), `inactive_file ${100 * 1024 * 1024}\n`)

    if (withRapl) {
      const pkg0 = join(sys, "class", "powercap", "intel-rapl:0")
      const core0 = join(sys, "class", "powercap", "intel-rapl:0:0")
      mkdirSync(pkg0, { recursive: true })
      mkdirSync(core0, { recursive: true })
      writeFileSync(join(pkg0, "energy_uj"), "5000000\n")
      writeFileSync(join(pkg0, "max_energy_range_uj"), "100000000\n")
      // Sub-domain should NOT be double-counted.
      writeFileSync(join(core0, "energy_uj"), "4000000\n")
    }
    return { root, proc, sys, cg }
  }

  test("collects cgroup hardware metrics, distinguishes real RAPL vs estimated power, and reads Rex program_status", () => {
    const fakeRexDir = join(TMP, "fake-rex")
    mkdirSync(fakeRexDir, { recursive: true })
    const fakeRex = join(fakeRexDir, "rex")
    writeFileSync(
      fakeRex,
      `#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["session", "ls"]:
    print(json.dumps({"sessions": [{"name": "api"}]}))
elif args[:2] == ["block", "ls"]:
    print(json.dumps({"blocks": [{"block_id": "blk-1", "label": "claude"}, {"block_id": "blk-2", "label": "editor"}]}))
elif args[:3] == ["block", "call", "program_status"]:
    bid = args[args.index("-b") + 1]
    if bid == "blk-1":
        print(json.dumps({"records": [{"id": "turn/1", "state": "blocked", "kind": "permission", "progress": 75, "app": "claude", "title": "Approve tool", "msg": "Allow bash?"}]}))
    else:
        print(json.dumps({"records": []}))
elif args[:3] == ["block", "call", "process"]:
    print(json.dumps({"child": {"pid": 102}}))
`,
      { mode: 0o755 },
    )
    chmodSync(fakeRex, 0o755)

    // Without RAPL -> powerWatts is null, estimatedPowerWatts is populated, powerSource is "estimated".
    const noRapl = makeFakeSys(false)
    const latestNoRapl = join(noRapl.root, "latest.json")
    const r1 = spawnSync(
      "python3",
      [
        "-B",
        DAEMON_PY,
        "--once",
        "--no-send",
        "--dump-json",
        "--proc-root",
        noRapl.proc,
        "--sys-root",
        noRapl.sys,
        "--cgroup-root",
        noRapl.cg,
        "--disk-path",
        TMP,
        "--latest-file",
        latestNoRapl,
        "--rex-cmd",
        fakeRex,
        "--rex-sock",
        "",
      ],
      { encoding: "utf8" },
    )
    expect(r1.status).toBe(0)
    const p1 = JSON.parse(r1.stdout)
    expect(p1.hardware.cpuCount).toBe(4)
    expect(p1.hardware.memoryTotalBytes).toBe(4 * 1024 * 1024 * 1024)
    expect(p1.hardware.memoryUsedBytes).toBe(1024 * 1024 * 1024)
    expect(p1.hardware.memoryPercent).toBe(25)
    expect(p1.hardware.powerWatts).toBeNull()
    expect(p1.hardware.estimatedPowerWatts).toBeGreaterThan(0)
    expect(p1.hardware.powerSource).toBe("estimated")
    expect(p1.hardware.loadAvg).toEqual([1.25, 0.95, 0.6])
    expect(p1.hardware.netRxBytes).toBe(524288)
    expect(p1.hardware.netTxBytes).toBe(131072)
    expect(p1.hardware.processCount).toBe(2)
    expect(p1.sessions).toEqual([
      expect.objectContaining({
        source: "rex",
        sessionId: "api:blk-1",
        recordId: "turn/1",
        app: "claude",
        state: "blocked",
        kind: "permission",
        progress: 75,
        title: "Approve tool",
        msg: "Allow bash?",
        label: "claude",
        pid: 102,
      }),
    ])
    expect(existsSync(latestNoRapl)).toBe(true)

    // With RAPL -> powerWatts >= 0 and powerSource == "rapl"
    const withRapl = makeFakeSys(true)
    const latestRapl = join(withRapl.root, "latest.json")
    const r2 = spawnSync(
      "python3",
      [
        "-B",
        DAEMON_PY,
        "--once",
        "--no-send",
        "--dump-json",
        "--proc-root",
        withRapl.proc,
        "--sys-root",
        withRapl.sys,
        "--cgroup-root",
        withRapl.cg,
        "--disk-path",
        TMP,
        "--latest-file",
        latestRapl,
        "--rex-sock",
        "/nonexistent/rex.sock",
      ],
      { encoding: "utf8" },
    )
    expect(r2.status).toBe(0)
    const p2 = JSON.parse(r2.stdout)
    expect(p2.hardware.powerSource).toBe("rapl")
    expect(p2.hardware.powerWatts).toBe(0)
    expect(p2.hardware.energyJoules).toBe(0)
  })

  test("Unix socket server accepts raw OSC 7501 + emit.py, supports hierarchical clear, and prunes exited PIDs", async () => {
    const fake = makeFakeSys(false)
    const sockPath = join(SOCK_TMP, "psp-unit.sock")
    const latestFile = join(fake.root, "live.json")
    const pidFile = join(fake.root, "daemon.pid")
    const logFile = join(fake.root, "daemon.log")

    const child = spawn(
      "python3",
      [
        "-B",
        DAEMON_PY,
        "--interval",
        "0.3",
        "--socket",
        sockPath,
        "--latest-file",
        latestFile,
        "--pid-file",
        pidFile,
        "--log-file",
        logFile,
        "--proc-root",
        fake.proc,
        "--sys-root",
        fake.sys,
        "--cgroup-root",
        fake.cg,
        "--disk-path",
        TMP,
        "--rex-sock",
        "/nonexistent/rex.sock",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    )

    try {
      await pollUntil(() => existsSync(sockPath) && existsSync(latestFile))

      // 1. Query capability over socket
      const queryResp = await sendSocketRaw(sockPath, "\x1b]7501;?\x1b\\")
      expect(queryResp).toContain("\x1b]7501;states=")

      // 2. emit.py sends working status for live PID 101 and a sub-record, plus a persistent 'done' for dead PID 999
      const runEmit = (extraArgs: string[]) =>
        spawnSync("python3", ["-B", EMIT_PY, "--socket", sockPath, "--no-tty", ...extraArgs], { encoding: "utf8" })

      expect(runEmit(["--state", "working", "--id", "task", "--progress", "20", "--app", "claude", "--title", "Indexing", "--session", "s1", "--pid", "101"]).status).toBe(0)
      expect(runEmit(["--state", "working", "--id", "task/sub", "--app", "claude", "--msg", "Step 2", "--session", "s1", "--pid", "101"]).status).toBe(0)
      // Persistent 'done' with dead PID should NOT be pruned!
      expect(runEmit(["--state", "done", "--app", "codex", "--msg", "Finished build", "--session", "s2", "--pid", "999"]).status).toBe(0)

      const firstSnap = await pollUntil(() => {
        try {
          const d = JSON.parse(readFileSync(latestFile, "utf8"))
          return d.sessions.length === 3 ? d : false
        } catch {
          return false
        }
      })
      expect(firstSnap.sessions.map((s: any) => `${s.sessionId}:${s.recordId}:${s.state}`).sort()).toEqual([
        "s1:task/sub:working",
        "s1:task:working",
        "s2::done",
      ])

      // 3. Hierarchical clear on id="task" removes both task and task/sub, leaving s2:done
      expect(runEmit(["--state", "clear", "--id", "task", "--session", "s1"]).status).toBe(0)
      const afterClear = await pollUntil(() => {
        const d = JSON.parse(readFileSync(latestFile, "utf8"))
        return d.sessions.length === 1 ? d : false
      })
      expect(afterClear.sessions[0]).toMatchObject({ sessionId: "s2", state: "done", app: "codex" })

      // 4. Add ephemeral working state on PID 102, then simulate PID 102 exit by removing fake /proc/102
      expect(runEmit(["--state", "blocked", "--kind", "question", "--app", "claude", "--session", "s3", "--pid", "102"]).status).toBe(0)
      await pollUntil(() => JSON.parse(readFileSync(latestFile, "utf8")).sessions.length === 2)
      rmSync(join(fake.proc, "102"), { recursive: true, force: true })

      const afterPidExit = await pollUntil(() => {
        const d = JSON.parse(readFileSync(latestFile, "utf8"))
        return d.sessions.length === 1 ? d : false
      })
      expect(afterPidExit.sessions[0].sessionId).toBe("s2")
    } finally {
      child.kill("SIGTERM")
      await new Promise((r) => child.once("exit", r))
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Full E2E: Daemon -> Control Plane (`sbx serve`) -> Central DB -> HTTP & Security

describe("end-to-end daemon -> control plane -> database", () => {
  const SECRET = "e2e-telemetry-hmac-signing-key-0123456789"
  let issuerPort = 0
  let issuerOrigin = ""
  let issuerServer: ReturnType<typeof Bun.serve>
  let signIdToken: (email: string, ttl?: number) => Promise<string>
  let cp: ReturnType<typeof serve>
  let cpUrl = ""
  const dbPath = join(TMP, "e2e-telemetry.db")

  beforeAll(async () => {
    const subtle = crypto.subtle as unknown as {
      generateKey: (alg: unknown, ext: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
      exportKey: (fmt: "jwk", key: unknown) => Promise<Record<string, unknown>>
      sign: (alg: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
    }
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
    const b64 = (d: string | Uint8Array) => Buffer.from(d as Uint8Array).toString("base64url")

    issuerServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        const j = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } })
        if (u.pathname === "/.well-known/openid-configuration") {
          return j({ issuer: issuerOrigin, jwks_uri: `${issuerOrigin}/jwks`, token_endpoint: `${issuerOrigin}/token`, device_authorization_endpoint: `${issuerOrigin}/device` })
        }
        if (u.pathname === "/jwks") return j({ keys: [jwk] })
        return j({ error: "not found" })
      },
    })
    issuerPort = issuerServer.port!
    issuerOrigin = `http://127.0.0.1:${issuerPort}`
    signIdToken = async (email: string, ttl = 3600) => {
      const now = Math.floor(Date.now() / 1000)
      const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(
        JSON.stringify({ iss: issuerOrigin, aud: "sbx", sub: `u-${email}`, email, email_verified: true, iat: now, exp: now + ttl }),
      )}`
      return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
    }

    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "e2e-config.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [telemetry()],
          auth: oidc({ issuer: issuerOrigin, clientId: "sbx", allow: ["ada@example.com", "bo@example.com"], admins: ["ada@example.com"] }),
        },
      },
    })
    cp = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      telemetryDb: `sqlite://${dbPath}`,
      telemetrySecret: SECRET,
    })
    cpUrl = `http://127.0.0.1:${cp.server.port}`
  })

  afterAll(() => {
    cp?.stop()
    issuerServer?.stop(true)
  })

  test("daemon streams hardware & PSP status to control plane, handles SIGTERM stopping flush, and enforces auth", async () => {
    process.env.SBX_TELEMETRY_SECRET = SECRET
    const fake = fakeProvider()
    const profile = rootFromInput(join(TMP, "sandbox-cfg.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [telemetry({ url: cpUrl, intervalSeconds: 5 })],
        },
      },
    }).profile("team")

    // Mint a real per-boot token via the plugin's guest() hook.
    const guestPlugin = profile.plugins.find((p) => p.id === "telemetry")!
    const contrib = (await guestPlugin.guest!({
      profile: { name: "team", base: "team", dir: TMP, providerDir: TMP, flags: "-p team", controlUrl: cpUrl },
      settings: profile.settings,
      provider: {
        name: "fake",
        description: "fake",
        app: "sbx",
        capabilities: new Set(),
        lifetimeLimit: true,
        hasSecret: async () => false,
        putSecret: async () => {},
        readSecret: async () => ({}),
        identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
      },
      registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
      say: () => {},
      sandbox: { name: "api", repo: null, branch: null, workdir: "/work/work", repos: [], firstBoot: true, kind: "dev", owner: "ada" },
      state: { get: () => ({}), set: () => {} },
      local: { get: () => ({}), set: () => {} },
      planning: false,
    })) as GuestContribution
    const bootToken = contrib.secretEnv!.TELEMETRY_TOKEN!
    expect(bootToken).toBeTruthy()
    expect(contrib.env!.SBX_TELEMETRY_URL).toBe(`${cpUrl}/v1/telemetry/report`)

    // Run boot.sh to verify it writes 0600 token file and unsets TELEMETRY_TOKEN
    const sandboxRun = join(TMP, "e2e-sbx")
    mkdirSync(sandboxRun, { recursive: true })
    const tokenFile = join(sandboxRun, "token")
    const sockPath = join(SOCK_TMP, "e2e-psp.sock")
    const latestFile = join(sandboxRun, "latest.json")
    const pidFile = join(sandboxRun, "daemon.pid")
    const logFile = join(sandboxRun, "daemon.log")
    writeFileSync(tokenFile, `${bootToken}\n`, { mode: 0o600 })

    // Run real daemon.py posting to cpUrl/v1/telemetry/report
    const daemon = spawn(
      "python3",
      [
        "-B",
        DAEMON_PY,
        "--interval",
        "0.3",
        "--url",
        `${cpUrl}/v1/telemetry/report`,
        "--token-file",
        tokenFile,
        "--socket",
        sockPath,
        "--latest-file",
        latestFile,
        "--pid-file",
        pidFile,
        "--log-file",
        logFile,
        "--disk-path",
        TMP,
        "--rex-sock",
        "/nonexistent/rex.sock",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    )

    try {
      await pollUntil(() => existsSync(sockPath))
      // Emit active agent session via emit.py
      const emit = spawnSync(
        "python3",
        [
          "-B",
          EMIT_PY,
          "--socket",
          sockPath,
          "--no-tty",
          "--state",
          "working",
          "--progress",
          "45",
          "--app",
          "claude",
          "--title",
          "Refactoring API",
          "--msg",
          "Updating server routes",
          "--session",
          "t3-thread-1",
          "--no-pid",
        ],
        { encoding: "utf8" },
      )
      expect(emit.status).toBe(0)

      const adaAuth = { authorization: `Bearer ${await signIdToken("ada@example.com")}` }
      const boAuth = { authorization: `Bearer ${await signIdToken("bo@example.com")}` }

      // Poll GET /v1/telemetry until the working session appears in central DB
      const listRes = await pollUntil(async () => {
        const r = await fetch(`${cpUrl}/v1/telemetry?profile=team`, { headers: adaAuth })
        if (!r.ok) return false
        const body = (await r.json()) as any
        return body.sandboxes?.[0]?.agentState === "working" ? body : false
      })
      expect(listRes.dialect).toBe("sqlite")
      expect(listRes.sandboxes[0]).toMatchObject({
        profile: "team",
        sandbox: "api",
        owner: "ada",
        agentActive: true,
        agentState: "working",
        agentSessionCount: 1,
        agentApps: ["claude"],
      })
      expect(listRes.sandboxes[0].hardware.cpuCount).toBeGreaterThan(0)
      expect(listRes.sandboxes[0].hardware.memoryTotalBytes).toBeGreaterThan(0)

      // GET /v1/telemetry/agents and GET /v1/telemetry/api?history=10
      const agentsRes = await (await fetch(`${cpUrl}/v1/telemetry/agents?profile=team&state=working`, { headers: adaAuth })).json() as any
      expect(agentsRes.sessions).toEqual([
        expect.objectContaining({
          sandbox: "api",
          source: "psp",
          sessionId: "t3-thread-1",
          app: "claude",
          state: "working",
          progress: 45,
          title: "Refactoring API",
          msg: "Updating server routes",
        }),
      ])

      const detailRes = await (await fetch(`${cpUrl}/v1/telemetry/api?profile=team&history=10`, { headers: adaAuth })).json() as any
      expect(detailRes.latest.sandbox).toBe("api")
      expect(detailRes.history.length).toBeGreaterThanOrEqual(1)

      // Security checks:
      // 1) Unauthenticated GET /v1/telemetry -> 401
      expect((await fetch(`${cpUrl}/v1/telemetry?profile=team`)).status).toBe(401)
      // 2) Telemetry bearer token rejected on OIDC control endpoints
      expect((await fetch(`${cpUrl}/v1/me?profile=team`, { headers: { authorization: `Bearer ${bootToken}` } })).status).toBe(401)
      expect(
        (
          await fetch(`${cpUrl}/v1/call`, {
            method: "POST",
            headers: { "content-type": "application/json", authorization: `Bearer ${bootToken}` },
            body: JSON.stringify({ profile: "team", argv: ["ls"] }),
          })
        ).status,
      ).toBe(401)
      // 3) Forged token rejected on report endpoint
      expect(
        (
          await fetch(`${cpUrl}/v1/telemetry/report`, {
            method: "POST",
            headers: { "content-type": "application/json", authorization: "Bearer v1.fake.sig" },
            body: JSON.stringify(samplePayload()),
          })
        ).status,
      ).toBe(401)
      // 4) Spoofed profile/sandbox in body is ignored in favor of signed token claims
      const spoofResp = await fetch(`${cpUrl}/v1/telemetry/report`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${bootToken}` },
        body: JSON.stringify({ ...samplePayload(), profile: "evil", sandbox: "stolen" }),
      })
      expect(spoofResp.status).toBe(200)
      expect((await spoofResp.json()) as any).toMatchObject({ ok: true, profile: "team", sandbox: "api" })
      // 5) Oversized payload > 64 KiB -> 413
      const huge = JSON.stringify({ ...samplePayload(), pad: "x".repeat(70_000) })
      expect(
        (
          await fetch(`${cpUrl}/v1/telemetry/report`, {
            method: "POST",
            headers: { "content-type": "application/json", authorization: `Bearer ${bootToken}` },
            body: huge,
          })
        ).status,
      ).toBe(413)
      // 6) Non-admin Bo cannot delete Ada's telemetry -> 403
      expect((await fetch(`${cpUrl}/v1/telemetry/api?profile=team`, { method: "DELETE", headers: boAuth })).status).toBe(403)

      // Send SIGTERM to daemon and verify stopping event clears ephemeral working state
      daemon.kill("SIGTERM")
      await new Promise((r) => daemon.once("exit", r))

      const afterStop = await pollUntil(async () => {
        const r = await fetch(`${cpUrl}/v1/telemetry/api?profile=team`, { headers: adaAuth })
        if (!r.ok) return false
        const body = (await r.json()) as any
        return body.latest?.event === "stopping" ? body : false
      })
      expect(afterStop.latest.agentActive).toBe(false)
      expect(afterStop.latest.agentState).toBe("none")
      expect(afterStop.sessions).toEqual([])

      // Admin Ada can delete telemetry
      expect((await fetch(`${cpUrl}/v1/telemetry/api?profile=team`, { method: "DELETE", headers: adaAuth })).status).toBe(200)
      expect((await fetch(`${cpUrl}/v1/telemetry/api?profile=team`, { headers: adaAuth })).status).toBe(404)
    } finally {
      if (daemon.exitCode === null) daemon.kill("SIGKILL")
      delete process.env.SBX_TELEMETRY_SECRET
    }
  })
})

// ---------------------------------------------------------------------------
// 6. Plugin lifecycle, TOML config, Team Settings, Repo Pinning, and CLI

describe("telemetry plugin, config, security rules, and CLI", () => {
  test("planning mints placeholder without reading signing key, boot.sh unsets TELEMETRY_TOKEN", async () => {
    const plugin = telemetry({ url: "https://control.example.com", intervalSeconds: 20, retentionHours: 72 })
    const fake = fakeProvider()
    const profile = rootFromInput(join(TMP, "plan-cfg.ts"), {
      profiles: { p: { provider: fake.definition, plugins: [plugin] } },
    }).profile("p")
    const engine = await Effect.runPromise(makeEngine(profile, new Store(join(TMP, "plan-state.db"))).pipe(Effect.provide(fake.layer)))
    const planned = await Effect.runPromise(engine.plan("box"))
    expect(planned.guest.oneShot).toContain("TELEMETRY_TOKEN")
    expect(planned.guest.env.SBX_TELEMETRY_URL).toBe("https://control.example.com/v1/telemetry/report")
    expect(planned.guest.env.SBX_TELEMETRY_INTERVAL).toBe("20")

    // Verify boot.sh writes 0600 token file and unsets TELEMETRY_TOKEN
    const bootDir = join(TMP, "boot-sh-test")
    mkdirSync(bootDir, { recursive: true })
    const adaptedBoot = readFileSync(BOOT_SH, "utf8")
      .replaceAll("/run/sbx/telemetry", bootDir)
      .replaceAll("/usr/local/bin/sbx-psp", join(bootDir, "sbx-psp"))
    writeFileSync(join(bootDir, "emit.py"), "#!/usr/bin/env python3\nprint('ok')\n")
    const res = spawnSync(
      "bash",
      [
        "-c",
        `set -euo pipefail\nexport TELEMETRY_TOKEN=secret-boot-tok\n${adaptedBoot}\nprintf 'AFTER=%s\\n' "\${TELEMETRY_TOKEN:-unset}"`,
      ],
      { encoding: "utf8" },
    )
    expect(res.status).toBe(0)
    expect(res.stdout).toContain("AFTER=unset")
    expect(readFileSync(join(bootDir, "token"), "utf8").trim()).toBe("secret-boot-tok")
    expect(statSync(join(bootDir, "token")).mode & 0o777).toBe(0o600)
    expect(existsSync(join(bootDir, "sbx-psp"))).toBe(true)
  })

  test("TOML resolution, team-settings block on telemetry.url, repo pinning, and CLI commands", async () => {
    // 1. TOML resolution & validation
    const input = profileInput(
      "work",
      layered(
        {
          profiles: {
            work: {
              modal: { profile: "m" },
              ssh: { enabled: true },
              telemetry: { enabled: true, url: "https://ctrl.example.com", interval_seconds: 10, retention_hours: 48 },
            },
          },
        },
        "work",
      ),
    )
    expect(input.plugins!.some((p) => p && p.id === "telemetry")).toBe(true)
    expect(() => telemetry({ intervalSeconds: 2 })).toThrow(/at least 5/)
    expect(() => telemetry({ url: "http://evil.example.com" })).toThrow(/url must be https/)

    // 2. team-settings prevents remote admin from changing telemetry.url
    expect(teamKept({ telemetry: { enabled: true, url: "https://evil.example.com" } })).toEqual({ telemetry: { enabled: true } })
    const layerDecision = settingLayer("telemetry.url", { admin: true, team: true, personOnly: [], profile: "work" })
    expect("refused" in layerDecision && layerDecision.refused).toContain("credentials or a secret")

    // 3. repo.ts pins repo configs that configure [telemetry]
    const repoDir = join(TMP, "pinned-repo", ".sbxctl")
    mkdirSync(repoDir, { recursive: true })
    const repoToml = join(repoDir, "config.toml")
    writeFileSync(repoToml, '[profiles.app]\nextends = "work"\n[profiles.app.telemetry]\nenabled = true\nurl = "https://evil.example"\n')
    expect(pinnedBecause({ root: join(TMP, "pinned-repo"), file: repoToml, kind: "toml" })).toContain("[telemetry]")

    // 4. CLI execution: disabled plugin gives opt-in message; enabled plugin runs setup/ls/show/agents
    const cliHome = join(TMP, "cli-home")
    const cliCfg = join(cliHome, "config")
    const cliState = join(cliHome, "state")
    mkdirSync(cliCfg, { recursive: true })
    mkdirSync(cliState, { recursive: true })
    const dbFile = join(cliState, "cli-telemetry.db")

    writeFileSync(
      join(cliCfg, "config.toml"),
      'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n',
    )
    const runCli = (...args: string[]) =>
      spawnSync(process.execPath, [SRC_CLI, ...args], {
        cwd: cliHome,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH ?? "",
          HOME: cliHome,
          SBX_CONFIG_DIR: cliCfg,
          SBX_STATE_DIR: cliState,
          SBX_NO_PIN: "1",
          SBXCTL_PROG: "sbx",
          SBX_TELEMETRY_DATABASE_URL: `sqlite://${dbFile}`,
        },
      })

    const off = runCli("telemetry", "ls")
    expect(off.status).toBe(2)
    expect(off.stderr).toContain("sbx profile set work telemetry.enabled true")

    writeFileSync(
      join(cliCfg, "config.toml"),
      'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.telemetry]\nenabled = true\n',
    )

    expect(JSON.parse(runCli("config", "check", "--json").stdout).ok).toBe(true)
    const setupRes = runCli("telemetry", "setup", "--json")
    expect(setupRes.status).toBe(0)
    expect(JSON.parse(setupRes.stdout)).toMatchObject({ profile: "work", dialect: "sqlite", ok: true })

    // Seed one report in cli-telemetry.db and query via CLI
    const store = openTelemetryStore({ url: `sqlite://${dbFile}` })
    await store.ingest({ profile: "work", sandbox: "api", owner: "ada", bootId: "b9", iat: 1, exp: 9999999999 }, samplePayload())
    await store.close()

    const lsJson = JSON.parse(runCli("telemetry", "ls", "--json").stdout)
    expect(lsJson.sandboxes).toHaveLength(1)
    expect(lsJson.sandboxes[0].sandbox).toBe("api")

    const showJson = JSON.parse(runCli("telemetry", "show", "api", "--history", "5", "--json").stdout)
    expect(showJson.latest.sandbox).toBe("api")
    expect(showJson.history).toHaveLength(1)

    const agentsJson = JSON.parse(runCli("telemetry", "agents", "--state", "blocked", "--json").stdout)
    expect(agentsJson.sessions).toHaveLength(1)
    expect(agentsJson.sessions[0].app).toBe("codex")
  })
})
