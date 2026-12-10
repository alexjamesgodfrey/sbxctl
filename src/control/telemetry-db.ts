/**
 * Central telemetry store for sandbox hardware metrics and Program Status Protocol (OSC 7501)
 * agent session status. Uses Bun's built-in `Bun.SQL` with first-class PostgreSQL support and
 * automatic SQLite fallback for local development and tests.
 */
import { SQL } from "bun"
import { mkdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { envOf } from "../core/context.ts"
import { STATE_DIR } from "../core/host.ts"
import { withDatabaseSecret } from "./database-secret.ts"
import { sanitizeAgentSession, summarizeAgentSessions, type AgentSessionStatus, type PspKind, type PspState } from "../guest/psp.ts"
import type { SandboxTokenClaims } from "./sandbox-token.ts"

export type PowerSource = "rapl" | "power_supply" | "hwmon" | "gpu" | "estimated" | "none"
export type RuntimeKind = "gvisor" | "vm" | "container" | "linux"

export interface HardwareGpuMetrics {
  readonly index: number
  readonly powerWatts: number | null
  readonly utilizationPercent: number | null
  readonly memoryUsedMiB: number | null
  readonly memoryTotalMiB: number | null
}

export interface HardwareMetrics {
  readonly cpuPercent: number | null
  readonly cpuCoresUsed: number | null
  readonly cpuCount: number | null
  readonly loadAvg: readonly [number, number, number] | null
  readonly memoryUsedBytes: number | null
  readonly memoryTotalBytes: number | null
  readonly memoryAvailableBytes: number | null
  readonly memoryPercent: number | null
  readonly swapUsedBytes: number | null
  readonly swapTotalBytes: number | null
  readonly diskUsedBytes: number | null
  readonly diskTotalBytes: number | null
  readonly diskAvailableBytes: number | null
  readonly diskPercent: number | null
  readonly powerWatts: number | null
  readonly estimatedPowerWatts: number | null
  readonly energyJoules: number | null
  readonly powerSource: PowerSource
  readonly netRxBytes: number | null
  readonly netTxBytes: number | null
  readonly netRxBps: number | null
  readonly netTxBps: number | null
  readonly uptimeSeconds: number | null
  readonly bootedAt: string | null
  readonly processCount: number | null
  readonly runtime: RuntimeKind
  readonly gpu?: ReadonlyArray<HardwareGpuMetrics> | null
}

export interface TelemetryReportPayload {
  readonly event: "sample" | "boot" | "stopping"
  readonly reportedAt: string
  readonly hardware: HardwareMetrics
  readonly sessions: ReadonlyArray<AgentSessionStatus>
}

export interface TelemetryLatest {
  readonly profile: string
  readonly sandbox: string
  readonly owner: string
  readonly bootId: string
  readonly event: string
  readonly reportedAt: string
  readonly receivedAt: string
  readonly stale: boolean
  readonly hardware: HardwareMetrics
  readonly agentActive: boolean
  readonly agentState: Exclude<PspState, "clear"> | "none"
  readonly agentSessionCount: number
  readonly agentApps: ReadonlyArray<string>
  readonly sessions: ReadonlyArray<AgentSessionStatus>
}

export interface TelemetrySample {
  readonly id: number
  readonly profile: string
  readonly sandbox: string
  readonly bootId: string
  readonly event: string
  readonly reportedAt: string
  readonly receivedAt: string
  readonly cpuPercent: number | null
  readonly memoryUsedBytes: number | null
  readonly memoryTotalBytes: number | null
  readonly powerWatts: number | null
  readonly estimatedPowerWatts: number | null
  readonly energyJoules: number | null
  readonly agentActive: boolean
  readonly agentState: string
  readonly agentSessionCount: number
  readonly hardware: HardwareMetrics
  readonly sessions: ReadonlyArray<AgentSessionStatus>
}

export interface AgentSessionRow {
  readonly profile: string
  readonly sandbox: string
  readonly source: "rex" | "psp"
  readonly sessionId: string
  readonly recordId: string
  readonly app: string | null
  readonly state: Exclude<PspState, "clear">
  readonly kind: PspKind | null
  readonly progress: number | null
  readonly title: string | null
  readonly msg: string | null
  readonly label: string | null
  readonly pid: number | null
  readonly cwd: string | null
  readonly updatedAt: string
}

export interface TelemetryQuery {
  readonly profile?: string
  readonly sandbox?: string
  readonly state?: string
  readonly active?: boolean
  readonly staleSeconds?: number
}

export interface HistoryQuery {
  readonly historyLimit?: number
  readonly since?: string
  readonly staleSeconds?: number
}

export interface AgentSessionQuery {
  readonly profile?: string
  readonly sandbox?: string
  readonly state?: string
  readonly app?: string
}

export interface TelemetryStore {
  readonly dialect: "postgres" | "sqlite"
  readonly description: string
  readonly setup: () => Promise<void>
  readonly ingest: (claims: SandboxTokenClaims, payload: TelemetryReportPayload, receivedAt?: Date) => Promise<void>
  readonly listLatest: (query?: TelemetryQuery) => Promise<TelemetryLatest[]>
  readonly getSandbox: (
    profile: string,
    sandbox: string,
    options?: HistoryQuery,
  ) => Promise<{
    readonly latest: TelemetryLatest | null
    readonly sessions: AgentSessionRow[]
    readonly history: TelemetrySample[]
  }>
  readonly listAgentSessions: (query?: AgentSessionQuery) => Promise<AgentSessionRow[]>
  readonly deleteSandbox: (profile: string, sandbox: string) => Promise<void>
  readonly prune: (retentionHours?: number) => Promise<number>
  readonly close: () => Promise<void>
}

export interface SqlExecutor {
  unsafe: (query: string, params?: unknown[]) => Promise<any[]>
}

export interface SqlClient extends SqlExecutor {
  begin: <T>(fn: (tx: SqlExecutor) => Promise<T>) => Promise<T>
  close: () => Promise<void>
}

const MAX_SESSIONS_PER_REPORT = 128
const DEFAULT_STALE_SECONDS = 120
const PRUNE_INTERVAL_MS = 10 * 60 * 1000
const POWER_SOURCES = new Set<PowerSource>(["rapl", "power_supply", "hwmon", "gpu", "estimated", "none"])
const RUNTIME_KINDS = new Set<RuntimeKind>(["gvisor", "vm", "container", "linux"])
const EVENTS = new Set(["sample", "boot", "stopping"])

export const detectDialect = (url: string): "postgres" | "sqlite" =>
  /^postgres(?:ql)?:\/\//i.test(url.trim()) ? "postgres" : "sqlite"

export const resolveTelemetryDbUrl = (override?: string, stateDir?: string): string => {
  const direct = override?.trim()
  if (direct) return direct
  const envUrl = envOf("SBX_TELEMETRY_DATABASE_URL")?.trim()
  // Its sign-in kept in Secrets Manager (SBX_TELEMETRY_DATABASE_SECRET), filled in here (control/database-secret.ts).
  const signedIn = withDatabaseSecret("SBX_TELEMETRY_DATABASE", envUrl)
  if (signedIn) return signedIn
  const envFile = envOf("SBX_TELEMETRY_DATABASE_URL_FILE")?.trim()
  if (envFile) {
    const fromFile = readFileSync(envFile, "utf8").trim()
    if (!fromFile) throw new Error(`SBX_TELEMETRY_DATABASE_URL_FILE (${envFile}) is empty`)
    return fromFile
  }
  return `sqlite://${join(stateDir ?? STATE_DIR, "telemetry.db")}`
}

export const redactDatabaseUrl = (url: string): string => {
  const trimmed = url.trim()
  if (detectDialect(trimmed) === "sqlite") return trimmed
  try {
    const parsed = new URL(trimmed)
    parsed.username = ""
    parsed.password = ""
    return parsed.toString()
  } catch {
    return trimmed.replace(/:\/\/[^/@]+@/, "://")
  }
}

export const postgresSchemaSql = (): string[] => [
  `CREATE TABLE IF NOT EXISTS sandbox_telemetry_latest (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    owner TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    event TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    cpu_percent DOUBLE PRECISION,
    cpu_cores_used DOUBLE PRECISION,
    cpu_count DOUBLE PRECISION,
    memory_used_bytes BIGINT,
    memory_total_bytes BIGINT,
    memory_percent DOUBLE PRECISION,
    disk_used_bytes BIGINT,
    disk_total_bytes BIGINT,
    power_watts DOUBLE PRECISION,
    estimated_power_watts DOUBLE PRECISION,
    energy_joules DOUBLE PRECISION,
    power_source TEXT NOT NULL,
    net_rx_bytes BIGINT,
    net_tx_bytes BIGINT,
    uptime_seconds BIGINT,
    process_count INTEGER,
    agent_active BOOLEAN NOT NULL,
    agent_state TEXT NOT NULL,
    agent_session_count INTEGER NOT NULL,
    agent_apps JSONB NOT NULL,
    hardware_json JSONB NOT NULL,
    agent_sessions_json JSONB NOT NULL,
    PRIMARY KEY (profile, sandbox)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_latest_state ON sandbox_telemetry_latest (profile, agent_state, reported_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_latest_active ON sandbox_telemetry_latest (profile, agent_active, reported_at DESC)`,
  `CREATE TABLE IF NOT EXISTS sandbox_telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    event TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    cpu_percent DOUBLE PRECISION,
    memory_used_bytes BIGINT,
    memory_total_bytes BIGINT,
    power_watts DOUBLE PRECISION,
    estimated_power_watts DOUBLE PRECISION,
    energy_joules DOUBLE PRECISION,
    agent_active BOOLEAN NOT NULL,
    agent_state TEXT NOT NULL,
    agent_session_count INTEGER NOT NULL,
    hardware_json JSONB NOT NULL,
    agent_sessions_json JSONB NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_samples_sandbox_time ON sandbox_telemetry_samples (profile, sandbox, reported_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_samples_time ON sandbox_telemetry_samples (reported_at DESC)`,
  `CREATE TABLE IF NOT EXISTS sandbox_agent_sessions (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    source TEXT NOT NULL,
    session_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    app TEXT,
    state TEXT NOT NULL,
    kind TEXT,
    progress INTEGER,
    title TEXT,
    msg TEXT,
    label TEXT,
    pid INTEGER,
    cwd TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (profile, sandbox, source, session_id, record_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agent_sessions_state ON sandbox_agent_sessions (profile, state, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_agent_sessions_app ON sandbox_agent_sessions (profile, app, state)`,
]

export const sqliteSchemaSql = (): string[] => [
  `CREATE TABLE IF NOT EXISTS sandbox_telemetry_latest (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    owner TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    event TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    cpu_percent REAL,
    cpu_cores_used REAL,
    cpu_count REAL,
    memory_used_bytes INTEGER,
    memory_total_bytes INTEGER,
    memory_percent REAL,
    disk_used_bytes INTEGER,
    disk_total_bytes INTEGER,
    power_watts REAL,
    estimated_power_watts REAL,
    energy_joules REAL,
    power_source TEXT NOT NULL,
    net_rx_bytes INTEGER,
    net_tx_bytes INTEGER,
    uptime_seconds INTEGER,
    process_count INTEGER,
    agent_active INTEGER NOT NULL,
    agent_state TEXT NOT NULL,
    agent_session_count INTEGER NOT NULL,
    agent_apps TEXT NOT NULL,
    hardware_json TEXT NOT NULL,
    agent_sessions_json TEXT NOT NULL,
    PRIMARY KEY (profile, sandbox)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_latest_state ON sandbox_telemetry_latest (profile, agent_state, reported_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_latest_active ON sandbox_telemetry_latest (profile, agent_active, reported_at DESC)`,
  `CREATE TABLE IF NOT EXISTS sandbox_telemetry_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    event TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    cpu_percent REAL,
    memory_used_bytes INTEGER,
    memory_total_bytes INTEGER,
    power_watts REAL,
    estimated_power_watts REAL,
    energy_joules REAL,
    agent_active INTEGER NOT NULL,
    agent_state TEXT NOT NULL,
    agent_session_count INTEGER NOT NULL,
    hardware_json TEXT NOT NULL,
    agent_sessions_json TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_samples_sandbox_time ON sandbox_telemetry_samples (profile, sandbox, reported_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_samples_time ON sandbox_telemetry_samples (reported_at DESC)`,
  `CREATE TABLE IF NOT EXISTS sandbox_agent_sessions (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    source TEXT NOT NULL,
    session_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    app TEXT,
    state TEXT NOT NULL,
    kind TEXT,
    progress INTEGER,
    title TEXT,
    msg TEXT,
    label TEXT,
    pid INTEGER,
    cwd TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (profile, sandbox, source, session_id, record_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_agent_sessions_state ON sandbox_agent_sessions (profile, state, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_agent_sessions_app ON sandbox_agent_sessions (profile, app, state)`,
]

const nullableFloat = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number | null => {
  if (typeof v !== "number" || !Number.isFinite(v)) return null
  if (v < min) return min
  if (v > max) return max
  return Math.round(v * 10_000) / 10_000
}

const nullableInt = (v: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number | null => {
  const f = nullableFloat(v, min, max)
  return f === null ? null : Math.round(f)
}

const sanitizeHardware = (raw: unknown): HardwareMetrics => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("hardware must be a JSON object")
  }
  const h = raw as Record<string, unknown>

  let loadAvg: readonly [number, number, number] | null = null
  if (Array.isArray(h.loadAvg) && h.loadAvg.length === 3) {
    const a = nullableFloat(h.loadAvg[0], 0, 100_000)
    const b = nullableFloat(h.loadAvg[1], 0, 100_000)
    const c = nullableFloat(h.loadAvg[2], 0, 100_000)
    if (a !== null && b !== null && c !== null) loadAvg = [a, b, c]
  }

  let bootedAt: string | null = null
  if (typeof h.bootedAt === "string" && h.bootedAt.trim()) {
    const t = Date.parse(h.bootedAt)
    if (Number.isFinite(t)) bootedAt = new Date(t).toISOString()
  }

  let gpu: HardwareGpuMetrics[] | null = null
  if (Array.isArray(h.gpu)) {
    const list: HardwareGpuMetrics[] = []
    for (const item of h.gpu.slice(0, 16)) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) continue
      const g = item as Record<string, unknown>
      const index = nullableInt(g.index, 0, 64)
      if (index === null) continue
      list.push({
        index,
        powerWatts: nullableFloat(g.powerWatts, 0, 10_000),
        utilizationPercent: nullableFloat(g.utilizationPercent, 0, 100),
        memoryUsedMiB: nullableFloat(g.memoryUsedMiB, 0, 10_000_000),
        memoryTotalMiB: nullableFloat(g.memoryTotalMiB, 0, 10_000_000),
      })
    }
    gpu = list
  }

  const powerSource = typeof h.powerSource === "string" && POWER_SOURCES.has(h.powerSource as PowerSource) ? (h.powerSource as PowerSource) : "none"
  const runtime = typeof h.runtime === "string" && RUNTIME_KINDS.has(h.runtime as RuntimeKind) ? (h.runtime as RuntimeKind) : "linux"

  return {
    cpuPercent: nullableFloat(h.cpuPercent, 0, 100),
    cpuCoresUsed: nullableFloat(h.cpuCoresUsed, 0, 4096),
    cpuCount: nullableFloat(h.cpuCount, 0, 4096),
    loadAvg,
    memoryUsedBytes: nullableInt(h.memoryUsedBytes),
    memoryTotalBytes: nullableInt(h.memoryTotalBytes),
    memoryAvailableBytes: nullableInt(h.memoryAvailableBytes),
    memoryPercent: nullableFloat(h.memoryPercent, 0, 100),
    swapUsedBytes: nullableInt(h.swapUsedBytes),
    swapTotalBytes: nullableInt(h.swapTotalBytes),
    diskUsedBytes: nullableInt(h.diskUsedBytes),
    diskTotalBytes: nullableInt(h.diskTotalBytes),
    diskAvailableBytes: nullableInt(h.diskAvailableBytes),
    diskPercent: nullableFloat(h.diskPercent, 0, 100),
    powerWatts: nullableFloat(h.powerWatts, 0, 100_000),
    estimatedPowerWatts: nullableFloat(h.estimatedPowerWatts, 0, 100_000),
    energyJoules: nullableFloat(h.energyJoules, 0, 1e15),
    powerSource,
    netRxBytes: nullableInt(h.netRxBytes),
    netTxBytes: nullableInt(h.netTxBytes),
    netRxBps: nullableFloat(h.netRxBps, 0, 1e14),
    netTxBps: nullableFloat(h.netTxBps, 0, 1e14),
    uptimeSeconds: nullableInt(h.uptimeSeconds),
    bootedAt,
    processCount: nullableInt(h.processCount, 0, 1_000_000),
    runtime,
    ...(gpu !== null ? { gpu } : {}),
  }
}

export const validateTelemetryPayload = (raw: unknown): TelemetryReportPayload => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("telemetry payload must be a JSON object")
  }
  const obj = raw as Record<string, unknown>
  const event = typeof obj.event === "string" && EVENTS.has(obj.event) ? (obj.event as "sample" | "boot" | "stopping") : "sample"

  let reportedAt = new Date().toISOString()
  if (typeof obj.reportedAt === "string" && obj.reportedAt.trim()) {
    const parsed = Date.parse(obj.reportedAt)
    if (!Number.isFinite(parsed)) throw new Error("reportedAt must be an ISO 8601 timestamp")
    reportedAt = new Date(parsed).toISOString()
  }

  const hardware = sanitizeHardware(obj.hardware)
  if (obj.sessions !== undefined && !Array.isArray(obj.sessions)) {
    throw new Error("sessions must be an array")
  }
  const rawSessions = (obj.sessions ?? []) as unknown[]
  if (rawSessions.length > MAX_SESSIONS_PER_REPORT) {
    throw new Error(`sessions cannot exceed ${MAX_SESSIONS_PER_REPORT} entries`)
  }

  const deduped = new Map<string, AgentSessionStatus>()
  for (const item of rawSessions) {
    const session = sanitizeAgentSession(item, reportedAt)
    if (!session) continue
    // On stopping, ephemeral states (working, blocked) are cleared so sleeping sandboxes do not stay active.
    if (event === "stopping" && (session.state === "working" || session.state === "blocked")) continue
    deduped.set(`${session.source}\0${session.sessionId}\0${session.recordId}`, session)
  }

  return { event, reportedAt, hardware, sessions: [...deduped.values()] }
}

const num = (v: unknown): number | null => {
  if (v === null || v === undefined) return null
  if (typeof v === "bigint") return Number(v)
  if (typeof v === "number") return Number.isFinite(v) ? v : null
  if (typeof v === "string" && v.trim()) {
    const parsed = Number(v)
    return Number.isFinite(parsed) ? parsed : null
  }
  return null
}

const bool = (v: unknown): boolean => v === true || v === 1 || v === "1" || v === "true" || v === "t"

const isoString = (v: unknown): string => {
  if (v instanceof Date) return v.toISOString()
  if (typeof v === "string") {
    const t = Date.parse(v)
    return Number.isFinite(t) ? new Date(t).toISOString() : v
  }
  return new Date(0).toISOString()
}

const parseJson = <T>(v: unknown, fallback: T): T => {
  if (v === null || v === undefined) return fallback
  if (typeof v === "string") {
    try {
      return JSON.parse(v) as T
    } catch {
      return fallback
    }
  }
  return v as T
}

const rowToLatest = (row: Record<string, unknown>, staleSeconds: number): TelemetryLatest => {
  const reportedAt = isoString(row.reported_at)
  const receivedAt = isoString(row.received_at)
  const ageMs = Date.now() - Date.parse(reportedAt)
  return {
    profile: String(row.profile),
    sandbox: String(row.sandbox),
    owner: String(row.owner ?? ""),
    bootId: String(row.boot_id ?? ""),
    event: String(row.event ?? "sample"),
    reportedAt,
    receivedAt,
    stale: ageMs > staleSeconds * 1000,
    hardware: parseJson<HardwareMetrics>(row.hardware_json, {
      cpuPercent: null, cpuCoresUsed: null, cpuCount: null, loadAvg: null,
      memoryUsedBytes: null, memoryTotalBytes: null, memoryAvailableBytes: null, memoryPercent: null,
      swapUsedBytes: null, swapTotalBytes: null,
      diskUsedBytes: null, diskTotalBytes: null, diskAvailableBytes: null, diskPercent: null,
      powerWatts: null, estimatedPowerWatts: null, energyJoules: null, powerSource: "none",
      netRxBytes: null, netTxBytes: null, netRxBps: null, netTxBps: null,
      uptimeSeconds: null, bootedAt: null, processCount: null, runtime: "linux",
    }),
    agentActive: bool(row.agent_active),
    agentState: String(row.agent_state ?? "none") as TelemetryLatest["agentState"],
    agentSessionCount: num(row.agent_session_count) ?? 0,
    agentApps: parseJson<string[]>(row.agent_apps, []),
    sessions: parseJson<AgentSessionStatus[]>(row.agent_sessions_json, []),
  }
}

const rowToSample = (row: Record<string, unknown>): TelemetrySample => ({
  id: num(row.id) ?? 0,
  profile: String(row.profile),
  sandbox: String(row.sandbox),
  bootId: String(row.boot_id ?? ""),
  event: String(row.event ?? "sample"),
  reportedAt: isoString(row.reported_at),
  receivedAt: isoString(row.received_at),
  cpuPercent: num(row.cpu_percent),
  memoryUsedBytes: num(row.memory_used_bytes),
  memoryTotalBytes: num(row.memory_total_bytes),
  powerWatts: num(row.power_watts),
  estimatedPowerWatts: num(row.estimated_power_watts),
  energyJoules: num(row.energy_joules),
  agentActive: bool(row.agent_active),
  agentState: String(row.agent_state ?? "none"),
  agentSessionCount: num(row.agent_session_count) ?? 0,
  hardware: parseJson<HardwareMetrics>(row.hardware_json, {
    cpuPercent: null, cpuCoresUsed: null, cpuCount: null, loadAvg: null,
    memoryUsedBytes: null, memoryTotalBytes: null, memoryAvailableBytes: null, memoryPercent: null,
    swapUsedBytes: null, swapTotalBytes: null,
    diskUsedBytes: null, diskTotalBytes: null, diskAvailableBytes: null, diskPercent: null,
    powerWatts: null, estimatedPowerWatts: null, energyJoules: null, powerSource: "none",
    netRxBytes: null, netTxBytes: null, netRxBps: null, netTxBps: null,
    uptimeSeconds: null, bootedAt: null, processCount: null, runtime: "linux",
  }),
  sessions: parseJson<AgentSessionStatus[]>(row.agent_sessions_json, []),
})

const rowToAgentSession = (row: Record<string, unknown>): AgentSessionRow => ({
  profile: String(row.profile),
  sandbox: String(row.sandbox),
  source: row.source === "rex" ? "rex" : "psp",
  sessionId: String(row.session_id),
  recordId: String(row.record_id),
  app: row.app === null || row.app === undefined ? null : String(row.app),
  state: String(row.state) as Exclude<PspState, "clear">,
  kind: row.kind === null || row.kind === undefined ? null : (String(row.kind) as PspKind),
  progress: num(row.progress),
  title: row.title === null || row.title === undefined ? null : String(row.title),
  msg: row.msg === null || row.msg === undefined ? null : String(row.msg),
  label: row.label === null || row.label === undefined ? null : String(row.label),
  pid: num(row.pid),
  cwd: row.cwd === null || row.cwd === undefined ? null : String(row.cwd),
  updatedAt: isoString(row.updated_at),
})

const sqliteFilePath = (url: string): string | null => {
  if (url === ":memory:" || url === "sqlite://:memory:") return null
  if (url.startsWith("sqlite://")) return url.slice("sqlite://".length)
  return url
}

export const openTelemetryStore = (options: {
  readonly url?: string
  readonly retentionHours?: number
  readonly stateDir?: string
  readonly client?: SqlClient
} = {}): TelemetryStore => {
  const url = resolveTelemetryDbUrl(options.url, options.stateDir)
  const dialect = detectDialect(url)
  const retentionHours = options.retentionHours ?? 168
  const description = redactDatabaseUrl(url)

  let client: SqlClient | undefined = options.client
  let schemaDone: Promise<void> | undefined
  let lastPruneAt = Date.now()
  let closed = false

  const db = (): SqlClient => {
    if (client) return client
    if (dialect === "sqlite") {
      const file = sqliteFilePath(url)
      if (file) mkdirSync(dirname(file), { recursive: true })
    }
    client = new SQL(url) as unknown as SqlClient
    return client
  }

  const tsCast = (idx: number) => (dialect === "postgres" ? `$${idx}::timestamptz` : `$${idx}`)
  const jsonCast = (idx: number) => (dialect === "postgres" ? `$${idx}::jsonb` : `$${idx}`)
  const boolVal = (v: boolean) => (dialect === "postgres" ? v : v ? 1 : 0)

  const setup = (): Promise<void> => {
    if (schemaDone) return schemaDone
    schemaDone = (async () => {
      const sql = db()
      if (dialect === "sqlite") {
        await sql.unsafe("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 15000;")
      }
      const statements = dialect === "postgres" ? postgresSchemaSql() : sqliteSchemaSql()
      for (const stmt of statements) {
        await sql.unsafe(stmt)
      }
    })().catch((cause) => {
      schemaDone = undefined
      throw cause
    })
    return schemaDone
  }

  const prune = async (hours: number = retentionHours): Promise<number> => {
    if (!(hours > 0)) return 0
    await setup()
    const cutoff = new Date(Date.now() - hours * 3600 * 1000).toISOString()
    const res = await db().unsafe(`DELETE FROM sandbox_telemetry_samples WHERE reported_at < ${tsCast(1)}`, [cutoff])
    return Number((res as { affectedRows?: number; count?: number }).affectedRows ?? (res as { count?: number }).count ?? 0)
  }

  return {
    dialect,
    description,
    setup,

    ingest: async (claims, payload, receivedAt = new Date()) => {
      await setup()
      const receivedIso = receivedAt.toISOString()
      const summary = summarizeAgentSessions(payload.sessions)
      const hw = payload.hardware
      const appsJson = JSON.stringify(summary.apps)
      const hwJson = JSON.stringify(hw)
      const sessionsJson = JSON.stringify(payload.sessions)

      await db().begin(async (tx) => {
        await tx.unsafe(
          `INSERT INTO sandbox_telemetry_latest (
            profile, sandbox, owner, boot_id, event, reported_at, received_at,
            cpu_percent, cpu_cores_used, cpu_count,
            memory_used_bytes, memory_total_bytes, memory_percent,
            disk_used_bytes, disk_total_bytes,
            power_watts, estimated_power_watts, energy_joules, power_source,
            net_rx_bytes, net_tx_bytes, uptime_seconds, process_count,
            agent_active, agent_state, agent_session_count, agent_apps,
            hardware_json, agent_sessions_json
          ) VALUES (
            $1, $2, $3, $4, $5, ${tsCast(6)}, ${tsCast(7)},
            $8, $9, $10,
            $11, $12, $13,
            $14, $15,
            $16, $17, $18, $19,
            $20, $21, $22, $23,
            $24, $25, $26, ${jsonCast(27)},
            ${jsonCast(28)}, ${jsonCast(29)}
          )
          ON CONFLICT (profile, sandbox) DO UPDATE SET
            owner = excluded.owner,
            boot_id = excluded.boot_id,
            event = excluded.event,
            reported_at = excluded.reported_at,
            received_at = excluded.received_at,
            cpu_percent = excluded.cpu_percent,
            cpu_cores_used = excluded.cpu_cores_used,
            cpu_count = excluded.cpu_count,
            memory_used_bytes = excluded.memory_used_bytes,
            memory_total_bytes = excluded.memory_total_bytes,
            memory_percent = excluded.memory_percent,
            disk_used_bytes = excluded.disk_used_bytes,
            disk_total_bytes = excluded.disk_total_bytes,
            power_watts = excluded.power_watts,
            estimated_power_watts = excluded.estimated_power_watts,
            energy_joules = excluded.energy_joules,
            power_source = excluded.power_source,
            net_rx_bytes = excluded.net_rx_bytes,
            net_tx_bytes = excluded.net_tx_bytes,
            uptime_seconds = excluded.uptime_seconds,
            process_count = excluded.process_count,
            agent_active = excluded.agent_active,
            agent_state = excluded.agent_state,
            agent_session_count = excluded.agent_session_count,
            agent_apps = excluded.agent_apps,
            hardware_json = excluded.hardware_json,
            agent_sessions_json = excluded.agent_sessions_json`,
          [
            claims.profile, claims.sandbox, claims.owner, claims.bootId, payload.event, payload.reportedAt, receivedIso,
            hw.cpuPercent, hw.cpuCoresUsed, hw.cpuCount,
            hw.memoryUsedBytes, hw.memoryTotalBytes, hw.memoryPercent,
            hw.diskUsedBytes, hw.diskTotalBytes,
            hw.powerWatts, hw.estimatedPowerWatts, hw.energyJoules, hw.powerSource,
            hw.netRxBytes, hw.netTxBytes, hw.uptimeSeconds, hw.processCount,
            boolVal(summary.active), summary.state, summary.total, appsJson,
            hwJson, sessionsJson,
          ],
        )

        await tx.unsafe(
          `INSERT INTO sandbox_telemetry_samples (
            profile, sandbox, boot_id, event, reported_at, received_at,
            cpu_percent, memory_used_bytes, memory_total_bytes,
            power_watts, estimated_power_watts, energy_joules,
            agent_active, agent_state, agent_session_count,
            hardware_json, agent_sessions_json
          ) VALUES (
            $1, $2, $3, $4, ${tsCast(5)}, ${tsCast(6)},
            $7, $8, $9,
            $10, $11, $12,
            $13, $14, $15,
            ${jsonCast(16)}, ${jsonCast(17)}
          )`,
          [
            claims.profile, claims.sandbox, claims.bootId, payload.event, payload.reportedAt, receivedIso,
            hw.cpuPercent, hw.memoryUsedBytes, hw.memoryTotalBytes,
            hw.powerWatts, hw.estimatedPowerWatts, hw.energyJoules,
            boolVal(summary.active), summary.state, summary.total,
            hwJson, sessionsJson,
          ],
        )

        await tx.unsafe(`DELETE FROM sandbox_agent_sessions WHERE profile = $1 AND sandbox = $2`, [claims.profile, claims.sandbox])
        for (const s of payload.sessions) {
          await tx.unsafe(
            `INSERT INTO sandbox_agent_sessions (
              profile, sandbox, source, session_id, record_id, app, state, kind, progress, title, msg, label, pid, cwd, updated_at
            ) VALUES (
              $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, ${tsCast(15)}
            )`,
            [
              claims.profile, claims.sandbox, s.source, s.sessionId, s.recordId, s.app, s.state, s.kind, s.progress,
              s.title, s.msg, s.label, s.pid, s.cwd, s.updatedAt,
            ],
          )
        }
      })

      if (!closed && retentionHours > 0 && Date.now() - lastPruneAt >= PRUNE_INTERVAL_MS) {
        lastPruneAt = Date.now()
        void prune(retentionHours).catch(() => {})
      }
    },

    listLatest: async (query = {}) => {
      await setup()
      const where: string[] = []
      const params: unknown[] = []
      const push = (expr: (idx: number) => string, val: unknown) => {
        params.push(val)
        where.push(expr(params.length))
      }
      if (query.profile) push((i) => `profile = $${i}`, query.profile)
      if (query.sandbox) push((i) => `sandbox = $${i}`, query.sandbox)
      if (query.state) push((i) => `agent_state = $${i}`, query.state)
      if (query.active !== undefined) push((i) => `agent_active = $${i}`, boolVal(query.active))

      const clause = where.length ? `WHERE ${where.join(" AND ")}` : ""
      const rows = await db().unsafe(`SELECT * FROM sandbox_telemetry_latest ${clause} ORDER BY reported_at DESC, sandbox ASC`, params)
      const staleSeconds = query.staleSeconds ?? DEFAULT_STALE_SECONDS
      return (rows as Record<string, unknown>[]).map((r) => rowToLatest(r, staleSeconds))
    },

    getSandbox: async (profile, sandbox, options = {}) => {
      await setup()
      const staleSeconds = options.staleSeconds ?? DEFAULT_STALE_SECONDS
      const latestRows = await db().unsafe(
        `SELECT * FROM sandbox_telemetry_latest WHERE profile = $1 AND sandbox = $2`,
        [profile, sandbox],
      )
      const latest = latestRows[0] ? rowToLatest(latestRows[0] as Record<string, unknown>, staleSeconds) : null
      const sessionRows = await db().unsafe(
        `SELECT * FROM sandbox_agent_sessions WHERE profile = $1 AND sandbox = $2 ORDER BY updated_at DESC, source ASC, session_id ASC, record_id ASC`,
        [profile, sandbox],
      )
      const sessions = (sessionRows as Record<string, unknown>[]).map(rowToAgentSession)

      const limit = Math.max(0, Math.min(1000, Math.floor(options.historyLimit ?? 0)))
      let history: TelemetrySample[] = []
      if (limit > 0) {
        const params: unknown[] = [profile, sandbox]
        let sinceClause = ""
        if (options.since) {
          params.push(options.since)
          sinceClause = ` AND reported_at >= ${tsCast(params.length)}`
        }
        params.push(limit)
        const historyRows = await db().unsafe(
          `SELECT * FROM sandbox_telemetry_samples WHERE profile = $1 AND sandbox = $2${sinceClause} ORDER BY reported_at DESC, id DESC LIMIT $${params.length}`,
          params,
        )
        history = (historyRows as Record<string, unknown>[]).map(rowToSample)
      }

      return { latest, sessions, history }
    },

    listAgentSessions: async (query = {}) => {
      await setup()
      const where: string[] = []
      const params: unknown[] = []
      const push = (expr: (idx: number) => string, val: unknown) => {
        params.push(val)
        where.push(expr(params.length))
      }
      if (query.profile) push((i) => `profile = $${i}`, query.profile)
      if (query.sandbox) push((i) => `sandbox = $${i}`, query.sandbox)
      if (query.state) push((i) => `state = $${i}`, query.state)
      if (query.app) push((i) => `app = $${i}`, query.app)

      const clause = where.length ? `WHERE ${where.join(" AND ")}` : ""
      const rows = await db().unsafe(
        `SELECT * FROM sandbox_agent_sessions ${clause} ORDER BY updated_at DESC, sandbox ASC, session_id ASC, record_id ASC`,
        params,
      )
      return (rows as Record<string, unknown>[]).map(rowToAgentSession)
    },

    deleteSandbox: async (profile, sandbox) => {
      await setup()
      await db().begin(async (tx) => {
        await tx.unsafe(`DELETE FROM sandbox_agent_sessions WHERE profile = $1 AND sandbox = $2`, [profile, sandbox])
        await tx.unsafe(`DELETE FROM sandbox_telemetry_samples WHERE profile = $1 AND sandbox = $2`, [profile, sandbox])
        await tx.unsafe(`DELETE FROM sandbox_telemetry_latest WHERE profile = $1 AND sandbox = $2`, [profile, sandbox])
      })
    },

    prune,

    close: async () => {
      closed = true
      if (client) {
        const c = client
        client = undefined
        schemaDone = undefined
        await c.close()
      }
    },
  }
}
