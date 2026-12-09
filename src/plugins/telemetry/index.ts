/**
 * Telemetry plugin: runs a background daemon inside each sandbox that collects hardware status
 * (CPU, memory, swap, disk, power/energy, network, load, uptime, processes) and live coding-agent
 * session status via the Program Status Protocol (OSC 7501), reporting to the control plane's
 * central database (PostgreSQL or SQLite).
 */
import { randomBytes } from "node:crypto"
import { normalizeRepoKey, openSessionSearchStore, type SessionSummary } from "../../control/session-search-db.ts"
import { openTelemetryStore, type TelemetryLatest, type TelemetrySample } from "../../control/telemetry-db.ts"
import { signTelemetryToken } from "../../control/telemetry-token.ts"
import type { Finding, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import { served } from "../../core/served.ts"
import bootSh from "./guest/boot.sh" with { type: "text" }
import daemonPy from "./guest/daemon.py" with { type: "text" }
import emitPy from "./guest/emit.py" with { type: "text" }
import offSh from "./guest/off.sh" with { type: "text" }
import postSh from "./guest/post.sh" with { type: "text" }
import sessionMcpPy from "./guest/session-mcp.py" with { type: "text" }
import stopSh from "./guest/stop.sh" with { type: "text" }

export interface TelemetryOptions {
  /** Base URL of the control plane accepting `/v1/telemetry/report` (overrides `[control] url`). */
  readonly url?: string
  /** Seconds between telemetry snapshots inside each sandbox (default 15, minimum 5). */
  readonly intervalSeconds?: number
  /** Hours to retain historical rows in `sandbox_telemetry_samples` (default 168; 0 disables pruning). */
  readonly retentionHours?: number
  /** Sync coding-agent session transcripts to the control plane Session Search API (default true). */
  readonly syncSessions?: boolean
  /** Seconds between live session transcript sync passes inside each sandbox (default 60, minimum 10). */
  readonly sessionIntervalSeconds?: number
  /** Register the `session-search` MCP server inside sandboxes when control plane URL is configured (default true). */
  readonly sessionMcp?: boolean
  /** Optional database URL override (config-as-code only; TOML uses control plane env / `--telemetry-db`). */
  readonly databaseUrl?: string
  /** Optional session search database URL override (config-as-code only; defaults to databaseUrl). */
  readonly sessionsDatabaseUrl?: string
}

const URL_RE = /^(?:https:\/\/[^\s/]+(\/[^\s]*)?|http:\/\/(?:127\.0\.0\.1|localhost|\[::1\]|host\.docker\.internal)(?::\d+)?(\/[^\s]*)?)$/i

const normalizeUrl = (raw: string | undefined): string => {
  if (!raw?.trim()) return ""
  const url = raw.trim().replace(/\/+$/, "")
  if (!URL_RE.test(url)) {
    throw new Error(`telemetry: url must be https://..., or http://127.0.0.1|localhost|host.docker.internal[:PORT], not ${JSON.stringify(raw)}`)
  }
  return url
}

const parseSince = (raw: string): string => {
  const rel = /^(\d+)([smhd])$/i.exec(raw.trim())
  if (rel) {
    const n = Number(rel[1])
    const mult = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[rel[2]!.toLowerCase()]!
    return new Date(Date.now() - n * mult).toISOString()
  }
  const ts = Date.parse(raw)
  if (!Number.isFinite(ts)) throw new Error(`invalid --since ${JSON.stringify(raw)}: use ISO timestamp or 30m, 2h, 7d`)
  return new Date(ts).toISOString()
}

const formatBytes = (bytes: number | null | undefined): string => {
  if (bytes === null || bytes === undefined) return "-"
  if (bytes < 1024) return `${bytes}B`
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(0)}KiB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(0)}MiB`
  return `${(bytes / 1024 ** 3).toFixed(1)}GiB`
}

const formatPower = (watts: number | null, estimated: number | null, source: string): string => {
  if (watts !== null) return `${watts.toFixed(1)}W (${source})`
  if (estimated !== null) return `~${estimated.toFixed(1)}W (est)`
  return "-"
}

const ageText = (iso: string): string => {
  const sec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000))
  return sec < 90 ? `${sec}s` : sec < 5400 ? `${Math.round(sec / 60)}m` : `${Math.floor(sec / 3600)}h`
}

export const telemetry = (options: TelemetryOptions = {}): SandboxPlugin => {
  const configuredUrl = normalizeUrl(options.url)
  const interval = options.intervalSeconds ?? 15
  const retention = options.retentionHours ?? 168
  const syncSessions = options.syncSessions ?? true
  const sessionInterval = options.sessionIntervalSeconds ?? 60
  const sessionMcp = options.sessionMcp ?? true

  if (typeof interval !== "number" || !Number.isFinite(interval) || interval < 5) {
    throw new Error(`telemetry: intervalSeconds is at least 5, not ${JSON.stringify(options.intervalSeconds)}`)
  }
  if (typeof retention !== "number" || !Number.isFinite(retention) || retention < 0) {
    throw new Error(`telemetry: retentionHours is 0 or more, not ${JSON.stringify(options.retentionHours)}`)
  }
  if (typeof sessionInterval !== "number" || !Number.isFinite(sessionInterval) || sessionInterval < 10) {
    throw new Error(`telemetry: sessionIntervalSeconds is at least 10, not ${JSON.stringify(options.sessionIntervalSeconds)}`)
  }

  const baseUrlOf = (ctx: ProfileContext) => configuredUrl || ctx.profile.controlUrl?.replace(/\/+$/, "") || ""
  const reportUrlOf = (ctx: ProfileContext) => {
    const base = baseUrlOf(ctx)
    return base ? `${base}/v1/telemetry/report` : ""
  }
  const sessionsIngestUrlOf = (ctx: ProfileContext) => {
    const base = baseUrlOf(ctx)
    return syncSessions && base ? `${base}/v1/sessions/ingest` : ""
  }
  const sessionSearchUrlOf = (ctx: ProfileContext) => {
    const base = baseUrlOf(ctx)
    return syncSessions && sessionMcp && base ? base : ""
  }

  const hasLocalDb = (ctx: ProfileContext) =>
    served() ||
    !ctx.profile.controlUrl ||
    Boolean(options.databaseUrl) ||
    Boolean(process.env.SBX_TELEMETRY_DATABASE_URL?.trim()) ||
    Boolean(process.env.SBX_TELEMETRY_DATABASE_URL_FILE?.trim())

  const hasLocalSessionDb = (ctx: ProfileContext) =>
    hasLocalDb(ctx) ||
    Boolean(options.sessionsDatabaseUrl) ||
    Boolean(process.env.SBX_SESSIONS_DATABASE_URL?.trim()) ||
    Boolean(process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim())

  const withStore = async <A>(fn: (store: ReturnType<typeof openTelemetryStore>) => Promise<A>): Promise<A> => {
    const store = openTelemetryStore({
      ...(options.databaseUrl ? { url: options.databaseUrl } : {}),
      retentionHours: retention,
    })
    try {
      return await fn(store)
    } finally {
      await store.close()
    }
  }

  const withSessionStore = async <A>(fn: (store: ReturnType<typeof openSessionSearchStore>) => Promise<A>): Promise<A> => {
    const hasEnvSessionsDb = Boolean(process.env.SBX_SESSIONS_DATABASE_URL?.trim() || process.env.SBX_SESSIONS_DATABASE_URL_FILE?.trim())
    const overrideUrl = options.sessionsDatabaseUrl ?? (!hasEnvSessionsDb ? options.databaseUrl : undefined)
    const store = openSessionSearchStore({
      ...(overrideUrl ? { url: overrideUrl } : {}),
    })
    try {
      return await fn(store)
    } finally {
      await store.close()
    }
  }

  const printSample = (item: TelemetryLatest | TelemetrySample) => {
    const hw = item.hardware
    const mem = `${formatBytes(hw.memoryUsedBytes)}/${formatBytes(hw.memoryTotalBytes)}${hw.memoryPercent !== null ? ` (${hw.memoryPercent.toFixed(1)}%)` : ""}`
    const cpu = hw.cpuPercent !== null ? `${hw.cpuPercent.toFixed(1)}% (${hw.cpuCoresUsed?.toFixed(2) ?? "-"}/${hw.cpuCount ?? "-"} cores)` : `-${hw.cpuCount !== null ? ` (${hw.cpuCount} cores)` : ""}`
    const pwr = formatPower(hw.powerWatts, hw.estimatedPowerWatts, hw.powerSource)
    console.log(`  cpu:     ${cpu}${hw.loadAvg ? `  load: ${hw.loadAvg.join(" ")}` : ""}`)
    console.log(`  memory:  ${mem}${hw.swapTotalBytes ? `  swap: ${formatBytes(hw.swapUsedBytes)}/${formatBytes(hw.swapTotalBytes)}` : ""}`)
    console.log(`  disk:    ${formatBytes(hw.diskUsedBytes)}/${formatBytes(hw.diskTotalBytes)}${hw.diskPercent !== null ? ` (${hw.diskPercent.toFixed(1)}%)` : ""}`)
    console.log(`  power:   ${pwr}${hw.energyJoules !== null ? `  energy: ${hw.energyJoules.toFixed(1)}J` : ""}`)
    console.log(`  net:     rx ${formatBytes(hw.netRxBytes)} (${hw.netRxBps !== null ? `${formatBytes(Math.round(hw.netRxBps))}/s` : "-"})  tx ${formatBytes(hw.netTxBytes)} (${hw.netTxBps !== null ? `${formatBytes(Math.round(hw.netTxBps))}/s` : "-"})`)
    console.log(`  system:  runtime=${hw.runtime}  procs=${hw.processCount ?? "-"}  uptime=${hw.uptimeSeconds ?? "-"}s`)
  }

  const jsonOpt = { json: { type: "boolean" as const, description: "print JSON" } }
  const sessionFilterOpts = {
    repo: { type: "string" as const, description: "only this repo (owner/name or git URL)" },
    person: { type: "string" as const, description: "only this sandbox owner" },
    sandbox: { type: "string" as const, description: "only this sandbox" },
    harness: { type: "string" as const, description: "only this harness (claude, codex, opencode, t3, antigravity)" },
    branch: { type: "string" as const, description: "only this git branch" },
    since: { type: "string" as const, description: "updated since ISO timestamp or relative duration (30m, 2h, 7d)" },
    until: { type: "string" as const, description: "updated until ISO timestamp" },
    limit: { type: "string" as const, description: "max rows to return (1-100)" },
    offset: { type: "string" as const, description: "pagination offset" },
    ...jsonOpt,
  }
  const parseSessionFilters = (profile: string, values: Record<string, unknown>) => {
    const since = typeof values.since === "string" && values.since.trim() ? parseSince(values.since) : undefined
    let until: string | undefined
    if (typeof values.until === "string" && values.until.trim()) {
      const ms = Date.parse(values.until)
      if (!Number.isFinite(ms)) throw new Error(`invalid --until ${JSON.stringify(values.until)}: use an ISO 8601 timestamp`)
      until = new Date(ms).toISOString()
    }
    let limit: number | undefined
    if (values.limit !== undefined) {
      limit = Number(values.limit)
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error(`--limit must be an integer between 1 and 100, not ${JSON.stringify(values.limit)}`)
    }
    let offset: number | undefined
    if (values.offset !== undefined) {
      offset = Number(values.offset)
      if (!Number.isInteger(offset) || offset < 0 || offset > 10_000) throw new Error(`--offset must be an integer between 0 and 10000, not ${JSON.stringify(values.offset)}`)
    }
    return {
      profile,
      ...(typeof values.repo === "string" && values.repo.trim() ? { repo: values.repo.trim() } : {}),
      ...(typeof values.person === "string" && values.person.trim() ? { person: values.person.trim() } : {}),
      ...(typeof values.sandbox === "string" && values.sandbox.trim() ? { sandbox: values.sandbox.trim() } : {}),
      ...(typeof values.harness === "string" && values.harness.trim() ? { harness: values.harness.trim() } : {}),
      ...(typeof values.branch === "string" && values.branch.trim() ? { branch: values.branch.trim() } : {}),
      ...(since ? { since } : {}),
      ...(until ? { until } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
    }
  }
  const printSessionRows = (rows: ReadonlyArray<SessionSummary & { snippet?: string }>) => {
    if (!rows.length) return console.log("no indexed sessions")
    for (const r of rows) {
      console.log(`${r.updatedAt.slice(0, 16).replace("T", " ")}  ${r.repo}  ${r.owner}  ${r.sandbox}  ${r.harness}  ${r.id}`)
      console.log(`    ${r.title}${r.branch ? `  [${r.branch}]` : ""}${r.snippet ? `\n    ... ${r.snippet} ...` : ""}`)
    }
  }

  return {
    id: "telemetry",
    kind: "tool",

    register: (ctx) => {
      if (syncSessions && sessionMcp && baseUrlOf(ctx)) {
        ctx.registry.mcpServers.push({ name: "session-search", command: "python3", args: ["/run/sbx/telemetry/session-mcp.py"] })
      }
    },

    doctor: async (ctx): Promise<Finding[]> => {
      const reportUrl = reportUrlOf(ctx)
      const findings: Finding[] = [
        {
          level: "info",
          label: reportUrl
            ? `telemetry: every ${interval}s to ${reportUrl} (retention ${retention}h${syncSessions ? `, session sync every ${sessionInterval}s` : ""})`
            : `telemetry: every ${interval}s (local-only in /run/sbx/telemetry/latest.json; set telemetry.url or [control] url to report centrally)`,
        },
      ]
      if (hasLocalDb(ctx)) {
        try {
          await withStore(async (store) => {
            await store.setup()
            findings.push({ level: "ok", label: `telemetry store (${store.dialect}): ${store.description}` })
          })
        } catch (cause) {
          findings.push({
            level: "fix",
            label: `telemetry store: ${cause instanceof Error ? cause.message : String(cause)}`,
            fix: "check SBX_TELEMETRY_DATABASE_URL or run `sbx telemetry setup`",
          })
        }
      }
      if (hasLocalSessionDb(ctx)) {
        try {
          await withSessionStore(async (store) => {
            await store.setup()
            findings.push({ level: "ok", label: `session search store (${store.dialect}): ${store.description}` })
          })
        } catch (cause) {
          findings.push({
            level: "fix",
            label: `session search store: ${cause instanceof Error ? cause.message : String(cause)}`,
            fix: "check SBX_SESSIONS_DATABASE_URL or run `sbx telemetry setup`",
          })
        }
      }
      return findings
    },

    guest: (ctx) => {
      const reportUrl = reportUrlOf(ctx)
      const sessionsUrl = sessionsIngestUrlOf(ctx)
      const searchUrl = sessionSearchUrlOf(ctx)
      const bootId = ctx.planning ? "<boot-id>" : randomBytes(12).toString("hex")
      let secretEnv: Record<string, string> | undefined
      if (reportUrl) {
        if (ctx.planning) {
          secretEnv = { TELEMETRY_TOKEN: "<per-boot telemetry token>" }
        } else {
          const ttlSeconds = ctx.provider.lifetimeLimit === false ? 7 * 86_400 : Math.max(ctx.settings.timeoutHours, 24) * 3600 + 3600
          secretEnv = {
            TELEMETRY_TOKEN: signTelemetryToken({
              profile: ctx.profile.name,
              sandbox: ctx.sandbox.name,
              owner: ctx.sandbox.owner,
              bootId,
              ttlSeconds,
            }),
          }
        }
      }
      const sessionSourcesPayload = {
        repo: normalizeRepoKey(ctx.sandbox.repo),
        branch: ctx.sandbox.branch ?? "",
        workdir: ctx.sandbox.workdir,
        sources: ctx.registry.sessionSources.map((s) => ({ harness: s.harness, command: s.command })),
      }
      return {
        env: {
          SBX_TELEMETRY_ENABLED: "1",
          SBX_TELEMETRY_URL: reportUrl,
          SBX_TELEMETRY_INTERVAL: String(interval),
          SBX_TELEMETRY_PROFILE: ctx.profile.name,
          SBX_TELEMETRY_BOOT_ID: bootId,
          SBX_TELEMETRY_SESSIONS_URL: sessionsUrl,
          SBX_TELEMETRY_SESSION_INTERVAL: String(sessionInterval),
          SBX_SESSION_SEARCH_URL: searchUrl,
          SBX_PSP_SOCKET: "/run/sbx/telemetry/psp.sock",
        },
        ...(secretEnv ? { secretEnv } : {}),
        files: [
          { path: "/run/sbx/telemetry/daemon.py", content: daemonPy, mode: "700" },
          { path: "/run/sbx/telemetry/emit.py", content: emitPy, mode: "755" },
          { path: "/run/sbx/telemetry/session-mcp.py", content: sessionMcpPy, mode: "755" },
          { path: "/run/sbx/telemetry/session-sources.json", content: `${JSON.stringify(sessionSourcesPayload, null, 2)}\n`, mode: "644" },
        ],
        steps: [
          { kind: "boot", order: 15, name: "telemetry", script: bootSh },
          { kind: "post", order: 2, name: "telemetry", script: postSh },
          { kind: "stop", order: 5, name: "telemetry", script: stopSh },
          { kind: "off", name: "telemetry", script: offSh },
        ],
      }
    },

    info: (ctx) => {
      const reportUrl = reportUrlOf(ctx)
      return [reportUrl ? `telemetry every ${interval}s → ${reportUrl}` : `telemetry every ${interval}s (local only)`]
    },

    removed: async (ctx) => {
      if (!hasLocalDb(ctx)) return
      await withStore((store) => store.deleteSandbox(ctx.profile.name, ctx.sandbox.name)).catch(() => {})
    },

    commands: [
      {
        name: "telemetry ls",
        summary: "latest hardware and Program Status Protocol agent status for each sandbox",
        remote: true,
        options: {
          state: { type: "string", description: "only sandboxes whose aggregate agent state matches (working, blocked, idle, done, error, none)" },
          active: { type: "boolean", description: "only sandboxes with an active (working or blocked) agent session" },
          "stale-seconds": { type: "string", description: "mark reports older than N seconds as stale (default 120)" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const state = typeof values.state === "string" ? values.state : undefined
          const active = values.active === true ? true : undefined
          let staleSeconds: number | undefined
          if (values["stale-seconds"] !== undefined) {
            staleSeconds = Number(values["stale-seconds"])
            if (!Number.isFinite(staleSeconds) || staleSeconds < 1) {
              throw new Error(`--stale-seconds must be a positive number, not ${JSON.stringify(values["stale-seconds"])}`)
            }
          }
          const result = await withStore(async (store) => ({
            dialect: store.dialect,
            database: store.description,
            sandboxes: await store.listLatest({ profile: ctx.profile.name, state, active, staleSeconds }),
          }))
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, ...result }, null, 2))
          if (!result.sandboxes.length) return console.log("no telemetry recorded yet")
          console.log(`${"SANDBOX".padEnd(20)} ${"CPU".padEnd(8)} ${"MEM".padEnd(14)} ${"POWER".padEnd(15)} ${"AGENT".padEnd(9)} ${"SESS".padEnd(5)} ${"AGE".padEnd(6)} APPS`)
          for (const s of result.sandboxes) {
            const cpu = s.hardware.cpuPercent !== null ? `${s.hardware.cpuPercent.toFixed(1)}%` : "-"
            const mem = `${formatBytes(s.hardware.memoryUsedBytes)}/${formatBytes(s.hardware.memoryTotalBytes)}`
            const pwr = formatPower(s.hardware.powerWatts, s.hardware.estimatedPowerWatts, s.hardware.powerSource)
            const age = `${ageText(s.reportedAt)}${s.stale ? "*" : ""}`
            console.log(
              `${s.sandbox.padEnd(20)} ${cpu.padEnd(8)} ${mem.padEnd(14)} ${pwr.padEnd(15)} ${s.agentState.padEnd(9)} ${String(s.agentSessionCount).padEnd(5)} ${age.padEnd(6)} ${s.agentApps.join(", ") || "-"}`,
            )
          }
        },
      },
      {
        name: "telemetry show",
        summary: "hardware telemetry, agent sessions, and sample history for one sandbox",
        positionals: "NAME",
        remote: true,
        options: {
          history: { type: "string", description: "include up to N recent historical samples" },
          since: { type: "string", description: "history since ISO timestamp or relative duration (30m, 2h, 7d)" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name) throw new Error("say which sandbox: sbx telemetry show NAME")
          const since = typeof values.since === "string" ? parseSince(values.since) : undefined
          let historyLimit = values.history !== undefined ? Number(values.history) : since ? 20 : 0
          if (!Number.isInteger(historyLimit) || historyLimit < 0) {
            throw new Error(`--history must be a non-negative integer, not ${JSON.stringify(values.history)}`)
          }
          const data = await withStore((store) => store.getSandbox(ctx.profile.name, name, { historyLimit, since }))
          if (!data.latest) throw new Error(`no telemetry recorded yet for ${name} in profile ${ctx.profile.name}`)
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, sandbox: name, ...data }, null, 2))
          const { latest } = data
          console.log(`${latest.sandbox} (${latest.profile})  event=${latest.event}  reported=${latest.reportedAt}${latest.stale ? " (stale)" : ""}`)
          printSample(latest)
          console.log(`  agents:  state=${latest.agentState}  active=${latest.agentActive}  sessions=${data.sessions.length}`)
          for (const sess of data.sessions) {
            const detail = [sess.kind, sess.progress !== null ? `${sess.progress}%` : null, sess.label, sess.title, sess.msg].filter(Boolean).join(" — ")
            console.log(`    [${sess.source}] ${(sess.app ?? "-").padEnd(12)} ${sess.state.padEnd(8)} ${sess.sessionId}${sess.recordId ? `/${sess.recordId}` : ""}${detail ? `  ${detail}` : ""}`)
          }
          if (data.history.length) {
            console.log(`  history (${data.history.length}):`)
            for (const sample of data.history) {
              const cpu = sample.cpuPercent !== null ? `${sample.cpuPercent.toFixed(1)}%` : "-"
              const mem = formatBytes(sample.memoryUsedBytes)
              const pwr = formatPower(sample.powerWatts, sample.estimatedPowerWatts, sample.hardware.powerSource)
              console.log(`    ${sample.reportedAt}  cpu=${cpu}  mem=${mem}  pwr=${pwr}  agent=${sample.agentState}(${sample.agentSessionCount})`)
            }
          }
        },
      },
      {
        name: "telemetry agents",
        summary: "live Program Status Protocol (OSC 7501) agent sessions across sandboxes",
        remote: true,
        options: {
          sandbox: { type: "string", description: "only this sandbox" },
          state: { type: "string", description: "only this state (working, blocked, idle, done, error)" },
          app: { type: "string", description: "only this app (claude, codex, opencode, ...)" },
          ...jsonOpt,
        },
        run: async (ctx, { values }) => {
          const sessions = await withStore((store) =>
            store.listAgentSessions({
              profile: ctx.profile.name,
              sandbox: typeof values.sandbox === "string" ? values.sandbox : undefined,
              state: typeof values.state === "string" ? values.state : undefined,
              app: typeof values.app === "string" ? values.app : undefined,
            }),
          )
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, sessions }, null, 2))
          if (!sessions.length) return console.log("no active agent sessions")
          console.log(`${"SANDBOX".padEnd(18)} ${"SRC".padEnd(4)} ${"APP".padEnd(12)} ${"STATE".padEnd(8)} ${"KIND".padEnd(11)} ${"PROG".padEnd(5)} ${"LABEL".padEnd(12)} MESSAGE`)
          for (const s of sessions) {
            const prog = s.progress !== null ? `${s.progress}%` : "-"
            const text = s.msg ?? s.title ?? s.cwd ?? "-"
            console.log(
              `${s.sandbox.padEnd(18)} ${s.source.padEnd(4)} ${(s.app ?? "-").padEnd(12)} ${s.state.padEnd(8)} ${(s.kind ?? "-").padEnd(11)} ${prog.padEnd(5)} ${(s.label ?? "-").padEnd(12)} ${text}`,
            )
          }
        },
      },
      {
        name: "telemetry live",
        summary: "read the live telemetry snapshot directly from an awake sandbox",
        positionals: "NAME",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name) throw new Error("say which sandbox: sbx telemetry live NAME")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep: wake it first (sbx up ${name})`)
          const res = await opened.instance.exec(
            "cat /run/sbx/telemetry/latest.json 2>/dev/null || python3 /run/sbx/telemetry/daemon.py --once --no-send --dump-json",
            { timeoutSeconds: 30 },
          )
          if (res.code !== 0 || !res.stdout.trim()) {
            throw new Error(`could not read live telemetry from ${name}: ${(res.stderr || res.stdout).trim().slice(-200) || `exit ${res.code}`}`)
          }
          const line = res.stdout.trim().split("\n").findLast((l) => l.startsWith("{")) ?? res.stdout.trim()
          const parsed = JSON.parse(line) as { event: string; reportedAt: string; hardware: TelemetryLatest["hardware"]; sessions: TelemetryLatest["sessions"] }
          if (values.json) return console.log(JSON.stringify({ sandbox: name, ...parsed }, null, 2))
          console.log(`${name} (live)  event=${parsed.event}  reported=${parsed.reportedAt}`)
          const fakeLatest: TelemetryLatest = {
            profile: ctx.profile.name,
            sandbox: name,
            owner: opened.ctx.sandbox.owner,
            bootId: "",
            event: parsed.event,
            reportedAt: parsed.reportedAt,
            receivedAt: parsed.reportedAt,
            stale: false,
            hardware: parsed.hardware,
            agentActive: parsed.sessions.some((s) => s.state === "working" || s.state === "blocked"),
            agentState: "none",
            agentSessionCount: parsed.sessions.length,
            agentApps: [],
            sessions: parsed.sessions,
          }
          printSample(fakeLatest)
          console.log(`  sessions: ${parsed.sessions.length}`)
          for (const s of parsed.sessions) {
            console.log(`    [${s.source}] ${(s.app ?? "-").padEnd(12)} ${s.state.padEnd(8)} ${s.sessionId}${s.msg ? ` — ${s.msg}` : ""}`)
          }
        },
      },
      {
        name: "telemetry setup",
        summary: "initialize or verify the central telemetry and session search database schema (PostgreSQL or SQLite)",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values }) => {
          const info = await withStore(async (store) => {
            await store.setup()
            return { dialect: store.dialect, database: store.description }
          })
          const sessionInfo = await withSessionStore(async (store) => {
            await store.setup()
            return { dialect: store.dialect, database: store.description }
          })
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, ...info, sessionSearch: sessionInfo, ok: true }, null, 2))
          console.log(`telemetry store ready (${info.dialect}): ${info.database}`)
          console.log(`session search store ready (${sessionInfo.dialect}): ${sessionInfo.database}`)
        },
      },
      {
        name: "telemetry sessions search",
        summary: "full-text search indexed coding-agent session transcripts across sandboxes, harnesses, branches, and people",
        positionals: "QUERY...",
        remote: true,
        options: sessionFilterOpts,
        run: async (ctx, { values, positionals }) => {
          const q = positionals.join(" ").trim()
          if (!q) throw new Error("say what to look for: sbx telemetry sessions search QUERY...")
          const filter = parseSessionFilters(ctx.profile.name, values)
          const res = await withSessionStore((store) => store.search({ ...filter, q }))
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, query: q, ...res }, null, 2))
          printSessionRows(res.results)
        },
      },
      {
        name: "telemetry sessions ls",
        summary: "list indexed coding-agent sessions in the central session search database, newest first",
        remote: true,
        options: sessionFilterOpts,
        run: async (ctx, { values }) => {
          const filter = parseSessionFilters(ctx.profile.name, values)
          const res = await withSessionStore((store) => store.list(filter))
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, ...res }, null, 2))
          printSessionRows(res.sessions)
        },
      },
      {
        name: "telemetry sessions show",
        summary: "read an indexed session transcript by id (or unique id prefix) from the central database",
        positionals: "ID",
        remote: true,
        options: {
          sandbox: { type: "string", description: "narrow by sandbox name" },
          harness: { type: "string", description: "narrow by harness" },
          "max-chars": { type: "string", description: "truncate transcript to N characters" },
          ...jsonOpt,
        },
        run: async (ctx, { values, positionals }) => {
          const id = positionals[0]?.trim()
          if (!id) throw new Error("say which session: sbx telemetry sessions show ID")
          let maxChars: number | undefined
          if (values["max-chars"] !== undefined) {
            maxChars = Number(values["max-chars"])
            if (!Number.isInteger(maxChars) || maxChars < 1) {
              throw new Error(`--max-chars must be a positive integer, not ${JSON.stringify(values["max-chars"])}`)
            }
          }
          const sandbox = typeof values.sandbox === "string" ? values.sandbox : undefined
          const harness = typeof values.harness === "string" ? values.harness : undefined
          const got = await withSessionStore((store) => store.get(ctx.profile.name, id, { sandbox, harness, maxChars }))
          if (got.kind === "not_found") throw new Error(`no indexed session ${id} in profile ${ctx.profile.name}`)
          if (got.kind === "ambiguous") {
            throw new Error(
              `${id} matches ${got.matches.length} indexed sessions (${got.matches.slice(0, 5).map((m) => `${m.sandbox}/${m.harness}/${m.id}`).join(", ")}): narrow with --sandbox or --harness`,
            )
          }
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, session: got.session }, null, 2))
          console.log(got.session.transcript)
        },
      },
      {
        name: "telemetry sessions sync",
        summary: "trigger immediate transcript export and indexing from an awake sandbox into the central session search database",
        positionals: "NAME",
        remote: true,
        options: jsonOpt,
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name) throw new Error("say which sandbox: sbx telemetry sessions sync NAME")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep: wake it first (sbx up ${name})`)
          const res = await opened.instance.exec(
            "python3 /run/sbx/telemetry/daemon.py --sync-sessions-once --dump-json",
            { timeoutSeconds: 120 },
          )
          const line = res.stdout.trim().split("\n").findLast((l) => l.startsWith("{")) ?? ""
          let parsed: Record<string, unknown> = {}
          if (line) {
            try {
              parsed = JSON.parse(line) as Record<string, unknown>
            } catch {
              // Fall back to exit code check below.
            }
          }
          if (res.code !== 0 || parsed.ok === false) {
            const detail = typeof parsed.error === "string" ? parsed.error : (res.stderr || res.stdout).trim().slice(-200) || `exit ${res.code}`
            throw new Error(`could not sync sessions from ${name}: ${detail}`)
          }
          if (values.json) return console.log(JSON.stringify({ profile: ctx.profile.name, sandbox: name, ...parsed }, null, 2))
          console.log(`${name}: indexed ${parsed.ingested ?? 0} session(s), skipped ${parsed.skipped ?? 0} unchanged`)
        },
      },
    ],
  }
}
