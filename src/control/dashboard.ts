/**
 * Control-plane sandbox tracking & monitoring API (`/v1/dashboard/*`) and history store.
 *
 * Aggregates sandboxes from:
 *   1. The control plane's own served profiles and shared state registries (`sbx-state`),
 *      enriched with profile resource defaults and live telemetry when available.
 *   2. An optional DynamoDB tracking table (`--tracking-table` / `SBX_TRACKING_TABLE`, e.g.
 *      `sbx-tracking`) for cross-workload (`dev` + `rl`) sandboxes, read via AWS SigV4 using the
 *      control plane's own credentials.
 *
 * Historical allocation over time (`24h` / `7d` / `30d` / `90d`) combines 15-minute SQLite
 * snapshots (`snapshots` + `snapshot_slices`) with automatic Day-1 lifecycle timestamp
 * reconstruction.
 */
import { Database } from "bun:sqlite"
import { spawnSync } from "node:child_process"
import { timingSafeEqual } from "node:crypto"
import { existsSync, mkdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { exportAwsCredentials, invalidateAwsCredentials, signAwsRequest } from "../core/aws-sigv4.ts"
import { envOf } from "../core/context.ts"
import { STATE_DIR, type RunResult } from "../core/host.ts"
import type { Sandbox } from "../core/state.ts"
import type { TelemetryLatest } from "./telemetry-db.ts"

export const DEFAULT_TRACKING_REGION = "us-west-2"
export const SNAPSHOT_INTERVAL_MS = 15 * 60 * 1000
export const SNAPSHOT_RETENTION_DAYS = 180

const MAX_SCAN_PAGES = 20
const MAX_SCAN_ITEMS = 5_000
const MAX_SERIES = 7
const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000

export type SandboxSource = "sbx-tracking" | "sbx-state"
export type SandboxStateGroup = "active" | "asleep" | "ended"
export type GroupByField = "owner" | "team" | "project" | "type" | "provider" | "status"
export type HistoryRange = "24h" | "7d" | "30d" | "90d"
export type HistorySeriesBy = "team" | "project" | "owner" | "type" | "stateGroup" | "provider"
export type HistoryBasis = "auto" | "recorded" | "reconstructed"

export const UNASSIGNED_TEAM = "unassigned"
export const GROUP_FIELDS: readonly GroupByField[] = ["owner", "team", "project", "type", "provider", "status"]
export const HISTORY_DIMENSIONS: readonly HistorySeriesBy[] = ["team", "project", "owner", "provider", "stateGroup", "type"]

export interface SandboxResources {
  readonly cpu?: number
  readonly memory_mb?: number
  readonly gpu?: string
  readonly gpu_count?: number
}

export interface MonitoredSandbox {
  readonly sandbox_id: string
  readonly name: string
  readonly type: string
  readonly owner: string
  readonly team: string | null
  readonly project: string
  readonly status: string
  readonly stateGroup: SandboxStateGroup
  readonly active: boolean
  readonly source: SandboxSource
  readonly provider: string | null
  readonly provider_id: string | null
  readonly region: string | null
  readonly repo: string | null
  readonly repos?: string[]
  readonly branch: string | null
  readonly run_id: string | null
  readonly env_name: string | null
  readonly created_at: string
  readonly updated_at: string | null
  readonly woke_at: string | null
  readonly slept_at: string | null
  readonly ended_at: string | null
  readonly expires_at: string | null
  readonly resources: SandboxResources | null
  readonly tags: Record<string, string>
  readonly metadata: Record<string, unknown> | null
}

export interface SourceReport {
  readonly ok: boolean
  readonly count: number
  readonly truncated: boolean
  readonly configured?: boolean
  readonly error?: string
}

export interface SandboxFilters {
  readonly type?: string
  readonly owner?: string
  readonly team?: string
  readonly project?: string
  readonly status?: string
  readonly state?: string
  readonly provider?: string
  readonly source?: string
  readonly q?: string
}

export interface SandboxFacets {
  readonly types: string[]
  readonly owners: string[]
  readonly teams: string[]
  readonly projects: string[]
  readonly statuses: string[]
  readonly providers: string[]
  readonly sources: SandboxSource[]
}

export interface UsageGroup {
  key: string
  total: number
  active: number
  asleep: number
  ended: number
  dev: number
  rl: number
  missingResources: number
  activeCpu: number
  activeMemoryMb: number
  activeGpuCount: number
  totalCpu: number
  totalMemoryMb: number
  totalGpuCount: number
}

export interface UsageSummary {
  readonly total: number
  readonly active: number
  readonly asleep: number
  readonly ended: number
  readonly missingResources: number
  readonly byType: { readonly dev: number; readonly rl: number; readonly other: number }
  readonly distinctOwners: number
  readonly distinctTeams: number
  readonly distinctProjects: number
  readonly activeResources: {
    readonly cpu: number
    readonly memoryMb: number
    readonly gpuCount: number
    readonly withResources: number
  }
  readonly groups?: UsageGroup[]
}

export interface LoadedSandboxData {
  readonly sandboxes: MonitoredSandbox[]
  readonly sources: {
    readonly tracking: SourceReport
    readonly state: SourceReport
  }
}

export interface HistoryPoint {
  ts: number
  iso: string
  total: number
  active: number
  asleep: number
  ended: number
  cpu: number
  activeCpu: number
  memoryMb: number
  activeMemoryMb: number
  gpuCount: number
  activeGpuCount: number
}

export interface HistorySeriesPoint {
  ts: number
  iso: string
  series: string
  total: number
  active: number
  cpu: number
  memoryMb: number
  gpuCount: number
}

export interface SnapshotStats {
  readonly totalSnapshots: number
  readonly snapshotsInRange: number
  readonly firstSnapshotAt: string | null
  readonly lastSnapshotAt: string | null
  readonly intervalMinutes: number
}

export interface HistoryBreakdown {
  readonly seriesKeys: string[]
  readonly series: HistorySeriesPoint[]
}

export interface HistoryPayload {
  readonly fetchedAt: string
  readonly range: HistoryRange
  readonly rangeStartTs: number
  readonly rangeEndTs: number
  readonly seriesBy: HistorySeriesBy
  readonly requestedBasis: HistoryBasis
  readonly resolvedBasis: "recorded" | "reconstructed"
  readonly intervalMinutes: number
  readonly snapshotStats: SnapshotStats
  readonly points: HistoryPoint[]
  readonly series: HistorySeriesPoint[]
  readonly seriesKeys: string[]
  readonly breakdowns: Record<HistorySeriesBy, HistoryBreakdown>
}

export interface TrackingReader {
  readonly table: string
  readonly region: string
  readonly read: (filters?: SandboxFilters) => Promise<{ readonly items: Record<string, unknown>[]; readonly truncated: boolean }>
}

const ACTIVE_STATUSES = new Set(["creating", "running", "awake"])
const ASLEEP_STATUSES = new Set(["asleep", "new"])

const GSI_BY_FILTER = {
  type: { indexName: "by-type", attr: "type" },
  owner: { indexName: "by-owner", attr: "owner" },
  team: { indexName: "by-team", attr: "team" },
  project: { indexName: "by-project", attr: "project" },
  status: { indexName: "by-status", attr: "status" },
} as const

const RANGE_CONFIG: Record<HistoryRange, { readonly windowMs: number; readonly bucketMs: number; readonly reconStepMs: number }> = {
  "24h": { windowMs: 24 * HOUR_MS, bucketMs: 15 * 60_000, reconStepMs: 30 * 60_000 },
  "7d": { windowMs: 7 * DAY_MS, bucketMs: HOUR_MS, reconStepMs: 2 * HOUR_MS },
  "30d": { windowMs: 30 * DAY_MS, bucketMs: 6 * HOUR_MS, reconStepMs: 6 * HOUR_MS },
  "90d": { windowMs: 90 * DAY_MS, bucketMs: DAY_MS, reconStepMs: DAY_MS },
}

// ---------------------------------------------------------------- normalization & filtering

const str = (value: unknown): string | null => {
  if (typeof value !== "string") return null
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : null
}

const num = (value: unknown): number | undefined => {
  if (typeof value === "number" && Number.isFinite(value)) return value
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return undefined
}

export const stateGroupFor = (status: string): SandboxStateGroup => {
  const normalized = status.trim().toLowerCase()
  if (ACTIVE_STATUSES.has(normalized)) return "active"
  if (ASLEEP_STATUSES.has(normalized)) return "asleep"
  return "ended"
}

export const repoShortName = (repo: string | null | undefined): string | null => {
  if (!repo) return null
  const clean = repo.trim().replace(/\/+$/, "").replace(/\.git$/, "")
  if (!clean) return null
  const parts = clean.split(/[/:]/).filter(Boolean)
  return parts[parts.length - 1] ?? null
}

export const epochToIso = (value: unknown): string | null => {
  if (typeof value === "string") {
    const trimmed = value.trim()
    if (!trimmed) return null
    const asNum = Number(trimmed)
    if (!Number.isFinite(asNum)) {
      const time = Date.parse(trimmed)
      return Number.isNaN(time) ? trimmed : new Date(time).toISOString()
    }
    value = asNum
  }
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    const millis = value < 1e12 ? value * 1000 : value
    return new Date(millis).toISOString()
  }
  return null
}

const stringMap = (value: unknown): Record<string, string> => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {}
  const entries = Object.entries(value as Record<string, unknown>)
    .filter((entry): entry is [string, string] => typeof entry[1] === "string" && entry[1].length > 0)
    .sort(([a], [b]) => a.localeCompare(b))
  return Object.fromEntries(entries)
}

const parseResources = (value: unknown): SandboxResources | null => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null
  const raw = value as Record<string, unknown>
  const cpu = num(raw.cpu)
  const memory_mb = num(raw.memory_mb ?? raw.memoryMiB)
  const gpu = str(raw.gpu) ?? undefined
  const gpu_count = num(raw.gpu_count)
  if (cpu === undefined && memory_mb === undefined && gpu === undefined && gpu_count === undefined) return null
  return {
    ...(cpu !== undefined ? { cpu } : {}),
    ...(memory_mb !== undefined ? { memory_mb } : {}),
    ...(gpu !== undefined ? { gpu } : {}),
    ...(gpu_count !== undefined ? { gpu_count } : {}),
  }
}

export const normalizeTrackingItem = (raw: Record<string, unknown>): MonitoredSandbox | null => {
  const sandboxId = str(raw.sandbox_id)
  if (!sandboxId) return null

  const repo = str(raw.repo)
  const status = str(raw.status) ?? "running"
  const stateGroup = stateGroupFor(status)
  const updatedAt = epochToIso(raw.updated_at)
  const createdAt = epochToIso(raw.created_at) ?? updatedAt ?? new Date(0).toISOString()
  const metadata =
    raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata)
      ? (raw.metadata as Record<string, unknown>)
      : null

  return {
    sandbox_id: sandboxId,
    name: str(raw.name) ?? sandboxId,
    type: str(raw.type) ?? "dev",
    owner: str(raw.owner) ?? "unknown",
    team: str(raw.team),
    project: str(raw.project) ?? repoShortName(repo) ?? "unknown",
    status,
    stateGroup,
    active: stateGroup === "active",
    source: "sbx-tracking",
    provider: str(raw.provider),
    provider_id: str(raw.provider_id),
    region: str(raw.region),
    repo,
    branch: str(raw.branch),
    run_id: str(raw.run_id),
    env_name: str(raw.env_name),
    created_at: createdAt,
    updated_at: updatedAt,
    woke_at: epochToIso(raw.woke_at),
    slept_at: epochToIso(raw.slept_at),
    ended_at: epochToIso(raw.ended_at),
    expires_at: epochToIso(raw.expires_at),
    resources: parseResources(raw.resources),
    tags: stringMap(raw.tags),
    metadata,
  }
}

export interface NormalizeSandboxMeta {
  readonly publishedAt?: number
  readonly publishedBy?: string
  readonly defaultProvider?: string | null
  readonly defaultRegion?: string | null
  readonly defaultTags?: Readonly<Record<string, string>>
  readonly defaultTeam?: string
  readonly defaultResources?: SandboxResources | null
  readonly telemetry?: TelemetryLatest | null
}

/** Normalize a control-plane Sandbox record (from a state provider or local SQLite store). */
export const normalizeSandbox = (sb: Sandbox, meta: NormalizeSandboxMeta = {}): MonitoredSandbox => {
  const plugins = (sb.plugins && typeof sb.plugins === "object" ? sb.plugins : {}) as Record<string, Record<string, unknown> | undefined>
  const core = (plugins.core && typeof plugins.core === "object" ? plugins.core : {}) as Record<string, unknown>
  const ownTagsRaw = core.tags && typeof core.tags === "object" && !Array.isArray(core.tags) ? (core.tags as Record<string, unknown>) : {}
  const tags = meta.defaultTags ? stringMap({ ...meta.defaultTags, ...ownTagsRaw }) : stringMap(ownTagsRaw)
  const repo = str(sb.repo)
  const profile = str(sb.profile)
  const status = str(sb.status) ?? "new"
  const stateGroup = stateGroupFor(status)

  const createdAt = epochToIso(sb.createdAt) ?? epochToIso(meta.publishedAt) ?? new Date(0).toISOString()
  const updatedAt = epochToIso(meta.publishedAt) ?? epochToIso(sb.wokeAt) ?? epochToIso(sb.sleptAt)
  const wokeAt = epochToIso(sb.wokeAt)
  const sleptAt = epochToIso(sb.sleptAt)

  const telemetryResources: SandboxResources | null = meta.telemetry
    ? parseResources({
        cpu: meta.telemetry.hardware.cpuCount ?? undefined,
        memory_mb:
          meta.telemetry.hardware.memoryTotalBytes !== null && meta.telemetry.hardware.memoryTotalBytes !== undefined
            ? Math.round(meta.telemetry.hardware.memoryTotalBytes / (1024 * 1024))
            : undefined,
        gpu_count: meta.telemetry.hardware.gpu?.length ? meta.telemetry.hardware.gpu.length : undefined,
      })
    : null

  const resources =
    parseResources(core.resources) ??
    parseResources({
      cpu: core.cpu ?? tags.cpu,
      memory_mb: core.memory_mb ?? core.memoryMiB ?? tags.memory_mb,
      gpu: core.gpu ?? tags.gpu,
      gpu_count: core.gpu_count ?? tags.gpu_count,
    }) ??
    telemetryResources ??
    meta.defaultResources ??
    null

  const metadata: Record<string, unknown> = {
    ...(profile ? { profile } : {}),
    ...(str(sb.kind) ? { kind: str(sb.kind) } : {}),
    ...(str(sb.workdir) ? { workdir: str(sb.workdir) } : {}),
    ...(str(sb.snapshotId) ? { snapshotId: str(sb.snapshotId) } : {}),
    ...(typeof sb.rev === "number" ? { rev: sb.rev } : {}),
    ...(str(meta.publishedBy) ? { publishedBy: str(meta.publishedBy) } : {}),
    ...(meta.telemetry
      ? {
          telemetry: {
            agentActive: meta.telemetry.agentActive,
            agentState: meta.telemetry.agentState,
            agentSessionCount: meta.telemetry.agentSessionCount,
            cpuPercent: meta.telemetry.hardware.cpuPercent,
            memoryPercent: meta.telemetry.hardware.memoryPercent,
            reportedAt: meta.telemetry.reportedAt,
            stale: meta.telemetry.stale,
          },
        }
      : {}),
  }

  return {
    sandbox_id: `dev:${sb.name}`,
    name: sb.name,
    type: tags.type ?? "dev",
    owner: str(sb.owner) ?? str(meta.publishedBy) ?? "unknown",
    team: str(tags.team) ?? str(meta.defaultTeam),
    project: tags.project ?? profile ?? repoShortName(repo) ?? "unknown",
    status,
    stateGroup,
    active: stateGroup === "active",
    source: "sbx-state",
    provider: str(core.provider) ?? str(meta.defaultProvider),
    provider_id: str(sb.instanceId),
    region: str(meta.defaultRegion),
    repo,
    ...(Array.isArray(core.repos) ? { repos: core.repos.filter((repo): repo is string => typeof repo === "string") } : {}),
    branch: str(sb.branch),
    run_id: tags.run_id ?? null,
    env_name: tags.env_name ?? null,
    created_at: createdAt,
    updated_at: updatedAt,
    woke_at: wokeAt,
    slept_at: sleptAt,
    ended_at: null,
    expires_at: null,
    resources,
    tags,
    metadata: Object.keys(metadata).length > 0 ? metadata : null,
  }
}

export const mergeSandboxes = (
  trackingItems: readonly MonitoredSandbox[],
  stateItems: readonly MonitoredSandbox[],
): MonitoredSandbox[] => {
  const indexById = new Map<string, number>()
  const indexByDevName = new Map<string, number>()
  const merged: MonitoredSandbox[] = []

  // Keep sbx-tracking prioritized over sbx-state when deduplicating dev sandboxes.
  for (const item of trackingItems) {
    if (indexById.has(item.sandbox_id)) continue
    const idx = merged.length
    indexById.set(item.sandbox_id, idx)
    if (item.type === "dev") indexByDevName.set(item.name, idx)
    merged.push(item)
  }

  for (const item of stateItems) {
    const dupIdx = indexById.get(item.sandbox_id) ?? (item.type === "dev" ? indexByDevName.get(item.name) : undefined)
    if (dupIdx !== undefined) {
      const existing = merged[dupIdx]!
      const mergedTags = Object.keys(item.tags).length ? stringMap({ ...item.tags, ...existing.tags }) : existing.tags
      const nextTeam = existing.team ?? item.team
      if (nextTeam !== existing.team || Object.keys(mergedTags).length !== Object.keys(existing.tags).length) {
        merged[dupIdx] = { ...existing, team: nextTeam, tags: mergedTags }
      }
      continue
    }
    indexById.set(item.sandbox_id, merged.length)
    merged.push(item)
  }

  merged.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || a.name.localeCompare(b.name))
  return merged
}

export const parseFilterValues = (value: string | undefined): string[] => {
  if (!value) return []
  return value
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && part.toLowerCase() !== "all")
}

export const filtersFromSearch = (params: URLSearchParams): SandboxFilters => {
  const read = (key: string) => params.get(key) ?? undefined
  return {
    type: read("type"),
    owner: read("owner"),
    team: read("team"),
    project: read("project"),
    status: read("status"),
    state: read("state"),
    provider: read("provider"),
    source: read("source"),
    q: read("q"),
  }
}

export const hasNarrowingFilter = (filters: SandboxFilters): boolean =>
  parseFilterValues(filters.type).length > 0 ||
  parseFilterValues(filters.owner).length > 0 ||
  parseFilterValues(filters.team).length > 0 ||
  parseFilterValues(filters.project).length > 0 ||
  parseFilterValues(filters.status).length > 0 ||
  parseFilterValues(filters.state).length > 0 ||
  parseFilterValues(filters.provider).length > 0 ||
  parseFilterValues(filters.source).length > 0 ||
  Boolean(filters.q?.trim())

export const filterSandboxes = (items: readonly MonitoredSandbox[], filters: SandboxFilters): MonitoredSandbox[] => {
  const needle = filters.q?.trim().toLowerCase() ?? ""
  const typeValues = parseFilterValues(filters.type)
  const ownerValues = parseFilterValues(filters.owner)
  const teamValues = parseFilterValues(filters.team)
  const projectValues = parseFilterValues(filters.project)
  const statusValues = parseFilterValues(filters.status)
  const providerValues = parseFilterValues(filters.provider)
  const sourceValues = parseFilterValues(filters.source)
  const stateValues = parseFilterValues(filters.state).map((v) => v.toLowerCase())

  return items.filter((item) => {
    if (typeValues.length > 0 && !typeValues.includes(item.type)) return false
    if (ownerValues.length > 0 && !ownerValues.includes(item.owner)) return false
    if (teamValues.length > 0 && !teamValues.includes(item.team ?? UNASSIGNED_TEAM)) return false
    if (projectValues.length > 0 && !projectValues.includes(item.project)) return false
    if (statusValues.length > 0 && !statusValues.includes(item.status)) return false
    if (providerValues.length > 0 && !providerValues.includes(item.provider ?? "unspecified")) return false
    if (sourceValues.length > 0 && !sourceValues.includes(item.source)) return false
    if (stateValues.length > 0 && !stateValues.includes(item.stateGroup)) return false
    if (needle) {
      const hay = [
        item.sandbox_id,
        item.name,
        item.type,
        item.owner,
        item.team ?? "",
        item.project,
        item.status,
        item.provider ?? "",
        item.provider_id ?? "",
        item.repo ?? "",
        item.branch ?? "",
        item.run_id ?? "",
        item.env_name ?? "",
        ...Object.entries(item.tags).flatMap(([k, v]) => [k, v, `${k}=${v}`]),
      ]
        .join(" ")
        .toLowerCase()
      if (!hay.includes(needle)) return false
    }
    return true
  })
}

export const computeFacets = (items: readonly MonitoredSandbox[]): SandboxFacets => {
  const unique = (values: Iterable<string | null | undefined>) =>
    [...new Set([...values].filter((v): v is string => Boolean(v && v.trim())))].sort((a, b) => a.localeCompare(b))

  const sources = unique(items.map((item) => item.source)).filter(
    (source): source is SandboxSource => source === "sbx-tracking" || source === "sbx-state",
  )

  return {
    types: unique(items.map((item) => item.type)),
    owners: unique(items.map((item) => item.owner)),
    teams: unique(items.map((item) => item.team)),
    projects: unique(items.map((item) => item.project)),
    statuses: unique(items.map((item) => item.status)),
    providers: unique(items.map((item) => item.provider)),
    sources,
  }
}

export const summarizeSandboxes = (items: readonly MonitoredSandbox[], groupBy?: GroupByField): UsageSummary => {
  let active = 0
  let asleep = 0
  let ended = 0
  let missingResources = 0
  let dev = 0
  let rl = 0
  let other = 0
  let cpu = 0
  let memoryMb = 0
  let gpuCount = 0
  let withResources = 0

  const owners = new Set<string>()
  const teams = new Set<string>()
  const projects = new Set<string>()
  const grouped = new Map<string, UsageGroup>()

  for (const item of items) {
    if (item.stateGroup === "active") active += 1
    else if (item.stateGroup === "asleep") asleep += 1
    else ended += 1

    if (!item.resources) missingResources += 1

    if (item.type === "dev") dev += 1
    else if (item.type === "rl") rl += 1
    else other += 1

    owners.add(item.owner)
    if (item.team) teams.add(item.team)
    projects.add(item.project)

    if (item.active && item.resources) {
      withResources += 1
      cpu += item.resources.cpu ?? 0
      memoryMb += item.resources.memory_mb ?? 0
      gpuCount += item.resources.gpu_count ?? (item.resources.gpu ? 1 : 0)
    }

    if (groupBy) {
      const key = groupBy === "provider" ? (item.provider ?? "unknown") : groupBy === "team" ? (item.team ?? UNASSIGNED_TEAM) : item[groupBy]
      const current = grouped.get(key) ?? {
        key,
        total: 0,
        active: 0,
        asleep: 0,
        ended: 0,
        dev: 0,
        rl: 0,
        missingResources: 0,
        activeCpu: 0,
        activeMemoryMb: 0,
        activeGpuCount: 0,
        totalCpu: 0,
        totalMemoryMb: 0,
        totalGpuCount: 0,
      }
      current.total += 1
      if (item.stateGroup === "active") current.active += 1
      else if (item.stateGroup === "asleep") current.asleep += 1
      else current.ended += 1
      if (item.type === "dev") current.dev += 1
      else if (item.type === "rl") current.rl += 1
      if (item.resources) {
        const itemCpu = item.resources.cpu ?? 0
        const itemMemoryMb = item.resources.memory_mb ?? 0
        const itemGpuCount = item.resources.gpu_count ?? (item.resources.gpu ? 1 : 0)
        current.totalCpu += itemCpu
        current.totalMemoryMb += itemMemoryMb
        current.totalGpuCount += itemGpuCount
        if (item.active) {
          current.activeCpu += itemCpu
          current.activeMemoryMb += itemMemoryMb
          current.activeGpuCount += itemGpuCount
        }
      } else {
        current.missingResources += 1
      }
      grouped.set(key, current)
    }
  }

  return {
    total: items.length,
    active,
    asleep,
    ended,
    missingResources,
    byType: { dev, rl, other },
    distinctOwners: owners.size,
    distinctTeams: teams.size,
    distinctProjects: projects.size,
    activeResources: { cpu, memoryMb, gpuCount, withResources },
    ...(groupBy
      ? {
          groups: [...grouped.values()].sort((a, b) => b.active - a.active || b.total - a.total || a.key.localeCompare(b.key)),
        }
      : {}),
  }
}

// ---------------------------------------------------------------- optional DynamoDB tracking reader

type DynamoAttr = {
  S?: string
  N?: string
  BOOL?: boolean
  NULL?: boolean
  L?: DynamoAttr[]
  M?: Record<string, DynamoAttr>
  SS?: string[]
  NS?: string[]
}

const unmarshalAttr = (attr: DynamoAttr | undefined): unknown => {
  if (!attr) return undefined
  if (attr.S !== undefined) return attr.S
  if (attr.N !== undefined) {
    const parsed = Number(attr.N)
    return Number.isFinite(parsed) ? parsed : attr.N
  }
  if (attr.BOOL !== undefined) return attr.BOOL
  if (attr.NULL) return null
  if (attr.L !== undefined) return attr.L.map(unmarshalAttr)
  if (attr.M !== undefined) return unmarshalItem(attr.M)
  if (attr.SS !== undefined) return attr.SS
  if (attr.NS !== undefined) return attr.NS.map((n) => (Number.isFinite(Number(n)) ? Number(n) : n))
  return undefined
}

export const unmarshalItem = (item: Record<string, DynamoAttr>): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(item)) {
    const val = unmarshalAttr(v)
    if (val !== undefined) out[k] = val
  }
  return out
}

const singleGsiFilter = (filters: SandboxFilters): { indexName: string; attr: string; value: string } | null => {
  const activeOther =
    parseFilterValues(filters.state).length > 0 ||
    parseFilterValues(filters.provider).length > 0 ||
    Boolean(filters.q?.trim())
  if (activeOther) return null
  const keys = Object.keys(GSI_BY_FILTER) as (keyof typeof GSI_BY_FILTER)[]
  const candidates = keys
    .map((key) => {
      const vals = parseFilterValues(filters[key])
      return vals.length === 1 ? { ...GSI_BY_FILTER[key], key, value: vals[0]! } : null
    })
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null)
  const anyMulti = keys.some((key) => parseFilterValues(filters[key]).length > 1)
  if (anyMulti || candidates.length !== 1) return null
  const chosen = candidates[0]!
  if (chosen.key === "team" && chosen.value === UNASSIGNED_TEAM) return null
  return { indexName: chosen.indexName, attr: chosen.attr, value: chosen.value }
}

export interface TrackingReaderOptions {
  readonly table: string
  readonly region?: string
  readonly profile?: string
  readonly run?: (command: string, args: ReadonlyArray<string>, options?: { timeoutMs?: number }) => Promise<RunResult>
  readonly fetch?: (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ status: number; text: () => Promise<string> }>
  readonly now?: () => Date
}

export const createTrackingReader = (options: TrackingReaderOptions): TrackingReader => {
  const table = options.table.trim()
  const region = options.region?.trim() || DEFAULT_TRACKING_REGION
  const send = options.fetch ?? ((url, init) => fetch(url, init))
  const now = options.now ?? (() => new Date())

  const call = async (action: "Scan" | "Query", body: Record<string, unknown>): Promise<{ Items?: Record<string, DynamoAttr>[]; LastEvaluatedKey?: Record<string, unknown> }> => {
    const creds = await exportAwsCredentials(options.profile, options.run, { now, allowEnv: !options.run })
    const host = `dynamodb.${region}.amazonaws.com`
    const payload = JSON.stringify(body)
    const { headers } = signAwsRequest({
      method: "POST",
      url: `https://${host}/`,
      region,
      service: "dynamodb",
      credentials: creds,
      headers: {
        "content-type": "application/x-amz-json-1.0",
        "x-amz-target": `DynamoDB_20120810.${action}`,
      },
      body: payload,
      now: now(),
    })
    const response = await send(`https://${host}/`, { method: "POST", headers, body: payload })
    const rawText = await response.text()
    let parsed: Record<string, unknown> = {}
    try {
      parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
    } catch {
      parsed = {}
    }
    if (response.status === 200) return parsed as { Items?: Record<string, DynamoAttr>[]; LastEvaluatedKey?: Record<string, unknown> }
    const type = String(parsed.__type ?? "").split("#").pop() || `HTTP ${response.status}`
    const message = String(parsed.message ?? parsed.Message ?? "").replace(/\.$/, "")
    if (/ExpiredToken|UnrecognizedClient|InvalidSignature/.test(type) && !options.run) invalidateAwsCredentials(options.profile)
    throw new Error(`${type}${message ? `: ${message}` : ""}`)
  }

  return {
    table,
    region,
    read: async (filters = {}) => {
      const sourceValues = parseFilterValues(filters.source)
      const gsi = sourceValues.length > 0 && sourceValues.every((s) => s === "sbx-tracking") ? singleGsiFilter(filters) : null
      const items: Record<string, unknown>[] = []
      let startKey: Record<string, unknown> | undefined
      let truncated = false

      for (let page = 0; page < MAX_SCAN_PAGES; page++) {
        const res = gsi
          ? await call("Query", {
              TableName: table,
              IndexName: gsi.indexName,
              KeyConditionExpression: "#k = :v",
              ExpressionAttributeNames: { "#k": gsi.attr },
              ExpressionAttributeValues: { ":v": { S: gsi.value } },
              ScanIndexForward: false,
              ...(startKey ? { ExclusiveStartKey: startKey } : {}),
            })
          : await call("Scan", {
              TableName: table,
              ...(startKey ? { ExclusiveStartKey: startKey } : {}),
            })
        for (const item of res.Items ?? []) {
          items.push(unmarshalItem(item))
          if (items.length >= MAX_SCAN_ITEMS) {
            truncated = Boolean(res.LastEvaluatedKey)
            return { items, truncated }
          }
        }
        startKey = res.LastEvaluatedKey
        if (!startKey) return { items, truncated: false }
      }
      return { items, truncated: true }
    },
  }
}

// ---------------------------------------------------------------- history store (SQLite)

export const normalizeHistoryRange = (value?: string | null): HistoryRange => {
  if (value === "24h" || value === "7d" || value === "30d" || value === "90d") return value
  return "7d"
}

export const normalizeHistorySeriesBy = (value?: string | null): HistorySeriesBy => {
  if (value === "state" || value === "stateGroup") return "stateGroup"
  if (value === "team" || value === "project" || value === "owner" || value === "type" || value === "provider") return value
  return "team"
}

export const normalizeHistoryBasis = (value?: string | null): HistoryBasis => {
  if (value === "recorded") return "recorded"
  if (value === "reconstructed" || value === "lifecycle") return "reconstructed"
  return "auto"
}

export const quantizeSnapshotTs = (ts: number): number => Math.floor(ts / SNAPSHOT_INTERVAL_MS) * SNAPSHOT_INTERVAL_MS

export const rangeWindowBounds = (range: HistoryRange, nowMs = Date.now()): { readonly sinceTs: number; readonly untilTs: number } => ({
  sinceTs: nowMs - RANGE_CONFIG[range].windowMs,
  untilTs: nowMs,
})

interface RawDimensionCell {
  ts: number
  type: string
  stateGroup: SandboxStateGroup
  owner: string
  team: string
  project: string
  provider: string
  total: number
  cpu: number
  memoryMb: number
  gpuCount: number
}

const sandboxResourceValues = (item: MonitoredSandbox): { cpu: number; memoryMb: number; gpuCount: number } => {
  if (!item.resources) return { cpu: 0, memoryMb: 0, gpuCount: 0 }
  return {
    cpu: item.resources.cpu ?? 0,
    memoryMb: item.resources.memory_mb ?? 0,
    gpuCount: item.resources.gpu_count ?? (item.resources.gpu ? 1 : 0),
  }
}

const dimensionValue = (cell: RawDimensionCell, seriesBy: HistorySeriesBy): string => {
  if (seriesBy === "stateGroup") return cell.stateGroup
  if (seriesBy === "team") return cell.team || UNASSIGNED_TEAM
  return cell[seriesBy] || "unspecified"
}

const buildBreakdown = (
  timestamps: readonly number[],
  rawCells: readonly RawDimensionCell[],
  seriesBy: HistorySeriesBy,
  hideTeam = false,
): HistoryBreakdown => {
  if (seriesBy === "team" && hideTeam) {
    return { seriesKeys: [], series: [] }
  }
  const seriesTotals = new Map<string, number>()
  for (const cell of rawCells) {
    const key = dimensionValue(cell, seriesBy)
    seriesTotals.set(key, (seriesTotals.get(key) ?? 0) + cell.total)
  }

  let seriesKeys: string[]
  let hasOther = false
  let keepSet: Set<string>

  if (seriesBy === "stateGroup") {
    const order: SandboxStateGroup[] = ["active", "asleep", "ended"]
    seriesKeys = order.filter((state) => (seriesTotals.get(state) ?? 0) > 0)
    keepSet = new Set(seriesKeys)
  } else {
    const sorted = [...seriesTotals.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    const top = sorted.slice(0, MAX_SERIES).map(([k]) => k)
    hasOther = sorted.length > MAX_SERIES
    keepSet = new Set(top)
    seriesKeys = hasOther ? [...top, "Other"] : top
  }

  const aggMap = new Map<string, HistorySeriesPoint>()
  for (const cell of rawCells) {
    const rawKey = dimensionValue(cell, seriesBy)
    const key = keepSet.has(rawKey) ? rawKey : "Other"
    if (!keepSet.has(key) && !hasOther) continue
    const mapKey = `${cell.ts}\0${key}`
    let entry = aggMap.get(mapKey)
    if (!entry) {
      entry = { ts: cell.ts, iso: new Date(cell.ts).toISOString(), series: key, total: 0, active: 0, cpu: 0, memoryMb: 0, gpuCount: 0 }
      aggMap.set(mapKey, entry)
    }
    entry.total += cell.total
    if (cell.stateGroup === "active") entry.active += cell.total
    entry.cpu += cell.cpu
    entry.memoryMb += cell.memoryMb
    entry.gpuCount += cell.gpuCount
  }

  const denseSeries: HistorySeriesPoint[] = []
  for (const ts of timestamps) {
    const iso = new Date(ts).toISOString()
    for (const key of seriesKeys) {
      denseSeries.push(
        aggMap.get(`${ts}\0${key}`) ?? { ts, iso, series: key, total: 0, active: 0, cpu: 0, memoryMb: 0, gpuCount: 0 },
      )
    }
  }

  return { seriesKeys, series: denseSeries }
}

const buildAllBreakdowns = (timestamps: readonly number[], rawCells: readonly RawDimensionCell[], hideTeam = false) => {
  const pointMap = new Map<number, HistoryPoint>()
  for (const ts of timestamps) {
    pointMap.set(ts, {
      ts,
      iso: new Date(ts).toISOString(),
      total: 0,
      active: 0,
      asleep: 0,
      ended: 0,
      cpu: 0,
      activeCpu: 0,
      memoryMb: 0,
      activeMemoryMb: 0,
      gpuCount: 0,
      activeGpuCount: 0,
    })
  }

  for (const cell of rawCells) {
    const pt = pointMap.get(cell.ts)
    if (!pt) continue
    pt.total += cell.total
    pt.cpu += cell.cpu
    pt.memoryMb += cell.memoryMb
    pt.gpuCount += cell.gpuCount
    if (cell.stateGroup === "active") {
      pt.active += cell.total
      pt.activeCpu += cell.cpu
      pt.activeMemoryMb += cell.memoryMb
      pt.activeGpuCount += cell.gpuCount
    } else if (cell.stateGroup === "asleep") {
      pt.asleep += cell.total
    } else {
      pt.ended += cell.total
    }
  }

  const breakdowns = Object.fromEntries(
    HISTORY_DIMENSIONS.map((dim) => [dim, buildBreakdown(timestamps, rawCells, dim, hideTeam)]),
  ) as Record<HistorySeriesBy, HistoryBreakdown>

  return {
    points: [...pointMap.values()].sort((a, b) => a.ts - b.ts),
    breakdowns,
  }
}

export const reconstructHistoryFromSandboxes = (
  sandboxes: readonly MonitoredSandbox[],
  options: {
    readonly range: HistoryRange
    readonly seriesBy: HistorySeriesBy
    readonly filters?: SandboxFilters
    readonly nowMs?: number
    readonly requestedBasis?: HistoryBasis
    readonly snapshotStats?: SnapshotStats
  },
): HistoryPayload => {
  const nowMs = options.nowMs ?? Date.now()
  const { sinceTs, untilTs } = rangeWindowBounds(options.range, nowMs)
  const stepMs = RANGE_CONFIG[options.range].reconStepMs
  const filters = options.filters ?? {}
  const typeValues = parseFilterValues(filters.type)
  const ownerValues = parseFilterValues(filters.owner)
  const teamValues = parseFilterValues(filters.team)
  const projectValues = parseFilterValues(filters.project)
  const statusValues = parseFilterValues(filters.status)
  const providerValues = parseFilterValues(filters.provider)
  const sourceValues = parseFilterValues(filters.source)
  const stateValues = parseFilterValues(filters.state).map((v) => v.toLowerCase())
  const needle = filters.q?.trim().toLowerCase() ?? ""

  const staticFiltered = sandboxes.filter((item) => {
    if (typeValues.length > 0 && !typeValues.includes(item.type)) return false
    if (ownerValues.length > 0 && !ownerValues.includes(item.owner)) return false
    if (teamValues.length > 0 && !teamValues.includes(item.team ?? UNASSIGNED_TEAM)) return false
    if (projectValues.length > 0 && !projectValues.includes(item.project)) return false
    if (statusValues.length > 0 && !statusValues.includes(item.status)) return false
    if (providerValues.length > 0 && !providerValues.includes(item.provider ?? "unspecified")) return false
    if (sourceValues.length > 0 && !sourceValues.includes(item.source)) return false
    if (needle) {
      const hay = [
        item.sandbox_id,
        item.name,
        item.type,
        item.owner,
        item.team ?? "",
        item.project,
        item.status,
        item.provider ?? "",
        item.repo ?? "",
        item.branch ?? "",
        item.run_id ?? "",
        item.env_name ?? "",
      ]
        .join(" ")
        .toLowerCase()
      if (!hay.includes(needle)) return false
    }
    return true
  })

  const timestamps: number[] = []
  for (let t = sinceTs; t < untilTs; t += stepMs) timestamps.push(t)
  timestamps.push(untilTs)

  const parsed = staticFiltered.map((item) => {
    const createdMs = Date.parse(item.created_at)
    const endedMs = item.ended_at
      ? Date.parse(item.ended_at)
      : item.stateGroup === "ended" && item.updated_at
        ? Date.parse(item.updated_at)
        : NaN
    const sleptMs = item.slept_at
      ? Date.parse(item.slept_at)
      : item.stateGroup === "asleep" && item.updated_at
        ? Date.parse(item.updated_at)
        : NaN
    const wokeMs = item.woke_at ? Date.parse(item.woke_at) : NaN
    return { item, provider: item.provider ?? "unspecified", res: sandboxResourceValues(item), createdMs, endedMs, sleptMs, wokeMs }
  })

  const rawCells: RawDimensionCell[] = []
  for (const t of timestamps) {
    const bucketAcc = new Map<string, RawDimensionCell>()
    for (const entry of parsed) {
      if (!Number.isFinite(entry.createdMs) || t < entry.createdMs) continue
      let stateAtT: SandboxStateGroup
      if (Number.isFinite(entry.endedMs) && t >= entry.endedMs) {
        stateAtT = "ended"
      } else if (
        Number.isFinite(entry.sleptMs) &&
        t >= entry.sleptMs &&
        !(Number.isFinite(entry.wokeMs) && entry.wokeMs > entry.sleptMs && t >= entry.wokeMs)
      ) {
        stateAtT = "asleep"
      } else if (t === untilTs) {
        stateAtT = entry.item.stateGroup
      } else {
        stateAtT = "active"
      }

      if (stateValues.length > 0 && !stateValues.includes(stateAtT)) continue

      const team = entry.item.team ?? ""
      const accKey = [entry.item.type, stateAtT, entry.item.owner, team, entry.item.project, entry.provider].join("\0")
      const existing = bucketAcc.get(accKey)
      if (existing) {
        existing.total += 1
        existing.cpu += entry.res.cpu
        existing.memoryMb += entry.res.memoryMb
        existing.gpuCount += entry.res.gpuCount
      } else {
        bucketAcc.set(accKey, {
          ts: t,
          type: entry.item.type,
          stateGroup: stateAtT,
          owner: entry.item.owner,
          team,
          project: entry.item.project,
          provider: entry.provider,
          total: 1,
          cpu: entry.res.cpu,
          memoryMb: entry.res.memoryMb,
          gpuCount: entry.res.gpuCount,
        })
      }
    }
    for (const cell of bucketAcc.values()) rawCells.push(cell)
  }

  const anyTeams = sandboxes.some((item) => Boolean(item.team)) || teamValues.length > 0
  const all = buildAllBreakdowns(timestamps, rawCells, !anyTeams)
  const activeBreakdown = all.breakdowns[options.seriesBy]

  return {
    fetchedAt: new Date(nowMs).toISOString(),
    range: options.range,
    rangeStartTs: sinceTs,
    rangeEndTs: untilTs,
    seriesBy: options.seriesBy,
    requestedBasis: options.requestedBasis ?? "reconstructed",
    resolvedBasis: "reconstructed",
    intervalMinutes: SNAPSHOT_INTERVAL_MS / 60_000,
    snapshotStats: options.snapshotStats ?? {
      totalSnapshots: 0,
      snapshotsInRange: 0,
      firstSnapshotAt: null,
      lastSnapshotAt: null,
      intervalMinutes: SNAPSHOT_INTERVAL_MS / 60_000,
    },
    points: all.points,
    series: activeBreakdown.series,
    seriesKeys: activeBreakdown.seriesKeys,
    breakdowns: all.breakdowns,
  }
}

const HISTORY_SCHEMA = `
CREATE TABLE IF NOT EXISTS snapshots (
  ts INTEGER PRIMARY KEY,
  iso TEXT NOT NULL,
  trigger_kind TEXT NOT NULL,
  tracking_ok INTEGER NOT NULL,
  tracking_count INTEGER NOT NULL,
  state_ok INTEGER NOT NULL,
  state_count INTEGER NOT NULL,
  total INTEGER NOT NULL,
  active INTEGER NOT NULL,
  asleep INTEGER NOT NULL,
  ended INTEGER NOT NULL,
  dev INTEGER NOT NULL,
  rl INTEGER NOT NULL,
  other INTEGER NOT NULL,
  active_cpu REAL NOT NULL,
  active_memory_mb REAL NOT NULL,
  active_gpu_count REAL NOT NULL,
  total_cpu REAL NOT NULL,
  total_memory_mb REAL NOT NULL,
  total_gpu_count REAL NOT NULL,
  distinct_owners INTEGER NOT NULL,
  distinct_teams INTEGER NOT NULL,
  distinct_projects INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshot_slices (
  ts INTEGER NOT NULL,
  type TEXT NOT NULL,
  state_group TEXT NOT NULL,
  owner TEXT NOT NULL,
  team TEXT NOT NULL,
  project TEXT NOT NULL,
  provider TEXT NOT NULL,
  source TEXT NOT NULL,
  sandboxes INTEGER NOT NULL,
  cpu REAL NOT NULL,
  memory_mb REAL NOT NULL,
  gpu_count REAL NOT NULL,
  PRIMARY KEY (ts, type, state_group, owner, team, project, provider, source)
);
CREATE INDEX IF NOT EXISTS idx_snapshot_slices_ts ON snapshot_slices (ts);
`

export class DashboardHistoryStore {
  readonly db: Database
  readonly path: string

  constructor(path = join(STATE_DIR, "dashboard.db")) {
    this.path = path
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true })
    this.db = new Database(path)
    this.db.run("PRAGMA busy_timeout = 10000")
    this.db.run("PRAGMA journal_mode = WAL")
    this.db.run(HISTORY_SCHEMA)
  }

  close(): void {
    try {
      this.db.close()
    } catch {
      // Already closed.
    }
  }

  recordSnapshot(loaded: LoadedSandboxData, options: { readonly ts?: number; readonly triggerKind: "cron" | "live" }): { recorded: boolean; ts: number | null } {
    if (!loaded.sources.tracking.ok || !loaded.sources.state.ok) return { recorded: false, ts: null }

    const bucketTs = quantizeSnapshotTs(options.ts ?? Date.now())
    const iso = new Date(bucketTs).toISOString()
    const summary = summarizeSandboxes(loaded.sandboxes)

    let totalCpu = 0
    let totalMemoryMb = 0
    let totalGpuCount = 0

    const sliceMap = new Map<
      string,
      { type: string; stateGroup: SandboxStateGroup; owner: string; team: string; project: string; provider: string; source: string; sandboxes: number; cpu: number; memoryMb: number; gpuCount: number }
    >()
    for (const item of loaded.sandboxes) {
      const res = sandboxResourceValues(item)
      totalCpu += res.cpu
      totalMemoryMb += res.memoryMb
      totalGpuCount += res.gpuCount
      const provider = item.provider ?? "unspecified"
      const team = item.team ?? ""
      const key = [item.type, item.stateGroup, item.owner, team, item.project, provider, item.source].join("\0")
      const existing = sliceMap.get(key)
      if (existing) {
        existing.sandboxes += 1
        existing.cpu += res.cpu
        existing.memoryMb += res.memoryMb
        existing.gpuCount += res.gpuCount
      } else {
        sliceMap.set(key, {
          type: item.type,
          stateGroup: item.stateGroup,
          owner: item.owner,
          team,
          project: item.project,
          provider,
          source: item.source,
          sandboxes: 1,
          cpu: res.cpu,
          memoryMb: res.memoryMb,
          gpuCount: res.gpuCount,
        })
      }
    }

    const insertSnapshot = this.db.prepare(`INSERT OR REPLACE INTO snapshots (
      ts, iso, trigger_kind,
      tracking_ok, tracking_count, state_ok, state_count,
      total, active, asleep, ended, dev, rl, other,
      active_cpu, active_memory_mb, active_gpu_count,
      total_cpu, total_memory_mb, total_gpu_count,
      distinct_owners, distinct_teams, distinct_projects
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    const deleteSlices = this.db.prepare("DELETE FROM snapshot_slices WHERE ts = ?")
    const insertSlice = this.db.prepare(`INSERT INTO snapshot_slices (
      ts, type, state_group, owner, team, project, provider, source,
      sandboxes, cpu, memory_mb, gpu_count
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)

    const tx = this.db.transaction(() => {
      insertSnapshot.run(
        bucketTs,
        iso,
        options.triggerKind,
        1,
        loaded.sources.tracking.count,
        1,
        loaded.sources.state.count,
        summary.total,
        summary.active,
        summary.asleep,
        summary.ended,
        summary.byType.dev,
        summary.byType.rl,
        summary.byType.other,
        summary.activeResources.cpu,
        summary.activeResources.memoryMb,
        summary.activeResources.gpuCount,
        totalCpu,
        totalMemoryMb,
        totalGpuCount,
        summary.distinctOwners,
        summary.distinctTeams,
        summary.distinctProjects,
      )
      deleteSlices.run(bucketTs)
      for (const slice of sliceMap.values()) {
        insertSlice.run(
          bucketTs,
          slice.type,
          slice.stateGroup,
          slice.owner,
          slice.team,
          slice.project,
          slice.provider,
          slice.source,
          slice.sandboxes,
          slice.cpu,
          slice.memoryMb,
          slice.gpuCount,
        )
      }
      if (options.triggerKind === "cron") {
        const cutoffTs = bucketTs - SNAPSHOT_RETENTION_DAYS * DAY_MS
        this.db.run("DELETE FROM snapshot_slices WHERE ts < ?", [cutoffTs])
        this.db.run("DELETE FROM snapshots WHERE ts < ?", [cutoffTs])
      }
    })
    tx()
    return { recorded: true, ts: bucketTs }
  }

  maybeRecordLiveSnapshot(loaded: LoadedSandboxData, nowMs = Date.now()): { recorded: boolean; ts: number | null } {
    if (!loaded.sources.tracking.ok || !loaded.sources.state.ok) return { recorded: false, ts: null }
    const bucketTs = quantizeSnapshotTs(nowMs)
    const row = this.db.query("SELECT MAX(ts) AS last_ts FROM snapshots").get() as { last_ts: number | null } | null
    const lastTs = row?.last_ts !== null && row?.last_ts !== undefined ? Number(row.last_ts) : null
    if (lastTs !== null && Number.isFinite(lastTs) && lastTs >= bucketTs) return { recorded: false, ts: lastTs }
    return this.recordSnapshot(loaded, { ts: nowMs, triggerKind: "live" })
  }

  getSnapshotStats(sinceTs: number, untilTs: number): SnapshotStats {
    const row = this.db
      .query(
        `SELECT
           COUNT(*) AS total_snapshots,
           SUM(CASE WHEN ts >= ? AND ts <= ? THEN 1 ELSE 0 END) AS snapshots_in_range,
           MIN(ts) AS first_ts,
           MAX(ts) AS last_ts
         FROM snapshots`,
      )
      .get(sinceTs, untilTs) as { total_snapshots: number | null; snapshots_in_range: number | null; first_ts: number | null; last_ts: number | null } | null
    const totalSnapshots = Number(row?.total_snapshots ?? 0)
    const snapshotsInRange = Number(row?.snapshots_in_range ?? 0)
    const firstTs = row?.first_ts !== null && row?.first_ts !== undefined ? Number(row.first_ts) : null
    const lastTs = row?.last_ts !== null && row?.last_ts !== undefined ? Number(row.last_ts) : null
    return {
      totalSnapshots: Number.isFinite(totalSnapshots) ? totalSnapshots : 0,
      snapshotsInRange: Number.isFinite(snapshotsInRange) ? snapshotsInRange : 0,
      firstSnapshotAt: firstTs !== null && Number.isFinite(firstTs) ? new Date(firstTs).toISOString() : null,
      lastSnapshotAt: lastTs !== null && Number.isFinite(lastTs) ? new Date(lastTs).toISOString() : null,
      intervalMinutes: SNAPSHOT_INTERVAL_MS / 60_000,
    }
  }

  queryRecordedHistory(options: {
    readonly range: HistoryRange
    readonly seriesBy: HistorySeriesBy
    readonly filters?: SandboxFilters
    readonly nowMs?: number
    readonly snapshotStats?: SnapshotStats
  }): HistoryPayload {
    const nowMs = options.nowMs ?? Date.now()
    const { sinceTs, untilTs } = rangeWindowBounds(options.range, nowMs)
    const bucketMs = RANGE_CONFIG[options.range].bucketMs
    const filters = options.filters ?? {}
    const stats = options.snapshotStats ?? this.getSnapshotStats(sinceTs, untilTs)

    const conditions: string[] = []
    const filterParams: (string | number)[] = []
    const addIn = (col: string, values: readonly string[]) => {
      if (!values.length) return
      if (values.length === 1) {
        conditions.push(`${col} = ?`)
        filterParams.push(values[0]!)
      } else {
        conditions.push(`${col} IN (${values.map(() => "?").join(", ")})`)
        filterParams.push(...values)
      }
    }

    addIn("s.type", parseFilterValues(filters.type))
    addIn("s.state_group", parseFilterValues(filters.state).map((v) => v.toLowerCase()))
    const teamVals = parseFilterValues(filters.team)
    addIn("s.team", teamVals.includes(UNASSIGNED_TEAM) ? [...new Set([...teamVals, ""])] : teamVals)
    addIn("s.project", parseFilterValues(filters.project))
    addIn("s.owner", parseFilterValues(filters.owner))
    addIn("s.provider", parseFilterValues(filters.provider))
    addIn("s.source", parseFilterValues(filters.source))

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : ""

    const pickedRows = this.db
      .query(
        `WITH picked AS (
           SELECT MAX(ts) AS ts FROM snapshots WHERE ts >= ? AND ts <= ? GROUP BY (ts / ?)
         )
         SELECT p.ts AS ts, COALESCE(s.distinct_teams, 0) AS distinct_teams
         FROM picked p
         LEFT JOIN snapshots s ON s.ts = p.ts
         ORDER BY p.ts ASC`,
      )
      .all(sinceTs, untilTs, bucketMs) as Array<{ ts: number; distinct_teams: number }>

    const sliceRows = this.db
      .query(
        `WITH picked AS (
           SELECT MAX(ts) AS ts FROM snapshots WHERE ts >= ? AND ts <= ? GROUP BY (ts / ?)
         )
         SELECT
           s.ts AS ts, s.type AS type, s.state_group AS state_group, s.owner AS owner,
           s.team AS team, s.project AS project, s.provider AS provider,
           SUM(s.sandboxes) AS sandboxes, SUM(s.cpu) AS cpu,
           SUM(s.memory_mb) AS memory_mb, SUM(s.gpu_count) AS gpu_count
         FROM snapshot_slices s
         INNER JOIN picked p ON s.ts = p.ts
         ${whereClause}
         GROUP BY s.ts, s.type, s.state_group, s.owner, s.team, s.project, s.provider
         ORDER BY s.ts ASC`,
      )
      .all(sinceTs, untilTs, bucketMs, ...filterParams) as Array<{
      ts: number
      type: string | null
      state_group: string
      owner: string | null
      team: string | null
      project: string | null
      provider: string | null
      sandboxes: number
      cpu: number
      memory_mb: number
      gpu_count: number
    }>

    const pickedTimestamps = pickedRows.map((r) => Number(r.ts))
    const rawCells: RawDimensionCell[] = sliceRows.map((r) => ({
      ts: Number(r.ts),
      type: r.type ?? "unknown",
      stateGroup: (r.state_group === "active" || r.state_group === "asleep" ? r.state_group : "ended") as SandboxStateGroup,
      owner: r.owner ?? "unknown",
      team: r.team ?? "",
      project: r.project ?? "unknown",
      provider: r.provider ?? "unspecified",
      total: Number(r.sandboxes ?? 0),
      cpu: Number(r.cpu ?? 0),
      memoryMb: Number(r.memory_mb ?? 0),
      gpuCount: Number(r.gpu_count ?? 0),
    }))

    const anyTeams = pickedRows.some((r) => Number(r.distinct_teams) > 0) || teamVals.length > 0
    const all = buildAllBreakdowns(pickedTimestamps, rawCells, !anyTeams)
    const activeBreakdown = all.breakdowns[options.seriesBy]

    return {
      fetchedAt: new Date(nowMs).toISOString(),
      range: options.range,
      rangeStartTs: sinceTs,
      rangeEndTs: untilTs,
      seriesBy: options.seriesBy,
      requestedBasis: "recorded",
      resolvedBasis: "recorded",
      intervalMinutes: SNAPSHOT_INTERVAL_MS / 60_000,
      snapshotStats: stats,
      points: all.points,
      series: activeBreakdown.series,
      seriesKeys: activeBreakdown.seriesKeys,
      breakdowns: all.breakdowns,
    }
  }

  async loadHistory(options: {
    readonly range?: string | null
    readonly seriesBy?: string | null
    readonly basis?: string | null
    readonly filters?: SandboxFilters
    readonly nowMs?: number
    readonly loadSandboxes: () => Promise<LoadedSandboxData>
    readonly allowRecord?: boolean
  }): Promise<HistoryPayload> {
    const range = normalizeHistoryRange(options.range)
    const seriesBy = normalizeHistorySeriesBy(options.seriesBy)
    const requestedBasis = normalizeHistoryBasis(options.basis)
    const filters = options.filters ?? {}
    const nowMs = options.nowMs ?? Date.now()
    const { sinceTs, untilTs } = rangeWindowBounds(range, nowMs)
    const allowRecord = options.allowRecord ?? true

    let snapshotStats = this.getSnapshotStats(sinceTs, untilTs)
    const firstMs = snapshotStats.firstSnapshotAt ? Date.parse(snapshotStats.firstSnapshotAt) : NaN
    const lastMs = snapshotStats.lastSnapshotAt ? Date.parse(snapshotStats.lastSnapshotAt) : NaN
    const spanInRangeMs =
      Number.isFinite(firstMs) && Number.isFinite(lastMs) ? Math.max(0, Math.min(untilTs, lastMs) - Math.max(sinceTs, firstMs)) : 0
    const windowMs = untilTs - sinceTs
    const enoughForRecorded =
      range === "24h"
        ? snapshotStats.snapshotsInRange >= 2
        : snapshotStats.snapshotsInRange >= 4 && spanInRangeMs >= windowMs * 0.25

    if (requestedBasis === "auto" && enoughForRecorded && !filters.q?.trim()) {
      const recorded = this.queryRecordedHistory({ range, seriesBy, filters, nowMs, snapshotStats })
      return { ...recorded, requestedBasis: "auto" }
    }

    if (requestedBasis === "recorded") {
      if (snapshotStats.totalSnapshots === 0 && allowRecord) {
        const loaded = await options.loadSandboxes()
        this.maybeRecordLiveSnapshot(loaded, nowMs)
        snapshotStats = this.getSnapshotStats(sinceTs, untilTs)
      }
      return this.queryRecordedHistory({ range, seriesBy, filters, nowMs, snapshotStats })
    }

    const loaded = await options.loadSandboxes()
    if (allowRecord) {
      const wrote = this.maybeRecordLiveSnapshot(loaded, nowMs)
      if (wrote.recorded) snapshotStats = this.getSnapshotStats(sinceTs, untilTs)
    }
    return reconstructHistoryFromSandboxes(loaded.sandboxes, {
      range,
      seriesBy,
      filters,
      nowMs,
      requestedBasis,
      snapshotStats,
    })
  }
}

// ---------------------------------------------------------------- read-only dashboard token

const secretCache = new Map<string, string>()

/**
 * Optional read-only bearer token accepted exclusively on `GET /v1/dashboard/*` (for external
 * read-only consumers such as a dashboard page elsewhere). Never accepted on command/write routes.
 */
export const resolveDashboardToken = (explicit?: string): string | null => {
  const direct = explicit?.trim() || envOf("SBX_DASHBOARD_TOKEN")?.trim()
  if (direct) return direct

  const file = envOf("SBX_DASHBOARD_TOKEN_FILE")?.trim()
  if (file && existsSync(file)) {
    const content = readFileSync(file, "utf8").trim()
    if (content) return content
  }

  const secretName = envOf("SBX_DASHBOARD_TOKEN_SECRET")?.trim()
  if (!secretName) return null
  const cached = secretCache.get(secretName)
  if (cached) return cached
  const region = /^arn:aws[a-z-]*:secretsmanager:([a-z0-9-]+):/.exec(secretName)?.[1] ?? envOf("AWS_REGION") ?? envOf("AWS_DEFAULT_REGION")
  const ran = spawnSync("aws", ["secretsmanager", "get-secret-value", "--secret-id", secretName, "--query", "SecretString", "--output", "text", ...(region ? ["--region", region] : [])], {
    encoding: "utf8",
    timeout: 30_000,
  })
  if (ran.status !== 0) {
    throw new Error(`SBX_DASHBOARD_TOKEN_SECRET: could not read ${secretName} from Secrets Manager: ${(ran.stderr ?? "").trim().split("\n").pop() || `exit ${ran.status}`}`)
  }
  const raw = (ran.stdout ?? "").trim()
  let token = raw
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw) as { token?: unknown; SBX_DASHBOARD_TOKEN?: unknown; SBX_CONTROL_TOKEN?: unknown }
      const found = parsed.token ?? parsed.SBX_DASHBOARD_TOKEN ?? parsed.SBX_CONTROL_TOKEN
      if (typeof found === "string" && found.trim()) token = found.trim()
    } catch {
      // Plain string secret.
    }
  }
  if (!token) return null
  secretCache.set(secretName, token)
  return token
}

export const matchesDashboardToken = (given: string, expected: string | null): boolean => {
  if (!given || !expected) return false
  const a = Buffer.from(given)
  const b = Buffer.from(expected)
  return a.length === b.length && timingSafeEqual(a, b)
}
