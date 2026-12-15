/**
 * Per-sandbox CPU and memory parsing and resolution.
 *
 * Explicit per-sandbox overrides live in `sandbox.plugins.core.size` (`{ cpu?, memory_mb? }`),
 * leaving untouched sandboxes free to follow changes to their profile's defaults. The effective
 * CPU and memory of each boot/resize are recorded in `sandbox.plugins.core.resources`.
 */
import { SbxError } from "./provider.ts"
import type { Sandbox } from "./state.ts"

export interface SandboxResources {
  readonly cpu: number
  readonly memoryMiB: number
}

export interface ResourceOverride {
  readonly cpu?: number
  readonly memoryMiB?: number
}

const MAX_CPU = 1024
const MIN_MEMORY_MIB = 128
const MAX_MEMORY_MIB = 1024 * 1024 * 16

const CPU_RE = /^(?:\d+(?:\.\d+)?|\.\d+)$/
const MEMORY_RE = /^(\d+(?:\.\d+)?|\.\d+)\s*(m|mi|mb|mib|g|gi|gb|gib)?$/i

const invalid = (message: string) => new SbxError({ message })

/** Parse vCPU count (`--cpu N`). Accepts positive finite numbers up to 1024. */
export const parseCpu = (raw: string | number): number => {
  const n = typeof raw === "number" ? raw : CPU_RE.test(raw.trim()) ? Number(raw.trim()) : NaN
  if (!Number.isFinite(n) || n <= 0 || n > MAX_CPU) {
    throw invalid(`--cpu must be a positive number of vCPUs up to ${MAX_CPU} (e.g. 4, 8), not ${JSON.stringify(raw)}`)
  }
  return n
}

/**
 * Parse memory size (`--memory M`) into integer MiB.
 * Accepts plain MiB (`16384`), or numbers with M/Mi/MB/MiB or G/Gi/GB/GiB suffixes (`16G`, `512M`).
 */
export const parseMemoryMiB = (raw: string | number): number => {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0 || raw > MAX_MEMORY_MIB) {
      throw invalid(`--memory must be a positive size in MiB (at most ${MAX_MEMORY_MIB}), not ${JSON.stringify(raw)}`)
    }
    if (raw < MIN_MEMORY_MIB) {
      throw invalid(
        `--memory must be at least ${MIN_MEMORY_MIB} MiB (did you mean ${raw}G for ${Math.round(raw * 1024)} MiB?): pass MiB (e.g. 16384) or a size with G/M (e.g. 16G)`,
      )
    }
    return Math.round(raw)
  }
  const trimmed = raw.trim()
  const match = MEMORY_RE.exec(trimmed)
  if (!match) {
    throw invalid(`--memory must be MiB (e.g. 16384) or a size with M or G (e.g. 16G), not ${JSON.stringify(raw)}`)
  }
  const value = Number(match[1])
  const unit = (match[2] ?? "").toLowerCase()
  if (!Number.isFinite(value) || value <= 0) {
    throw invalid(`--memory must be positive, not ${JSON.stringify(raw)}`)
  }
  if (!unit && value < MIN_MEMORY_MIB) {
    throw invalid(
      `--memory must be at least ${MIN_MEMORY_MIB} MiB (did you mean ${trimmed}G for ${Math.round(value * 1024)} MiB?): pass MiB (e.g. 16384) or a size with G/M (e.g. 16G)`,
    )
  }
  const mib = unit.startsWith("g") ? Math.round(value * 1024) : Math.round(value)
  if (mib < MIN_MEMORY_MIB) {
    throw invalid(`--memory must be at least ${MIN_MEMORY_MIB} MiB, not ${JSON.stringify(raw)}`)
  }
  if (mib > MAX_MEMORY_MIB) {
    throw invalid(`--memory is too large (at most ${MAX_MEMORY_MIB} MiB), not ${JSON.stringify(raw)}`)
  }
  return mib
}

const positiveFinite = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isFinite(value) && value > 0 ? value : undefined

/** Explicit per-sandbox CPU/memory override stored in `sandbox.plugins.core.size`, or null if none. */
export const resourceOverrideOf = (sandbox: Sandbox | undefined): ResourceOverride | null => {
  const raw = sandbox?.plugins.core?.size
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const record = raw as { cpu?: unknown; memory_mb?: unknown }
  const cpu = positiveFinite(record.cpu)
  const memoryMiB = positiveFinite(record.memory_mb)
  if (cpu === undefined && memoryMiB === undefined) return null
  return { ...(cpu !== undefined ? { cpu } : {}), ...(memoryMiB !== undefined ? { memoryMiB: Math.round(memoryMiB) } : {}) }
}

/** Last recorded effective CPU/memory stored in `sandbox.plugins.core.resources`, or null if unset. */
export const storedResourcesOf = (sandbox: Sandbox | undefined): SandboxResources | null => {
  const raw = sandbox?.plugins.core?.resources
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const record = raw as { cpu?: unknown; memory_mb?: unknown }
  const cpu = positiveFinite(record.cpu)
  const memoryMiB = positiveFinite(record.memory_mb)
  if (cpu === undefined || memoryMiB === undefined) return null
  return { cpu, memoryMiB: Math.round(memoryMiB) }
}

/** Resources to use on the next create/wake/plan for `sandbox`, merging `size` over profile defaults. */
export const effectiveResourcesOf = (sandbox: Sandbox | undefined, defaults: SandboxResources): SandboxResources => {
  const override = resourceOverrideOf(sandbox)
  return {
    cpu: override?.cpu ?? defaults.cpu,
    memoryMiB: override?.memoryMiB ?? defaults.memoryMiB,
  }
}

/** Resources a currently running sandbox was booted with. */
export const runningResourcesOf = (sandbox: Sandbox, defaults: SandboxResources): SandboxResources =>
  storedResourcesOf(sandbox) ?? effectiveResourcesOf(sandbox, defaults)

/** Resources to show in `SandboxReport`, or null when neither profile defaults nor stored resources are known. */
export const reportedResourcesOf = (sandbox: Sandbox, defaults?: SandboxResources): SandboxResources | null => {
  if (sandbox.status === "awake") {
    return storedResourcesOf(sandbox) ?? (defaults ? effectiveResourcesOf(sandbox, defaults) : null)
  }
  if (defaults) return effectiveResourcesOf(sandbox, defaults)
  const override = resourceOverrideOf(sandbox)
  const stored = storedResourcesOf(sandbox)
  if (stored) {
    return {
      cpu: override?.cpu ?? stored.cpu,
      memoryMiB: override?.memoryMiB ?? stored.memoryMiB,
    }
  }
  if (override?.cpu !== undefined && override.memoryMiB !== undefined) {
    return { cpu: override.cpu, memoryMiB: override.memoryMiB }
  }
  return null
}

/** Encode a `ResourceOverride` for `plugins.core.size`, or `undefined` to clear it. */
export const toCoreSize = (override: ResourceOverride | null): { readonly cpu?: number; readonly memory_mb?: number } | undefined => {
  if (!override) return undefined
  const out = {
    ...(override.cpu !== undefined ? { cpu: override.cpu } : {}),
    ...(override.memoryMiB !== undefined ? { memory_mb: override.memoryMiB } : {}),
  }
  return Object.keys(out).length ? out : undefined
}
