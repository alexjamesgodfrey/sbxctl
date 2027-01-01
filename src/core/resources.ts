/**
 * Per-sandbox CPU, memory, and GPU parsing and resolution.
 *
 * Explicit per-sandbox overrides live in `sandbox.plugins.core.size` (`{ cpu?, memory_mb?, gpu?, gpu_count? }`),
 * leaving untouched sandboxes free to follow changes to their profile's defaults. The effective
 * CPU, memory, and GPU of each boot/resize are recorded in `sandbox.plugins.core.resources`.
 */
import { SbxError } from "./provider.ts"
import type { Sandbox } from "./state.ts"

export interface GpuSpec {
  readonly gpu: string
  readonly gpuCount: number
}

export interface SandboxResources {
  readonly cpu: number
  readonly memoryMiB: number
  readonly gpu?: string
  readonly gpuCount?: number
}

export interface ResourceOverride {
  readonly cpu?: number
  readonly memoryMiB?: number
  /** Canonical GPU string (e.g. "T4", "A100:2"), or null when explicitly cleared with "none". */
  readonly gpu?: string | null
}

const MAX_CPU = 1024
const MIN_MEMORY_MIB = 128
const MAX_MEMORY_MIB = 1024 * 1024 * 16
const MAX_GPU_COUNT = 8

const GPU_TYPES: Readonly<Record<string, string>> = {
  t4: "T4",
  l4: "L4",
  a10g: "A10G",
  l40s: "L40S",
  a100: "A100",
  "a100-40gb": "A100-40GB",
  "a100-80gb": "A100-80GB",
  h100: "H100",
  h200: "H200",
  b200: "B200",
  any: "any",
}

const CPU_RE = /^(?:\d+(?:\.\d+)?|\.\d+)$/
const MEMORY_RE = /^(\d+(?:\.\d+)?|\.\d+)\s*(m|mi|mb|mib|g|gi|gb|gib)?$/i
const GPU_RE = /^([a-z0-9-]+)(?::(\d+))?$/i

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

/**
 * Parse a GPU request (`--gpu SPEC` / `sandbox.gpu`), returning canonical `{ gpu, gpuCount }`,
 * or `null` for `""` / `"none"`. Supports optional count suffix `:1`..`:8`.
 */
export const parseGpu = (raw: string): GpuSpec | null => {
  const trimmed = raw.trim()
  if (!trimmed || trimmed.toLowerCase() === "none") return null
  const match = GPU_RE.exec(trimmed)
  if (!match) {
    throw invalid(
      `--gpu must be a GPU type (${Object.values(GPU_TYPES).join(", ")}) with optional :1..:${MAX_GPU_COUNT} count, or "none", not ${JSON.stringify(raw)}`,
    )
  }
  const canonical = GPU_TYPES[match[1]!.toLowerCase()]
  if (!canonical) {
    throw invalid(
      `unknown GPU type ${JSON.stringify(match[1])}; expected one of ${Object.values(GPU_TYPES).join(", ")} (optional :1..:${MAX_GPU_COUNT} count), or "none"`,
    )
  }
  const count = match[2] === undefined ? 1 : Number(match[2])
  if (!Number.isInteger(count) || count < 1 || count > MAX_GPU_COUNT) {
    throw invalid(`--gpu count must be an integer between 1 and ${MAX_GPU_COUNT}, not ${JSON.stringify(match[2])}`)
  }
  return { gpu: canonical, gpuCount: count }
}

/** Format a GPU spec as passed to providers (`"A100"` or `"A100:2"`). */
export const formatGpu = (spec: { readonly gpu?: string | null; readonly gpuCount?: number } | null | undefined): string | undefined => {
  if (!spec?.gpu || spec.gpu === "none") return undefined
  const count = spec.gpuCount ?? 1
  return count > 1 ? `${spec.gpu}:${count}` : spec.gpu
}

const parseStoredGpu = (rawGpu: unknown, rawCount?: unknown): GpuSpec | null | undefined => {
  if (rawGpu === undefined) return undefined
  if (rawGpu === null || rawGpu === "" || (typeof rawGpu === "string" && rawGpu.trim().toLowerCase() === "none")) return null
  if (typeof rawGpu !== "string") return undefined
  try {
    const parsed = parseGpu(rawGpu)
    if (!parsed) return null
    const count =
      typeof rawCount === "number" && Number.isInteger(rawCount) && rawCount >= 1 && rawCount <= MAX_GPU_COUNT
        ? rawCount
        : parsed.gpuCount
    return { gpu: parsed.gpu, gpuCount: count }
  } catch {
    return undefined
  }
}

/** Explicit per-sandbox CPU/memory/GPU override stored in `sandbox.plugins.core.size`, or null if none. */
export const resourceOverrideOf = (sandbox: Sandbox | undefined): ResourceOverride | null => {
  const raw = sandbox?.plugins.core?.size
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const record = raw as { cpu?: unknown; memory_mb?: unknown; gpu?: unknown; gpu_count?: unknown }
  const cpu = positiveFinite(record.cpu)
  const memoryMiB = positiveFinite(record.memory_mb)
  const parsedGpu = parseStoredGpu(record.gpu, record.gpu_count)
  if (cpu === undefined && memoryMiB === undefined && parsedGpu === undefined) return null
  return {
    ...(cpu !== undefined ? { cpu } : {}),
    ...(memoryMiB !== undefined ? { memoryMiB: Math.round(memoryMiB) } : {}),
    ...(parsedGpu === null ? { gpu: null } : parsedGpu !== undefined ? { gpu: formatGpu(parsedGpu)! } : {}),
  }
}

/** Last recorded effective CPU/memory/GPU stored in `sandbox.plugins.core.resources`, or null if unset. */
export const storedResourcesOf = (sandbox: Sandbox | undefined): SandboxResources | null => {
  const raw = sandbox?.plugins.core?.resources
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const record = raw as { cpu?: unknown; memory_mb?: unknown; gpu?: unknown; gpu_count?: unknown }
  const cpu = positiveFinite(record.cpu)
  const memoryMiB = positiveFinite(record.memory_mb)
  if (cpu === undefined || memoryMiB === undefined) return null
  const parsedGpu = parseStoredGpu(record.gpu, record.gpu_count)
  return {
    cpu,
    memoryMiB: Math.round(memoryMiB),
    ...(parsedGpu ? { gpu: parsedGpu.gpu, gpuCount: parsedGpu.gpuCount } : {}),
  }
}

/** Resources to use on the next create/wake/plan for `sandbox`, merging `size` over profile defaults. */
export const effectiveResourcesOf = (sandbox: Sandbox | undefined, defaults: SandboxResources): SandboxResources => {
  const override = resourceOverrideOf(sandbox)
  let gpuSpec: GpuSpec | null = null
  if (override?.gpu === null) {
    gpuSpec = null
  } else if (override?.gpu !== undefined) {
    gpuSpec = parseStoredGpu(override.gpu) ?? null
  } else if (defaults.gpu) {
    gpuSpec = parseStoredGpu(defaults.gpu, defaults.gpuCount) ?? null
  }
  return {
    cpu: override?.cpu ?? defaults.cpu,
    memoryMiB: override?.memoryMiB ?? defaults.memoryMiB,
    ...(gpuSpec ? { gpu: gpuSpec.gpu, gpuCount: gpuSpec.gpuCount } : {}),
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
    const gpuSpec =
      override?.gpu === null
        ? null
        : override?.gpu !== undefined
          ? (parseStoredGpu(override.gpu) ?? null)
          : stored.gpu
            ? { gpu: stored.gpu, gpuCount: stored.gpuCount ?? 1 }
            : null
    return {
      cpu: override?.cpu ?? stored.cpu,
      memoryMiB: override?.memoryMiB ?? stored.memoryMiB,
      ...(gpuSpec ? { gpu: gpuSpec.gpu, gpuCount: gpuSpec.gpuCount } : {}),
    }
  }
  if (override?.cpu !== undefined && override.memoryMiB !== undefined) {
    const gpuSpec = override.gpu ? (parseStoredGpu(override.gpu) ?? null) : null
    return {
      cpu: override.cpu,
      memoryMiB: override.memoryMiB,
      ...(gpuSpec ? { gpu: gpuSpec.gpu, gpuCount: gpuSpec.gpuCount } : {}),
    }
  }
  return null
}

/** Encode a `ResourceOverride` for `plugins.core.size`, or `undefined` to clear it. */
export const toCoreSize = (
  override: ResourceOverride | null,
): { readonly cpu?: number; readonly memory_mb?: number; readonly gpu?: string; readonly gpu_count?: number } | undefined => {
  if (!override) return undefined
  const gpuSpec = override.gpu && override.gpu !== null ? parseStoredGpu(override.gpu) : undefined
  const out = {
    ...(override.cpu !== undefined ? { cpu: override.cpu } : {}),
    ...(override.memoryMiB !== undefined ? { memory_mb: override.memoryMiB } : {}),
    ...(override.gpu === null ? { gpu: "none" } : gpuSpec ? { gpu: gpuSpec.gpu, gpu_count: gpuSpec.gpuCount } : {}),
  }
  return Object.keys(out).length ? out : undefined
}

/** Encode effective resources for `plugins.core.resources`. */
export const toCoreResources = (
  res: SandboxResources,
): { readonly cpu: number; readonly memory_mb: number; readonly gpu?: string; readonly gpu_count?: number } => ({
  cpu: res.cpu,
  memory_mb: res.memoryMiB,
  ...(res.gpu ? { gpu: res.gpu, gpu_count: res.gpuCount ?? 1 } : {}),
})
