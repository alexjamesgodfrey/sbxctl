export type BenchmarkMode = "loopback" | "actual"

export interface LatencyStats {
  readonly count: number
  readonly ok: number
  readonly failed: number
  readonly minMs: number
  readonly meanMs: number
  readonly p50Ms: number
  readonly p95Ms: number
  readonly p99Ms: number
  readonly maxMs: number
  readonly stddevMs: number
}

export interface MemoryStats {
  readonly peakTotalRssMiB: number
  readonly peakPerProcRssMiB: number
  readonly avgPerProcRssMiB: number
  readonly procCount: number
}

export interface ThroughputMetric {
  readonly value: number
  readonly unit: string
}

export interface BenchmarkCaseResult {
  readonly id: string
  readonly suite: string
  readonly mode: BenchmarkMode
  readonly description: string
  readonly wallMs: number
  readonly latency?: LatencyStats
  readonly throughput?: ThroughputMetric
  readonly memory?: MemoryStats
  readonly metrics?: Readonly<Record<string, number | string | boolean>>
  readonly passed: boolean
  readonly error?: string
}

export interface BenchmarkReport {
  readonly schemaVersion: 1
  readonly mode: BenchmarkMode
  readonly timestamp: string
  readonly git: {
    readonly commit: string
    readonly branch: string
    readonly dirty: boolean
  }
  readonly env: {
    readonly platform: string
    readonly arch: string
    readonly cpus: number
    readonly bunVersion: string
    readonly pythonVersion: string | null
    readonly hasZstd: boolean
    readonly profile?: string
    readonly provider?: string
  }
  readonly options: Readonly<Record<string, unknown>>
  readonly wallMs: number
  readonly cases: ReadonlyArray<BenchmarkCaseResult>
}

export interface ComparisonRow {
  readonly id: string
  readonly baselineP50Ms?: number
  readonly candidateP50Ms?: number
  readonly p50DeltaPct?: number
  readonly baselineWallMs: number
  readonly candidateWallMs: number
  readonly wallDeltaPct: number
  readonly baselineThroughput?: ThroughputMetric
  readonly candidateThroughput?: ThroughputMetric
  readonly throughputDeltaPct?: number
  readonly baselinePassed: boolean
  readonly candidatePassed: boolean
  readonly status: "faster" | "same" | "slower" | "added" | "removed" | "fixed"
}

export interface LoopbackRunContext {
  readonly quick: boolean
  readonly vpcRttMs: number
  readonly concurrency: number
  readonly log: (msg: string) => void
}

export interface LoopbackSuite {
  readonly name: string
  readonly description: string
  readonly cases: ReadonlyArray<string>
  readonly run: (ctx: LoopbackRunContext) => Promise<ReadonlyArray<BenchmarkCaseResult>>
}
