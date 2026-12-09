/**
 * What a sandbox uses of its machine, read from Linux's /proc, /sys and cgroups (v2, else v1),
 * with nothing to install: CPU, memory and swap, disk, power and energy (RAPL, a power supply,
 * hwmon, NVIDIA GPUs, else an estimate from cores and memory), network, load, uptime and the
 * number of processes. Rates (CPU, power, network) need two samples: the first has none.
 *
 * Every root can be moved, so tests read a made-up /proc on any machine.
 */
import { existsSync, readFileSync, readdirSync, statfsSync } from "node:fs"
import { cpus } from "node:os"
import { join } from "node:path"

export interface GpuInfo {
  readonly index: number
  readonly powerWatts: number | null
  readonly utilizationPercent: number | null
  readonly memoryUsedMiB: number | null
  readonly memoryTotalMiB: number | null
}

export interface Hardware {
  readonly cpuPercent: number | null
  readonly cpuCoresUsed: number | null
  readonly cpuCount: number | null
  readonly loadAvg: [number, number, number] | null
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
  readonly powerSource: "rapl" | "power_supply" | "hwmon" | "gpu" | "estimated" | "none"
  readonly netRxBytes: number | null
  readonly netTxBytes: number | null
  readonly netRxBps: number | null
  readonly netTxBps: number | null
  readonly uptimeSeconds: number | null
  readonly bootedAt: string | null
  readonly processCount: number | null
  readonly runtime: string
  readonly gpu: GpuInfo[] | null
}

export interface HardwareRoots {
  readonly procRoot?: string
  readonly sysRoot?: string
  readonly cgroupRoot?: string
  /** The filesystem whose use is reported: default $SBX_WORKDIR, else /work, else /. */
  readonly diskPath?: string
  /** Written at boot with the epoch second the sandbox started. */
  readonly bootedFile?: string
}

const RAPL_TOP_RE = /^intel-rapl:\d+$/
const HWMON_RE = /^(power\d+)_(input|average)$/

export const readText = (path: string): string | null => {
  try {
    return readFileSync(path, "utf8")
  } catch {
    return null
  }
}

export const readInt = (path: string): number | null => {
  const raw = readText(path)?.trim()
  if (raw === undefined || raw === null || !/^-?\d+$/.test(raw)) return null
  return Number(raw)
}

const listDir = (path: string): string[] | null => {
  try {
    return readdirSync(path).sort()
  } catch {
    return null
  }
}

const round = (n: number, digits: number) => {
  const f = 10 ** digits
  return Math.round(n * f) / f
}

const iso = (ms: number) => new Date(ms).toISOString()

export class HardwareCollector {
  private readonly proc: string
  private readonly sys: string
  private readonly cgroup: string
  private readonly diskPath?: string
  private readonly bootedFile: string
  private prevTime: number | null = null
  private prevCgUsec: number | null = null
  private prevProcStat: [number, number] | null = null
  private prevRapl = new Map<string, [number, number]>()
  private prevNet: [number, number] | null = null
  private energyJoules = 0
  private energyStarted = false

  constructor(roots: HardwareRoots = {}) {
    this.proc = roots.procRoot ?? "/proc"
    this.sys = roots.sysRoot ?? "/sys"
    this.cgroup = roots.cgroupRoot ?? "/sys/fs/cgroup"
    this.diskPath = roots.diskPath
    this.bootedFile = roots.bootedFile ?? "/run/sbx/booted"
  }

  private effectiveDiskPath(): string {
    if (this.diskPath && existsSync(this.diskPath)) return this.diskPath
    const wd = process.env.SBX_WORKDIR ?? ""
    if (wd && existsSync(wd)) return wd
    if (existsSync("/work")) return "/work"
    return "/"
  }

  private hostCpuCount(): number | null {
    const info = readText(join(this.proc, "cpuinfo"))
    if (info) {
      const count = info.split("\n").filter((line) => line.startsWith("processor") && line.includes(":")).length
      if (count > 0) return count
    }
    // Only the real /proc may fall back to what the runtime says.
    if (this.proc === "/proc") {
      const c = cpus().length
      return c > 0 ? c : null
    }
    return null
  }

  private cpuCount(): number | null {
    const host = this.hostCpuCount()
    const cg2 = readText(join(this.cgroup, "cpu.max"))
    if (cg2) {
      const parts = cg2.trim().split(/\s+/)
      if (parts.length === 2 && parts[0] !== "max") {
        const quota = Number(parts[0])
        const period = Number(parts[1])
        if (Number.isInteger(quota) && Number.isInteger(period) && quota > 0 && period > 0) {
          const eff = quota / period
          return round(host ? Math.min(eff, host) : eff, 4)
        }
      }
    }
    for (const rel of ["cpu/cpu.cfs_quota_us", "cpu.cfs_quota_us"]) {
      const q = readInt(join(this.cgroup, rel))
      const p = readInt(join(this.cgroup, rel.replace("quota", "period")))
      if (q && q > 0 && p && p > 0) {
        const eff = q / p
        return round(host ? Math.min(eff, host) : eff, 4)
      }
    }
    return host
  }

  private cgCpuUsec(): number | null {
    const stat = readText(join(this.cgroup, "cpu.stat"))
    if (stat) {
      for (const line of stat.split("\n")) {
        if (line.startsWith("usage_usec ")) {
          const n = Number(line.split(/\s+/)[1])
          if (Number.isFinite(n)) return n
        }
      }
    }
    for (const rel of ["cpuacct/cpuacct.usage", "cpuacct.usage"]) {
      const ns = readInt(join(this.cgroup, rel))
      if (ns !== null && ns >= 0) return Math.floor(ns / 1000)
    }
    return null
  }

  private procStatTicks(): [number, number] | null {
    const raw = readText(join(this.proc, "stat"))
    if (!raw) return null
    for (const line of raw.split("\n")) {
      if (!line.startsWith("cpu ")) continue
      const nums = line.trim().split(/\s+/).slice(1).map(Number)
      if (nums.some((n) => !Number.isInteger(n)) || nums.length < 4) return null
      const total = nums.reduce((a, b) => a + b, 0)
      const idle = nums[3]! + (nums[4] ?? 0)
      return [total - idle, total]
    }
    return null
  }

  private meminfo(): Record<string, number> {
    const raw = readText(join(this.proc, "meminfo"))
    const out: Record<string, number> = {}
    if (!raw) return out
    for (const line of raw.split("\n")) {
      const colon = line.indexOf(":")
      if (colon < 0) continue
      const toks = line.slice(colon + 1).trim().split(/\s+/)
      const val = Number(toks[0])
      if (!toks[0] || !Number.isInteger(val)) continue
      out[line.slice(0, colon).trim()] = (toks[1] ?? "").toLowerCase() === "kb" ? val * 1024 : val
    }
    return out
  }

  private statValue(file: string, keys: ReadonlyArray<string>): number {
    const raw = readText(file)
    if (!raw) return 0
    for (const line of raw.split("\n")) {
      for (const key of keys) {
        if (line.startsWith(`${key} `)) {
          const n = Number(line.split(/\s+/)[1])
          return Number.isFinite(n) ? n : 0
        }
      }
    }
    return 0
  }

  private swap(mi: Record<string, number>, cg2: boolean): [number | null, number | null] {
    if (cg2) {
      const maxRaw = readText(join(this.cgroup, "memory.swap.max"))?.trim()
      const cur = readInt(join(this.cgroup, "memory.swap.current"))
      if (maxRaw !== undefined && maxRaw !== null && cur !== null && maxRaw !== "max" && /^\d+$/.test(maxRaw)) return [cur, Number(maxRaw)]
    }
    if ("SwapTotal" in mi) {
      const total = mi.SwapTotal!
      return [Math.max(0, total - (mi.SwapFree ?? 0)), total]
    }
    return [null, null]
  }

  private memory(): { used: number | null; total: number | null; avail: number | null; pct: number | null; swapUsed: number | null; swapTotal: number | null } {
    const mi = this.meminfo()
    const host = mi.MemTotal
    const limited = (limit: number, current: number, inactive: number, cg2: boolean) => {
      const total = host ? Math.min(limit, host) : limit
      const used = Math.max(0, current - inactive)
      const [swapUsed, swapTotal] = this.swap(mi, cg2)
      return { used, total, avail: Math.max(0, total - used), pct: total > 0 ? round(Math.min(100, (used / total) * 100), 2) : null, swapUsed, swapTotal }
    }
    // cgroup v2, when memory.max is a number.
    const cg2Max = readText(join(this.cgroup, "memory.max"))?.trim()
    const cg2Cur = readInt(join(this.cgroup, "memory.current"))
    if (cg2Max !== undefined && cg2Max !== null && cg2Cur !== null && cg2Max !== "max" && /^\d+$/.test(cg2Max)) {
      const limit = Number(cg2Max)
      if (limit > 0 && limit < 2 ** 50) return limited(limit, cg2Cur, this.statValue(join(this.cgroup, "memory.stat"), ["inactive_file"]), true)
    }
    // cgroup v1, when memory.limit_in_bytes is finite.
    for (const [lim, use, stat] of [
      ["memory/memory.limit_in_bytes", "memory/memory.usage_in_bytes", "memory/memory.stat"],
      ["memory.limit_in_bytes", "memory.usage_in_bytes", "memory.stat"],
    ] as const) {
      const limit = readInt(join(this.cgroup, lim))
      const current = readInt(join(this.cgroup, use))
      if (limit && current !== null && limit > 0 && limit < 2 ** 50) return limited(limit, current, this.statValue(join(this.cgroup, stat), ["total_inactive_file", "inactive_file"]), false)
    }
    if (host && host > 0) {
      let avail: number | undefined = mi.MemAvailable
      if (avail === undefined && "MemFree" in mi) avail = mi.MemFree! + (mi.Buffers ?? 0) + (mi.Cached ?? 0)
      const [swapUsed, swapTotal] = this.swap(mi, false)
      if (avail === undefined) return { used: null, total: host, avail: null, pct: null, swapUsed, swapTotal }
      avail = Math.min(avail, host)
      const used = Math.max(0, host - avail)
      return { used, total: host, avail, pct: round(Math.min(100, (used / host) * 100), 2), swapUsed, swapTotal }
    }
    return { used: null, total: null, avail: null, pct: null, swapUsed: null, swapTotal: null }
  }

  private raplDomains(): Map<string, [number, number]> {
    const base = join(this.sys, "class", "powercap")
    const out = new Map<string, [number, number]>()
    for (const entry of listDir(base) ?? []) {
      if (!RAPL_TOP_RE.test(entry)) continue
      const energy = readInt(join(base, entry, "energy_uj"))
      if (energy === null || energy < 0) continue
      out.set(entry, [energy, readInt(join(base, entry, "max_energy_range_uj")) ?? 0])
    }
    return out
  }

  private powerSupplyWatts(): number | null {
    const base = join(this.sys, "class", "power_supply")
    let total = 0
    let found = false
    for (const entry of listDir(base) ?? []) {
      const p = readInt(join(base, entry, "power_now"))
      if (p !== null && p >= 0) {
        total += p / 1_000_000
        found = true
        continue
      }
      const c = readInt(join(base, entry, "current_now"))
      const v = readInt(join(base, entry, "voltage_now"))
      if (c !== null && v !== null && c >= 0 && v > 0) {
        total += (c * v) / 1_000_000_000_000
        found = true
      }
    }
    return found ? round(total, 3) : null
  }

  private hwmonWatts(): number | null {
    const base = join(this.sys, "class", "hwmon")
    let total = 0
    let found = false
    for (const entry of listDir(base) ?? []) {
      const seen = new Set<string>()
      for (const file of listDir(join(base, entry)) ?? []) {
        const m = HWMON_RE.exec(file)
        if (!m || seen.has(m[1]!)) continue
        const val = readInt(join(base, entry, file))
        if (val !== null && val >= 0) {
          seen.add(m[1]!)
          total += val / 1_000_000
          found = true
        }
      }
    }
    return found ? round(total, 3) : null
  }

  private async gpus(): Promise<GpuInfo[] | null> {
    if (!existsSync("/dev/nvidia0")) return null
    let stdout = ""
    try {
      const child = Bun.spawn(["nvidia-smi", "--query-gpu=index,power.draw,utilization.gpu,memory.used,memory.total", "--format=csv,noheader,nounits"], { stdout: "pipe", stderr: "ignore" })
      const timer = setTimeout(() => child.kill(), 5000)
      stdout = await new Response(child.stdout).text()
      const code = await child.exited
      clearTimeout(timer)
      if (code !== 0) return null
    } catch {
      return null
    }
    const num = (s: string | undefined) => {
      const n = Number(s)
      return s !== undefined && s.trim() !== "" && Number.isFinite(n) ? n : null
    }
    const out: GpuInfo[] = []
    for (const line of stdout.trim().split("\n")) {
      const parts = line.split(",").map((p) => p.trim())
      if (parts.length < 5 || !/^\d+$/.test(parts[0]!)) continue
      out.push({ index: Number(parts[0]), powerWatts: num(parts[1]), utilizationPercent: num(parts[2]), memoryUsedMiB: num(parts[3]), memoryTotalMiB: num(parts[4]) })
    }
    return out.length ? out : null
  }

  private netBytes(): [number, number] | null {
    const raw = readText(join(this.proc, "net", "dev"))
    if (!raw) return null
    let rx = 0
    let tx = 0
    let found = false
    for (const line of raw.split("\n").slice(2)) {
      const colon = line.indexOf(":")
      if (colon < 0 || line.slice(0, colon).trim() === "lo") continue
      const cols = line.slice(colon + 1).trim().split(/\s+/)
      if (cols.length < 9) continue
      const r = Number(cols[0])
      const t = Number(cols[8])
      if (!Number.isFinite(r) || !Number.isFinite(t)) continue
      rx += r
      tx += t
      found = true
    }
    return found ? [rx, tx] : null
  }

  private runtime(loadAvg: unknown): string {
    if ((readText(join(this.proc, "version")) ?? "").toLowerCase().includes("gvisor")) return "gvisor"
    const cg1 = readText(join(this.proc, "1", "cgroup")) ?? ""
    if (existsSync("/.dockerenv") || existsSync("/run/.containerenv") || /docker|kubepods|containerd/.test(cg1)) return "container"
    const dmi = (readText(join(this.sys, "class", "dmi", "id", "product_name")) ?? "").toLowerCase()
    const cpuinfo = (readText(join(this.proc, "cpuinfo")) ?? "").toLowerCase()
    if (["kvm", "qemu", "nitro", "firecracker", "virtual"].some((k) => dmi.includes(k)) || cpuinfo.includes("hypervisor")) return "vm"
    if (loadAvg === null && this.proc === "/proc") return "gvisor"
    return "linux"
  }

  async collect(): Promise<Hardware> {
    const now = performance.now() / 1000
    const dt = this.prevTime !== null && now > this.prevTime ? now - this.prevTime : null

    const cpuCount = this.cpuCount()
    const cgUsec = this.cgCpuUsec()
    const procStat = this.procStatTicks()
    let cpuCoresUsed: number | null = null
    let cpuPercent: number | null = null
    if (dt !== null && dt > 0) {
      if (cgUsec !== null && this.prevCgUsec !== null && cgUsec >= this.prevCgUsec) {
        cpuCoresUsed = round((cgUsec - this.prevCgUsec) / 1_000_000 / dt, 4)
        if (cpuCount && cpuCount > 0) cpuPercent = round(Math.min(100, (cpuCoresUsed / cpuCount) * 100), 2)
      } else if (procStat && this.prevProcStat) {
        const dAct = procStat[0] - this.prevProcStat[0]
        const dTot = procStat[1] - this.prevProcStat[1]
        if (dAct >= 0 && dTot > 0) {
          cpuPercent = round(Math.min(100, (dAct / dTot) * 100), 2)
          if (cpuCount && cpuCount > 0) cpuCoresUsed = round((cpuPercent / 100) * cpuCount, 4)
        }
      }
    }
    this.prevCgUsec = cgUsec
    this.prevProcStat = procStat

    let loadAvg: [number, number, number] | null = null
    const la = readText(join(this.proc, "loadavg"))?.trim().split(/\s+/)
    if (la && la.length >= 3) {
      const vals = la.slice(0, 3).map(Number)
      if (vals.every(Number.isFinite)) loadAvg = [round(vals[0]!, 2), round(vals[1]!, 2), round(vals[2]!, 2)]
    }

    const mem = this.memory()

    let diskUsed: number | null = null
    let diskTotal: number | null = null
    let diskAvail: number | null = null
    let diskPct: number | null = null
    try {
      const st = statfsSync(this.effectiveDiskPath())
      if (st.blocks > 0) {
        diskTotal = st.blocks * st.bsize
        diskAvail = st.bavail * st.bsize
        diskUsed = Math.max(0, diskTotal - st.bfree * st.bsize)
        diskPct = round(Math.min(100, (diskUsed / diskTotal) * 100), 2)
      }
    } catch {
      // No such filesystem: nothing to say.
    }

    // Power and energy: RAPL when it moved, else a power supply, hwmon, the GPUs, or an estimate.
    const rapl = this.raplDomains()
    let powerWatts: number | null = null
    let powerSource: Hardware["powerSource"] = "none"
    if (rapl.size && this.prevRapl.size && dt !== null && dt > 0) {
      let deltaJ = 0
      let used = false
      for (const [dom, [cur, max]] of rapl) {
        const prev = this.prevRapl.get(dom)
        if (!prev) continue
        let duj = cur - prev[0]
        if (duj < 0) {
          const wrap = max || prev[1]
          if (wrap > 0) duj += wrap
        }
        if (duj >= 0) {
          deltaJ += duj / 1_000_000
          used = true
        }
      }
      if (used) {
        powerWatts = round(deltaJ / dt, 3)
        powerSource = "rapl"
        this.energyJoules += deltaJ
        this.energyStarted = true
      }
    }
    this.prevRapl = rapl

    const gpus = await this.gpus()
    if (powerWatts === null) {
      const ps = this.powerSupplyWatts()
      const hw = ps === null ? this.hwmonWatts() : null
      const gpuW = gpus?.map((g) => g.powerWatts).filter((w): w is number => typeof w === "number") ?? []
      if (ps !== null) [powerWatts, powerSource] = [ps, "power_supply"]
      else if (hw !== null) [powerWatts, powerSource] = [hw, "hwmon"]
      else if (gpuW.length) [powerWatts, powerSource] = [round(gpuW.reduce((a, b) => a + b, 0), 3), "gpu"]
    }

    let estimatedPowerWatts: number | null = null
    if (cpuCount !== null) {
      const ramGib = mem.total ? mem.total / 1024 ** 3 : 0
      estimatedPowerWatts = round(2 * cpuCount + 8 * (cpuCoresUsed ?? 0) + 0.375 * ramGib, 2)
    }
    if (powerSource === "none" && estimatedPowerWatts !== null) powerSource = "estimated"
    if (powerSource !== "rapl" && dt !== null && dt > 0) {
      const watts = powerWatts ?? estimatedPowerWatts
      if (watts !== null) {
        this.energyJoules += watts * dt
        this.energyStarted = true
      }
    }
    const energyJoules = this.energyStarted ? round(this.energyJoules, 3) : powerSource !== "none" ? 0 : null

    const net = this.netBytes()
    let netRxBps: number | null = null
    let netTxBps: number | null = null
    if (net && this.prevNet && dt !== null && dt > 0) {
      if (net[0] >= this.prevNet[0]) netRxBps = round((net[0] - this.prevNet[0]) / dt, 2)
      if (net[1] >= this.prevNet[1]) netTxBps = round((net[1] - this.prevNet[1]) / dt, 2)
    }
    this.prevNet = net

    let uptimeSeconds: number | null = null
    const up = Number(readText(join(this.proc, "uptime"))?.trim().split(/\s+/)[0])
    if (Number.isFinite(up) && readText(join(this.proc, "uptime")) !== null) uptimeSeconds = Math.floor(up)
    const booted = readInt(this.bootedFile)
    const bootedAt = booted ? iso(booted * 1000) : uptimeSeconds !== null ? iso(Date.now() - uptimeSeconds * 1000) : null
    if (uptimeSeconds === null && booted) uptimeSeconds = Math.max(0, Math.floor(Date.now() / 1000 - booted))

    const entries = listDir(this.proc)
    const processCount = entries ? entries.filter((name) => /^\d+$/.test(name)).length : null

    this.prevTime = now
    return {
      cpuPercent,
      cpuCoresUsed,
      cpuCount,
      loadAvg,
      memoryUsedBytes: mem.used,
      memoryTotalBytes: mem.total,
      memoryAvailableBytes: mem.avail,
      memoryPercent: mem.pct,
      swapUsedBytes: mem.swapUsed,
      swapTotalBytes: mem.swapTotal,
      diskUsedBytes: diskUsed,
      diskTotalBytes: diskTotal,
      diskAvailableBytes: diskAvail,
      diskPercent: diskPct,
      powerWatts,
      estimatedPowerWatts,
      energyJoules,
      powerSource,
      netRxBytes: net ? net[0] : null,
      netTxBytes: net ? net[1] : null,
      netRxBps,
      netTxBps,
      uptimeSeconds,
      bootedAt,
      processCount,
      runtime: this.runtime(loadAvg),
      gpu: gpus,
    }
  }
}
