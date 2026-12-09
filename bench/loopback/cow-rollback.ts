import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { request as httpsRequest } from "node:https"
import { join, resolve } from "node:path"
import { encodeCompactPayload } from "../../src/core/guest.ts"
import {
  BenchScope,
  hasCurl,
  hasIonice,
  hasJq,
  hasPython,
  hasZstd,
  makeArchive,
  makeRollbackShimBin,
  pickFreePort,
  runCmd,
  waitForFile,
} from "../lib/proc.ts"
import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const LAUNCH_SH = join(GUEST_DIR, "launch.sh")
const LAYER_PY = join(GUEST_DIR, "layer.py")
const AGENT_PY = join(GUEST_DIR, "agent.py")
const COMP = hasZstd ? "zstd" : "gzip"

async function httpsAgentRequest(opts: {
  readonly port: number
  readonly method: string
  readonly path: string
  readonly token: string
  readonly body?: string
}): Promise<{ readonly status: number; readonly body: string }> {
  return await new Promise((resolveDone, reject) => {
    const headers: Record<string, string> = { Authorization: `Bearer ${opts.token}` }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json"
      headers["Content-Length"] = String(Buffer.byteLength(opts.body))
    }
    const req = httpsRequest(
      {
        host: "127.0.0.1",
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers,
        rejectUnauthorized: false,
      },
      (res) => {
        let out = ""
        res.on("data", (chunk) => (out += String(chunk)))
        res.on("end", () => resolveDone({ status: res.statusCode ?? 0, body: out }))
      },
    )
    req.on("error", reject)
    if (opts.body !== undefined) req.write(opts.body)
    req.end()
  })
}

/** Fill a buffer with ~50% ASCII text and ~50% incompressible random bytes for realistic compression ratios. */
function makeSemiCompressibleBuffer(sizeBytes: number): Buffer {
  const out = Buffer.allocUnsafe(sizeBytes)
  const textPattern = Buffer.from("export const SBX_BENCH_ROW = 'nitro-cow-snapshot-data-payload';\n")
  const half = Math.floor(sizeBytes / 2)
  for (let off = 0; off < half; off += textPattern.length) {
    textPattern.copy(out, off, 0, Math.min(textPattern.length, half - off))
  }
  if (sizeBytes > half) {
    randomBytes(sizeBytes - half).copy(out, half)
  }
  return out
}

export const cowRollbackSuite: LoopbackSuite = {
  name: "cow-rollback",
  description: "Live snapshot zstd-T2 vs gzip-1 compression and in-pod /v1/rollback Tier-1 CoW, Tier-2 delta skip, and full restore",
  cases: [
    "cow.live-snapshot-compression",
    "cow.rollback-tier1-cow",
    "cow.rollback-tier2-delta",
    "cow.rollback-full",
  ],
  async run(ctx: LoopbackRunContext): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const results: BenchmarkCaseResult[] = []

    // 1. Live snapshot compression (ionice/nice zstd -T2 -1 vs gzip -1)
    {
      const scope = new BenchScope()
      try {
        const dir = scope.mkTmpDir("sbx-bench-comp-")
        const targetMiB = ctx.quick ? 16 : 50
        const targetBytes = targetMiB * 1024 * 1024
        const rawTar = join(dir, "rootfs.tar")
        const rawDir = join(dir, "src")
        mkdirSync(rawDir, { recursive: true })
        // Mix compressible text + random entropy chunks (~50% compressible like a real workspace)
        const textBlock = Buffer.from("export const BENCH = 'sbxctl-live-snapshot-data';\n".repeat(400))
        const entropyPool = randomBytes(16384 * 8)
        let written = 0
        let idx = 0
        while (written < targetBytes) {
          const poolOffset = ((idx >> 1) * 16384) % (entropyPool.length - 16384 + 1)
          const chunk = idx % 2 === 0 ? textBlock : entropyPool.subarray(poolOffset, poolOffset + 16384)
          writeFileSync(join(rawDir, `f-${idx}.dat`), chunk)
          written += chunk.length
          idx++
        }
        const tarRes = await runCmd("tar", ["-cf", rawTar, "-C", rawDir, "."], { timeoutMs: 30_000 })
        if (tarRes.status !== 0) throw new Error(`tar creation failed: ${tarRes.stderr}`)
        const tarBytes = statSync(rawTar).size
        const tarMiB = tarBytes / (1024 * 1024)

        ctx.log(`[cow-rollback] benchmarking ${tarMiB.toFixed(1)} MiB snapshot compression (${COMP} vs gzip -1)...`)
        const iters = ctx.quick ? 2 : 3
        const zstdTimes: number[] = []
        const gzipTimes: number[] = []
        let zstdOutSize = 0
        let gzipOutSize = 0

        for (let i = 0; i < iters; i++) {
          const gzOut = join(dir, `out-${i}.gz`)
          const tGz = await runCmd("bash", ["-c", `gzip -1 -c ${JSON.stringify(rawTar)} > ${JSON.stringify(gzOut)}`], { timeoutMs: 30_000 })
          if (tGz.status !== 0) throw new Error(`gzip failed: ${tGz.stderr}`)
          gzipTimes.push(tGz.durationMs)
          gzipOutSize = statSync(gzOut).size

          if (hasZstd) {
            const zstOut = join(dir, `out-${i}.zst`)
            const prefix = hasIonice ? "ionice -c3 nice -n 19 " : "nice -n 19 "
            const tZst = await runCmd("bash", ["-c", `${prefix}zstd -T2 -1 -q -c ${JSON.stringify(rawTar)} > ${JSON.stringify(zstOut)}`], {
              timeoutMs: 30_000,
            })
            if (tZst.status !== 0) throw new Error(`zstd failed: ${tZst.stderr}`)
            zstdTimes.push(tZst.durationMs)
            zstdOutSize = statSync(zstOut).size
          }
        }

        const primaryStats = summarizeLatencies(hasZstd ? zstdTimes : gzipTimes, iters)
        const gzStats = summarizeLatencies(gzipTimes, iters)
        const wallMs = (hasZstd ? zstdTimes : gzipTimes).reduce((a, b) => a + b, 0)
        results.push({
          id: "cow.live-snapshot-compression",
          suite: "cow-rollback",
          mode: "loopback",
          description: `${tarMiB.toFixed(0)} MiB live snapshot (${hasZstd ? "zstd -T2 -1" : "gzip -1"} vs gzip -1)`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: primaryStats,
          throughput: { value: Math.round(((tarMiB * 1000) / Math.max(primaryStats.p50Ms, 0.01)) * 100) / 100, unit: "MiB/s" },
          metrics: {
            rawMiB: Math.round(tarMiB * 100) / 100,
            gzipP50Ms: gzStats.p50Ms,
            ...(hasZstd
              ? {
                  zstdP50Ms: primaryStats.p50Ms,
                  speedupVsGzip: Math.round((gzStats.p50Ms / Math.max(primaryStats.p50Ms, 0.01)) * 100) / 100,
                  zstdRatio: Math.round((tarBytes / Math.max(1, zstdOutSize)) * 100) / 100,
                }
              : {}),
            gzipRatio: Math.round((tarBytes / Math.max(1, gzipOutSize)) * 100) / 100,
          },
          passed: true,
        })
      } finally {
        await scope.dispose()
      }
    }

    // 2, 3, 4. Full PID 1 launch.sh + TLS agent.py in-pod rollback tiers (Tier-1 CoW, Tier-2 delta, Full restore)
    if (!hasPython || !hasCurl || !hasJq) {
      for (const id of ["cow.rollback-tier1-cow", "cow.rollback-tier2-delta", "cow.rollback-full"]) {
        results.push({
          id,
          suite: "cow-rollback",
          mode: "loopback",
          description: "Skipped (requires python3, curl, and jq)",
          wallMs: 0,
          passed: false,
          error: "missing python3/curl/jq",
        })
      }
      return results
    }

    const scope = new BenchScope()
    try {
      const dir = scope.mkTmpDir("sbx-bench-rb-")
      const runDir = join(dir, "run")
      const nitroDir = join(dir, "nitro")
      const snapDir = join(dir, "snap")
      const diskDir = join(dir, "disk")
      const rootDir = join(dir, "root")
      const runtimeDir = join(dir, "runtime")
      const backingDir = join(dir, "backing")
      const procFs = join(dir, "proc-filesystems")
      const shimDir = makeRollbackShimBin(dir, { withBtrfs: true })
      for (const d of [runDir, nitroDir, snapDir, diskDir, rootDir, runtimeDir, backingDir]) {
        mkdirSync(d, { recursive: true })
      }
      writeFileSync(procFs, "nodev\toverlay\n\tbtrfs\n\text4\n")
      writeFileSync(join(runtimeDir, "launch.sh"), readFileSync(LAUNCH_SH))
      chmodSync(join(runtimeDir, "launch.sh"), 0o755)
      writeFileSync(join(runtimeDir, "layer.py"), readFileSync(LAYER_PY))
      writeFileSync(join(runtimeDir, "agent.py"), readFileSync(AGENT_PY))

      const baseMiB = ctx.quick ? 2 : 8
      const deltaKiB = ctx.quick ? 256 : 1024
      ctx.log(`[cow-rollback] booting PID 1 launch.sh + TLS agent.py (${baseMiB} MiB base, ${deltaKiB} KiB delta)...`)

      const basePayload1 = makeSemiCompressibleBuffer(baseMiB * 1024 * 1024)
      const basePayload2 = makeSemiCompressibleBuffer(baseMiB * 1024 * 1024)
      const deltaPayload = makeSemiCompressibleBuffer(deltaKiB * 1024)
      const baseBlob1 = makeArchive({ "upper/base-v1.bin": basePayload1, "upper/base-tag.txt": "base-1\n" })
      const baseBlob2 = makeArchive({ "upper/base-v2.bin": basePayload2, "upper/base-tag.txt": "base-2\n" })
      const deltaBlob = makeArchive({ "upper/delta.bin": deltaPayload, "upper/delta-tag.txt": "delta-2\n" })

      let base1Fetches = 0
      let base2Fetches = 0
      let deltaFetches = 0
      const exitCommits: string[] = []

      const srv = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1")
        if (url.pathname === "/health") {
          res.writeHead(200)
          res.end("ok\n")
          return
        }
        if (url.pathname.startsWith("/presign/")) {
          res.writeHead(404, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ error: "not found" }))
          return
        }
        if (url.pathname === "/upload") {
          req.resume()
          req.on("end", () => {
            res.writeHead(200)
            res.end("{}")
          })
          return
        }
        if (url.pathname === "/commit") {
          if (url.searchParams.get("exit") === "1") exitCommits.push(url.searchParams.get("id") ?? "")
          res.writeHead(200)
          res.end(JSON.stringify({ ok: true }))
          return
        }
        if (url.pathname === "/blobs/base-1.tar.zst") {
          base1Fetches++
          res.writeHead(200, { "Content-Length": String(baseBlob1.length) })
          res.end(baseBlob1)
          return
        }
        if (url.pathname === "/blobs/base-2.tar.zst") {
          base2Fetches++
          res.writeHead(200, { "Content-Length": String(baseBlob2.length) })
          res.end(baseBlob2)
          return
        }
        if (url.pathname === "/blobs/delta-2.tar.zst") {
          deltaFetches++
          res.writeHead(200, { "Content-Length": String(deltaBlob.length) })
          res.end(deltaBlob)
          return
        }
        res.writeHead(404)
        res.end("not found")
      })
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
      scope.onCleanup(() => new Promise<void>((r) => srv.close(() => r())))
      const srvPort = (srv.address() as { port: number }).port
      const agentPort = await pickFreePort()

      const agentToken = "bench-rollback-agent-token"
      const agentTokenHash = createHash("sha256").update(agentToken).digest("hex")
      const env: Record<string, string> = {
        ...(process.env as Record<string, string>),
        PATH: `${shimDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_DISK_DIR: diskDir,
        SBX_ROOT_DIR: rootDir,
        SBX_RUNTIME_DIR: runtimeDir,
        SBX_DISK_BACKING_DIR: backingDir,
        SBX_PROC_FILESYSTEMS: procFs,
        SBX_AGENT_TOKEN_HASH: agentTokenHash,
        SBX_AGENT_LISTEN: "127.0.0.1",
        SBX_AGENT_PORT: String(agentPort),
        SBX_TEST_DISK_FREE_PCT: "75",
      }

      const pid1 = scope.trackChild(
        spawn("bash", [join(runtimeDir, "launch.sh"), "--cold-agent", "1"], {
          env,
          stdio: ["ignore", "pipe", "pipe"],
          detached: true,
        }),
      )
      // Registered AFTER trackChild so LIFO dispose() touches sbx-skip-exit before stopping pid1 (suppresses exit upload).
      scope.onCleanup(() => {
        try {
          writeFileSync(join(runDir, "sbx-skip-exit"), "")
        } catch {
          // ignore if runDir already gone
        }
      })
      await waitForFile(join(runDir, "sbx-standby-disk-ready"))

      const deadline = Date.now() + 8000
      while (Date.now() < deadline) {
        try {
          const h = await httpsAgentRequest({ port: agentPort, method: "GET", path: "/v1/health", token: agentToken })
          if (h.status === 200) break
        } catch {
          // starting
        }
        await Bun.sleep(25)
      }

      const makeBootScript = (gen: string) => `#!/usr/bin/env bash
set -u
printf 'S:booting\\nE:gen:%s\\nS:ready\\n' ${JSON.stringify(gen)} >&"\${SBX_STREAM_FD}"
eval "exec \${SBX_STREAM_FD}>&-"
spid=""
trap '[ -n "$spid" ] && kill "$spid" 2>/dev/null || true; exit 0' TERM INT
while true; do
  sleep 60 &
  spid=$!
  wait "$spid"
done
`

      // Initial claim with base-1
      const claimRes = await httpsAgentRequest({
        port: agentPort,
        method: "POST",
        path: "/v1/claim?stream=1",
        token: agentToken,
        body: JSON.stringify({
          diskMode: "ephemeral",
          diskGib: 1,
          snapshotUrl: `http://127.0.0.1:${srvPort}`,
          token: "snap-tok-0",
          exitId: "exit-boot-0",
          directRestoreJson: JSON.stringify({
            base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst`, sizeBytes: baseBlob1.length },
          }),
          restoreJson: JSON.stringify({ base: { compression: COMP } }),
          restoreMetaJson: JSON.stringify({ has_base: true, base_bytes: baseBlob1.length, has_docker: false, docker_digest: "" }),
          env: { GEN_ENV: "v0" },
          command: ["bash", "/run/sbx/boot.sh"],
          bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript("boot0"), mode: "755" }]])),
        }),
      })
      if (claimRes.status !== 200 || !claimRes.body.includes("S:ready")) {
        throw new Error(`initial claim failed: status=${claimRes.status} body=${claimRes.body}`)
      }

      // Write state & take local CoW live snapshot `snap-cow-1`
      writeFileSync(join(diskDir, "active", "upper", "work.txt"), "state-at-cow-1\n")
      const snapRes = await runCmd("bash", [join(runtimeDir, "launch.sh"), "--snapshot", "snap-cow-1"], { env, timeoutMs: 15_000 })
      if (snapRes.status !== 0) throw new Error(`live --snapshot failed: ${snapRes.stderr}`)

      const rbIters = ctx.quick ? 3 : 5
      const fullIters = ctx.quick ? 2 : 3

      // Tier-1 Local CoW Swap
      const tier1Times: number[] = []
      const tier1FetchesBefore = base1Fetches + base2Fetches + deltaFetches
      const tier1Wall0 = performance.now()
      for (let i = 0; i < rbIters; i++) {
        writeFileSync(join(diskDir, "active", "upper", "work.txt"), `dirty-${i}\n`)
        writeFileSync(join(diskDir, "active", "upper", "ephemeral.txt"), "must-vanish\n")
        const t0 = performance.now()
        const rb = await httpsAgentRequest({
          port: agentPort,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: "nitro:s3:snap-cow-1",
            snapKeyId: "snap-cow-1",
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst` },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript(`t1-${i}`), mode: "755" }]])),
            env: { GEN_ENV: `t1-${i}` },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: `boot-t1-${i}`,
            snapshotToken: `tok-t1-${i}`,
            exitId: `exit-t1-${i}`,
          }),
        })
        tier1Times.push(performance.now() - t0)
        if (rb.status !== 200 || !rb.body.includes("S:ready")) {
          throw new Error(`tier-1 rollback failed (${rb.status}): ${rb.body}`)
        }
        if (
          readFileSync(join(diskDir, "active", "upper", "work.txt"), "utf8") !== "state-at-cow-1\n" ||
          existsSync(join(diskDir, "active", "upper", "ephemeral.txt"))
        ) {
          throw new Error("tier-1 CoW rollback did not revert disk state")
        }
      }
      const tier1Wall = performance.now() - tier1Wall0
      const tier1FetchDelta = base1Fetches + base2Fetches + deltaFetches - tier1FetchesBefore

      // Tier-2 Same-Base Delta Skip
      const tier2Times: number[] = []
      const baseFetchesBeforeT2 = base1Fetches + base2Fetches
      const deltaFetchesBeforeT2 = deltaFetches
      const tier2Wall0 = performance.now()
      for (let i = 0; i < rbIters; i++) {
        const t0 = performance.now()
        const rb = await httpsAgentRequest({
          port: agentPort,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: `nitro:s3:delta-2`,
            snapKeyId: `delta-2`,
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/base-1.tar.zst`, sizeBytes: baseBlob1.length },
              delta: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/delta-2.tar.zst`, sizeBytes: deltaBlob.length },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript(`t2-${i}`), mode: "755" }]])),
            env: { GEN_ENV: `t2-${i}` },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: `boot-t2-${i}`,
            snapshotToken: `tok-t2-${i}`,
            exitId: `exit-t2-${i}`,
          }),
        })
        tier2Times.push(performance.now() - t0)
        if (rb.status !== 200 || !rb.body.includes("S:ready")) {
          throw new Error(`tier-2 rollback failed (${rb.status}): ${rb.body}`)
        }
        if (readFileSync(join(diskDir, "active", "upper", "delta-tag.txt"), "utf8") !== "delta-2\n") {
          throw new Error("tier-2 delta rollback content mismatch")
        }
      }
      const tier2Wall = performance.now() - tier2Wall0
      const tier2BaseFetches = base1Fetches + base2Fetches - baseFetchesBeforeT2
      const tier2DeltaFetches = deltaFetches - deltaFetchesBeforeT2

      // Full restore baseline (alternating base-2 / base-1 so base cache mismatches)
      const fullTimes: number[] = []
      const fullBaseBefore = base1Fetches + base2Fetches
      const fullWall0 = performance.now()
      for (let i = 0; i < fullIters; i++) {
        const useBase2 = i % 2 === 0
        const blobName = useBase2 ? "base-2.tar.zst" : "base-1.tar.zst"
        const blobLen = useBase2 ? baseBlob2.length : baseBlob1.length
        const expectedTag = useBase2 ? "base-2\n" : "base-1\n"
        const t0 = performance.now()
        const rb = await httpsAgentRequest({
          port: agentPort,
          method: "POST",
          path: "/v1/rollback?stream=1",
          token: agentToken,
          body: JSON.stringify({
            snapshotId: `nitro:s3:full-${i}`,
            snapKeyId: `full-${i}`,
            directRestoreJson: {
              base: { compression: COMP, s3Url: `http://127.0.0.1:${srvPort}/blobs/${blobName}`, sizeBytes: blobLen },
            },
            bundleB64: encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: makeBootScript(`full-${i}`), mode: "755" }]])),
            env: { GEN_ENV: `full-${i}` },
            command: ["bash", "/run/sbx/boot.sh"],
            boot: `boot-full-${i}`,
            snapshotToken: `tok-full-${i}`,
            exitId: `exit-full-${i}`,
          }),
        })
        fullTimes.push(performance.now() - t0)
        if (rb.status !== 200 || !rb.body.includes("S:ready")) {
          throw new Error(`full rollback failed (${rb.status}): ${rb.body}`)
        }
        if (readFileSync(join(diskDir, "base", "upper", "base-tag.txt"), "utf8") !== expectedTag) {
          throw new Error("full rollback content mismatch")
        }
      }
      const fullWall = performance.now() - fullWall0
      const fullBaseFetches = base1Fetches + base2Fetches - fullBaseBefore

      const pid1Alive = pid1.exitCode === null
      const t1Stats = summarizeLatencies(tier1Times, rbIters)
      const t2Stats = summarizeLatencies(tier2Times, rbIters)
      const fullStats = summarizeLatencies(fullTimes, fullIters)

      results.push(
        {
          id: "cow.rollback-tier1-cow",
          suite: "cow-rollback",
          mode: "loopback",
          description: `In-pod POST /v1/rollback Tier-1 local btrfs CoW swap (${rbIters}x, 0 fetches)`,
          wallMs: Math.round(tier1Wall * 100) / 100,
          latency: t1Stats,
          metrics: {
            fetches: tier1FetchDelta,
            speedupVsFull: Math.round((fullStats.p50Ms / Math.max(t1Stats.p50Ms, 0.01)) * 100) / 100,
            pid1Alive,
            exitCommits: exitCommits.length,
          },
          passed: pid1Alive && tier1FetchDelta === 0 && exitCommits.length === 0,
          ...(!pid1Alive || tier1FetchDelta !== 0 ? { error: `pid1Alive=${pid1Alive} fetches=${tier1FetchDelta}` } : {}),
        },
        {
          id: "cow.rollback-tier2-delta",
          suite: "cow-rollback",
          mode: "loopback",
          description: `In-pod POST /v1/rollback Tier-2 same-base delta skip (${rbIters}x, ${deltaKiB} KiB delta, ${baseMiB} MiB base skipped)`,
          wallMs: Math.round(tier2Wall * 100) / 100,
          latency: t2Stats,
          metrics: {
            baseFetches: tier2BaseFetches,
            deltaFetches: tier2DeltaFetches,
            speedupVsFull: Math.round((fullStats.p50Ms / Math.max(t2Stats.p50Ms, 0.01)) * 100) / 100,
          },
          passed: pid1Alive && tier2BaseFetches === 0 && tier2DeltaFetches === rbIters,
          ...(tier2BaseFetches !== 0 || tier2DeltaFetches !== rbIters
            ? { error: `expected 0 base and ${rbIters} delta fetches in tier-2, got base=${tier2BaseFetches} delta=${tier2DeltaFetches}` }
            : {}),
        },
        {
          id: "cow.rollback-full",
          suite: "cow-rollback",
          mode: "loopback",
          description: `In-pod POST /v1/rollback full base+delta restore (${fullIters}x, ${baseMiB} MiB base)`,
          wallMs: Math.round(fullWall * 100) / 100,
          latency: fullStats,
          metrics: {
            baseFetches: fullBaseFetches,
            liveSnapMs: Math.round(snapRes.durationMs * 100) / 100,
          },
          passed: pid1Alive && fullBaseFetches === fullIters,
        },
      )
    } finally {
      await scope.dispose()
    }

    return results
  },
}
