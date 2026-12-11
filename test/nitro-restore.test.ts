import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { spawn, spawnSync } from "node:child_process"
import { Effect } from "effect"
import { makeEngine } from "../src/core/engine.ts"
import { encodeCompactPayload } from "../src/core/guest.ts"
import { STATE_DIR } from "../src/core/host.ts"
import type { CoreSettings, ImageSpec, SandboxPlugin } from "../src/core/plugin.ts"
import { Store } from "../src/core/state.ts"
import type { AgentClaimSessionResult, AgentClaimStreamResult, AgentClient } from "../src/providers/nitro/agent-client.ts"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { imageHash, nitroWith, resolveNitroOptions, setInProcessNitroScheduler } from "../src/providers/nitro/index.ts"
import { AGENT_NONCE_ANN, s3SnapshotId } from "../src/providers/nitro/types.ts"
import { generateSelfSignedCa, x509SubjectHash } from "../src/providers/nitro/x509.ts"
import { fakeNitro } from "./fake-nitro.ts"
import { createFakeK8sServer, makeK8sTransport, makeStubProxyAndAgentClients, mkNode, mkStandbyPod, seedSharedProxiesOnFakeK8s } from "./helpers/nitro-cluster.ts"
import {
  COMP,
  DAEMON_BIN,
  GUEST_DIR,
  LAUNCH_SH,
  LAYER_PY,
  createTestScope,
  freePort,
  hasCurl,
  hasJq,
  hasOpenssl,
  hasPython,
  listenHttp,
  makeArchive,
  makeCleanMinimalBin,
  runCmd,
  runPyModule,
  signCache,
  startRangeFakeS3,
  startRustBlobCache,
} from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(async () => {
  await scope.dispose()
})
afterAll(() => {
  rmSync(join(GUEST_DIR, "__pycache__"), { recursive: true, force: true })
})

function makeClaimDirs(dir: string, name: string, withFifo = true) {
  const base = join(dir, name)
  const [runDir, nitroDir, snapDir] = [join(base, "run"), join(base, "nitro"), join(base, "snap")] as const
  for (const d of [runDir, nitroDir, snapDir]) mkdirSync(d, { recursive: true })
  if (withFifo) {
    expect(spawnSync("mkfifo", [join(runDir, "sbx-claim-fifo")]).status).toBe(0)
    writeFileSync(join(runDir, "sbx-standby-disk-ready"), "")
  }
  const env = { ...(process.env as Record<string, string>), SBX_RUN_DIR: runDir, SBX_NITRO_DIR: nitroDir, SBX_SNAPSHOT_DIR: snapDir }
  const claimWithFifo = async (stdin: string) => {
    const reader = spawn("cat", [join(runDir, "sbx-claim-fifo")], { stdio: ["ignore", "pipe", "pipe"] })
    const [res, fifoOut] = await Promise.all([runCmd("bash", [LAUNCH_SH, "--claim"], { env, stdin }), new Response(reader.stdout).text()])
    return { res, fifoOut }
  }
  return { runDir, nitroDir, snapDir, env, claimWithFifo }
}

const writeJson = (dir: string, name: string, payload: unknown): string => {
  const p = join(dir, name)
  writeFileSync(p, JSON.stringify(payload))
  return p
}

describe("Track 4: layer.py concurrent chunk-0 ranged restore and direct manifest mode", () => {
  test.skipIf(!hasPython)(
    "launches chunk 0 concurrently with chunks 1..N and restores direct-restore.json without any snapshot sidecar",
    async () => {
      const dir = scope.mkTmpDir("sbx-layer-dir-")
      const payload = randomBytes(64 * 1024)
      const baseArchive = makeArchive({ "upper/big.bin": payload })
      const overlayArchive = makeArchive({ "tool.txt": "hello-async-overlay" })
      expect(baseArchive.length).toBeGreaterThan(24 * 1024)

      const srv = await startRangeFakeS3(scope, "bkt", { holdChunk0UntilChunk1: true })
      srv.objects.set("base.tar", baseArchive)
      srv.objects.set("overlay.tar", overlayArchive)

      const target1 = join(dir, "direct-url-out")
      const r1 = await runCmd("python3", [
        LAYER_PY, "restore-url", "--url", `${srv.url}/base.tar`, "--compression", COMP,
        "--target-dir", target1, "--size-bytes", String(baseArchive.length), "--range-threshold-bytes", "4096", "--range-chunk-bytes", "8192", "--range-workers", "8",
      ])
      expect(r1.status).toBe(0)
      expect(r1.stderr).toContain("mode=direct_range")
      expect(srv.sawChunk1WhileChunk0Held).toBe(true)
      expect(readFileSync(join(target1, "upper", "big.bin")).equals(payload)).toBe(true)

      const [disk, root] = [join(dir, "disk"), join(dir, "root")]
      mkdirSync(disk, { recursive: true })
      mkdirSync(root, { recursive: true })
      const manifestPath = writeJson(dir, "direct-restore.json", {
        base: { s3Url: `${srv.url}/base.tar`, compression: COMP, sizeBytes: baseArchive.length },
        layers: [{ name: "tools-overlay", phase: "sync", targetDir: "/opt/tools", s3Url: `${srv.url}/overlay.tar`, compression: COMP, sizeBytes: overlayArchive.length }],
      })
      const rSync = await runCmd("python3", [
        LAYER_PY, "restore-direct", "--disk", disk, "--root", root, "--direct-json", manifestPath, "--phase", "sync", "--range-threshold-bytes", "4096", "--range-chunk-bytes", "8192",
      ])
      expect(rSync.status).toBe(0)
      expect(readFileSync(join(disk, "base", "upper", "big.bin")).equals(payload)).toBe(true)
      expect(readFileSync(join(disk, "upper", "opt", "tools", "tool.txt"), "utf8")).toBe("hello-async-overlay")

      for (const badPayload of [
        { layers: [{ name: "legacy-async", phase: "async", targetDir: "/opt/tools", s3Url: `${srv.url}/overlay.tar`, compression: COMP, sizeBytes: overlayArchive.length }] },
        { layers: [{ name: "escape", phase: "sync", targetDir: "/../../etc/evil", s3Url: `${srv.url}/overlay.tar`, compression: COMP, sizeBytes: overlayArchive.length }] },
      ]) {
        const p = writeJson(dir, `bad-${Math.random()}.json`, badPayload)
        expect((await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--root", root, "--direct-json", p, "--phase", "sync"])).status).not.toBe(0)
      }
    },
  )
})

describe("Track 4: launch.sh single-python --claim, fast --sync-ca, direct S3 fallback, and pull-through", () => {
  test.skipIf(!hasPython)(
    "--claim unpacks compact & tar bundles, touches go-* flag, writes egressCaHash, rejects double claim, sanitizes env/SUID, and cleans up on error",
    async () => {
      const dir = scope.mkTmpDir("sbx-claim-t4-")

      // 1. Compact bundle + go-* + egressCaHash + atomic double-claim rejection
      const c1 = makeClaimDirs(dir, "compact")
      const claimJson = JSON.stringify({
        diskMode: "ephemeral", diskGib: 40, token: "secret-tok",
        egressCaCrt: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", egressCaHash: "deadbeef",
        env: { MY_VAR: "hello world" },
        command: ["sh", "-c", "until [ -e /run/sbx/go-b00t99 ]; do sleep 0.01; done; exec /run/sbx/boot.sh"],
        bundleB64: encodeCompactPayload(new Map([
          ["/run/sbx/boot.sh", { content: "#!/bin/sh\necho booted\n", mode: "755" }],
          ["/run/sbx/env.sh", { content: "export FOO=bar\n", mode: "600" }],
          ["/etc/sbx-note", { content: "from-bundle\n", mode: "644" }],
        ])),
      })
      const { res: r1, fifoOut } = await c1.claimWithFifo(claimJson)
      expect(r1.status).toBe(0)
      expect(r1.stderr).toBe("")
      expect(fifoOut).toBe("go\n")
      expect(readFileSync(join(c1.nitroDir, "egress-ca.hash"), "utf8")).toBe("deadbeef")
      expect(statSync(join(c1.snapDir, "token")).mode & 0o777).toBe(0o400)
      expect(statSync(join(c1.runDir, "sbx-bundle", "boot.sh")).mode & 0o777).toBe(0o755)
      expect(statSync(join(c1.runDir, "sbx-bundle", "env.sh")).mode & 0o777).toBe(0o600)
      expect(existsSync(join(c1.runDir, "sbx-bundle", "go-b00t99"))).toBe(true)
      expect(readFileSync(join(c1.runDir, "sbx-bundle-root", "etc", "sbx-note"), "utf8")).toBe("from-bundle\n")
      expect((await runCmd("bash", [LAUNCH_SH, "--claim"], { env: c1.env, stdin: claimJson })).status).toBe(2)

      // 2. Gzipped tar bundleB64 + explicit bootFlag
      const c2 = makeClaimDirs(dir, "tar")
      const tarSrc = join(dir, "tar-src")
      mkdirSync(join(tarSrc, "run", "sbx"), { recursive: true })
      writeFileSync(join(tarSrc, "run", "sbx", "hello.sh"), "#!/bin/sh\necho hi\n")
      chmodSync(join(tarSrc, "run", "sbx", "hello.sh"), 0o755)
      const tarGz = spawnSync("tar", ["-czf", "-", "-C", tarSrc, "run"]).stdout
      const { res: r2 } = await c2.claimWithFifo(JSON.stringify({ command: ["/run/sbx/hello.sh"], bootFlag: "/run/sbx/go-explicit", bundleB64: Buffer.from(tarGz).toString("base64") }))
      expect(r2.status).toBe(0)
      expect(readFileSync(join(c2.runDir, "sbx-bundle", "hello.sh"), "utf8")).toBe("#!/bin/sh\necho hi\n")
      expect(existsSync(join(c2.runDir, "sbx-bundle", "go-explicit"))).toBe(true)

      // 3. Invalid JSON / bad bundleB64 cleanup + env sanitization + SUID strip
      const c3 = makeClaimDirs(dir, "harden")
      const cBadB64 = makeClaimDirs(dir, "badb64b", false)
      for (const [sub, stdin, expected] of [
        [c3, "{not-json", 1],
        [cBadB64, JSON.stringify({ snapshotUrl: "http://secret-snap", token: "secret-tok", bundleB64: "not-valid-base64!!!" }), null],
      ] as const) {
        const res = await runCmd("bash", [LAUNCH_SH, "--claim"], { env: sub.env, stdin })
        if (expected !== null) expect(res.status).toBe(expected)
        else expect(res.status).not.toBe(0)
      }
      expect(existsSync(join(c3.runDir, "sbx-claimed"))).toBe(false)
      expect(existsSync(join(cBadB64.nitroDir, "snapshot-url"))).toBe(false)
      expect(existsSync(join(cBadB64.snapDir, "token"))).toBe(false)

      const { res: rSuid } = await c3.claimWithFifo(
        JSON.stringify({
          env: { GOOD_VAR: "ok", "BAD VAR;id": "evil", "1DIGIT": "bad" },
          command: ["/run/sbx/tool.sh"],
          bundleB64: encodeCompactPayload(new Map([["/run/sbx/tool.sh", { content: "#!/bin/sh\necho ok\n", mode: "4755" }]])),
        }),
      )
      expect(rSuid.status).toBe(0)
      const envSh = readFileSync(join(c3.runDir, "sbx-claim-env.sh"), "utf8")
      expect(envSh).toContain("export GOOD_VAR=ok")
      expect(envSh).not.toContain("BAD VAR")
      expect(envSh).not.toContain("1DIGIT")
      expect(statSync(join(c3.runDir, "sbx-bundle", "tool.sh")).mode & 0o7777).toBe(0o755)
    },
  )

  test.skipIf(!hasOpenssl)(
    "--sync-ca installs with precomputed hash without openssl/python3, skips unchanged cert, blocks symlink escapes, and _sbx_safe_target_dir avoids glob expansion",
    async () => {
      const dir = scope.mkTmpDir("sbx-syncca-t4-")
      const root = join(dir, "root")
      const certsDir = join(root, "etc", "ssl", "certs")
      mkdirSync(certsDir, { recursive: true })
      writeFileSync(join(certsDir, "ca-certificates.crt"), "")

      const ca = generateSelfSignedCa("sbx-t4-ca", { validityDays: 1 })
      const [caKey, caCrt, leafKey, leafCsr, leafCrt] = ["ca.key", "ca.crt", "leaf.key", "leaf.csr", "leaf.crt"].map((f) => join(dir, f)) as [string, string, string, string, string]
      writeFileSync(caKey, ca.caKey, { mode: 0o600 })
      writeFileSync(caCrt, ca.caCert)
      expect(spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", leafKey, "-out", leafCsr, "-subj", "/CN=leaf.local"]).status).toBe(0)
      expect(spawnSync("openssl", ["x509", "-req", "-in", leafCsr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial", "-out", leafCrt, "-days", "1"]).status).toBe(0)
      const hash = ca.caHash

      const { env: minimalEnv } = makeCleanMinimalBin(dir, ["bash", "cat", "chmod", "cmp", "cp", "ln", "mkdir", "mv", "rm", "grep", "ls", "pwd"])
      expect((await runCmd("bash", [LAUNCH_SH, "--sync-ca", root, caCrt, hash], { env: minimalEnv })).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(certsDir, "ca-certificates.crt"), leafCrt]).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", certsDir, leafCrt]).status).toBe(0)

      const mtimeBefore = statSync(join(certsDir, "ca-certificates.crt")).mtimeMs
      expect((await runCmd("bash", [LAUNCH_SH, "--sync-ca", root, caCrt], { env: minimalEnv })).status).toBe(0)
      expect(statSync(join(certsDir, "ca-certificates.crt")).mtimeMs).toBe(mtimeBefore)

      const outsideDir = join(dir, "outside")
      mkdirSync(outsideDir, { recursive: true })
      const outsideTarget = join(outsideDir, "host-ca.crt")
      writeFileSync(outsideTarget, "UNTOUCHED\n")
      const [symRoot, symRoot2] = [join(dir, "sym-root"), join(dir, "sym-root-2")]
      mkdirSync(join(symRoot, "etc", "ssl", "certs"), { recursive: true })
      symlinkSync(outsideTarget, join(symRoot, "etc", "ssl", "certs", "ca-certificates.crt"))
      expect((await runCmd("bash", [LAUNCH_SH, "--sync-ca", symRoot, caCrt, hash])).status).not.toBe(0)
      expect(readFileSync(outsideTarget, "utf8")).toBe("UNTOUCHED\n")

      mkdirSync(join(symRoot2, "etc", "ssl", "certs"), { recursive: true })
      mkdirSync(join(symRoot2, "usr", "local", "share"), { recursive: true })
      writeFileSync(join(symRoot2, "etc", "ssl", "certs", "ca-certificates.crt"), "")
      symlinkSync(outsideDir, join(symRoot2, "usr", "local", "share", "ca-certificates"))
      expect((await runCmd("bash", [LAUNCH_SH, "--sync-ca", symRoot2, caCrt, hash], { env: minimalEnv })).status).toBe(2)
      expect(existsSync(join(outsideDir, "sbx-nitro-egress.crt"))).toBe(false)

      const globBase = join(dir, "glob-base")
      mkdirSync(globBase, { recursive: true })
      writeFileSync(join(globBase, "match1"), "x")
      const rNoGlob = await runCmd("bash", ["-c", `cd ${JSON.stringify(globBase)}\nSBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}\n_sbx_safe_target_dir ${JSON.stringify(globBase)} '*'`], { env: minimalEnv })
      expect(rNoGlob.status).toBe(0)
      expect(rNoGlob.stdout.trim()).toEndWith("/glob-base/*")
    },
  )

  test.skipIf(!hasPython || !hasCurl || !hasJq)(
    "--restore avoids cache health probe, never wipes sibling parts on 404 cliff, falls back directly to layer.py restore-url, and recovers from unreachable blob-cache",
    async () => {
      const dir = scope.mkTmpDir("sbx-restore-t4-")
      const bigBaseData = randomBytes(48 * 1024)
      const baseArchive = makeArchive({ "upper/base-file.bin": bigBaseData })
      const deltaArchive = makeArchive({ "upper/delta-file.txt": "keep-me-intact" })

      let [cacheHealthCalls, snapCalls] = [0, 0]
      const cacheSrv = await listenHttp(scope, (req, _body, res) => {
        const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname
        if (p === "/health") { cacheHealthCalls += 1; return void res.writeHead(200).end("ok\n") }
        if (p === "/blobs/snapshots/delta.tar") return void res.writeHead(200, { "Content-Length": String(deltaArchive.length) }).end(deltaArchive)
        res.writeHead(404).end("miss")
      })
      const snapSrv = await listenHttp(scope, (_req, _b, res) => { snapCalls += 1; res.writeHead(500).end("sidecar disabled") })
      const s3Srv = await startRangeFakeS3(scope, "bkt")
      s3Srv.objects.set("base.tar", baseArchive)
      s3Srv.objects.set("delta.tar", deltaArchive)

      const [disk1, run1, tokenFile] = [join(dir, "disk1"), join(dir, "run1"), join(dir, "token")]
      for (const d of [disk1, run1]) mkdirSync(d, { recursive: true })
      const restoreJson = writeJson(dir, "restore.json", { base: { compression: COMP }, delta: { compression: COMP } })
      writeFileSync(tokenFile, "unused-tok")
      const directJson1 = writeJson(dir, "direct1.json", {
        base: { cacheUrl: `http://127.0.0.1:${cacheSrv.port}/blobs/snapshots/base.tar`, s3Url: `${s3Srv.url}/base.tar`, compression: COMP, sizeBytes: baseArchive.length },
        delta: { cacheUrl: `http://127.0.0.1:${cacheSrv.port}/blobs/snapshots/delta.tar`, s3Url: `${s3Srv.url}/delta.tar`, compression: COMP, sizeBytes: deltaArchive.length },
      })
      const env1 = { ...(process.env as Record<string, string>), SBX_RUN_DIR: run1, SBX_RANGE_THRESHOLD_BYTES: "4096", SBX_RANGE_CHUNK_BYTES: "8192" }
      const r1 = await runCmd("bash", [LAUNCH_SH, "--restore", disk1, restoreJson, `http://127.0.0.1:${snapSrv.port}`, tokenFile, LAYER_PY, directJson1], { env: env1 })
      expect(r1.status).toBe(0)
      expect(cacheHealthCalls).toBe(0)
      expect(snapCalls).toBe(0)
      expect(r1.stderr).toContain("part=base mode=direct_range")
      expect(r1.stderr).toContain("part=delta mode=cache")
      expect(readFileSync(join(disk1, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
      expect(readFileSync(join(disk1, "upper", "delta-file.txt"), "utf8")).toBe("keep-me-intact")

      // Unreachable pullThrough blob-cache falls back to direct S3 range restore
      const deadPort = await freePort()
      const exp = Math.floor(Date.now() / 1000) + 300
      const bKey = "snapshots/pt-base.tar"
      const s3Url = `${s3Srv.url}/base.tar`
      const directDead = writeJson(dir, "direct-dead.json", {
        pullThrough: true,
        base: { cacheUrl: `http://127.0.0.1:${deadPort}/blobs/${bKey}?exp=${exp}&sig=${signCache("s", "GET", bKey, exp)}`, s3Url, cacheWarmUrl: `http://127.0.0.1:${deadPort}/warm/${bKey}?exp=${exp}&sig=${signCache("s", "WARM", bKey, exp, s3Url)}`, compression: COMP, sizeBytes: baseArchive.length },
      })
      const diskDead = join(dir, "disk-dead")
      const rDead = await runCmd("bash", [LAUNCH_SH, "--restore", diskDead, restoreJson, "", tokenFile, LAYER_PY, directDead], { env: env1 })
      expect(rDead.status).toBe(0)
      expect(rDead.stderr).toContain("part=base mode=direct_range")
      expect(readFileSync(join(diskDead, "base", "upper", "base-file.bin")).equals(bigBaseData)).toBe(true)
    },
  )
})

describe("PR 3 & PR #65 audit hardening regressions", () => {
  test.skipIf(!hasPython)(
    "layer.py blocks symlink escape, aborts on ignored Range 200 and corrupt archives, validates Content-Range/async normalization, preserves hardlinks/modes & live $ROOT on error",
    async () => {
      const dir = scope.mkTmpDir("sbx-pr3-layer-")
      const [disk, root, outside] = [join(dir, "disk"), join(dir, "root"), join(dir, "outside")]
      for (const d of [join(disk, "upper"), root, outside]) mkdirSync(d, { recursive: true })

      let corruptLargeHits = 0
      const corruptLargeBody = Buffer.alloc(1024 * 1024, 0x58)
      const corruptBody = Buffer.from("definitely-not-a-valid-compressed-tar-archive-0123456789abcdef")
      const archBytes = makeArchive({ "hello.txt": "layer-pr65-ok\n" })
      const srv = await listenHttp(scope, (req, _body, res) => {
        const p = new URL(req.url ?? "/", "http://127.0.0.1").pathname
        const range = String(req.headers.range || "")
        if (p === "/ignored.tar") {
          if (range === "bytes=0-4095") res.writeHead(206, { "Content-Range": "bytes 0-4095/16384", "Content-Length": "4096" }).end(Buffer.alloc(4096, 0x41))
          else res.writeHead(200, { "Content-Length": "16384" }).end(Buffer.alloc(16384, 0x42))
        } else if (p === "/cl.tar") {
          corruptLargeHits += 1
          res.writeHead(200, { "Content-Length": String(corruptLargeBody.length) }).end(corruptLargeBody)
        } else if (p === "/err500.tar") {
          res.writeHead(500).end("upstream error")
        } else if (p === "/missing_cr") {
          res.writeHead(206, { "Content-Length": "4" }).end("abcd")
        } else if (p === "/bad_total") {
          res.writeHead(206, { "Content-Range": "bytes 0-3/999", "Content-Length": "4" }).end("abcd")
        } else if (p === "/oversized") {
          res.writeHead(206, { "Content-Range": "bytes 0-3/10", "Content-Length": "6" }).end("abcdef")
        } else if (p === "/ignore_range_200") {
          res.writeHead(200, { "Content-Length": String(archBytes.length) }).end(archBytes)
        } else {
          res.writeHead(200, { "Content-Length": String(corruptBody.length) }).end(corruptBody)
        }
      })

      // 1. Symlink escape in disk/upper/opt -> outside
      symlinkSync(outside, join(disk, "upper", "opt"))
      const symManifest = writeJson(dir, "sym-manifest.json", {
        layers: [{ name: "sym-escape", phase: "sync", targetDir: "/opt/evil", s3Url: `http://127.0.0.1:${srv.port}/x.tar`, compression: COMP, sizeBytes: 64 }],
      })
      const rSym = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--root", root, "--direct-json", symManifest, "--phase", "sync"])
      expect(rSym.status).not.toBe(0)
      expect(rSym.stderr).toContain("escapes root")
      expect(existsSync(join(outside, "evil"))).toBe(false)

      // 2. Ignored Range 200, corrupt stream, large corrupt BrokenPipe (0 retries), root-base non-clobber, & live $ROOT preservation on 500
      const rIgnored = await runCmd("python3", [LAYER_PY, "restore-url", "--url", `http://127.0.0.1:${srv.port}/ignored.tar`, "--compression", COMP, "--target-dir", join(dir, "ig"), "--size-bytes", "16384", "--range-threshold-bytes", "1024", "--range-chunk-bytes", "4096", "--range-workers", "2"])
      expect(rIgnored.status).not.toBe(0)
      expect(rIgnored.stderr).toContain("Range ignored")

      const rCorrupt = await runCmd("python3", [LAYER_PY, "restore-url", "--url", `http://127.0.0.1:${srv.port}/corrupt.tar`, "--compression", COMP, "--target-dir", join(dir, "corrupt"), "--size-bytes", String(corruptBody.length)])
      expect(rCorrupt.status).not.toBe(0)
      expect(rCorrupt.stderr).toContain("decompress")

      const rCorruptLarge = await runCmd("python3", [LAYER_PY, "restore-url", "--url", `http://127.0.0.1:${srv.port}/cl.tar`, "--compression", COMP, "--target-dir", join(dir, "cl"), "--size-bytes", String(corruptLargeBody.length), "--range-threshold-bytes", String(corruptLargeBody.length * 2)])
      expect(rCorruptLarge.status).not.toBe(0)
      expect(rCorruptLarge.stderr).toContain("decompress")
      expect(corruptLargeHits).toBe(1)

      const rootBaseDisk = join(dir, "root-base-disk")
      mkdirSync(join(rootBaseDisk, "upper"), { recursive: true })
      mkdirSync(join(rootBaseDisk, "docker"), { recursive: true })
      writeFileSync(join(rootBaseDisk, "upper", "keep-u.txt"), "u\n")
      writeFileSync(join(rootBaseDisk, "docker", "keep-d.txt"), "d\n")
      const rRootBase = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", rootBaseDisk, "--direct-json", writeJson(dir, "rb.json", { layers: [{ name: "base", phase: "sync", targetDir: "/", s3Url: `http://127.0.0.1:${srv.port}/corrupt.tar`, compression: COMP, sizeBytes: corruptBody.length }] }), "--phase", "sync"])
      expect(rRootBase.status).not.toBe(0)
      expect(readFileSync(join(rootBaseDisk, "upper", "keep-u.txt"), "utf8")).toBe("u\n")
      expect(readFileSync(join(rootBaseDisk, "docker", "keep-d.txt"), "utf8")).toBe("d\n")

      const [liveRoot, liveDisk] = [join(dir, "live-root"), join(dir, "live-disk")]
      for (const d of [join(liveRoot, "workspace"), join(liveRoot, "etc"), liveDisk]) mkdirSync(d, { recursive: true })
      writeFileSync(join(liveRoot, "workspace", "keep-me.txt"), "precious-data\n")
      writeFileSync(join(liveRoot, "etc", "passwd"), "root:x:0:0::/root:/bin/bash\n")
      const failS3 = writeJson(dir, "fail-s3.json", { layers: [{ name: "broken-layer", phase: "sync", targetDir: "/workspace", s3Url: `http://127.0.0.1:${srv.port}/err500.tar`, compression: COMP, sizeBytes: 1024 }] })
      const rLiveFail = await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", liveDisk, "--root", liveRoot, "--direct-json", failS3, "--phase", "sync"])
      expect(rLiveFail.status).not.toBe(0)
      expect(rLiveFail.stderr).not.toContain("FileNotFoundError")
      expect(readFileSync(join(liveRoot, "workspace", "keep-me.txt"), "utf8")).toBe("precious-data\n")
      expect(readFileSync(join(liveRoot, "etc", "passwd"), "utf8")).toBe("root:x:0:0::/root:/bin/bash\n")

      // 3. targetDir="/" preserves sibling files on launch.sh --restore
      const baseDisk = join(dir, "base-root-disk")
      mkdirSync(join(baseDisk, "upper"), { recursive: true })
      writeFileSync(join(baseDisk, "keep.txt"), "keep-me\n")
      const rootArch = makeArchive({ "base/upper/inroot.txt": "base-in-root\n" })
      const rootS3 = await startRangeFakeS3(scope, "bkt-root")
      rootS3.objects.set("rootbase.tar", rootArch)
      const tok = join(dir, "tok")
      writeFileSync(tok, "tok")
      const rSyncRoot = await runCmd(
        "bash",
        [LAUNCH_SH, "--restore", baseDisk, writeJson(dir, "brs.json", { base: { compression: COMP } }), "", tok, LAYER_PY, writeJson(dir, "br.json", { layers: [{ name: "base", phase: "sync", targetDir: "/", cacheUrl: `${rootS3.url}/missing`, s3Url: `${rootS3.url}/rootbase.tar`, compression: COMP, sizeBytes: rootArch.length }] })],
        { env: { ...(process.env as Record<string, string>), SBX_DISK_DIR: baseDisk } },
      )
      expect(rSyncRoot.status).toBe(0)
      expect(readFileSync(join(baseDisk, "keep.txt"), "utf8")).toBe("keep-me\n")
      expect(readFileSync(join(baseDisk, "base", "upper", "inroot.txt"), "utf8")).toBe("base-in-root\n")

      // 4. merge preserves hardlinks & 0o555 dirs; python unit checks Content-Range & malformed async layers
      const [mDisk, mDest] = [join(dir, "merge-disk"), join(dir, "merge-dest")]
      mkdirSync(join(mDisk, "base", "upper", "ro"), { recursive: true })
      mkdirSync(join(mDisk, "upper", "ro"), { recursive: true })
      writeFileSync(join(mDisk, "base", "upper", "ro", "hl-a"), "shared-inode\n")
      linkSync(join(mDisk, "base", "upper", "ro", "hl-a"), join(mDisk, "base", "upper", "ro", "hl-b"))
      writeFileSync(join(mDisk, "upper", "ro", "from-delta.txt"), "added\n")
      chmodSync(join(mDisk, "base", "upper", "ro"), 0o555)
      chmodSync(join(mDisk, "upper", "ro"), 0o555)
      try {
        expect((await runCmd("python3", [LAYER_PY, "merge", "--disk", mDisk, "--dest", mDest])).status).toBe(0)
        expect(statSync(join(mDest, "upper", "ro", "hl-a")).ino).toBe(statSync(join(mDest, "upper", "ro", "hl-b")).ino)
        expect(statSync(join(mDest, "upper", "ro")).mode & 0o777).toBe(0o555)
      } finally {
        for (const p of [join(mDisk, "base", "upper", "ro"), join(mDisk, "upper", "ro"), join(mDest, "upper", "ro")]) {
          try { chmodSync(p, 0o755) } catch {}
        }
      }

      const layerUnit = await runPyModule(
        `import layer, os, tempfile
for bad in [{"layers": [{"name": "x", "phase": "async", "compression": "zstd"}]}, {"layers": [{"name": "", "phase": "async", "s3Url": "http://x"}]}, {"layers": ["not-a-dict"]}, {"layers": [{"name": "dup", "phase": "async", "s3Url": "http://x"}, {"name": "dup", "phase": "async", "s3Url": "http://y"}]}]:
    try: layer._normalize_direct_layers(bad, "/tmp", "/tmp"); raise AssertionError(bad)
    except ValueError: pass
base = f"http://127.0.0.1:{${srv.port}}"
for bm in ("missing_cr", "bad_total", "oversized"):
    try: layer._fetch_url_range(f"{base}/{bm}", 0, 3, connect_timeout=2.0, read_timeout=2.0, total_size=10); raise AssertionError(bm)
    except RuntimeError: pass
with tempfile.TemporaryDirectory() as od:
    layer.restore_direct_url(f"{base}/ignore_range_200", ${JSON.stringify(COMP)}, od, part="base", size_bytes=${archBytes.length}, range_threshold=1, range_chunk=${Math.max(1, Math.floor(archBytes.length / 2))})
    assert open(os.path.join(od, "hello.txt")).read() == "layer-pr65-ok\\n"
print("LY_OK")`,
      )
      expect(layerUnit.status, layerUnit.stderr).toBe(0)
      expect(layerUnit.stdout.trim()).toBe("LY_OK")
    },
  )

  test.skipIf(!hasPython)(
    "layer.py drains >64 KiB tar stderr without deadlock, preserves tail errors, and excludes security.selinux",
    async () => {
      const dir = scope.mkTmpDir("sbx-selinux-drain-")
      const fakeBin = join(dir, "fake-bin")
      mkdirSync(fakeBin, { recursive: true })
      writeFileSync(
        join(fakeBin, "tar"),
        `#!/usr/bin/env python3
import os, sys
if "--version" in sys.argv[1:]: print("tar (GNU tar) 1.34"); sys.exit(0)
while sys.stdin.buffer.read(65536): pass
for _ in range(1600): sys.stderr.buffer.write(b"tar: setxattrat: Cannot set 'security.selinux' extended attribute for file 'x': Operation not permitted\\n")
rc = int(os.environ.get("FAKE_TAR_RC", "0"))
if rc != 0: sys.stderr.buffer.write(b"tar: FATAL_END_MARKER: Error is not recoverable: exiting now\\n")
sys.stderr.buffer.flush(); sys.exit(rc)
`,
        { mode: 0o755 },
      )
      const smallB64 = makeArchive({ "a.txt": "ok\n" }).toString("base64")
      const fakeRes = await runPyModule(
        `import base64, io, layer, os, threading
layer._TAR_XATTR_ARGS = None
assert layer._tar_xattr_args() == ["--xattrs", "--xattrs-include=*", "--xattrs-exclude=security.selinux"]
small_buf = bytearray(); layer._drain_stream(io.BytesIO(b"hello world"), small_buf, limit=64)
assert bytes(small_buf) == b"hello world"
r_fd, w_fd = os.pipe()
big_payload = b"HEAD_PREFIX:" + b"W" * 131072 + b":FINAL_FATAL_TAIL_ERROR\\n"
def w():
    with os.fdopen(w_fd, "wb") as wf:
        for i in range(0, len(big_payload), 4096): wf.write(big_payload[i:i+4096])
t = threading.Thread(target=w); t.start()
big_buf = bytearray()
with os.fdopen(r_fd, "rb") as rf: layer._drain_stream(rf, big_buf, limit=1024)
t.join(timeout=5)
assert len(big_buf) == 1024 and big_buf.startswith(b"HEAD_PREFIX:") and b"...[stderr truncated]..." in big_buf and big_buf.endswith(b":FINAL_FATAL_TAIL_ERROR\\n")
copied, orig = {}, {k: getattr(os, k, None) for k in ("listxattr", "getxattr", "setxattr")}
try:
    os.listxattr = lambda p, follow_symlinks=False: ["security.selinux", "trusted.overlay.opaque", "user.keep"]
    os.getxattr = lambda p, k, follow_symlinks=False: b"val-" + k.encode()
    os.setxattr = lambda p, k, v, follow_symlinks=False: copied.__setitem__(k, v)
    layer._copy_xattrs("/src", "/dst")
finally:
    for k, v in orig.items():
        if v is None: delattr(os, k)
        else: setattr(os, k, v)
assert copied == {"trusted.overlay.opaque": b"val-trusted.overlay.opaque", "user.keep": b"val-user.keep"}
arch = base64.b64decode(${JSON.stringify(smallB64)})
p1 = layer._start_extract_pipeline(${JSON.stringify(COMP)}, ${JSON.stringify(join(dir, "out-ok"))})
p1.decomp.stdin.write(arch); layer._finish_extract_pipeline("ok-many", p1)
os.environ["FAKE_TAR_RC"] = "2"
p2 = layer._start_extract_pipeline(${JSON.stringify(COMP)}, ${JSON.stringify(join(dir, "out-err"))})
p2.decomp.stdin.write(arch)
try: layer._finish_extract_pipeline("err", p2); raise AssertionError("expected RuntimeError")
except RuntimeError as e: assert "exit 2" in str(e) and "FATAL_END_MARKER" in str(e), str(e)`,
        { env: { PATH: `${fakeBin}:${process.env.PATH ?? ""}` } },
      )
      expect(fakeRes.stderr).toBe("")
      expect(fakeRes.status).toBe(0)
    },
  )

  test.skipIf(!hasPython || process.platform !== "linux")(
    "real GNU tar restore-url and launch.sh _sbx_tar_extract / archive creation exclude security.selinux and survive >64 KiB xattr warnings",
    async () => {
      const dir = scope.mkTmpDir("sbx-real-selinux-")
      const [heavyTarPath, selinuxOnlyTarPath, metaOut] = [join(dir, "heavy.tar.comp"), join(dir, "selinux.tar"), join(dir, "xattr-support.json")]
      const genPy = `
import io, json, os, subprocess, sys, tarfile
probe, user_xattr_ok = sys.argv[4], False
try:
    open(probe, "wb").write(b"p"); os.setxattr(probe, "user.probe", b"1")
    user_xattr_ok = os.getxattr(probe, "user.probe") == b"1"
except OSError: pass
json.dump({"user_xattr_ok": user_xattr_ok}, open(sys.argv[3], "w"))
def make_tar(n, prefix, qx):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for i in range(n):
            ti = tarfile.TarInfo(f"{prefix}{i:04d}" if prefix == "f" else f"{prefix}{i:02d}"); ti.size, ti.mode = 3, 0o644
            h = {"SCHILY.xattr.security.selinux": "system_u:object_r:container_file_t:s0:c1,c2"}
            if qx: h["SCHILY.xattr.com.apple.quarantine"] = "0083;1234;Safari;"
            if i == 0: h["SCHILY.xattr.user.keep"] = "yes"
            ti.pax_headers = h; tf.addfile(ti, io.BytesIO(b"ok\\n" if prefix == "f" else b"hi\\n"))
    return buf.getvalue()
comp_cmd = ["zstd", "-T0", "-1", "-c"] if ${JSON.stringify(COMP)} == "zstd" else ["gzip", "-1", "-c"]
open(sys.argv[1], "wb").write(subprocess.run(comp_cmd, input=make_tar(900, "f", True), capture_output=True, check=True).stdout)
open(sys.argv[2], "wb").write(make_tar(10, "s", False))`
      expect((await runCmd("python3", ["-c", genPy, heavyTarPath, selinuxOnlyTarPath, metaOut, join(dir, "probe")])).status).toBe(0)
      const { user_xattr_ok: userXattrOk } = JSON.parse(readFileSync(metaOut, "utf8")) as { user_xattr_ok: boolean }
      const heavyBytes = readFileSync(heavyTarPath)
      const s3 = await startRangeFakeS3(scope, "bkt-heavy")
      s3.objects.set("heavy.tar", heavyBytes)

      const [outLayer, outLaunch, srcDir] = [join(dir, "out-layer"), join(dir, "out-launch"), join(dir, "src-create")]
      expect((await runCmd("python3", [LAYER_PY, "restore-url", "--url", `${s3.url}/heavy.tar`, "--compression", COMP, "--target-dir", outLayer, "--size-bytes", String(heavyBytes.length), "--range-threshold-bytes", "1024", "--range-chunk-bytes", "4096"])).status).toBe(0)
      expect(readFileSync(join(outLayer, "f0899"), "utf8")).toBe("ok\n")

      const tarSnippet = `SBX_LAUNCH_LIB_ONLY=1 source ${JSON.stringify(LAUNCH_SH)}`
      mkdirSync(outLaunch, { recursive: true })
      const rLaunchExtract = await runCmd("bash", ["-c", `${tarSnippet}\n_sbx_tar_extract ${JSON.stringify(outLaunch)}`], { stdin: readFileSync(selinuxOnlyTarPath) })
      expect(rLaunchExtract.stderr).toBe("")
      expect(rLaunchExtract.status).toBe(0)

      for (const samplePath of [join(outLayer, "f0000"), join(outLaunch, "s00")]) {
        expect((await runCmd("python3", ["-c", `import os, sys\nx = os.listxattr(sys.argv[1], follow_symlinks=False)\nassert "security.selinux" not in x\nif ${userXattrOk ? "True" : "False"}: assert os.getxattr(sys.argv[1], "user.keep", follow_symlinks=False) == b"yes"`, samplePath])).status).toBe(0)
      }

      mkdirSync(srcDir, { recursive: true })
      const rCreate = await runCmd("python3", ["-c", `import io, os, subprocess, sys, tarfile\nsrc = os.path.join(sys.argv[1], "f"); open(src, "wb").write(b"snap\\n")\nif ${userXattrOk ? "True" : "False"}: os.setxattr(src, "user.keep", b"yes")\ntry: os.setxattr(src, "security.selinux", b"system_u:object_r:container_file_t:s0\\x00")\nexcept OSError: sys.exit(0)\nout = subprocess.run(["bash", "-c", sys.argv[2] + '\\ntar "\${_SBX_TAR_XATTRS[@]}" --numeric-owner -cf - -C "$1" f', "bash", sys.argv[1]], capture_output=True, check=True)\npax = tarfile.open(fileobj=io.BytesIO(out.stdout), mode="r:").getmembers()[0].pax_headers\nassert "SCHILY.xattr.security.selinux" not in pax\nif ${userXattrOk ? "True" : "False"}: assert pax.get("SCHILY.xattr.user.keep") == "yes"`, srcDir, tarSnippet])
      expect(rCreate.stderr).toBe("")
      expect(rCreate.status).toBe(0)
    },
  )
})

describe("Item 2B: unpackedBytes metadata, disk fit preflight, and ENOSPC fail-fast", () => {
  test.skipIf(!hasPython)(
    "layer.py plan/merge unpackedBytes + check-fit/restore exit 28 + ENOSPC SIGPIPE",
    async () => {
      const dir = scope.mkTmpDir("sbx-item2b-")
      const planDisk = join(dir, "plan-disk")
      const [upper, dockerDir, baseUpper, dest] = [join(planDisk, "upper"), join(planDisk, "docker"), join(planDisk, "base", "upper"), join(dir, "merged")]
      for (const d of [join(upper, "work"), join(upper, "tmp"), dockerDir, baseUpper]) mkdirSync(d, { recursive: true })
      writeFileSync(join(upper, "work", "a.bin"), Buffer.alloc(1200, 0x61))
      linkSync(join(upper, "work", "a.bin"), join(upper, "work", "a-hardlink.bin"))
      writeFileSync(join(upper, "tmp", "scratch.bin"), Buffer.alloc(9000, 0x74))
      writeFileSync(join(dockerDir, "layer.tar"), Buffer.alloc(750, 0x64))
      writeFileSync(join(baseUpper, "base.txt"), Buffer.alloc(500, 0x62))
      const planRes = await runCmd("python3", [LAYER_PY, "plan", "--disk", planDisk, "--upper-dir", upper, "--docker-dir", dockerDir, "--shell"])
      expect(planRes.status).toBe(0)
      expect(planRes.stdout).toContain("SBX_UPPER_BYTES=1200\n")
      expect(planRes.stdout).toContain("SBX_DOCKER_BYTES=750\n")
      const bytesOut = join(dir, "merged.bytes")
      expect((await runCmd("python3", [LAYER_PY, "merge", "--disk", planDisk, "--upper-dir", upper, "--dest", dest, "--bytes-file", bytesOut])).status).toBe(0)
      expect(readFileSync(bytesOut, "utf8").trim()).toBe("1700")

      const blob = makeArchive({ "upper/file.txt": "hello\n" })
      const s3 = await startRangeFakeS3(scope, "bkt-fit")
      s3.objects.set("snap.tar", blob)
      const disk = join(dir, "fit-disk")
      mkdirSync(disk, { recursive: true })
      const hugeBytes = 100 * 1024 * 1024 * 1024 * 1024
      const tooBigDirect = writeJson(dir, "too-big.json", { base: { s3Url: `${s3.url}/snap.tar`, compression: COMP, sizeBytes: blob.length, unpackedBytes: hugeBytes } })
      const restoreJson = writeJson(dir, "fit-restore.json", { base: { compression: COMP, unpackedBytes: hugeBytes } })
      const tok = join(dir, "tok")
      writeFileSync(tok, "tok")

      for (const [bin, args, env, checkStderr] of [
        ["python3", [LAYER_PY, "check-fit", "--disk", disk, "--direct-json", tooBigDirect, "--phase", "sync"], undefined, true],
        ["python3", [LAYER_PY, "check-fit", "--disk", disk, "--restore-json", restoreJson], undefined, false],
        ["python3", [LAYER_PY, "restore-direct", "--disk", disk, "--direct-json", tooBigDirect, "--phase", "sync"], undefined, false],
        ["bash", [LAUNCH_SH, "--restore", disk, restoreJson, "", tok, LAYER_PY, tooBigDirect], { ...(process.env as Record<string, string>), SBX_RUN_DIR: join(dir, "run"), SBX_RESTORE_RETURN_ON_ERR: "1" }, false],
      ] as const) {
        const res = await runCmd(bin, args, env ? { env } : {})
        expect(res.status).toBe(28)
        if (checkStderr) expect(res.stderr).toContain("raise [nitro] disk_gib")
      }
      expect(s3.getCount).toBe(0)

      const fitsDirect = writeJson(dir, "fits.json", { base: { s3Url: `${s3.url}/snap.tar`, compression: COMP, sizeBytes: blob.length, unpackedBytes: 1024 } })
      expect((await runCmd("python3", [LAYER_PY, "check-fit", "--disk", disk, "--direct-json", fitsDirect])).status).toBe(0)
      expect((await runCmd("python3", [LAYER_PY, "restore-direct", "--disk", disk, "--direct-json", fitsDirect, "--phase", "sync"])).status).toBe(0)
      expect(readFileSync(join(disk, "base", "upper", "file.txt"), "utf8")).toBe("hello\n")

      const pyRes = await runPyModule(
        `import layer, os
class FakeStat:
    def __init__(self, d): self.st_dev, self.st_mode = d, 0o040755
class FakeVfs:
    def __init__(self, a): self.f_bavail, self.f_frsize = a, 4096
orig_stat, orig_statvfs = os.stat, os.statvfs
try:
    os.stat = lambda p, *a, **k: FakeStat(1 if "backing" in str(p) else 2)
    os.statvfs = lambda p: FakeVfs(100) if "backing" in str(p) else FakeVfs(10_000)
    assert layer._disk_available_bytes(${JSON.stringify(disk)}, "/tmp/backing") == 100 * 4096
finally: os.stat, os.statvfs = orig_stat, orig_statvfs

class FakeProc:
    def __init__(self, rc): self._rc, self.stdin, self.stderr = rc, None, None
    def wait(self): return self._rc
pipe = layer._ExtractPipeline(FakeProc(141), FakeProc(2))
pipe.tar_err.extend(b"tar: big.bin: Cannot write: No space left on device\\n")
try: layer._finish_extract_pipeline("test-enospc", pipe); raise AssertionError("expected DiskFullError")
except layer.DiskFullError as e: assert "ran out of disk space" in str(e)

s3_called = False
def fail_s3(*a, **k): global s3_called; s3_called = True
def cache_enospc(*a, **k): raise layer.DiskFullError("full")
orig_s, orig_d = layer._stream_url_to_tar, layer.restore_direct_url
try:
    layer._stream_url_to_tar, layer.restore_direct_url = cache_enospc, fail_s3
    owned = ${JSON.stringify(join(dir, "owned-clean"))}
    os.makedirs(owned, exist_ok=True); open(os.path.join(owned, "partial"), "wb").write(b"x")
    try:
        layer._restore_direct_layer({"name": "base", "phase": "sync", "target_dir": owned, "owned_dir": owned, "cache_url": "http://127.0.0.1:1/c", "s3_url": "http://127.0.0.1:1/s", "cache_warm_url": "", "pull_through": False, "compression": "zstd", "size_bytes": 100}, range_threshold=1024, range_chunk=1024, range_workers=1, read_timeout=5.0)
        raise AssertionError("expected DiskFullError")
    except layer.DiskFullError:
        assert not s3_called and os.listdir(owned) == []
finally: layer._stream_url_to_tar, layer.restore_direct_url = orig_s, orig_d

# PR #99: sync_lazy_layers uses 0o600, 404 cache miss skips _clean_owned_dir, delta runs before custom layers, fallback_to_proxy checks s3_reachable
import io, json, threading
lazy_dir = os.path.join(${JSON.stringify(dir)}, "lazy-sync")
os.makedirs(lazy_dir, exist_ok=True)
d_json = os.path.join(lazy_dir, "direct.json")
out_json = os.path.join(lazy_dir, "lazy.json")
open(d_json, "w").write(json.dumps({"base": {"format": "rafs", "cacheUrl": "http://127.0.0.1:9/b.rafs", "s3Url": "https://example.com/b.rafs", "sizeBytes": 100}}))
layer.sync_lazy_layers(d_json, out_json)
assert (os.stat(out_json).st_mode & 0o777) == 0o600

owned_404 = os.path.join(${JSON.stringify(dir)}, "owned-404")
os.makedirs(owned_404, exist_ok=True); open(os.path.join(owned_404, "keep"), "wb").write(b"ok")
called_404 = []
def cache_404(*a, **k): raise layer.HttpStatusError(404, "miss")
def rec_s3(*a, **k): called_404.append("s3")
orig_s2, orig_d2 = layer._stream_url_to_tar, layer.restore_direct_url
try:
    layer._stream_url_to_tar, layer.restore_direct_url = cache_404, rec_s3
    layer._restore_direct_layer({"name": "delta", "phase": "sync", "target_dir": os.path.dirname(owned_404), "owned_dir": owned_404, "cache_url": "http://127.0.0.1:1/c", "s3_url": "http://127.0.0.1:1/s", "cache_warm_url": "", "pull_through": False, "compression": "zstd", "size_bytes": 10}, range_threshold=1024, range_chunk=1024, range_workers=1, read_timeout=5.0)
    assert called_404 == ["s3"] and open(os.path.join(owned_404, "keep"), "rb").read() == b"ok"
finally: layer._stream_url_to_tar, layer.restore_direct_url = orig_s2, orig_d2

order = []
orig_rdl = layer._restore_direct_layer
try:
    def stub_rdl(l, **kw): order.append(l["name"])
    layer._restore_direct_layer = stub_rdl
    m_json = os.path.join(lazy_dir, "order.json")
    open(m_json, "w").write(json.dumps({"delta": {"s3Url": "http://x/d.tar.zst", "compression": "zstd"}, "layers": [{"name": "custom1", "s3Url": "http://x/c.tar.zst", "compression": "zstd", "targetDir": "/app"}]}))
    layer.restore_direct_manifest(${JSON.stringify(join(dir, "order-disk"))}, m_json, workers=4)
    assert order == ["delta", "custom1"], order
finally: layer._restore_direct_layer = orig_rdl

proxy_called = []
orig_sc, orig_put, orig_px = layer._sidecar_json, layer._put_bytes_with_retry, layer._proxy_upload_stream
try:
    def stub_sc(m, u, path, tok, **kw):
        if "/presign/upload/init" in path:
            return 200, {"partUrls": {"1": "http://s3/p1", "2": "http://s3/p2"}, "partSizeBytes": 30}
        return 404, {"error": "not found"}
    p1_fail, p2_ok = threading.Event(), threading.Event()
    def race_put(u, data, ct, **kw):
        if u.endswith("/p2"):
            p2_ok.set()
            return ("etag2", 0)
        p2_ok.wait(1.0)
        raise ConnectionError("p1 failed after p2 set s3_reachable")
    layer._sidecar_json = stub_sc
    layer._put_bytes_with_retry = race_put
    layer._proxy_upload_stream = lambda *a, **k: (proxy_called.append(True), 0)[1]
    tok_f = os.path.join(lazy_dir, "tok"); open(tok_f, "w").write("tok")
    try:
        layer.upload_stream("http://127.0.0.1:9", tok_f, "snap-race", "zstd", "upper", part_size_bytes=30, workers=2, stdin_stream=io.BytesIO(b"a" * 30 + b"b" * 30))
        raise AssertionError("expected ConnectionError")
    except ConnectionError:
        assert not proxy_called
finally: layer._sidecar_json, layer._put_bytes_with_retry, layer._proxy_upload_stream = orig_sc, orig_put, orig_px`,
      )
      expect(pyRes.stderr).toBe("")
      expect(pyRes.status).toBe(0)
    },
  )
})

describe("Cross-track integration: Seam C (engine -> Nitro warm-standby -> launch.sh --claim) & Seam D (cluster.ts direct-restore.json -> launch.sh -> Rust blob-cache HMAC)", () => {
  const TEST_IMAGE: ImageSpec = { base: "debian:bookworm-slim", steps: [{ id: "base", order: 0, commands: ["RUN echo ok"] }] }
  const TEST_SETTINGS: CoreSettings = {
    cpu: 2, memoryMiB: 4096, timeoutHours: 1, idleMinutes: 30, keepSnapshots: 2,
    git: { name: "Test", email: "test@example.com" }, welcome: { enabled: false, prompt: "" },
    repos: [], repoPanes: {}, image: [], ports: [], preview: {},
  }

  test.skipIf(!hasPython || !hasOpenssl)(
    "Seam C: engine.up() -> Nitro warm-standby getCompactBundle -> launch.sh --claim unpacks bundle & go-* flag and skips uploadCompact",
    async () => {
      setInProcessNitroScheduler(null)
      const dir = scope.mkTmpDir("sbx-seam-c-")
      const { runDir, nitroDir, snapDir } = makeClaimDirs(dir, "pod")
      const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`

      const srv = createFakeK8sServer({
        initialNodes: [mkNode("node-c", { images: [img], internalIp: "10.88.0.1" })],
        initialPods: [
          mkStandbyPod("standby-c1", {
            nodeName: "node-c", image: img, uid: "uid-standby-c1", resourceVersion: "11",
            expires: new Date(Date.now() + 300_000).toISOString(), podIP: "10.88.0.10",
            annotations: { [AGENT_NONCE_ANN]: "nonce-seam-c" },
          }),
        ],
      })
      scope.add(() => srv.stop())
      const { egressCaHash } = seedSharedProxiesOnFakeK8s(srv, { nodeNames: ["node-c"], nodeInternalIp: "10.88.0.1", blobCacheSvcIp: "172.20.88.2" })

      const clusterName = `seam-c-${Date.now()}`
      const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
      scope.add(() => {
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
      })

      const execCommands: string[] = []
      const fifoReader = runCmd("bash", ["-c", `cat "${join(runDir, "sbx-claim-fifo")}"`])
      const claimEnv = { ...process.env, SBX_RUN_DIR: runDir, SBX_NITRO_DIR: nitroDir, SBX_SNAPSHOT_DIR: snapDir }
      const { sharedProxyClient } = makeStubProxyAndAgentClients()
      const stubAgentClient = {
        claimWithSession: async (_target: any, opts: { readonly claim: Record<string, unknown>; readonly onLine?: (l: string) => void }): Promise<AgentClaimSessionResult> => {
          expect((await runCmd("bash", [LAUNCH_SH, "--claim"], { stdin: JSON.stringify(opts.claim), env: claimEnv })).status).toBe(0)
          return { status: 200, topology: "direct", sessionRegistered: true, agentStarted: true, done: (async () => { opts.onLine?.("E:ssh:ready"); opts.onLine?.("S:ready") })() }
        },
        claimStream: async (_target: any, payload: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => {
          expect((await runCmd("bash", [LAUNCH_SH, "--claim"], { stdin: JSON.stringify(payload), env: claimEnv })).status).toBe(0)
          return { status: 200, topology: "direct", done: (async () => { onLine("E:ssh:ready"); onLine("S:ready") })() }
        },
        start: async () => ({ ok: true }), invalidateTunnel: () => {}, close: () => {},
      } as unknown as AgentClient

      const transport = makeK8sTransport(srv, fakeNitro(), {
        sharedProxyClient,
        agentClient: stubAgentClient,
        onAwsFetch: (url) => (url.startsWith("https://secretsmanager.") ? { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify({ token: "tok-val" }) }), body: null } : null),
        execWs: async (wsUrl) => {
          const cmds = new URL(wsUrl).searchParams.getAll("command")
          execCommands.push(cmds[cmds.length - 1] ?? "")
          return { code: 0, stdout: "", stderr: "" }
        },
      })
      const providerDef = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport, imageBuilder: { ensure: async () => img } })
      const samplePlugin: SandboxPlugin = {
        id: "sample", kind: "tool",
        sandbox: () => ({ egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer ${token}" }, secret: "egress-tok" }] }),
        guest: () => ({ files: [{ path: "/run/sbx/custom.txt", content: "from-engine-compact-bundle\n", mode: "644" }], steps: [{ kind: "boot", order: 55, name: "sample", script: "#!/bin/sh\necho hi\n" }] }),
      }
      const engine = await Effect.runPromise(
        makeEngine({ name: "nitro-c", base: "nitro-c", dir, source: dir, provider: providerDef, providers: [providerDef], plugins: [samplePlugin], settings: TEST_SETTINGS, shared: false }, new Store(":memory:")).pipe(Effect.provide(providerDef.layer)),
      )
      const events: string[] = []
      await Effect.runPromise(engine.up("warm-e2e", { open: false, onBootEvent: (ev) => void events.push(ev) }))

      expect((await fifoReader).stdout).toBe("go\n")
      expect(existsSync(join(runDir, "sbx-bundle-ready"))).toBe(true)
      expect(readFileSync(join(runDir, "sbx-bundle", "custom.txt"), "utf8")).toBe("from-engine-compact-bundle\n")
      expect(readFileSync(join(runDir, "sbx-bundle", "boot.d", "55-sample.sh"), "utf8")).toBe("#!/bin/sh\necho hi\n")
      const claimCmd = JSON.parse(readFileSync(join(runDir, "sbx-claim-command.json"), "utf8")) as string[]
      const flagMatch = /\/run\/sbx\/(go-[0-9a-f]+)/.exec(claimCmd.join(" "))
      expect(flagMatch).not.toBeNull()
      expect(existsSync(join(runDir, "sbx-bundle", flagMatch![1]!))).toBe(true)
      expect(readFileSync(join(nitroDir, "egress-ca.hash"), "utf8")).toBe(x509SubjectHash("sbx-egress-ca"))
      expect(readFileSync(join(nitroDir, "egress-ca.hash"), "utf8")).toBe(egressCaHash)
      expect(execCommands.some((c) => c.includes("bash -s"))).toBe(false)
      expect(events).toEqual(["created", "ssh:ready"])
    },
  )

  test.skipIf(!DAEMON_BIN || !hasPython || !hasCurl || !hasJq || !hasOpenssl)(
    "Seam D: cluster.ts direct-restore.json -> launch.sh --restore pull-through passes Rust blob-cache Mode 2 HMAC and extracts base/delta/docker to exact overlay dirs",
    async () => {
      setInProcessNitroScheduler(null)
      const dir = scope.mkTmpDir("sbx-seam-d-")
      const baseBlob = makeArchive({ "upper/base.txt": "from-base-layer\n" })
      const deltaBlob = makeArchive({ "upper/delta.txt": "from-delta-layer\n" })
      const dockerBlob = makeArchive({ "docker/containers.json": '{"ok":true}\n' })
      const s3Origin = await startRangeFakeS3(scope, "seam-d-bkt")
      s3Origin.objects.set("snapshots/base-d1.tar.zst", baseBlob)
      s3Origin.objects.set("snapshots/delta-d1.tar.zst", deltaBlob)
      s3Origin.objects.set("snapshots/docker-d1.tar.zst", dockerBlob)

      const hmacKey = "seam-d-real-hmac-key"
      const bc = await startRustBlobCache(scope, dir, { cache_dir: join(dir, "cache"), max_bytes: 128 * 1024 * 1024, hmac_key: hmacKey })

      const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
      const k8sServer = createFakeK8sServer({ initialNodes: [mkNode("node-d", { images: [img], internalIp: "10.88.0.1" })] })
      scope.add(() => k8sServer.stop())
      seedSharedProxiesOnFakeK8s(k8sServer, { nodeNames: ["node-d"], nodeInternalIp: "10.88.0.1", blobCacheKey: hmacKey, blobCacheSvcIp: "172.20.88.2" })

      const clusterName = `seam-d-${Date.now()}`
      const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
      scope.add(() => {
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
      })

      const snapId = `snap-d-${Date.now()}`
      const manifest = {
        version: 2, kind: "delta", id: snapId, image: img, arch: "arm64", compression: COMP,
        dataKey: "snapshots/delta-d1.tar.zst", sizeBytes: deltaBlob.length,
        base: { id: "base-d1", dataKey: "snapshots/base-d1.tar.zst", compression: COMP, sizeBytes: baseBlob.length },
        dockerKey: "snapshots/docker-d1.tar.zst", dockerCompression: COMP, dockerSizeBytes: dockerBlob.length,
        sandbox: "sbx-seam-d", createdAt: new Date().toISOString(),
      }
      let capturedDirectRestoreJson = ""
      const { sharedProxyClient } = makeStubProxyAndAgentClients()
      const stubAgentClient = {
        claimStream: async (_target: any, payload: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => {
          capturedDirectRestoreJson = String(payload.directRestoreJson ?? "")
          return { status: 200, topology: "direct", done: (async () => { onLine("S:ready") })() }
        },
        invalidateTunnel: () => {}, close: () => {},
      } as unknown as AgentClient

      const transport = makeK8sTransport(k8sServer, fakeNitro(), {
        sharedProxyClient,
        agentClient: stubAgentClient,
        onAwsFetch: (url) => (url.includes(".s3.") && url.includes(`snapshots/${snapId}.json`) ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null } : null),
      })
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
      const rawAws = createAwsServices(cfg, transport)
      const aws = { ...rawAws, presignS3Get: async (_bucket: string, key: string) => `${s3Origin.url}/${key}?X-Amz-Signature=deadbeef&X-Amz-Expires=300` }
      const cluster = createCluster(cfg, aws, createImageBuilder(cfg, aws, transport), transport)
      await cluster.create({ name: "sbx-seam-d", image: { snapshot: s3SnapshotId(snapId) }, cpu: 2, memoryMiB: 4096, timeoutSeconds: 0, command: ["sleep", "infinity"], spec: { env: {}, sidecars: [], egress: [] } }, () => {})

      expect(capturedDirectRestoreJson.length).toBeGreaterThan(20)
      const directPath = join(dir, "direct-restore.json")
      writeFileSync(directPath, capturedDirectRestoreJson.replaceAll("http://172.20.88.2:8081", bc.base))
      const restorePath = writeJson(dir, "restore.json", { base: { compression: COMP }, delta: { compression: COMP }, docker: { compression: COMP } })
      const tokenPath = join(dir, "token")
      writeFileSync(tokenPath, "tok")

      const disk1 = join(dir, "disk-1")
      const r1 = await runCmd("bash", [LAUNCH_SH, "--restore", disk1, restorePath, "", tokenPath, LAYER_PY, directPath])
      expect(r1.status).toBe(0)
      expect(r1.stderr).toContain("part=base mode=pull_through")
      expect(r1.stderr).toContain("part=delta mode=pull_through")
      expect(r1.stderr).toContain("part=docker mode=pull_through")
      expect(bc.stdout() + bc.stderr()).not.toContain("forbidden")
      expect(readFileSync(join(disk1, "base", "upper", "base.txt"), "utf8")).toBe("from-base-layer\n")
      expect(readFileSync(join(disk1, "upper", "delta.txt"), "utf8")).toBe("from-delta-layer\n")
      expect(readFileSync(join(disk1, "docker", "containers.json"), "utf8")).toBe('{"ok":true}\n')
      expect(existsSync(join(disk1, "delta"))).toBe(false)
      expect(existsSync(join(disk1, "docker", "docker"))).toBe(false)
      const s3AfterFirst = s3Origin.getCount
      expect(s3AfterFirst).toBeGreaterThanOrEqual(3)

      const disk2 = join(dir, "disk-2")
      expect((await runCmd("bash", [LAUNCH_SH, "--restore", disk2, restorePath, "", tokenPath, LAYER_PY, directPath])).status).toBe(0)
      expect(s3Origin.getCount).toBe(s3AfterFirst)
    },
  )
})
