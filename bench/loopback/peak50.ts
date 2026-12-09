import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type Server } from "node:http"
import { join, resolve } from "node:path"
import { STATE_DIR } from "../../src/core/host.ts"
import type { ImageSpec, SandboxSpec } from "../../src/core/plugin.ts"
import {
  type AgentClaimStreamResult,
  type AgentClient,
  type AgentTarget,
  type SharedProxyClient,
  type SharedProxyResponse,
} from "../../src/providers/nitro/agent-client.ts"
import { createAwsServices, generateEphemeralCa } from "../../src/providers/nitro/aws.ts"
import { createCluster } from "../../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../../src/providers/nitro/images.ts"
import { imageHash, resolveNitroOptions, setInProcessNitroScheduler } from "../../src/providers/nitro/index.ts"
import { NitroSchedulerRegistry, type KubeObject } from "../../src/providers/nitro/scheduler.ts"
import { AGENT_NONCE_ANN, defaultNitroTransport, type NitroTransport } from "../../src/providers/nitro/types.ts"
import { BenchScope, hasPython, sampleProcessesRssMiB, signAdminHeaders, waitReadyJson, waitReadyPort } from "../lib/proc.ts"
import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const BLOB_CACHE_PY = join(GUEST_DIR, "blob-cache.py")
const SNAPSHOT_DAEMON_PY = join(GUEST_DIR, "snapshot-daemon.py")

const TEST_IMAGE: ImageSpec = {
  base: "debian:bookworm-slim",
  steps: [{ id: "base", order: 1, commands: ["RUN echo peak50"] }],
}

const TEST_SPEC: SandboxSpec = { env: {}, egress: [], sidecars: [] }

function generateTlsKeyPair(dir: string) {
  const ca = generateEphemeralCa("bench-p50-ca")
  const keyPath = join(dir, "k8s.key")
  const caCrtPath = join(dir, "k8s-ca.crt")
  const caKeyPath = join(dir, "k8s-ca.key")
  const csrPath = join(dir, "k8s.csr")
  const extPath = join(dir, "k8s.ext")
  writeFileSync(caCrtPath, ca.caCert)
  writeFileSync(caKeyPath, ca.caKey)
  writeFileSync(extPath, "subjectAltName=IP:127.0.0.1\n")
  const gen = Bun.spawnSync(
    ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", keyPath, "-subj", "/CN=127.0.0.1", "-out", csrPath],
    { stdout: "pipe", stderr: "pipe" },
  )
  if (gen.exitCode !== 0) throw new Error(`openssl req failed: ${gen.stderr.toString()}`)
  const sign = Bun.spawnSync(
    ["openssl", "x509", "-req", "-in", csrPath, "-CA", caCrtPath, "-CAkey", caKeyPath, "-CAcreateserial", "-days", "1", "-extfile", extPath],
    { stdout: "pipe", stderr: "pipe" },
  )
  if (sign.exitCode !== 0) throw new Error(`openssl x509 failed: ${sign.stderr.toString()}`)
  return { caCert: ca.caCert, cert: sign.stdout.toString(), key: readFileSync(keyPath, "utf8") }
}

async function createPeakClusterHarness(
  scope: BenchScope,
  opts: { readonly standbyCount: number; readonly coldScheduleDelayMs?: number },
) {
  const dir = scope.mkTmpDir("sbx-bench-p50-")
  const tls = generateTlsKeyPair(dir)
  const adminKey = randomBytes(32).toString("hex")
  const agentMasterKey = randomBytes(32).toString("hex")

  const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
  const imgTag = `sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
  const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
  const launchShSrc = readFileSync(join(GUEST_DIR, "launch.sh"), "utf8")
  const layerPySrc = readFileSync(join(GUEST_DIR, "layer.py"), "utf8")
  const agentPySrc = readFileSync(join(GUEST_DIR, "agent.py"), "utf8")
  const sbximgPySrc = readFileSync(join(GUEST_DIR, "sbximg.py"), "utf8")
  const lazyfsCSrc = readFileSync(join(GUEST_DIR, "lazyfs", "sbx-lazyfs.c"), "utf8")
  const lazyfsHSrc = readFileSync(join(GUEST_DIR, "lazyfs", "sbximg_format.h"), "utf8")
  const runtimeCfgHash = createHash("sha256")
    .update(`${launchShSrc}\0${layerPySrc}\0${agentPySrc}\0${sbximgPySrc}\0${lazyfsCSrc}\0${lazyfsHSrc}`)
    .digest("hex")
    .slice(0, 12)

  const objects = new Map<string, KubeObject>()
  const putObj = (plural: string, ns: string, obj: KubeObject) => {
    objects.set(`${plural}/${ns}/${obj.metadata.name}`, obj)
  }

  for (let n = 0; n < 5; n++) {
    const nodeName = `node-p50-${n}`
    putObj("nodes", "", {
      kind: "Node",
      metadata: { name: nodeName, labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": "us-west-2a" } },
      spec: {},
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        addresses: [{ type: "InternalIP", address: `10.40.0.${10 + n}` }],
        allocatable: { cpu: "64", memory: "256Gi", pods: "110" },
        images: [{ names: [imgUri] }],
      },
    })
  }
  putObj("secrets", "sbx", { kind: "Secret", metadata: { name: "sbx-node-proxy-auth", namespace: "sbx" }, data: { token: Buffer.from(adminKey).toString("base64") } })
  putObj("secrets", "sbx", { kind: "Secret", metadata: { name: "sbx-agent-master", namespace: "sbx" }, data: { token: Buffer.from(agentMasterKey).toString("base64") } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-snapshot", namespace: "sbx" }, spec: { clusterIP: "172.20.80.10" } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-edge", namespace: "sbx" }, spec: { clusterIP: "172.20.80.11" } })
  for (let n = 0; n < 5; n++) {
    const nodeName = `node-p50-${n}`
    putObj("pods", "sbx", {
      kind: "Pod",
      metadata: { name: `sbx-snapshot-proxy-n${n}`, namespace: "sbx", uid: `uid-sp-${n}`, resourceVersion: String(10 + n), labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
      spec: { nodeName },
      status: { phase: "Running", podIP: `10.40.1.${10 + n}`, containerStatuses: [{ ready: true, state: { running: {} } }] },
    })
    putObj("pods", "sbx", {
      kind: "Pod",
      metadata: { name: `sbx-node-proxy-n${n}`, namespace: "sbx", uid: `uid-np-${n}`, resourceVersion: String(20 + n), labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
      spec: { nodeName },
      status: { phase: "Running", podIP: `10.40.1.${20 + n}`, containerStatuses: [{ ready: true, state: { running: {} } }] },
    })
  }

  const now = Date.now()
  for (let i = 1; i <= opts.standbyCount; i++) {
    const name = `warm-p50-${String(i).padStart(2, "0")}`
    const thirdOctet = 10 + Math.floor(i / 250)
    const fourthOctet = ((i - 1) % 250) + 1
    putObj("pods", "sbx", {
      kind: "Pod",
      metadata: {
        name,
        namespace: "sbx",
        uid: `uid-${name}`,
        resourceVersion: String(20 + i),
        creationTimestamp: new Date(now - (opts.standbyCount - i) * 1000).toISOString(),
        labels: {
          "sbxctl.dev/app": "sbx",
          "sbxctl.dev/role": "standby",
          "sbxctl.dev/image-hash": imgHash,
          "sbxctl.dev/arch": "arm64",
          "sbxctl.dev/cpu": "2",
          "sbxctl.dev/mem": "4096",
          "sbxctl.dev/disk-gib": "30",
          "sbxctl.dev/standby-cfg": runtimeCfgHash,
        },
        annotations: {
          "sbxctl.dev/expires": new Date(now + 300_000).toISOString(),
          [AGENT_NONCE_ANN]: `nonce-${i}`,
        },
      },
      spec: { activeDeadlineSeconds: 90000, nodeName: `node-p50-${(i - 1) % 5}` },
      status: {
        phase: "Running",
        podIP: `10.40.${thirdOctet}.${fourthOctet}`,
        startTime: new Date(now - (opts.standbyCount - i) * 1000).toISOString(),
        containerStatuses: [{ ready: true, state: { running: {} } }],
      },
    })
  }

  let rv = 500
  let seqIp = 1
  const podWatchControllers: Array<ReadableStreamDefaultController<Uint8Array>> = []
  const enc = new TextEncoder()
  const emitPodWatchEvent = (type: "ADDED" | "MODIFIED" | "DELETED", object: KubeObject) => {
    const line = enc.encode(`${JSON.stringify({ type, object })}\n`)
    for (const ctrl of [...podWatchControllers]) {
      try {
        ctrl.enqueue(line)
      } catch {
        // stream closed
      }
    }
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    idleTimeout: 120,
    tls: { cert: tls.cert, key: tls.key },
    async fetch(httpReq) {
      const url = new URL(httpReq.url)
      const parts = url.pathname.split("/").filter(Boolean)
      const isNamespaced = parts.includes("namespaces")
      const nsIdx = parts.indexOf("namespaces")
      const plural = isNamespaced ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
      const name = isNamespaced ? parts[nsIdx + 3] : parts[3]

      if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
        return new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              if (plural === "pods" && !url.searchParams.get("fieldSelector")) {
                podWatchControllers.push(controller)
              }
            },
          }),
          { status: 200 },
        )
      }
      if (httpReq.method === "GET" && !name) {
        const prefix = isNamespaced ? `${plural}/sbx/` : `${plural}//`
        const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o)
        return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
      }
      if (httpReq.method === "GET" && name) {
        const found = objects.get(`${plural}/${isNamespaced ? "sbx" : ""}/${name}`)
        return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
      }
      if (httpReq.method === "POST") {
        const obj = JSON.parse(await httpReq.text()) as KubeObject
        const postRv = ++rv
        obj.metadata.resourceVersion = String(postRv)
        obj.metadata.uid ??= `uid-${obj.metadata.name}-${postRv}`
        if (plural === "pods") {
          obj.status = { phase: "Pending", containerStatuses: [] }
          const podName = String(obj.metadata.name)
          const postSnapshot = structuredClone(obj)
          objects.set(`pods/sbx/${podName}`, obj)
          const delay = opts.coldScheduleDelayMs ?? 25
          // Deliver MODIFIED Running at rv+1 BEFORE delayed POST response returns Pending at older rv (triggers RV race!).
          setTimeout(() => {
            const cur = objects.get(`pods/sbx/${podName}`)
            if (!cur) return
            const ipNum = seqIp++
            cur.spec.nodeName ??= `node-p50-${ipNum % 5}`
            cur.metadata.resourceVersion = String(++rv)
            cur.status = {
              phase: "Running",
              podIP: `10.41.${Math.floor(ipNum / 250)}.${(ipNum % 250) + 1}`,
              containerStatuses: [{ ready: true, state: { running: {} } }],
            }
            emitPodWatchEvent("MODIFIED", structuredClone(cur))
          }, delay)
          await Bun.sleep(delay + 3)
          return Response.json(postSnapshot, 201)
        }
        objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
        return Response.json(obj, 201)
      }
      if (httpReq.method === "PATCH" && name) {
        const cur = objects.get(`${plural}/sbx/${name}`)
        if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
        const body = JSON.parse(await httpReq.text()) as unknown
        if (Array.isArray(body)) {
          for (const op of body as Array<{ op: string; path: string; value?: unknown }>) {
            if (op.op === "replace" || op.op === "add") {
              if (op.path.startsWith("/metadata/labels/")) {
                cur.metadata.labels ??= {}
                cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
              } else if (op.path.startsWith("/metadata/annotations/")) {
                cur.metadata.annotations ??= {}
                cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
              }
            }
          }
        }
        cur.metadata.resourceVersion = String(++rv)
        if (plural === "pods") emitPodWatchEvent("MODIFIED", structuredClone(cur))
        return Response.json(cur)
      }
      if (httpReq.method === "DELETE" && name) {
        objects.delete(`${plural}/sbx/${name}`)
        return Response.json({ kind: "Status", status: "Success" })
      }
      return Response.json({ kind: "List", items: [] })
    },
  })
  scope.onCleanup(() => server.stop(true))

  const claimedIps = new Set<string>()
  let claimAttempts = 0
  let conflict409s = 0
  const mockAgentClient = {
    claimStream: async (target: AgentTarget, _payload: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => {
      claimAttempts++
      await Bun.sleep(5)
      if (claimedIps.has(target.podIp)) {
        conflict409s++
        return { status: 409, topology: "direct" }
      }
      claimedIps.add(target.podIp)
      return {
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          onLine("S:ready")
        })(),
      }
    },
    invalidateTunnel: () => {},
    close: () => {},
  } as unknown as AgentClient

  const mockSharedProxyClient = {
    putSession: async (): Promise<SharedProxyResponse> => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
    deleteSession: async (): Promise<SharedProxyResponse> => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
    patchEdgePerson: async (): Promise<SharedProxyResponse> => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
    bulkSessions: async (): Promise<SharedProxyResponse> => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
  } as unknown as SharedProxyClient

  const clusterName = `bench-p50-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
  const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
  scope.onCleanup(() => {
    setInProcessNitroScheduler(null)
    for (const suffix of [".kubeconfig", ".token", ".shared-proxies.json", ".blob-cache.json"]) {
      rmSync(`${ownPrefix}${suffix}`, { force: true })
    }
  })

  const transport: NitroTransport = {
    ...defaultNitroTransport,
    sleep: async () => {},
    sharedProxyClient: mockSharedProxyClient,
    agentClient: mockAgentClient,
    exec: async (cmd, args) => {
      if (cmd === "aws" && args[0] === "configure") {
        return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAP50", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
      }
      if (cmd === "aws" && args[0] === "ecr" && args[1] === "describe-images") {
        return { code: 0, stdout: JSON.stringify({ imageDetails: [{ imageTags: [imgTag] }] }), stderr: "" }
      }
      return { code: 0, stdout: "{}", stderr: "" }
    },
    fetch: async (url, init) => {
      if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
      if (url.startsWith("https://sts.")) {
        return {
          status: 200,
          headers: new Headers(),
          text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:p</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
          body: null,
        }
      }
      if (url.startsWith("https://eks.")) {
        return {
          status: 200,
          headers: new Headers(),
          text: async () =>
            JSON.stringify({
              cluster: {
                status: "ACTIVE",
                version: "1.37",
                endpoint: `https://127.0.0.1:${server.port}`,
                certificateAuthority: { data: Buffer.from(tls.caCert).toString("base64") },
              },
            }),
          body: null,
        }
      }
      return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
    },
  }

  const reg = new NitroSchedulerRegistry({ standbyLeaseTtlMs: 15_000 })
  scope.onCleanup(() => reg.stop())
  setInProcessNitroScheduler(reg)

  const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
  const awsSvc = createAwsServices(cfg, transport)
  const imgBuilder = createImageBuilder(cfg, awsSvc, transport)
  const cluster = createCluster(cfg, awsSvc, imgBuilder, transport)
  const clusterKey = `us-west-2:${clusterName}:sbx`
  await cluster.loadSharedProxyInfo()
  reg.updateSnapshot(
    clusterKey,
    [...objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
    [...objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
  )

  return {
    cluster,
    getStats: () => ({ claimAttempts, conflict409s, claimedCount: claimedIps.size }),
  }
}

export interface UploadedS3Part {
  readonly sha256: string
  readonly size: number
}

export interface UploadedS3Object {
  readonly sha256: string
  readonly size: number
  readonly parts?: ReadonlyArray<UploadedS3Part>
}

export function verifyUploadedS3Object(obj: UploadedS3Object | undefined, payload: Buffer, fullSha256: string): boolean {
  if (!obj || obj.size !== payload.length) return false
  if (!obj.parts) return obj.sha256 === fullSha256
  let offset = 0
  for (const part of obj.parts) {
    if (part.size < 0 || offset + part.size > payload.length) return false
    const sliceSha = createHash("sha256").update(payload.subarray(offset, offset + part.size)).digest("hex")
    if (sliceSha !== part.sha256) return false
    offset += part.size
  }
  return offset === payload.length
}

export async function startStreamingHashFakeS3(scope: BenchScope, bucket: string) {
  const objects = new Map<string, UploadedS3Object>()
  const multiparts = new Map<
    string,
    { readonly key: string; readonly partHashes: Map<number, { etag: string; sha256: string; size: number }> }
  >()
  let mpSeq = 0

  const srv: Server = createServer((req: IncomingMessage, res) => {
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
    const prefix = `/${bucket}/`
    const key = parsed.pathname.startsWith(prefix) ? decodeURIComponent(parsed.pathname.slice(prefix.length)) : parsed.pathname.slice(1)
    const sha = createHash("sha256")
    const md5 = createHash("md5")
    let size = 0
    let metaBuf: Buffer[] | null = req.method === "POST" ? [] : null

    req.on("data", (chunk: Buffer) => {
      size += chunk.length
      if (metaBuf) metaBuf.push(chunk)
      else {
        sha.update(chunk)
        md5.update(chunk)
      }
    })
    req.on("end", () => {
      if (req.method === "HEAD") {
        const obj = objects.get(key)
        if (!obj) {
          res.writeHead(404)
          res.end()
          return
        }
        res.writeHead(200, { "Content-Length": String(obj.size) })
        res.end()
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploads")) {
        mpSeq++
        const uploadId = `mp-${mpSeq}`
        multiparts.set(uploadId, { key, partHashes: new Map() })
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
        return
      }
      if (req.method === "PUT" && parsed.searchParams.has("uploadId")) {
        const uploadId = parsed.searchParams.get("uploadId")!
        const pnum = Number(parsed.searchParams.get("partNumber") ?? "1")
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end("no upload")
          return
        }
        const etag = `"${md5.digest("hex")}"`
        mp.partHashes.set(pnum, { etag, sha256: sha.digest("hex"), size })
        res.writeHead(200, { ETag: etag })
        res.end()
        return
      }
      if (req.method === "POST" && parsed.searchParams.has("uploadId")) {
        const uploadId = parsed.searchParams.get("uploadId")!
        const mp = multiparts.get(uploadId)
        if (!mp) {
          res.writeHead(404)
          res.end("no upload")
          return
        }
        const orderedParts = [...mp.partHashes.entries()]
          .sort((a, b) => a[0] - b[0])
          .map(([, part]) => ({ sha256: part.sha256, size: part.size }))
        const total = orderedParts.reduce((acc, p) => acc + p.size, 0)
        objects.set(mp.key, { sha256: "multipart", size: total, parts: orderedParts })
        multiparts.delete(uploadId)
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end("<CompleteMultipartUploadResult/>")
        return
      }
      if (req.method === "PUT") {
        objects.set(key, { sha256: sha.digest("hex"), size })
        res.writeHead(200, { ETag: `"${md5.digest("hex")}"` })
        res.end()
        return
      }
      res.writeHead(404)
      res.end()
    })
  })
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()))
  scope.onCleanup(() => new Promise<void>((res) => srv.close(() => res())))
  const port = (srv.address() as { port: number }).port
  return { endpoint: `http://127.0.0.1:${port}`, objects }
}

export const peak50Suite: LoopbackSuite = {
  name: "peak50",
  description: "Peak-50 warm-standby burst (0x 409s), cold-burst @ 25ms scheduling (0 hangs), and streaming writeback RSS",
  cases: [
    "peak50.warm-standby-burst",
    "peak50.cold-burst",
    "peak50.sleep-writeback-rss",
  ],
  async run(ctx: LoopbackRunContext): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const results: BenchmarkCaseResult[] = []
    const burstN = ctx.concurrency > 0 ? ctx.concurrency : ctx.quick ? 20 : 50

    // 1. Warm-standby burst
    {
      const scope = new BenchScope()
      try {
        ctx.log(`[peak50] running ${burstN}-way concurrent warm-standby burst...`)
        const h = await createPeakClusterHarness(scope, { standbyCount: burstN })
        const latencies: number[] = []
        let failed = 0
        const wall0 = performance.now()
        const outcomes = await Promise.all(
          Array.from({ length: burstN }, async (_, i) => {
            const t0 = performance.now()
            try {
              const r = await h.cluster.create(
                {
                  name: `p50-w-${String(i + 1).padStart(2, "0")}`,
                  image: { spec: TEST_IMAGE },
                  cpu: 2,
                  memoryMiB: 4096,
                  timeoutSeconds: 3600,
                  command: ["bash", "-c", "sleep 60"],
                  spec: TEST_SPEC,
                  getCompactBundle: async () => "H4sIAAAAAAAA/burst",
                },
                () => {},
              )
              latencies.push(performance.now() - t0)
              return r.pod
            } catch {
              failed++
              return null
            }
          }),
        )
        const wallMs = performance.now() - wall0
        const uniquePods = new Set(outcomes.filter(Boolean)).size
        const stats = h.getStats()
        const passed = failed === 0 && uniquePods === burstN && stats.conflict409s === 0
        results.push({
          id: "peak50.warm-standby-burst",
          suite: "peak50",
          mode: "loopback",
          description: `${burstN}-way concurrent cluster.create() warm-standby claims`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: summarizeLatencies(latencies, burstN),
          throughput: { value: Math.round(((uniquePods * 1000) / wallMs) * 100) / 100, unit: "sbx/s" },
          metrics: {
            conflict409s: stats.conflict409s,
            claimAttempts: stats.claimAttempts,
            claimedPods: uniquePods,
            successRatePct: Math.round(((uniquePods * 100) / burstN) * 100) / 100,
          },
          passed,
          ...(!passed ? { error: `claimed=${uniquePods}/${burstN} conflict409s=${stats.conflict409s} failed=${failed}` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 2. Cold burst with active stale-RV race trigger (25ms watch Running vs 28ms Pending POST response)
    {
      const scope = new BenchScope()
      try {
        ctx.log(`[peak50] running ${burstN}-way concurrent cold-burst @ 25ms scheduling...`)
        const h = await createPeakClusterHarness(scope, { standbyCount: 0, coldScheduleDelayMs: 25 })
        const latencies: number[] = []
        let ok = 0
        let hangs = 0
        const TIMEOUT_MS = 12_000
        const wall0 = performance.now()
        await Promise.all(
          Array.from({ length: burstN }, async (_, i) => {
            const t0 = performance.now()
            let timer: ReturnType<typeof setTimeout> | undefined
            try {
              await Promise.race([
                h.cluster.create(
                  {
                    name: `p50-c-${String(i + 1).padStart(2, "0")}`,
                    image: { spec: TEST_IMAGE },
                    cpu: 2,
                    memoryMiB: 4096,
                    timeoutSeconds: 3600,
                    command: ["bash", "-c", "sleep 60"],
                    spec: TEST_SPEC,
                    getCompactBundle: async () => "H4sIAAAAAAAA/coldburst",
                  },
                  () => {},
                ),
                new Promise<never>((_, rej) => {
                  timer = setTimeout(() => rej(new Error("COLD_HANG_TIMEOUT")), TIMEOUT_MS)
                }),
              ])
              ok++
              latencies.push(performance.now() - t0)
            } catch (e) {
              if (e instanceof Error && e.message === "COLD_HANG_TIMEOUT") hangs++
            } finally {
              if (timer) clearTimeout(timer)
            }
          }),
        )
        const wallMs = performance.now() - wall0
        const passed = ok === burstN && hangs === 0
        results.push({
          id: "peak50.cold-burst",
          suite: "peak50",
          mode: "loopback",
          description: `${burstN}-way concurrent cold create @ 25ms scheduling with stale-RV race`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: summarizeLatencies(latencies, burstN),
          throughput: { value: Math.round(((ok * 1000) / wallMs) * 100) / 100, unit: "sbx/s" },
          metrics: {
            ok,
            total: burstN,
            hangs,
            successRatePct: Math.round(((ok * 100) / burstN) * 100) / 100,
          },
          passed,
          ...(!passed ? { error: `ok=${ok}/${burstN} hangs=${hangs}` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 3. Peak-50 streaming S3 writeback RSS
    if (!hasPython) {
      results.push({
        id: "peak50.sleep-writeback-rss",
        suite: "peak50",
        mode: "loopback",
        description: "Skipped (python3 unavailable)",
        wallMs: 0,
        passed: false,
        error: "python3 not installed",
      })
      return results
    }

    {
      const scope = new BenchScope()
      try {
        const daemonPairs = ctx.quick ? 2 : 5
        const totalUploads = ctx.quick ? 10 : Math.min(50, Math.max(daemonPairs, burstN))
        const blobSize = (ctx.quick ? 8 : 16) * 1024 * 1024
        ctx.log(
          `[peak50] measuring RSS across ${daemonPairs}x daemon pairs flushing ${totalUploads}x${blobSize / (1024 * 1024)} MiB blobs...`,
        )

        const dir = scope.mkTmpDir("sbx-bench-p50-rss-")
        const bucket = "p50-rss-bucket"
        const cacheSecret = "p50-rss-cache"
        const adminKey = "p50-rss-admin"
        const snapToken = "p50-rss-token"

        const s3 = await startStreamingHashFakeS3(scope, bucket)
        const nodes: Array<{
          readonly dataBase: string
          readonly adminBase: string
          readonly pids: number[]
        }> = []

        for (let d = 0; d < daemonPairs; d++) {
          const bcCfg = join(dir, `bc-${d}.json`)
          const bcReady = join(dir, `bc-${d}.ready`)
          const cacheDir = join(dir, `cache-${d}`)
          mkdirSync(cacheDir, { recursive: true })
          writeFileSync(
            bcCfg,
            JSON.stringify({
              listen: "127.0.0.1",
              port: 0,
              ready_file: bcReady,
              cache_dir: cacheDir,
              max_bytes: Math.max(512 * 1024 * 1024, Math.ceil((totalUploads / daemonPairs) * blobSize * 2)),
              hmac_key: cacheSecret,
              drain_timeout_seconds: 0,
            }),
          )
          const bcProc = scope.trackChild(spawn("python3", [BLOB_CACHE_PY, bcCfg], { stdio: ["ignore", "pipe", "pipe"] }))
          const bcPort = await waitReadyPort(bcReady, bcProc)

          const sdCfg = join(dir, `sd-${d}.json`)
          const sdReady = join(dir, `sd-${d}.ready.json`)
          writeFileSync(
            sdCfg,
            JSON.stringify({
              listen: "127.0.0.1",
              port: 0,
              admin_listen: "127.0.0.1",
              admin_port: 0,
              ready_file: sdReady,
              bucket,
              region: "us-east-1",
              s3_endpoint: s3.endpoint,
              hmac_key: adminKey,
              allow_any_peer_ip: true,
              cache_url: `http://127.0.0.1:${bcPort}`,
              cache_key: cacheSecret,
              async_s3_writeback: true,
              state_file: join(dir, `sd-${d}.state.bin`),
            }),
          )
          const sdProc = scope.trackChild(
            spawn("python3", [SNAPSHOT_DAEMON_PY, sdCfg], {
              stdio: ["ignore", "pipe", "pipe"],
              env: {
                ...process.env,
                AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
                AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
              },
            }),
          )
          const sdInfo = await waitReadyJson<{ port: number; adminPort: number }>(sdReady, sdProc)
          const sessBody = JSON.stringify({
            podName: `sbx-rss-${d}`,
            podUid: `uid-rss-${d}`,
            podIp: "127.0.0.1",
            boot: `b${d}`,
            sandbox: `sbx-rss-${d}`,
            image: "img:1",
            arch: "arm64",
            bucket,
            region: "us-east-1",
            token: snapToken,
          })
          const regRes = await fetch(`http://127.0.0.1:${sdInfo.adminPort}/admin/sessions/sess-${d}`, {
            method: "PUT",
            headers: {
              "Content-Type": "application/json",
              ...signAdminHeaders(adminKey, "PUT", `/admin/sessions/sess-${d}`, sessBody),
            },
            body: sessBody,
          })
          if (!regRes.ok) throw new Error(`putSession ${d} failed: ${regRes.status}`)
          nodes.push({
            dataBase: `http://127.0.0.1:${sdInfo.port}`,
            adminBase: `http://127.0.0.1:${sdInfo.adminPort}`,
            pids: [bcProc.pid!, sdProc.pid!].filter(Boolean),
          })
        }

        const sharedPayload = randomBytes(blobSize)
        const expectedSha = createHash("sha256").update(sharedPayload).digest("hex")
        const allPids = nodes.flatMap((n) => n.pids)

        let peakTotalRss = 0
        let peakSingleRss = 0
        let rssSampling = false
        let inflightRss = null as Promise<void> | null
        const sampleRss = async () => {
          if (rssSampling) return inflightRss ?? undefined
          rssSampling = true
          inflightRss = (async () => {
            try {
              const map = await sampleProcessesRssMiB(allPids)
              let total = 0
              for (const m of map.values()) {
                const rss = Math.max(m.currentMiB, m.peakMiB)
                total += rss
                if (rss > peakSingleRss) peakSingleRss = rss
              }
              if (total > peakTotalRss) peakTotalRss = total
            } finally {
              rssSampling = false
            }
          })()
          return inflightRss
        }
        await sampleRss()
        const rssTimer = setInterval(() => {
          void sampleRss()
        }, 40)

        const keys: string[] = []
        const writeTimes: number[] = []
        const wall0 = performance.now()
        try {
          await Promise.all(
            Array.from({ length: totalUploads }, async (_, i) => {
              const dIdx = i % nodes.length
              const node = nodes[dIdx]!
              const snapId = `sbx-rss-${dIdx}-b${dIdx}-${i}`
              const t0 = performance.now()
              const initRes = await fetch(`${node.dataBase}/presign/upload/local?id=${snapId}&compression=zstd&part=upper`, {
                method: "POST",
                headers: { "X-Sbx-Snapshot-Token": snapToken },
              })
              if (!initRes.ok) throw new Error(`presign failed: ${initRes.status}`)
              const initJson = (await initRes.json()) as { key: string; cachePutUrl: string }
              keys.push(initJson.key)
              const putRes = await fetch(initJson.cachePutUrl, { method: "PUT", body: new Uint8Array(sharedPayload) })
              if (!putRes.ok) throw new Error(`PUT blob failed: ${putRes.status}`)
              const commitRes = await fetch(`${node.dataBase}/commit?id=${snapId}&kind=base&docker=none`, {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-Sbx-Snapshot-Token": snapToken },
                body: JSON.stringify({ localFlushedKeys: [initJson.key] }),
              })
              if (!commitRes.ok) throw new Error(`commit failed: ${commitRes.status}`)
              writeTimes.push(performance.now() - t0)
            }),
          )

          const deadline = Date.now() + 45_000
          while (Date.now() < deadline && keys.some((k) => !s3.objects.has(k))) {
            await sampleRss()
            await Bun.sleep(40)
          }
          await sampleRss()
        } finally {
          clearInterval(rssTimer)
          if (inflightRss) await inflightRss.catch(() => undefined)
        }
        const wallMs = performance.now() - wall0
        const verifiedCount = keys.filter((k) => verifyUploadedS3Object(s3.objects.get(k), sharedPayload, expectedSha)).length
        const totalMiB = (totalUploads * blobSize) / (1024 * 1024)
        const passed = verifiedCount === totalUploads

        results.push({
          id: "peak50.sleep-writeback-rss",
          suite: "peak50",
          mode: "loopback",
          description: `${totalUploads}x ${(blobSize / (1024 * 1024)).toFixed(0)} MiB concurrent writeback + S3 flush across ${daemonPairs * 2} daemons`,
          wallMs: Math.round(wallMs * 100) / 100,
          latency: summarizeLatencies(writeTimes, totalUploads),
          throughput: { value: Math.round(((totalMiB * 1000) / wallMs) * 100) / 100, unit: "MiB/s" },
          memory: {
            peakTotalRssMiB: Math.round(peakTotalRss * 100) / 100,
            peakPerProcRssMiB: Math.round(peakSingleRss * 100) / 100,
            avgPerProcRssMiB: Math.round((peakTotalRss / Math.max(1, allPids.length)) * 100) / 100,
            procCount: allPids.length,
          },
          metrics: { verifiedBlobs: verifiedCount, totalBlobs: totalUploads },
          passed,
          ...(!passed ? { error: `flushed ${verifiedCount}/${totalUploads} blobs before deadline` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    return results
  },
}
