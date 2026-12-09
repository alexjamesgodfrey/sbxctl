import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer as createTcpServer } from "node:net"
import { join, resolve } from "node:path"
import { STATE_DIR } from "../../src/core/host.ts"
import type { ImageSpec, SandboxSpec } from "../../src/core/plugin.ts"
import {
  AgentClient,
  derivePodAgentToken,
  type AgentClaimStreamResult,
  type AgentTarget,
  type SharedProxyClient,
  type SharedProxyResponse,
  type SharedProxyTarget,
} from "../../src/providers/nitro/agent-client.ts"
import { createAwsServices, generateEphemeralCa } from "../../src/providers/nitro/aws.ts"
import { createCluster } from "../../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../../src/providers/nitro/images.ts"
import { imageHash, resolveNitroOptions, setInProcessNitroScheduler } from "../../src/providers/nitro/index.ts"
import { NitroSchedulerRegistry, type KubeObject } from "../../src/providers/nitro/scheduler.ts"
import { AGENT_NONCE_ANN, defaultNitroTransport, type NitroTransport } from "../../src/providers/nitro/types.ts"
import { BenchScope, getEnvInfo, hasPython, waitReadyJson } from "../lib/proc.ts"
import { summarizeLatencies } from "../lib/stats.ts"
import type { BenchmarkCaseResult, LoopbackRunContext, LoopbackSuite } from "../lib/types.ts"

const REPO_ROOT = resolve(import.meta.dir, "../..")
const GUEST_DIR = join(REPO_ROOT, "src", "providers", "nitro", "guest")
const AGENT_PY = join(GUEST_DIR, "agent.py")
const NODE_PROXY_PY = join(GUEST_DIR, "node-proxy.py")

const TEST_IMAGE: ImageSpec = {
  base: "debian:bookworm-slim",
  steps: [{ id: "base", order: 1, commands: ["RUN echo bench"] }],
}

const TEST_SPEC: SandboxSpec = {
  env: { AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00", AWS_SECRET_ACCESS_KEY: "placeholder", GIT_TERMINAL_PROMPT: "0" },
  egress: [],
  sidecars: [],
}

function generateTlsKeyPair(dir: string) {
  const ca = generateEphemeralCa("bench-k8s-ca")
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

async function createZeroEksClusterHarness(
  scope: BenchScope,
  opts: { readonly vpcRttMs: number; readonly standbyCount: number },
) {
  const dir = scope.mkTmpDir("sbx-bench-ze-")
  const tls = generateTlsKeyPair(dir)
  const adminKey = randomBytes(32).toString("hex")
  const agentMasterKey = randomBytes(32).toString("hex")
  const blobCacheKey = randomBytes(32).toString("hex")
  const egressCa = generateEphemeralCa("bench-egress-ca")

  const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
  const imgTag = `sbx-${imageHash(TEST_IMAGE, "linux/arm64")}`
  const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
  const launchShSrc = readFileSync(join(GUEST_DIR, "launch.sh"), "utf8")
  const layerPySrc = readFileSync(join(GUEST_DIR, "layer.py"), "utf8")
  const agentPySrc = readFileSync(AGENT_PY, "utf8")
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

  putObj("nodes", "", {
    kind: "Node",
    metadata: { name: "node-bench-1", labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": "us-west-2a" } },
    spec: {},
    status: {
      conditions: [{ type: "Ready", status: "True" }],
      addresses: [{ type: "InternalIP", address: "10.30.0.10" }],
      allocatable: { cpu: "64", memory: "256Gi", pods: "150" },
      images: [{ names: [imgUri] }],
    },
  })
  putObj("secrets", "sbx", { kind: "Secret", metadata: { name: "sbx-node-proxy-auth", namespace: "sbx" }, data: { token: Buffer.from(adminKey).toString("base64") } })
  putObj("secrets", "sbx", { kind: "Secret", metadata: { name: "sbx-agent-master", namespace: "sbx" }, data: { token: Buffer.from(agentMasterKey).toString("base64") } })
  putObj("secrets", "sbx", { kind: "Secret", metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" }, data: { token: Buffer.from(blobCacheKey).toString("base64") } })
  putObj("configmaps", "sbx", { kind: "ConfigMap", metadata: { name: "sbx-egress-ca-pub", namespace: "sbx" }, data: { "ca.crt": egressCa.caCert, "ca.hash": egressCa.caHash } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-snapshot", namespace: "sbx" }, spec: { clusterIP: "172.20.90.10" } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-edge", namespace: "sbx" }, spec: { clusterIP: "172.20.90.11" } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-egress", namespace: "sbx" }, spec: { clusterIP: "172.20.90.12" } })
  putObj("services", "sbx", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" }, spec: { clusterIP: "172.20.90.13" } })
  putObj("pods", "sbx", {
    kind: "Pod",
    metadata: { name: "sbx-snapshot-proxy-n1", namespace: "sbx", uid: "uid-sp-1", resourceVersion: "10", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
    spec: { nodeName: "node-bench-1" },
    status: { phase: "Running", podIP: "10.30.1.10", containerStatuses: [{ ready: true, state: { running: {} } }] },
  })
  putObj("pods", "sbx", {
    kind: "Pod",
    metadata: { name: "sbx-node-proxy-n1", namespace: "sbx", uid: "uid-np-1", resourceVersion: "10", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
    spec: { nodeName: "node-bench-1" },
    status: { phase: "Running", podIP: "10.30.1.11", containerStatuses: [{ ready: true, state: { running: {} } }] },
  })
  putObj("pods", "sbx", {
    kind: "Pod",
    metadata: { name: "sbx-blob-cache-n1", namespace: "sbx", uid: "uid-bc-1", resourceVersion: "10", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" } },
    spec: { nodeName: "node-bench-1" },
    status: { phase: "Running", podIP: "10.30.1.12", containerStatuses: [{ ready: true, state: { running: {} } }] },
  })

  const now = Date.now()
  for (let i = 1; i <= opts.standbyCount; i++) {
    const name = `warm-ze-${String(i).padStart(2, "0")}`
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
          [AGENT_NONCE_ANN]: `nonce-ze-${i}`,
        },
      },
      spec: { activeDeadlineSeconds: 90000, nodeName: "node-bench-1" },
      status: {
        phase: "Running",
        podIP: `10.30.2.${i}`,
        startTime: new Date(now - (opts.standbyCount - i) * 1000).toISOString(),
        containerStatuses: [{ ready: true, state: { running: {} } }],
      },
    })
  }

  let rv = 200
  let seqIp = 50
  const k8sLog: Array<{ readonly method: string; readonly plural: string; readonly name?: string }> = []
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

      if (opts.vpcRttMs > 0) await Bun.sleep(opts.vpcRttMs)
      k8sLog.push({ method: httpReq.method, plural, ...(name ? { name } : {}) })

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
        obj.metadata.resourceVersion = String(++rv)
        obj.metadata.uid ??= `uid-${obj.metadata.name}-${rv}`
        if (plural === "pods") {
          obj.status = { phase: "Pending", containerStatuses: [] }
          const podName = String(obj.metadata.name)
          objects.set(`pods/sbx/${podName}`, obj)
          setTimeout(() => {
            const cur = objects.get(`pods/sbx/${podName}`)
            if (!cur) return
            cur.spec.nodeName ??= "node-bench-1"
            cur.metadata.resourceVersion = String(++rv)
            cur.status = {
              phase: "Running",
              podIP: `10.30.3.${++seqIp}`,
              containerStatuses: [{ ready: true, state: { running: {} } }],
            }
            emitPodWatchEvent("MODIFIED", structuredClone(cur))
          }, opts.vpcRttMs + 5)
          return Response.json(obj, 201)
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
        const removed = objects.get(`${plural}/sbx/${name}`)
        objects.delete(`${plural}/sbx/${name}`)
        if (plural === "pods" && removed) emitPodWatchEvent("DELETED", removed)
        return Response.json({ kind: "Status", status: "Success" })
      }
      return Response.json({ kind: "List", items: [] })
    },
  })
  scope.onCleanup(() => server.stop(true))

  const claimedIps = new Set<string>()
  const mockAgentClient = {
    claimStream: async (target: AgentTarget, _payload: Record<string, unknown>, onLine: (l: string) => void): Promise<AgentClaimStreamResult> => {
      await Bun.sleep(2)
      if (claimedIps.has(target.podIp)) return { status: 409, topology: "direct" }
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
    bulkSessions: async (_t: SharedProxyTarget): Promise<SharedProxyResponse> => ({ status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }),
  } as unknown as SharedProxyClient

  const clusterName = `bench-ze-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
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
        return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIABENCH", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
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
          text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:b</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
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

  const reg = new NitroSchedulerRegistry({ standbyLeaseTtlMs: 30_000 })
  scope.onCleanup(() => reg.stop())
  setInProcessNitroScheduler(reg)

  const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
  const awsSvc = createAwsServices(cfg, transport)
  const imgBuilder = createImageBuilder(cfg, awsSvc, transport)
  const cluster = createCluster(cfg, awsSvc, imgBuilder, transport)
  const clusterKey = `us-west-2:${clusterName}:sbx`

  // Warm shared proxy metadata & informer cache once (steady-state control-plane behavior).
  await cluster.loadSharedProxyInfo()
  reg.updateSnapshot(
    clusterKey,
    [...objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
    [...objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
  )

  return { cluster, k8sLog, objects }
}

async function startRealAgentAndGateway(scope: BenchScope): Promise<{
  readonly client: AgentClient
  readonly target: AgentTarget
  readonly echoPort: number
}> {
  const dir = scope.mkTmpDir("sbx-bench-gw-")
  const runDir = join(dir, "run")
  const nitroDir = join(runDir, "sbx-nitro")
  const snapDir = join(runDir, "sbx-snapshot")
  const rootDir = join(dir, "root")
  for (const d of [runDir, nitroDir, snapDir, rootDir]) mkdirSync(d, { recursive: true })
  writeFileSync(join(runDir, "sbx-root-ready"), "")

  const podToken = randomBytes(32).toString("hex")
  const podTokenHash = createHash("sha256").update(podToken).digest("hex")
  const agentReady = join(dir, "agent-ready.json")
  const agentProc = scope.trackChild(
    spawn("python3", [AGENT_PY, "--listen", "127.0.0.1", "--port", "0", "--no-chroot", "--ready-file", agentReady], {
      env: {
        ...process.env,
        SBX_AGENT_TOKEN_HASH: podTokenHash,
        SBX_RUN_DIR: runDir,
        SBX_NITRO_DIR: nitroDir,
        SBX_SNAPSHOT_DIR: snapDir,
        SBX_ROOT_DIR: rootDir,
      },
      stdio: ["ignore", "pipe", "pipe"],
    }),
  )
  const agentInfo = await waitReadyJson<{ port: number; tls: boolean; pod: string; certSha256?: string }>(agentReady, agentProc)

  const agentHmacKey = randomBytes(32).toString("hex")
  const adminHmacKey = randomBytes(32).toString("hex")
  const adminKeyFile = join(dir, "admin.key")
  const agentKeyFile = join(dir, "agent-gw.key")
  writeFileSync(adminKeyFile, adminHmacKey, { mode: 0o600 })
  writeFileSync(agentKeyFile, agentHmacKey, { mode: 0o600 })
  const gwReady = join(dir, "proxy-ready.json")
  const gwCfg = join(dir, "proxy-cfg.json")
  writeFileSync(
    gwCfg,
    JSON.stringify({
      listen: "127.0.0.1",
      edge_port: 0,
      egress_port: 0,
      admin_port: 0,
      gateway_port: 0,
      hmac_key_file: adminKeyFile,
      agent_hmac_key_file: agentKeyFile,
      allow_loopback_target: true,
      gateway_target_port: agentInfo.port,
      gateway_target_tls: agentInfo.tls,
      ready_file: gwReady,
    }),
  )
  const gwProc = scope.trackChild(spawn("python3", [NODE_PROXY_PY, gwCfg], { stdio: ["ignore", "pipe", "pipe"] }))
  const gwInfo = await waitReadyJson<{ gatewayPort: number }>(gwReady, gwProc)

  const echoSrv = createTcpServer((sock) => {
    sock.on("data", (d) => sock.write(d))
  })
  await new Promise<void>((res) => echoSrv.listen(0, "127.0.0.1", () => res()))
  scope.onCleanup(() => new Promise<void>((res) => echoSrv.close(() => res())))
  const echoPort = (echoSrv.address() as { port: number }).port

  const client = new AgentClient({
    gatewayHmacKey: agentHmacKey,
    gatewayPort: gwInfo.gatewayPort,
    gatewayScheme: "http",
  })
  scope.onCleanup(() => client.close())

  const target: AgentTarget = {
    clusterKey: "bench-gw",
    podIp: "127.0.0.1",
    podToken,
    nodeInternalIp: "127.0.0.1",
    gatewayPort: gwInfo.gatewayPort,
    gatewayScheme: "http",
    ...(agentInfo.certSha256 ? { certSha256: agentInfo.certSha256 } : {}),
  }
  return { client, target, echoPort }
}

export const zeroEksSuite: LoopbackSuite = {
  name: "zero-eks",
  description: "Zero-EKS warm-standby claim, single-POST cold create, direct /v1/exec, /v1/tunnel TTFB, and 1-DELETE stop",
  cases: [
    "zero-eks.warm-standby-up",
    "zero-eks.cold-up",
    "zero-eks.exec-20x",
    "zero-eks.tunnel-ttfb",
    "zero-eks.stop",
  ],
  async run(ctx: LoopbackRunContext): Promise<ReadonlyArray<BenchmarkCaseResult>> {
    const results: BenchmarkCaseResult[] = []
    const iters = ctx.quick ? 5 : 10
    const execCount = ctx.quick ? 10 : 20
    const envMeta = getEnvInfo()

    // 1. Warm-standby up & stop
    {
      const scope = new BenchScope()
      try {
        ctx.log(`[zero-eks] running warm-standby-up & stop (${iters}x, vpcRttMs=${ctx.vpcRttMs})...`)
        // Seed 1 extra standby pod for a steady-state warmup iteration (configmap + blob-cache singleton init).
        const h = await createZeroEksClusterHarness(scope, { vpcRttMs: ctx.vpcRttMs, standbyCount: iters + 1 })
        const warmWarmup = await h.cluster.create(
          {
            name: "ze-warm-warmup",
            image: { spec: TEST_IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: TEST_SPEC,
            getCompactBundle: async () => "H4sIAAAAAAAA/warm",
          },
          () => {},
        )
        if (warmWarmup.bootStream) await warmWarmup.bootStream.consume(() => {})
        await h.cluster.stop(warmWarmup.pod, { wait: false, running: warmWarmup })
        await Bun.sleep(ctx.vpcRttMs + 25)
        h.k8sLog.length = 0

        const warmTimes: number[] = []
        const blockingEksCalls: number[] = []
        const runningPods: Array<{ name: string; running: Awaited<ReturnType<typeof h.cluster.create>> }> = []
        let bootFinalizeMs = 0
        for (let i = 0; i < iters; i++) {
          const k0 = h.k8sLog.length
          const t0 = performance.now()
          const name = `ze-warm-${i}`
          const created = await h.cluster.create(
            {
              name,
              image: { spec: TEST_IMAGE },
              cpu: 2,
              memoryMiB: 4096,
              timeoutSeconds: 3600,
              command: ["sleep", "infinity"],
              spec: TEST_SPEC,
              getCompactBundle: async () => "H4sIAAAAAAAA/warm",
            },
            () => {},
          )
          const tCreateEnd = performance.now()
          const slice = h.k8sLog.slice(k0)
          blockingEksCalls.push(slice.filter((c) => !(c.method === "PATCH" && c.plural === "pods")).length)
          warmTimes.push(tCreateEnd - t0)
          runningPods.push({ name: created.pod, running: created })
          if (created.bootStream) {
            const bf0 = performance.now()
            const done = await created.bootStream.consume(() => {})
            bootFinalizeMs += performance.now() - bf0
            if (!done.ok) throw new Error(`warm bootStream failed: ${done.error ?? "unknown"}`)
          }
        }
        const warmWall = warmTimes.reduce((a, b) => a + b, 0)
        const maxBlockingEks = Math.max(...blockingEksCalls)
        results.push({
          id: "zero-eks.warm-standby-up",
          suite: "zero-eks",
          mode: "loopback",
          description: `Warm-standby claim across ${iters} sequential ops (${ctx.vpcRttMs}ms simulated VPC RTT)`,
          wallMs: Math.round(warmWall * 100) / 100,
          latency: summarizeLatencies(warmTimes, iters),
          throughput: { value: Math.round(((iters * 1000) / Math.max(warmWall, 0.01)) * 100) / 100, unit: "sbx/s" },
          metrics: {
            eksBlockingCallsMax: maxBlockingEks,
            bootFinalizeMs: Math.round(bootFinalizeMs * 100) / 100,
            vpcRttMs: ctx.vpcRttMs,
          },
          passed: maxBlockingEks === 0,
          ...(maxBlockingEks !== 0 ? { error: `expected 0 blocking EKS calls, got ${maxBlockingEks}` } : {}),
        })

        // stop() benchmark on the running shared-proxy pods
        h.k8sLog.length = 0
        const stopTimes: number[] = []
        const stopDeletes: number[] = []
        const stopWall0 = performance.now()
        for (const item of runningPods) {
          const k0 = h.k8sLog.length
          const t0 = performance.now()
          await h.cluster.stop(item.name, { wait: false, running: item.running })
          stopTimes.push(performance.now() - t0)
          stopDeletes.push(h.k8sLog.slice(k0).filter((c) => c.method === "DELETE").length)
        }
        const stopWall = performance.now() - stopWall0
        const eksCallsTotal = h.k8sLog.length
        const avgEks = Math.round((eksCallsTotal / iters) * 100) / 100
        const maxDeletes = Math.max(...stopDeletes)
        results.push({
          id: "zero-eks.stop",
          suite: "zero-eks",
          mode: "loopback",
          description: `stop() across ${iters} running shared-proxy pods (${ctx.vpcRttMs}ms simulated VPC RTT)`,
          wallMs: Math.round(stopWall * 100) / 100,
          latency: summarizeLatencies(stopTimes, iters),
          throughput: { value: Math.round(((iters * 1000) / stopWall) * 100) / 100, unit: "sbx/s" },
          metrics: { eksCallsPerStop: avgEks, eksDeletesMax: maxDeletes },
          passed: maxDeletes === 1 && eksCallsTotal <= iters,
          ...(maxDeletes !== 1 || eksCallsTotal > iters ? { error: `expected <=1 EKS DELETE per stop, got avg=${avgEks}` } : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 2. Cold single-POST create
    {
      const scope = new BenchScope()
      try {
        ctx.log(`[zero-eks] running cold-up (${iters}x, vpcRttMs=${ctx.vpcRttMs})...`)
        const h = await createZeroEksClusterHarness(scope, { vpcRttMs: ctx.vpcRttMs, standbyCount: 0 })
        // One un-measured warmup warms runtime ConfigMap & blob-cache secret cache before steady-state measurement.
        await h.cluster.create(
          {
            name: "ze-cold-warmup",
            image: { spec: TEST_IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: TEST_SPEC,
            getCompactBundle: async () => "H4sIAAAAAAAA/cold",
          },
          () => {},
        )
        await Bun.sleep(ctx.vpcRttMs + 25)
        h.k8sLog.length = 0

        const coldTimes: number[] = []
        const postCounts: number[] = []
        const nonPatchCounts: number[] = []
        const wall0 = performance.now()
        for (let i = 0; i < iters; i++) {
          const k0 = h.k8sLog.length
          const t0 = performance.now()
          await h.cluster.create(
            {
              name: `ze-cold-${i}`,
              image: { spec: TEST_IMAGE },
              cpu: 2,
              memoryMiB: 4096,
              timeoutSeconds: 3600,
              command: ["sleep", "infinity"],
              spec: TEST_SPEC,
              getCompactBundle: async () => "H4sIAAAAAAAA/cold",
            },
            () => {},
          )
          coldTimes.push(performance.now() - t0)
          const slice = h.k8sLog.slice(k0)
          postCounts.push(slice.filter((c) => c.method === "POST" && c.plural === "pods").length)
          nonPatchCounts.push(slice.filter((c) => c.method !== "PATCH").length)
        }
        const wall = performance.now() - wall0
        const maxPosts = Math.max(...postCounts)
        const maxNonPatch = Math.max(...nonPatchCounts)
        const eksAsyncPatchTotal = h.k8sLog.filter((c) => c.method === "PATCH").length
        results.push({
          id: "zero-eks.cold-up",
          suite: "zero-eks",
          mode: "loopback",
          description: `Single-POST --cold-agent create across ${iters} sequential ops (${ctx.vpcRttMs}ms VPC RTT)`,
          wallMs: Math.round(wall * 100) / 100,
          latency: summarizeLatencies(coldTimes, iters),
          throughput: { value: Math.round(((iters * 1000) / wall) * 100) / 100, unit: "sbx/s" },
          metrics: { eksPostsMax: maxPosts, eksBlockingMax: maxNonPatch, eksAsyncPatchTotal },
          passed: maxPosts === 1 && maxNonPatch === 1,
          ...(maxPosts !== 1 || maxNonPatch !== 1
            ? { error: `expected 1 POST /pods (1 blocking EKS call), got posts=${maxPosts} blocking=${maxNonPatch}` }
            : {}),
        })
      } finally {
        await scope.dispose()
      }
    }

    // 3 & 4. Real agent.py + node-proxy.py :8082 Gateway direct exec + tunnel TTFB
    if (!hasPython || !envMeta.pythonVersion) {
      for (const id of ["zero-eks.exec-20x", "zero-eks.tunnel-ttfb"]) {
        results.push({
          id,
          suite: "zero-eks",
          mode: "loopback",
          description: "Skipped (python3 unavailable)",
          wallMs: 0,
          passed: false,
          error: "python3 not installed",
        })
      }
      return results
    }

    const gwScope = new BenchScope()
    try {
      ctx.log(`[zero-eks] starting real agent.py + node-proxy.py :8082 gateway for exec (${execCount}x) & tunnel TTFB...`)
      const { client, target, echoPort } = await startRealAgentAndGateway(gwScope)

      // Warm probe once so topology probe cost isn't conflated with steady-state exec/tunnel calls.
      const warmRes = await client.exec(target, { cmd: ["echo", "warm"], inSandbox: false })
      if (warmRes.exitCode !== 0) throw new Error(`warm exec failed with code ${warmRes.exitCode}`)

      const execTimes: number[] = []
      const execWall0 = performance.now()
      for (let i = 0; i < execCount; i++) {
        const t0 = performance.now()
        const res = await client.exec(target, { cmd: ["echo", "ok"], inSandbox: false })
        execTimes.push(performance.now() - t0)
        if (res.exitCode !== 0 || res.stdout.trim() !== "ok") {
          throw new Error(`unexpected exec result: code=${res.exitCode} stdout=${JSON.stringify(res.stdout)}`)
        }
      }
      const execWall = performance.now() - execWall0
      results.push({
        id: "zero-eks.exec-20x",
        suite: "zero-eks",
        mode: "loopback",
        description: `${execCount}x sequential AgentClient.exec("echo ok") via node-proxy :8082 -> TLS agent.py`,
        wallMs: Math.round(execWall * 100) / 100,
        latency: summarizeLatencies(execTimes, execCount),
        throughput: { value: Math.round(((execCount * 1000) / execWall) * 100) / 100, unit: "exec/s" },
        metrics: { eksCalls: 0, count: execCount },
        passed: true,
      })

      const tunnelIters = ctx.quick ? 5 : 10
      const tunnelTimes: number[] = []
      const tunnelWall0 = performance.now()
      const probe = Buffer.from("sbx-bench-tunnel-probe-012345678")
      for (let i = 0; i < tunnelIters; i++) {
        const t0 = performance.now()
        const tunnel = await client.openTunnel(target, echoPort)
        await new Promise<void>((resolveEcho, rejectEcho) => {
          const timer = setTimeout(() => rejectEcho(new Error("tunnel echo timeout")), 5000)
          const chunks: Buffer[] = []
          let received = 0
          tunnel.onData((chunk) => {
            const buf = Buffer.from(chunk)
            chunks.push(buf)
            received += buf.length
            if (received >= probe.length) {
              clearTimeout(timer)
              if (!Buffer.concat(chunks).subarray(0, probe.length).equals(probe)) {
                rejectEcho(new Error("tunnel echo payload mismatch"))
                return
              }
              resolveEcho()
            }
          })
          tunnel.onClose(() => {
            clearTimeout(timer)
            if (received < probe.length) rejectEcho(new Error("tunnel closed before echo completed"))
          })
          tunnel.send(probe)
        })
        tunnelTimes.push(performance.now() - t0)
        tunnel.close()
      }
      const tunnelWall = performance.now() - tunnelWall0
      results.push({
        id: "zero-eks.tunnel-ttfb",
        suite: "zero-eks",
        mode: "loopback",
        description: `${tunnelIters}x WS /v1/tunnel open + first-byte round-trip via node-proxy :8082 -> TLS agent.py`,
        wallMs: Math.round(tunnelWall * 100) / 100,
        latency: summarizeLatencies(tunnelTimes, tunnelIters),
        metrics: { eksCalls: 0, spawns: 0 },
        passed: true,
      })
    } finally {
      await gwScope.dispose()
    }

    return results
  },
}
