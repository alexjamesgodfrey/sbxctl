/**
 * End-to-end integration tests catching pre-cutover Nitro shared-daemon issues:
 * 1. `sbx _connect` keeps the Nitro provider layer alive while a loopback tunnel is held.
 * 2. `control/server.ts` `gateway` routes post-cutover pods through `inProcess.openDirectTunnel`
 *    (zero `_connect` spawns, `X-Sbx-Bridge-Auth` stripped across keep-alive + WS via real `forward.py`),
 *    and seamlessly falls back to `_connect` for legacy pre-cutover pods before migrating on wake.
 * 3. `snapshot-daemon.py` fails `/readyz` (503) without Pod Identity, commits to S3 & presigns restore
 *    with a real EKS Pod Identity endpoint, and `sbx doctor` detects uninjected `snapshot-proxy` pods.
 * 4. Multi-app coexistence (`sbx` + `sbx-previews` on `sbx-system`) ignores orphaned legacy `sbx/sbx-blob-cache`
 *    and handles `SystemControlRole` `403`s on `sbx-system` ServiceAccounts.
 * 5. Optional zero-mock data-plane path through real Rust `sbx-node-daemon node-proxy` when binary exists.
 */
import { afterEach, describe, expect, test } from "bun:test"
import { spawn } from "node:child_process"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { connect as tcpConnect, createServer as createTcpServer, type Socket } from "node:net"
import { join, resolve } from "node:path"
import { Effect } from "effect"

const REPO_ROOT = resolve(import.meta.dir, "..")
const CLI_TS = join(REPO_ROOT, "src", "cli.ts")
const FORWARD_PY = join(REPO_ROOT, "src", "plugins", "gateway", "guest", "forward.py")
const SNAPSHOT_DAEMON_PY = join(REPO_ROOT, "src", "providers", "nitro", "guest", "snapshot-daemon.py")

const { SandboxProvider } = await import("../src/core/provider.ts")
const { defineConfig } = await import("../src/index.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { Store } = await import("../src/core/state.ts")
const { serve } = await import("../src/control/server.ts")
const { nitroWith } = await import("../src/providers/nitro/index.ts")
const { SharedProxyClient, derivePodAgentToken } = await import("../src/providers/nitro/agent-client.ts")
const { AGENT_CONTROL_PORT } = await import("../src/providers/nitro/shared-proxies.ts")
const { AGENT_NONCE_ANN, SHARED_PROXY_ANN, defaultNitroTransport, s3SnapshotId } = await import("../src/providers/nitro/types.ts")
const { createFakeK8sServer, getLocalhostTlsPair, makeK8sTransport, mkNode, mkPod, seedSharedProxiesOnFakeK8s } = await import("./helpers/nitro-cluster.ts")
const { DAEMON_BIN, createTestScope, freePort, hasPython, startNodeProxy, startRangeFakeS3, waitUntil } = await import("./helpers/nitro-guest.ts")
const { fakeNitro } = await import("./fake-nitro.ts")

const scope = createTestScope()
afterEach(() => scope.dispose())

const readLineFromStream = async (stream: ReadableStream<Uint8Array>, timeoutMs = 10_000): Promise<string> => {
  const reader = stream.getReader()
  const decoder = new TextDecoder()
  let buf = ""
  const deadline = Date.now() + timeoutMs
  try {
    while (!buf.includes("\n")) {
      const rem = Math.max(1, deadline - Date.now())
      const chunk = await Promise.race([
        reader.read(),
        Bun.sleep(rem).then(() => {
          throw new Error(`timed out waiting for stdout line (got: ${JSON.stringify(buf)})`)
        }),
      ])
      if (chunk.done) break
      buf += decoder.decode(chunk.value, { stream: true })
    }
    return buf.split("\n")[0] ?? ""
  } finally {
    reader.releaseLock()
  }
}

const startTestApp = () => {
  const seenRequests: Array<{ method: string; path: string; host: string | null; body: string; headers: Record<string, string> }> = []
  const srv = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req, server) {
      if (req.headers.get("upgrade")?.toLowerCase() === "websocket") {
        return server.upgrade(req) ? undefined : new Response("upgrade failed", { status: 400 })
      }
      const url = new URL(req.url)
      const body = req.method === "GET" || req.method === "HEAD" ? "" : await req.text()
      const entry = {
        method: req.method,
        path: `${url.pathname}${url.search}`,
        host: req.headers.get("host"),
        body,
        headers: Object.fromEntries(req.headers.entries()),
      }
      seenRequests.push(entry)
      return Response.json(entry)
    },
    websocket: {
      message(ws, msg) {
        const text = typeof msg === "string" ? msg : Buffer.from(msg).toString("utf8")
        ws.send(`app-ws:${text}`)
      },
    },
  })
  scope.add(() => srv.stop(true))
  return { srv, port: srv.port!, seenRequests }
}

const startForwardPy = async (portsEnv: string, secret: string): Promise<{ port: number; proc: ReturnType<typeof spawn> }> => {
  const proc = scope.trackChild(
    spawn("python3", [FORWARD_PY], {
      env: { ...process.env, SBX_GATEWAY_LISTEN: "0", SBX_GATEWAY_PORTS: portsEnv, SBX_GATEWAY_SECRET: secret },
      stdio: ["ignore", "pipe", "pipe"],
    }),
  )
  let out = ""
  let err = ""
  proc.stdout?.on("data", (d) => (out += String(d)))
  proc.stderr?.on("data", (d) => (err += String(d)))
  await waitUntil(() => {
    if (proc.exitCode !== null) throw new Error(`forward.py exited early (${proc.exitCode}): ${err}`)
    return out.includes("\n")
  }, 8_000)
  const port = Number(out.split(":")[0]!.trim())
  expect(Number.isInteger(port) && port > 0).toBe(true)
  return { port, proc }
}

const createK8sPortForwardTcpBridge = (targetPortOf: (pod: string, port: number) => number | null) => {
  const sockets = new WeakMap<object, Socket>()
  const allSockets = new Set<Socket>()
  scope.add(() => {
    for (const s of allSockets) {
      try { s.destroy() } catch {}
    }
    allSockets.clear()
  })
  return {
    onPortForwardOpen(ws: any, pod: string, port: number) {
      const targetPort = targetPortOf(pod, port)
      if (!targetPort) {
        try { ws.close() } catch {}
        return
      }
      const sock = tcpConnect({ host: "127.0.0.1", port: targetPort })
      allSockets.add(sock)
      sockets.set(ws, sock)
      sock.on("data", (chunk: Buffer) => {
        try {
          ws.send(Uint8Array.from([0, ...chunk]))
        } catch {
          sock.destroy()
        }
      })
      sock.on("end", () => {
        try { ws.close() } catch {}
      })
      sock.on("error", () => {
        try { ws.close() } catch {}
      })
      sock.on("close", () => {
        allSockets.delete(sock)
      })
    },
    onPortForwardData(ws: any, chunk: Uint8Array) {
      const sock = sockets.get(ws)
      if (sock && !sock.destroyed) sock.write(chunk)
    },
  }
}

const writeK8sCliTransportConfig = (cfgDir: string, profileDefs: Record<string, { app: string; namespace: string; cluster?: string }>, k8sUrl: string, caCert: string) => {
  mkdirSync(cfgDir, { recursive: true })
  const caPath = join(cfgDir, "k8s-ca.pem")
  writeFileSync(caPath, caCert, { mode: 0o600 })
  const cfgPath = join(cfgDir, "sbxctl.config.ts")
  writeFileSync(
    cfgPath,
    `import { readFileSync } from "node:fs"
import { defineConfig } from ${JSON.stringify(join(REPO_ROOT, "src/index.ts"))}
import { nitroWith } from ${JSON.stringify(join(REPO_ROOT, "src/providers/nitro/index.ts"))}
import { defaultNitroTransport } from ${JSON.stringify(join(REPO_ROOT, "src/providers/nitro/types.ts"))}

const ca = readFileSync(${JSON.stringify(caPath)}, "utf8")
const k8sUrl = ${JSON.stringify(k8sUrl)}
const clusterJson = JSON.stringify({
  cluster: {
    status: "ACTIVE",
    version: "1.37",
    endpoint: k8sUrl,
    certificateAuthority: { data: Buffer.from(ca).toString("base64") },
  },
})

const transport = {
  ...defaultNitroTransport,
  exec: async (cmd: string, args: ReadonlyArray<string>) => {
    if (cmd === "aws" && args[0] === "configure") {
      return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAFAKE", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
    }
    if (cmd === "aws" && args[0] === "eks" && args[1] === "describe-cluster") {
      return { code: 0, stdout: clusterJson, stderr: "" }
    }
    if (cmd === "aws" && args[0] === "eks" && args[1] === "get-token") {
      return { code: 0, stdout: JSON.stringify({ status: { token: "k8s-aws-v1.fake" } }), stderr: "" }
    }
    return { code: 1, stdout: "", stderr: \`unexpected exec: \${cmd} \${args.join(" ")}\` }
  },
  fetch: async (url: string, init?: any) => {
    if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
    if (url.startsWith("https://sts.")) {
      return {
        status: 200,
        headers: new Headers(),
        text: async () => "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/tester</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>",
        body: null,
      }
    }
    if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => clusterJson, body: null }
    return { status: 404, headers: new Headers(), text: async () => "{}", body: null }
  },
}

const defs = ${JSON.stringify(profileDefs)}
export default defineConfig({
  profiles: Object.fromEntries(
    Object.entries(defs).map(([name, opts]) => [
      name,
      { provider: nitroWith({ region: "us-west-2", app: opts.app, namespace: opts.namespace, ...(opts.cluster ? { cluster: opts.cluster } : {}) }, { transport }), plugins: [] },
    ]),
  ),
})
`,
  )
}

describe("Nitro pre-cutover integration suite", () => {
  test("real `sbx _connect` CLI keeps Nitro provider loopback forward alive after printing URL until SIGTERM", async () => {
    const dir = scope.mkTmpDir("sbx-co-connect-")
    const cfgDir = join(dir, "cfg")
    const stateDir = join(dir, "state")
    mkdirSync(stateDir, { recursive: true })

    const app = startTestApp()
    const pfBridge = createK8sPortForwardTcpBridge((pod, port) => (pod === "demo" && port === 9933 ? app.port : null))
    const k8sSrv = createFakeK8sServer({
      namespace: "sbx",
      initialNodes: [mkNode("node-1", { internalIp: "10.0.1.10" })],
      initialPods: [
        mkPod("demo", {
          namespace: "sbx",
          phase: "Running",
          ready: true,
          podIP: "10.77.1.5",
          nodeName: "node-1",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b1" },
        }),
      ],
      onPortForwardOpen: pfBridge.onPortForwardOpen,
      onPortForwardData: pfBridge.onPortForwardData,
    })
    scope.add(() => k8sSrv.stop())

    const cluster = `co-connect-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
    writeK8sCliTransportConfig(cfgDir, { team: { app: "sbx", namespace: "sbx", cluster } }, k8sSrv.url, k8sSrv.caRootCert)
    const store = new Store(join(stateDir, "state.db"))
    store.put({
      name: "demo",
      profile: "team",
      repo: null,
      branch: null,
      workdir: "/work/demo",
      status: "awake",
      instanceId: "nitro:pod:demo:b1",
      snapshotId: null,
      snapshotHistory: [],
      createdAt: Math.floor(Date.now() / 1000),
      wokeAt: Math.floor(Date.now() / 1000),
      sleptAt: null,
      kind: "dev",
      owner: "ada",
      rev: 0,
      plugins: { core: { provider: "nitro" } },
    })
    store.close()

    const child = Bun.spawn([process.execPath, CLI_TS, "-p", "team", "_connect", "nitro:pod:demo:b1", "--port", "9933"], {
      env: { ...process.env, SBX_CONFIG_DIR: cfgDir, SBX_STATE_DIR: stateDir },
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    })
    scope.add(async () => {
      if (child.exitCode === null) {
        child.kill("SIGKILL")
        await child.exited.catch(() => {})
      }
    })

    const firstLine = await readLineFromStream(child.stdout as ReadableStream<Uint8Array>)
    const made = JSON.parse(firstLine) as { url: string; token: string; held?: boolean }
    expect(made.held).toBe(true)
    expect(made.token).toBe("port-forward")
    expect(made.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)

    // Verify tunnel stays alive AFTER stdout prints the URL (regression guard for premature cluster.dispose()).
    const pingRes = await fetch(`${made.url}/ping?from=cli`)
    expect(pingRes.status).toBe(200)
    expect(await pingRes.json()).toMatchObject({ method: "GET", path: "/ping?from=cli" })
    expect(k8sSrv.counts.portForward).toBeGreaterThanOrEqual(1)

    // Graceful SIGTERM ends `_connect`, runs `cluster.dispose()` -> `closeForwards()`, and closes loopback port.
    child.kill("SIGTERM")
    const exitCode = await Promise.race([
      child.exited,
      Bun.sleep(5_000).then(() => {
        throw new Error("_connect did not exit after SIGTERM")
      }),
    ])
    expect(exitCode).toBe(0)
    await expect(fetch(`${made.url}/after-sigterm`, { signal: AbortSignal.timeout(1000) })).rejects.toThrow()
  })

  test.skipIf(!hasPython)(
    "full-stack control/server.ts gateway: post-cutover direct tunnel (0 _connect spawns, keep-alive + WS via forward.py) & legacy _connect fallback + wake migration",
    async () => {
      const gatewaySecret = randomBytes(32).toString("base64url")
      const app = startTestApp()
      const fwd = await startForwardPy(`3000:${app.port}`, gatewaySecret)

      const pfBridge = createK8sPortForwardTcpBridge((pod, port) => (pod === "pr-legacy" && port === 9933 ? fwd.port : null))
      const k8sSrv = createFakeK8sServer({
        namespace: "sbx",
        initialNodes: [mkNode("node-1", { internalIp: "10.0.1.10" })],
        onPortForwardOpen: pfBridge.onPortForwardOpen,
        onPortForwardData: pfBridge.onPortForwardData,
      })
      scope.add(() => k8sSrv.stop())

      const seeded = seedSharedProxiesOnFakeK8s(k8sSrv, { namespace: "sbx-system", nodeNames: ["node-1"] })
      k8sSrv.others.set("namespaces//sbx", { apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx" } })
      k8sSrv.others.set("namespaces//sbx-system", { apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx-system" } })

      // Seed post-cutover pod (shared-proxy + agent-nonce) and legacy pre-cutover pod (no agent-nonce).
      const nonce99 = "nonce-pr-99"
      const postPod = mkPod("pr-99", {
        namespace: "sbx",
        phase: "Running",
        ready: true,
        podIP: "10.77.1.99",
        nodeName: "node-1",
        labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b99" },
        annotations: { [SHARED_PROXY_ANN]: "1", [AGENT_NONCE_ANN]: nonce99 },
      })
      const legacyPod = mkPod("pr-legacy", {
        namespace: "sbx",
        phase: "Running",
        ready: true,
        podIP: "10.77.1.10",
        nodeName: "node-1",
        labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b0" },
      })
      k8sSrv.pods.set("pr-99", postPod)
      k8sSrv.pods.set("pr-legacy", legacyPod)

      const fake = fakeNitro()
      let directTunnelOpens = 0
      const openDirectTcpToForward = async (port: number) => {
        directTunnelOpens++
        expect(port).toBe(9933)
        const sock = tcpConnect({ host: "127.0.0.1", port: fwd.port })
        let onDataCb: ((c: Uint8Array) => void) | undefined
        const pending: Uint8Array[] = []
        const closeCbs: Array<() => void> = []
        let closed = false
        const fireClose = () => {
          if (closed) return
          closed = true
          onDataCb = undefined
          for (const cb of closeCbs.splice(0)) cb()
        }
        sock.on("data", (chunk: Buffer) => {
          if (closed) return
          const bytes = new Uint8Array(chunk)
          if (onDataCb) onDataCb(bytes)
          else pending.push(bytes)
        })
        sock.on("close", fireClose)
        sock.on("error", fireClose)
        return {
          send: (data: Uint8Array) => {
            if (!closed && !sock.destroyed) sock.write(data)
          },
          onData: (cb: (c: Uint8Array) => void) => {
            onDataCb = cb
            while (pending.length > 0 && !closed) cb(pending.shift()!)
          },
          onClose: (cb: () => void) => {
            if (closed) cb()
            else closeCbs.push(cb)
          },
          close: () => {
            if (!closed) {
              sock.destroy()
              fireClose()
            }
          },
        }
      }

      const transport = makeK8sTransport(k8sSrv, fake, {
        portForwardWs: defaultNitroTransport.portForwardWs,
        agentClient: {
          openTunnel: async (_target: unknown, port: number) => openDirectTcpToForward(port),
          close: () => {},
        } as any,
      })

      const gwDir = scope.mkTmpDir("sbx-co-gw-")
      const cfgDir = join(gwDir, "config")
      const stateDir = join(gwDir, "state")
      const cluster = `co-gw-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
      const prevEnv = {
        SBX_CONFIG_DIR: process.env.SBX_CONFIG_DIR,
        SBX_STATE_DIR: process.env.SBX_STATE_DIR,
        SBX_TOKEN: process.env.SBX_TOKEN,
        SBX_SERVED: process.env.SBX_SERVED,
        SBX_CONTROL: process.env.SBX_CONTROL,
      }
      process.env.SBX_CONFIG_DIR = cfgDir
      process.env.SBX_STATE_DIR = stateDir
      delete process.env.SBX_TOKEN
      delete process.env.SBX_SERVED
      delete process.env.SBX_CONTROL
      scope.add(() => {
        for (const [k, val] of Object.entries(prevEnv)) {
          if (val === undefined) delete process.env[k]
          else process.env[k] = val
        }
      })
      mkdirSync(cfgDir, { recursive: true })
      mkdirSync(stateDir, { recursive: true })
      writeK8sCliTransportConfig(
        cfgDir,
        {
          previews: { app: "sbx-previews", namespace: "sbx", cluster },
          team: { app: "sbx", namespace: "sbx", cluster },
        },
        k8sSrv.url,
        k8sSrv.caRootCert,
      )

      const connectLog = join(gwDir, "gateway-connect-spawns.jsonl")
      writeFileSync(connectLog, "")
      const wrapperCli = join(gwDir, "self-wrapper.ts")
      writeFileSync(
        wrapperCli,
        `import { appendFileSync } from "node:fs"
process.env.SBX_CONFIG_DIR = ${JSON.stringify(cfgDir)}
process.env.SBX_STATE_DIR = ${JSON.stringify(stateDir)}
delete process.env.SBX_TOKEN
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL
appendFileSync(${JSON.stringify(connectLog)}, JSON.stringify(process.argv.slice(2)) + "\\n")
await import(${JSON.stringify(CLI_TS)})
`,
      )
      const countConnectSpawns = () =>
        readFileSync(connectLog, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l) as string[])
          .filter((argv) => argv.includes("_connect")).length

      const previewDef = nitroWith({ region: "us-west-2", cluster, app: "sbx-previews", namespace: "sbx" }, { transport })
      const teamDef = nitroWith({ region: "us-west-2", cluster, app: "sbx", namespace: "sbx" }, { transport })
      const stubAuth = {
        kind: "auth" as const,
        name: "oidc",
        description: "stub oidc",
        signIn: () => ({ kind: "oidc" as const, issuer: "https://issuer.test", clientId: "sbx", scopes: ["openid"] }),
        verify: async () => ({ subject: "sub:ada", person: "ada", email: "ada@example.com", admin: true }),
      }
      const root = rootFromInput(join(cfgDir, "sbxctl.config.ts"), defineConfig({
        profiles: {
          previews: {
            provider: previewDef,
            plugins: [],
            auth: stubAuth,
            gateway: { domain: "previews.test", hosts: "subdomain", public: true, clientId: "" },
            ports: [{ name: "app", port: 3000 }],
          },
          team: {
            provider: teamDef,
            plugins: [],
            auth: stubAuth,
          },
        },
      }))

      const store = new Store(join(stateDir, "state.db"))
      const nowSec = Math.floor(Date.now() / 1000)
      store.put({
        name: "pr-99",
        profile: "previews",
        repo: null,
        branch: null,
        workdir: "/work/app",
        status: "awake",
        instanceId: "nitro:pod:pr-99:b99",
        snapshotId: null,
        snapshotHistory: [],
        createdAt: nowSec,
        wokeAt: nowSec,
        sleptAt: null,
        kind: "dev",
        owner: "ada",
        rev: 0,
        plugins: { core: { provider: "nitro" }, gateway: { secret: gatewaySecret } },
      })
      store.put({
        name: "pr-legacy",
        profile: "previews",
        repo: null,
        branch: null,
        workdir: "/work/app",
        status: "awake",
        instanceId: "nitro:pod:pr-legacy:b0",
        snapshotId: null,
        snapshotHistory: [],
        createdAt: nowSec,
        wokeAt: nowSec,
        sleptAt: null,
        kind: "dev",
        owner: "ada",
        rev: 0,
        plugins: { core: { provider: "nitro" }, gateway: { secret: gatewaySecret } },
      })

      let srv = serve({
        root,
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        self: [process.execPath, wrapperCli],
        inProcess: true,
        store,
        wakeEveryMs: 0,
        catalog: null,
        boardMemory: true,
      })
      const activeSrvs = new Set<typeof srv>([srv])
      scope.add(async () => {
        for (const s of activeSrvs) await s.stop().catch(() => {})
      })

      const base = `http://127.0.0.1:${srv.server.port}`

      // 1. Post-cutover sandbox: 2 sequential HTTP requests (verifying keep-alive header stripping) + WS echo, 0 `_connect` spawns.
      const res1 = await fetch(`${base}/hello?a=1`, { headers: { host: "app.pr-99.previews.test" } })
      expect(res1.status).toBe(200)
      const body1 = (await res1.json()) as { path: string; host: string; headers: Record<string, string> }
      expect(body1.path).toBe("/hello?a=1")
      expect(body1.host).toBe("app.pr-99.previews.test")
      expect(body1.headers["x-forwarded-proto"]).toBe("https")
      expect(body1.headers["x-sbx-bridge-auth"]).toBeUndefined()
      expect(body1.headers["x-sbx-gateway"]).toBeUndefined()

      const res2 = await fetch(`${base}/second`, { method: "POST", headers: { host: "app.pr-99.previews.test" }, body: "keepalive-body" })
      expect(res2.status).toBe(200)
      const body2 = (await res2.json()) as { method: string; path: string; body: string; headers: Record<string, string> }
      expect(body2.method).toBe("POST")
      expect(body2.body).toBe("keepalive-body")
      expect(body2.headers["x-sbx-bridge-auth"]).toBeUndefined()
      expect(body2.headers["x-sbx-gateway"]).toBeUndefined()

      const wsReply = await new Promise<string>((resolveWs, rejectWs) => {
        const ws = new WebSocket(`ws://127.0.0.1:${srv.server.port}/ws`, { headers: { host: "app.pr-99.previews.test" } } as unknown as string[])
        ws.onopen = () => ws.send("ping-post")
        ws.onmessage = (ev) => {
          resolveWs(String(ev.data))
          ws.close()
        }
        ws.onerror = () => rejectWs(new Error("post-cutover gateway websocket failed"))
      })
      expect(wsReply).toBe("app-ws:ping-post")
      expect(countConnectSpawns()).toBe(0)
      expect(directTunnelOpens).toBeGreaterThanOrEqual(1)

      // 2. Pre-cutover legacy sandbox: falls back to real `_connect` -> K8s portforward -> forward.py -> app (GET, POST, WS).
      const legGet = await fetch(`${base}/legacy-get`, { headers: { host: "app.pr-legacy.previews.test" } })
      expect(legGet.status).toBe(200)
      expect(((await legGet.json()) as { path: string }).path).toBe("/legacy-get")
      expect(countConnectSpawns()).toBe(1)

      const legPost = await fetch(`${base}/legacy-post`, { method: "POST", headers: { host: "app.pr-legacy.previews.test" }, body: "legacy-body" })
      expect(legPost.status).toBe(200)
      expect(((await legPost.json()) as { body: string }).body).toBe("legacy-body")

      const legWs = await new Promise<string>((resolveWs, rejectWs) => {
        const ws = new WebSocket(`ws://127.0.0.1:${srv.server.port}/ws`, { headers: { host: "app.pr-legacy.previews.test" } } as unknown as string[])
        ws.onopen = () => ws.send("ping-legacy")
        ws.onmessage = (ev) => {
          resolveWs(String(ev.data))
          ws.close()
        }
        ws.onerror = () => rejectWs(new Error("legacy gateway websocket failed"))
      })
      expect(legWs).toBe("app-ws:ping-legacy")

      // 3. `POST /v1/connect` blocks agent control port 19222 with 403.
      const forbiddenRes = await fetch(`${base}/v1/connect`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer test-tok" },
        body: JSON.stringify({ profile: "previews", instance: "nitro:pod:pr-99:b99", port: AGENT_CONTROL_PORT }),
      })
      expect(forbiddenRes.status).toBe(403)

      // 4. Simulate sleep/wake migration of `pr-legacy` onto a post-cutover pod (`b1` with shared-proxy + agent-nonce).
      k8sSrv.pods.set(
        "pr-legacy",
        mkPod("pr-legacy", {
          namespace: "sbx",
          phase: "Running",
          ready: true,
          podIP: "10.77.1.12",
          nodeName: "node-1",
          labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b1" },
          annotations: { [SHARED_PROXY_ANN]: "1", [AGENT_NONCE_ANN]: "nonce-pr-legacy-b1" },
        }),
      )
      store.update("pr-legacy", { instanceId: "nitro:pod:pr-legacy:b1" })
      await srv.stop()
      activeSrvs.delete(srv)

      srv = serve({
        root,
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        self: [process.execPath, wrapperCli],
        inProcess: true,
        store,
        wakeEveryMs: 0,
        catalog: null,
        boardMemory: true,
      })
      activeSrvs.add(srv)

      const spawnsBeforeMigrated = countConnectSpawns()
      const opensBeforeMigrated = directTunnelOpens
      const migratedRes = await fetch(`http://127.0.0.1:${srv.server.port}/migrated`, { headers: { host: "app.pr-legacy.previews.test" } })
      expect(migratedRes.status).toBe(200)
      expect(((await migratedRes.json()) as { path: string }).path).toBe("/migrated")
      expect(countConnectSpawns()).toBe(spawnsBeforeMigrated)
      expect(directTunnelOpens).toBeGreaterThan(opensBeforeMigrated)
      expect(seeded.nodeProxyPod?.metadata?.name).toBe("sbx-node-proxy-node-1")
    },
  )

  test.skipIf(!hasPython)(
    "snapshot-daemon.py fails /readyz (503) & commit without Pod Identity, succeeds with EKS Pod Identity HTTP endpoint, and doctor detects missing pod credentials",
    async () => {
      // 3a. Missing Pod Identity credentials
      const dirMissing = scope.mkTmpDir("sbx-co-snap-miss-")
      const hmacKey = randomBytes(32).toString("hex")
      const hmacKeyFile = join(dirMissing, "hmac.key")
      writeFileSync(hmacKeyFile, hmacKey, { mode: 0o600 })
      const s3 = await startRangeFakeS3(scope, "test-bucket")

      const readyMissing = join(dirMissing, "ready.json")
      const cfgMissing = join(dirMissing, "cfg.json")
      writeFileSync(
        cfgMissing,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          allow_any_peer_ip: true,
          unsigned_payload: true,
          hmac_key_file: hmacKeyFile,
          state_file: join(dirMissing, "sessions.enc"),
          ready_file: readyMissing,
          s3_endpoint: s3.url,
          region: "us-west-2",
        }),
      )
      const sdMissing = scope.trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, cfgMissing], {
          env: { PATH: process.env.PATH ?? "", HOME: dirMissing, TMPDIR: dirMissing, NODE_NAME: "node-1", POD_NAMESPACE: "sbx-system" },
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      await waitUntil(() => existsSync(readyMissing), 8_000)
      const missPorts = JSON.parse(readFileSync(readyMissing, "utf8")) as { port: number; adminPort: number }

      expect((await fetch(`http://127.0.0.1:${missPorts.port}/livez`)).status).toBe(200)
      const readyMissRes = await fetch(`http://127.0.0.1:${missPorts.port}/readyz`)
      expect(readyMissRes.status).toBe(503)
      expect(await readyMissRes.text()).toContain("no AWS credentials configured")

      const proxyClient = new SharedProxyClient({ adminKey: hmacKey })
      scope.add(() => proxyClient.close())
      const healthMiss = await proxyClient.health({ podName: "sbx-snapshot-proxy-node-1", podIp: "127.0.0.1", port: missPorts.adminPort })
      expect(healthMiss.status).toBe(200)
      expect((healthMiss.data as { hasCredentialsSource?: boolean }).hasCredentialsSource).toBe(false)

      const tok1 = randomBytes(32).toString("hex")
      await proxyClient.putSession({ podName: "sbx-snapshot-proxy-node-1", podIp: "127.0.0.1", port: missPorts.adminPort }, "pod-1:b1", {
        podName: "pod-1",
        podUid: "uid-1",
        podIp: "127.0.0.1",
        boot: "b1",
        bucket: "test-bucket",
        region: "us-west-2",
        token: tok1,
        exitId: "exit-1",
        ttlSeconds: 3600,
      })
      const up1 = await fetch(`http://127.0.0.1:${missPorts.port}/upload?id=pod-1-b1-s1&compression=gzip`, {
        method: "PUT",
        headers: { "X-Sbx-Snapshot-Token": tok1 },
        body: "snap-payload-1",
      })
      expect(up1.status).toBeGreaterThanOrEqual(500)
      expect(up1.headers.get("connection")?.toLowerCase()).toBe("close")
      await up1.text()
      const commitFail = await fetch(`http://127.0.0.1:${missPorts.port}/commit?id=pod-1-b1-s1`, {
        method: "POST",
        headers: { "X-Sbx-Snapshot-Token": tok1 },
      })
      expect(commitFail.status).toBeGreaterThanOrEqual(400)
      await commitFail.text()
      expect(s3.objects.size).toBe(0)
      sdMissing.kill("SIGTERM")

      // Doctor detects running snapshot-proxy pod whose spec.containers lacks injected Pod Identity env/volume.
      const fakeMissingPodId = fakeNitro()
      const spPod = fakeMissingPodId.the("pod", "sbx-snapshot-proxy-node-1", "sbx-system")!
      spPod.spec = {
        nodeName: "node-1",
        containers: [{ name: "snapshot-proxy", env: [{ name: "NODE_NAME", value: "node-1" }, { name: "POD_NAMESPACE", value: "sbx-system" }] }],
      }
      const docDefMiss = nitroWith({ region: "us-west-2" }, { transport: fakeMissingPodId.transport })
      const docFindingsMiss = await Effect.runPromise(
        Effect.gen(function* () {
          const p = yield* SandboxProvider
          return yield* p.doctor!
        }).pipe(Effect.provide(docDefMiss.layer)),
      )
      const credFix = docFindingsMiss.find((f) => f.level === "fix" && f.label.includes("snapshot-proxy pod credentials"))
      expect(credFix).toBeDefined()
      expect(credFix!.label).toContain("sbx-snapshot-proxy-node-1")
      expect(credFix!.fix).toContain("delete the pod")

      // 3b. Injected EKS Pod Identity endpoint enables /readyz 200, S3 commit, and /presign/restore
      const dirOk = scope.mkTmpDir("sbx-co-snap-ok-")
      const hmacOkFile = join(dirOk, "hmac.key")
      writeFileSync(hmacOkFile, hmacKey, { mode: 0o600 })
      const expectedPodAuth = "eks-projected-pod-id-token-xyz"
      const podIdTokenFile = join(dirOk, "pod-identity-token")
      writeFileSync(podIdTokenFile, expectedPodAuth, { mode: 0o600 })
      const podIdHits: Array<{ auth: string | null }> = []
      const podIdSrv = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch(req) {
          const auth = req.headers.get("authorization")
          podIdHits.push({ auth })
          if (auth !== expectedPodAuth) return new Response("forbidden", { status: 403 })
          return Response.json({
            AccessKeyId: "ASIAPODIDTEST123",
            SecretAccessKey: "podid-secret-xyz",
            Token: "podid-session-tok",
            Expiration: new Date(Date.now() + 3600_000).toISOString(),
          })
        },
      })
      scope.add(() => podIdSrv.stop(true))

      const readyOk = join(dirOk, "ready.json")
      const cfgOk = join(dirOk, "cfg.json")
      writeFileSync(
        cfgOk,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          admin_listen: "127.0.0.1",
          admin_port: 0,
          allow_any_peer_ip: true,
          unsigned_payload: true,
          hmac_key_file: hmacOkFile,
          state_file: join(dirOk, "sessions.enc"),
          ready_file: readyOk,
          s3_endpoint: s3.url,
          region: "us-west-2",
        }),
      )
      scope.trackChild(
        spawn("python3", [SNAPSHOT_DAEMON_PY, cfgOk], {
          env: {
            PATH: process.env.PATH ?? "",
            HOME: dirOk,
            TMPDIR: dirOk,
            NODE_NAME: "node-1",
            POD_NAMESPACE: "sbx-system",
            AWS_CONTAINER_CREDENTIALS_FULL_URI: `http://127.0.0.1:${podIdSrv.port}/v1/credentials`,
            AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: podIdTokenFile,
          },
          stdio: ["ignore", "pipe", "pipe"],
        }),
      )
      await waitUntil(() => existsSync(readyOk), 8_000)
      const okPorts = JSON.parse(readFileSync(readyOk, "utf8")) as { port: number; adminPort: number }

      expect((await fetch(`http://127.0.0.1:${okPorts.port}/readyz`)).status).toBe(200)
      const healthOk = await proxyClient.health({ podName: "sbx-snapshot-proxy-node-1", podIp: "127.0.0.1", port: okPorts.adminPort })
      expect((healthOk.data as { hasCredentialsSource?: boolean }).hasCredentialsSource).toBe(true)

      const tok2 = randomBytes(32).toString("hex")
      const snapBody = "hello-pod-identity-snap"
      await proxyClient.putSession({ podName: "sbx-snapshot-proxy-node-1", podIp: "127.0.0.1", port: okPorts.adminPort }, "pod-2:b2", {
        podName: "pod-2",
        podUid: "uid-2",
        podIp: "127.0.0.1",
        boot: "b2",
        bucket: "test-bucket",
        region: "us-west-2",
        token: tok2,
        exitId: "exit-2",
        ttlSeconds: 3600,
      })
      expect(
        (await fetch(`http://127.0.0.1:${okPorts.port}/upload?id=pod-2-b2-s1&compression=gzip`, {
          method: "PUT",
          headers: { "X-Sbx-Snapshot-Token": tok2 },
          body: snapBody,
        })).status,
      ).toBe(200)
      expect(
        (await fetch(`http://127.0.0.1:${okPorts.port}/commit?id=pod-2-b2-s1`, {
          method: "POST",
          headers: { "X-Sbx-Snapshot-Token": tok2 },
        })).status,
      ).toBe(200)
      expect(podIdHits.length).toBeGreaterThanOrEqual(1)
      expect(podIdHits.every((h) => h.auth === expectedPodAuth)).toBe(true)
      expect(s3.objects.get("snapshots/pod-2-b2-s1.tar.gz")?.toString("utf8")).toBe(snapBody)
      expect(s3.objects.has("snapshots/pod-2-b2-s1.json")).toBe(true)

      const tokRestore = randomBytes(32).toString("hex")
      await proxyClient.putSession({ podName: "sbx-snapshot-proxy-node-1", podIp: "127.0.0.1", port: okPorts.adminPort }, "pod-3:b3", {
        podName: "pod-3",
        podUid: "uid-3",
        podIp: "127.0.0.1",
        boot: "b3",
        bucket: "test-bucket",
        region: "us-west-2",
        token: tokRestore,
        exitId: "exit-3",
        ttlSeconds: 3600,
        restoreBase: { id: "pod-2-b2-s1", dataKey: "snapshots/pod-2-b2-s1.tar.gz", compression: "gzip", sizeBytes: snapBody.length },
      })
      const presignRes = await fetch(`http://127.0.0.1:${okPorts.port}/presign/restore?part=base`, {
        headers: { "X-Sbx-Snapshot-Token": tokRestore },
      })
      expect(presignRes.status).toBe(200)
      const presigned = (await presignRes.json()) as { url: string }
      const downloaded = await fetch(presigned.url)
      expect(downloaded.status).toBe(200)
      expect(await downloaded.text()).toBe(snapBody)

      // Once pod is recreated with Pod Identity injected, doctor reports 0 fixes.
      spPod.spec.containers[0].env.push({ name: "AWS_CONTAINER_CREDENTIALS_FULL_URI", value: "http://169.254.170.23/v1/credentials" })
      const docFindingsOk = await Effect.runPromise(
        Effect.gen(function* () {
          const p = yield* SandboxProvider
          return yield* p.doctor!
        }).pipe(Effect.provide(docDefMiss.layer)),
      )
      expect(docFindingsOk.filter((f) => f.level === "fix")).toEqual([])
    },
  )

  test("cutover coexistence: sbx + sbx-previews share sbx-system while ignoring orphaned legacy sbx/sbx-blob-cache and SystemControlRole 403s", async () => {
    const fake = fakeNitro()
    // New sbx-system blob-cache (distinct IP & key)
    const newCacheKey = "sys-blob-key-new-32bytes-0123456"
    fake.objects.set("service/sbx-system/sbx-blob-cache", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: "sbx-blob-cache", namespace: "sbx-system", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system" } },
      spec: { internalTrafficPolicy: "Local", clusterIP: "10.96.2.99", ports: [{ name: "http", port: 8081, targetPort: 8081 }] },
    })
    fake.objects.set("secret/sbx-system/sbx-blob-cache-auth", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: "sbx-blob-cache-auth", namespace: "sbx-system", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/tier": "system" } },
      data: { token: Buffer.from(newCacheKey).toString("base64") },
    })
    fake.objects.set("pod/sbx-system/sbx-blob-cache-node-1", {
      apiVersion: "v1",
      kind: "Pod",
      metadata: { name: "sbx-blob-cache-node-1", namespace: "sbx-system", uid: "bc-sys-uid", creationTimestamp: "2026-12-15T10:00:00Z", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" } },
      spec: { nodeName: "node-1" },
      status: { phase: "Running", podIP: "10.77.9.50", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: "blob-cache", ready: true, state: { running: {} } }] },
    })
    fake.the("pod", "sbx-snapshot-proxy-node-1", "sbx-system")!.spec = {
      nodeName: "node-1",
      containers: [{ name: "snapshot-proxy", env: [{ name: "AWS_CONTAINER_CREDENTIALS_FULL_URI", value: "http://169.254.170.23/v1/credentials" }] }],
    }

    // Orphaned legacy resources in `sbx` namespace (different IP & key, newer timestamp, and SA without Pod Identity)
    const legacyCacheKey = "legacy-stale-key-never-used-0123"
    fake.objects.set("service/sbx/sbx-blob-cache", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: "sbx-blob-cache", namespace: "sbx" },
      spec: { internalTrafficPolicy: "Local", clusterIP: "10.96.1.11", ports: [{ name: "http", port: 8081, targetPort: 8081 }] },
    })
    fake.objects.set("secret/sbx/sbx-blob-cache-auth", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" },
      data: { token: Buffer.from(legacyCacheKey).toString("base64") },
    })
    fake.objects.set("pod/sbx/sbx-blob-cache-old", {
      apiVersion: "v1",
      kind: "Pod",
      metadata: { name: "sbx-blob-cache-old", namespace: "sbx", uid: "bc-old-uid", creationTimestamp: "2026-12-15T23:00:00Z", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" } },
      spec: { nodeName: "node-1" },
      status: { phase: "Running", podIP: "10.77.1.11", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: "blob-cache", ready: true, state: { running: {} } }] },
    })
    fake.podIdentities.delete("sbx/sbx/sbx-snapshot")
    fake.objects.set("serviceaccount/sbx-system/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx-system" } })
    fake.objects.set("serviceaccount/sbx-system/sbx-sidecar", { kind: "ServiceAccount", metadata: { name: "sbx-sidecar", namespace: "sbx-system" } })

    const origFetch = fake.transport.fetch!
    const transport = {
      ...fake.transport,
      fetch: async (url: string, init?: any) => {
        if (url.includes("/namespaces/sbx-system/serviceaccounts/")) {
          return { status: 403, headers: new Headers(), text: async () => JSON.stringify({ kind: "Status", code: 403, reason: "Forbidden", message: "forbidden" }), body: null }
        }
        return origFetch(url, init)
      },
    }

    const { SandboxProvider } = await import("../src/core/provider.ts")
    const clusterStd = `coexist-std-${Date.now()}`
    const clusterPrev = `coexist-prev-${Date.now()}`
    fake.clusters.set(clusterStd, fake.clusters.get("sbx")!)
    fake.clusters.set(clusterPrev, fake.clusters.get("sbx")!)
    fake.podIdentities.add(`${clusterStd}/sbx-system/sbx-snapshot`)
    fake.podIdentities.add(`${clusterPrev}/sbx-system/sbx-snapshot`)

    const bucket = `sbx-snapshots-${fake.account}-us-west-2`
    const defStd = nitroWith({ region: "us-west-2", cluster: clusterStd, namespace: "sbx", app: "sbx" }, { transport })
    const defPrev = nitroWith(
      { region: "us-west-2", cluster: clusterPrev, namespace: "sbx", app: "sbx-previews", ecrRepo: "sbx-images", snapshotBucket: bucket },
      { transport },
    )

    for (const def of [defStd, defPrev]) {
      const doc = await Effect.runPromise(
        Effect.gen(function* () {
          return yield* (yield* SandboxProvider).doctor!
        }).pipe(Effect.provide(def.layer)),
      )
      expect(doc.filter((f) => f.level === "fix")).toEqual([])
      expect(doc.some((f) => f.level === "ok" && f.label === "pod identity for sbx-snapshot")).toBe(true)
    }

    const snapId = "snap-coexist-1"
    fake.s3Buckets.get(bucket)!.set(
      `snapshots/${snapId}.json`,
      JSON.stringify({
        version: 2,
        kind: "base",
        id: snapId,
        image: `${fake.account}.dkr.ecr.us-west-2.amazonaws.com/sbx-images:coexist`,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/coexist-base.tar.zst",
        sizeBytes: 4096,
        createdAt: "2026-12-15T20:00:00Z",
      }),
    )
    fake.ecrImages.add("sbx-images:coexist")

    const inst = await Effect.runPromise(
      Effect.gen(function* () {
        const prov = yield* SandboxProvider
        return yield* prov.create(
          {
            name: "pr-coexist",
            image: { snapshot: s3SnapshotId(snapId) },
            cpu: 2,
            memoryMiB: 2048,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
          },
          { announceBuild: () => {} },
        )
      }).pipe(Effect.provide(defPrev.layer)),
    )

    const pod = fake.the("pod", "pr-coexist", "sbx")!
    expect(pod.metadata.labels["sbxctl.dev/app"]).toBe("sbx-previews")
    expect(pod.metadata.annotations[SHARED_PROXY_ANN]).toBe("1")
    expect(pod.metadata.annotations[AGENT_NONCE_ANN]).toBeTruthy()
    expect(fake.names("pod", "sbx").filter((n) => n.startsWith("pr-coexist-"))).toEqual([])

    const lastClaim = fake.claims.at(-1)!.claim as { directRestoreJson?: string }
    const directRestore = JSON.parse(lastClaim.directRestoreJson ?? "{}") as { base?: { cacheUrl?: string } }
    expect(directRestore.base?.cacheUrl).toStartWith("http://10.96.2.99:8081/blobs/snapshots/coexist-base.tar.zst?")
    expect(directRestore.base?.cacheUrl).not.toContain("10.96.1.11")
    const u = new URL(directRestore.base!.cacheUrl!)
    const exp = u.searchParams.get("exp")!
    const sig = u.searchParams.get("sig")!
    const expectedNewSig = createHmac("sha256", newCacheKey).update(`GET\nsnapshots/coexist-base.tar.zst\n\n${exp}`, "utf8").digest("hex")
    const wrongLegacySig = createHmac("sha256", legacyCacheKey).update(`GET\nsnapshots/coexist-base.tar.zst\n\n${exp}`, "utf8").digest("hex")
    expect(sig).toBe(expectedNewSig)
    expect(sig).not.toBe(wrongLegacySig)
    void inst
  })

  test.skipIf(!DAEMON_BIN || !hasPython)(
    "zero-mock data plane: control/server.ts gateway -> inProcess.openDirectTunnel -> AgentClient -> Rust node-proxy :8082 -> forward.py -> app",
    async () => {
      const dir = scope.mkTmpDir("sbx-co-rust-gw-")
      const gatewaySecret = randomBytes(32).toString("base64url")
      const app = startTestApp()
      const fwd = await startForwardPy(`3000:${app.port}`, gatewaySecret)

      const adminKey = randomBytes(32).toString("hex")
      const agentMasterKey = randomBytes(32).toString("hex")
      const adminFile = join(dir, "admin.key")
      const agentFile = join(dir, "agent.key")
      writeFileSync(adminFile, adminKey, { mode: 0o600 })
      writeFileSync(agentFile, agentMasterKey, { mode: 0o600 })

      const podName = "pr-rust-99"
      const nonce = "nonce-rust-99"
      const { podToken } = derivePodAgentToken(agentMasterKey, "sbx", podName, nonce)
      const tls = getLocalhostTlsPair()
      const certSha256 = createHash("sha256").update(new (await import("node:crypto")).X509Certificate(tls.cert).raw).digest("hex")

      // Minimal TLS/WS tunnel endpoint pretending to be pod agent on port `bridgeSrv.port`, forwarding WS bytes to `forward.py`.
      const bridgeSockets = new Set<Socket>()
      scope.add(() => {
        for (const s of bridgeSockets) try { s.destroy() } catch {}
      })
      const agentBridge = Bun.serve<{ sock?: Socket; pending: Buffer[] }>({
        hostname: "127.0.0.1",
        port: 0,
        tls: { cert: tls.cert, key: tls.key },
        fetch(req, srv) {
          if (req.headers.get("authorization") !== `Bearer ${podToken}`) return new Response("unauthorized", { status: 401 })
          const u = new URL(req.url)
          if (u.pathname === "/v1/tunnel" && Number(u.searchParams.get("port")) === 9933) {
            return srv.upgrade(req, { data: { pending: [] } }) ? undefined : new Response("upgrade failed", { status: 400 })
          }
          return new Response("not found", { status: 404 })
        },
        websocket: {
          open(ws) {
            const sock = tcpConnect({ host: "127.0.0.1", port: fwd.port })
            ws.data.sock = sock
            bridgeSockets.add(sock)
            sock.on("connect", () => {
              while (ws.data.pending.length > 0 && !sock.destroyed) sock.write(ws.data.pending.shift()!)
            })
            sock.on("data", (chunk: Buffer) => {
              try { ws.sendBinary(chunk) } catch { sock.destroy() }
            })
            sock.on("end", () => {
              try { ws.close() } catch {}
            })
            sock.on("error", () => {
              try { ws.close() } catch {}
            })
            sock.on("close", () => bridgeSockets.delete(sock))
          },
          message(ws, msg) {
            const buf = typeof msg === "string" ? Buffer.from(msg, "utf8") : Buffer.from(msg)
            if (ws.data.sock && !ws.data.sock.destroyed) ws.data.sock.write(buf)
            else ws.data.pending.push(buf)
          },
          close(ws) {
            try { ws.data.sock?.destroy() } catch {}
          },
        },
      })
      scope.add(() => agentBridge.stop(true))

      const np = await startNodeProxy<{ gatewayPort: number; adminPort: number }>(
        scope,
        dir,
        {
          hmac_key_file: adminFile,
          agent_hmac_key_file: agentFile,
          state_file: join(dir, "np-state.enc"),
          allow_loopback_target: true,
          gateway_target_port: agentBridge.port,
          gateway_target_tls: true,
        },
        "np-gw",
      )

      const k8sSrv = createFakeK8sServer({
        namespace: "sbx",
        initialNodes: [mkNode("node-1", { internalIp: "127.0.0.1" })],
      })
      scope.add(() => k8sSrv.stop())
      seedSharedProxiesOnFakeK8s(k8sSrv, {
        namespace: "sbx-system",
        nodeNames: ["node-1"],
        nodeInternalIp: "127.0.0.1",
        adminKey,
        agentMasterKey,
        nodeProxyIpBase: "127.0.0.",
      })
      k8sSrv.pods.set(
        podName,
        mkPod(podName, {
          namespace: "sbx",
          phase: "Running",
          ready: true,
          podIP: "127.0.0.1",
          nodeName: "node-1",
          labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b99" },
          annotations: { [SHARED_PROXY_ANN]: "1", [AGENT_NONCE_ANN]: nonce, "sbxctl.dev/agent-cert-sha256": certSha256 },
        }),
      )

      const fake = fakeNitro()
      const transport = {
        ...makeK8sTransport(k8sSrv, fake, {
          portForwardWs: async (openConnection) => {
            await openConnection()
            return { localPort: np.gatewayPort, close: () => {} }
          },
        }),
        agentClient: undefined,
      }
      // Rewrite AgentClient direct gateway port 8082 -> np.gatewayPort via loopback fetch/WS? Even cleaner:
      // give `portForwardWs` np.gatewayPort when `podName` is node-proxy so AgentClient uses real `AgentClient.openTunnel` -> `np.gatewayPort`!
      const rustCluster = `co-rust-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
      const def = nitroWith({ region: "us-west-2", cluster: rustCluster, app: "sbx-previews", namespace: "sbx" }, { transport })
      const root = rootFromInput(join(dir, "cfg.ts"), defineConfig({
        profiles: {
          previews: {
            provider: def,
            plugins: [],
            auth: {
              kind: "auth",
              name: "oidc",
              description: "stub oidc",
              signIn: () => ({ kind: "oidc", issuer: "https://issuer.test", clientId: "sbx", scopes: ["openid"] }),
              verify: async () => ({ subject: "sub:ada", person: "ada", email: "ada@example.com", admin: true }),
            },
            gateway: { domain: "previews.test", hosts: "subdomain", public: true, clientId: "" },
            ports: [{ name: "app", port: 3000 }],
          },
        },
      }))
      const store = new Store(join(dir, "state.db"))
      const nowSec = Math.floor(Date.now() / 1000)
      store.put({
        name: podName,
        profile: "previews",
        repo: null,
        branch: null,
        workdir: "/work/app",
        status: "awake",
        instanceId: `nitro:pod:${podName}:b99`,
        snapshotId: null,
        snapshotHistory: [],
        createdAt: nowSec,
        wokeAt: nowSec,
        sleptAt: null,
        kind: "dev",
        owner: "ada",
        rev: 0,
        plugins: { core: { provider: "nitro" }, gateway: { secret: gatewaySecret } },
      })
      const srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, inProcess: true, store, wakeEveryMs: 0, catalog: null, boardMemory: true })
      scope.add(() => srv.stop())

      const r = await fetch(`http://127.0.0.1:${srv.server.port}/rust-gw`, { headers: { host: `app.${podName}.previews.test` } })
      expect(r.status).toBe(200)
      expect(((await r.json()) as { path: string }).path).toBe("/rust-gw")
    },
  )
})
