import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  SharedProxyClient,
  SharedProxyError,
  derivePodAgentToken,
  signSbxAdminRequest,
} from "../src/providers/nitro/agent-client.ts"
import { createTestScope, waitUntil } from "./helpers/nitro-guest.ts"

const scope = createTestScope()
afterEach(() => scope.dispose())

const verifyHmac = (key: Buffer | string, method: string, pathWithQuery: string, rawBody: Buffer | Uint8Array | string, headers: Headers): boolean => {
  const ts = headers.get("x-sbx-timestamp") ?? ""
  const sig = headers.get("x-sbx-signature") ?? ""
  return Boolean(ts && sig && signSbxAdminRequest(key, method, pathWithQuery, rawBody, Number(ts))["X-Sbx-Signature"] === sig)
}

const startHmacMock = (onReq: (req: Request, pathWithQuery: string, body: string) => Response | Promise<Response>) => {
  const srv = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (req) => {
      const url = new URL(req.url)
      const pwq = `${url.pathname}${url.search}`
      const body = req.method === "GET" ? "" : await req.text()
      return onReq(req, pwq, body)
    },
  })
  scope.add(() => srv.stop(true))
  return srv
}

const mkProxyClient = (opts: ConstructorParameters<typeof SharedProxyClient>[0]) => {
  const c = new SharedProxyClient(opts)
  scope.add(() => c.close())
  return c
}

const mkAgentClient = (opts: ConstructorParameters<typeof AgentClient>[0]) => {
  const c = new AgentClient(opts)
  scope.add(() => c.close())
  return c
}

describe("admin HMAC signing & pod agent token derivation", () => {
  test("signSbxAdminRequest & derivePodAgentToken satisfy canonical HMAC and SHA-256 hash contracts", () => {
    const key = Buffer.from("0123456789abcdef0123456789abcdef", "utf8")
    const body = Buffer.from('{"sessionId":"sbx-a:1"}', "utf8")
    const signed = signSbxAdminRequest(key, "put", "/admin/sessions/sbx-a%3A1?force=1", body, 1700000123)
    expect(signed["X-Sbx-Timestamp"]).toBe("1700000123")
    const expectedBodyHash = createHash("sha256").update(body).digest("hex")
    const expectedSig = createHmac("sha256", key).update(`PUT\n/admin/sessions/sbx-a%3A1?force=1\n1700000123\n${expectedBodyHash}`, "utf8").digest("hex")
    expect(signed["X-Sbx-Signature"]).toBe(expectedSig)
    expect(signSbxAdminRequest(key.toString("utf8"), "PUT", "/admin/sessions/sbx-a%3A1?force=1", body.toString("utf8"), 1700000123)).toEqual(signed)

    const master = randomBytes(32)
    const a1 = derivePodAgentToken(master, "sbx", "sbx-api", "nonce-1")
    expect(a1).toEqual(derivePodAgentToken(master, "sbx", "sbx-api", "nonce-1"))
    expect(a1.podToken).toMatch(/^[0-9a-f]{64}$/)
    expect(a1.podTokenHash).toBe(createHash("sha256").update(a1.podToken, "utf8").digest("hex"))
    expect(a1.podToken).not.toBe(derivePodAgentToken(master, "other", "sbx-api", "nonce-1").podToken)
    expect(a1.podToken).not.toBe(derivePodAgentToken(master, "sbx", "sbx-web", "nonce-1").podToken)
    expect(a1.podToken).not.toBe(derivePodAgentToken(master, "sbx", "sbx-api", "nonce-2").podToken)
  })
})

describe("SharedProxyClient", () => {
  test("uses direct in-VPC HTTP with valid HMAC headers for all admin endpoints", async () => {
    const adminKey = randomBytes(32)
    const recorded: string[] = []
    const srv = startHmacMock((req, pwq, body) => {
      if (!verifyHmac(adminKey, req.method, pwq, body, req.headers)) return new Response("invalid hmac", { status: 403 })
      recorded.push(`${req.method} ${pwq}`)
      if (pwq === "/admin/health") return Response.json({ ok: true, bootId: "b1", sessions: 2, egressCaSha256: "abc123" })
      return req.method === "DELETE" && pwq.endsWith("/missing") ? new Response("not found", { status: 404 }) : Response.json({ ok: true })
    })

    let pfOpens = 0
    const client = mkProxyClient({ adminKey, portForwardFn: async () => (pfOpens++, { localPort: srv.port! }) })
    const target = { podName: "sbx-node-proxy-1", podIp: "127.0.0.1", port: srv.port! }
    expect(await client.putSession(target, "sbx-a:1", { podIp: "10.77.1.2" })).toMatchObject({ ok: true, transport: "direct" })
    expect((await client.patchEdgePerson(target, "sbx-a:1", "alice", { token: "gho_123", login: "alice" })).ok).toBe(true)
    expect((await client.bulkSessions(target, [{ sessionId: "sbx-a:1" }])).ok).toBe(true)
    expect((await client.deleteSession(target, "sbx-a:1")).status).toBe(200)
    expect((await client.deleteSession(target, "missing")).status).toBe(404)
    expect((await client.health(target)).data?.egressCaSha256).toBe("abc123")
    expect(pfOpens).toBe(0)
    expect(recorded).toEqual([
      "PUT /admin/sessions/sbx-a%3A1", "PATCH /admin/sessions/sbx-a%3A1/people/alice",
      "POST /admin/sessions/bulk", "DELETE /admin/sessions/sbx-a%3A1", "DELETE /admin/sessions/missing", "GET /admin/health",
    ])
  })

  test("falls back to portForwardFn with per-IP cooldown isolation, reuses tunnel, and fails closed on daemon HMAC 403", async () => {
    const adminKey = randomBytes(32)
    let [directAttempts, pfOpens, strictPf, failedFirstIp] = [0, 0, 0, false]
    const validHmacs: boolean[] = []
    const srv = startHmacMock((req, pwq, body) => {
      validHmacs.push(verifyHmac(adminKey, req.method, pwq, body, req.headers))
      return pwq.includes("bad") || pwq.includes("denied") ? new Response('{"error":"denied"}', { status: 403 }) : Response.json({ ok: true })
    })

    const client = mkProxyClient({
      adminKey, directConnectTimeoutMs: 50, directRetryAfterMs: 30_000,
      fetch: async (url, init) => String(url).startsWith("http://10.77.") ? (directAttempts++, Promise.reject(new Error("ECONNREFUSED"))) : globalThis.fetch(url, init),
      portForwardFn: async () => (pfOpens++, { localPort: srv.port! }),
    })
    const target = { podName: "sbx-snapshot-proxy-xyz", namespace: "sbx-system", podIp: "10.77.9.9", port: 8081 }
    expect((await client.putSession(target, "sbx-1:b1", { token: "t1" })).transport).toBe("portForward")
    expect((await client.deleteSession(target, "sbx-1:b1")).transport).toBe("portForward")
    expect(directAttempts).toBe(1)
    expect(pfOpens).toBe(1)
    expect(validHmacs.every(Boolean)).toBe(true)
    await expect(client.putSession(target, "bad", {})).rejects.toBeInstanceOf(SharedProxyError)

    // A4: fail closed on daemon HMAC 403 over portForward & per-IP direct isolation until 2 IPs fail
    const strictClient = mkProxyClient({ adminKey, preferDirect: false, portForwardFn: async () => (strictPf++, { localPort: srv.port! }) })
    await expect(strictClient.putSession({ podName: "np-1", port: 8445 }, "bad-s1", {})).rejects.toMatchObject({ status: 403 })
    expect(strictPf).toBe(1)

    const multiIpClient = mkProxyClient({
      adminKey,
      fetch: async (url, init) => {
        const u = String(url)
        if (u.startsWith("http://127.0.0.1:")) return globalThis.fetch(url, init)
        if (u.includes("10.0.0.1") || u.includes("10.0.0.3")) { if (u.includes("10.0.0.1")) failedFirstIp = true; throw new Error("ECONNREFUSED") }
        return new Response('{"ok":true}', { status: 200 })
      },
      portForwardFn: async () => (strictPf++, { localPort: srv.port! }),
    })
    expect((await multiIpClient.health({ podName: "np-1", podIp: "10.0.0.1", port: 8445 })).transport).toBe("portForward")
    expect(failedFirstIp).toBe(true)
    expect((await multiIpClient.health({ podName: "np-2", podIp: "10.0.0.2", port: 8445 })).transport).toBe("direct")
    expect((await multiIpClient.health({ podName: "np-3", podIp: "10.0.0.3", port: 8445 })).transport).toBe("portForward")
    expect((await multiIpClient.health({ podName: "np-2", podIp: "10.0.0.2", port: 8445 })).transport).toBe("portForward")
  })
})

describe("AgentClient (Topologies A, B, C + streaming claim/exec/tunnel)", () => {
  const startMockGateway = (
    gatewayHmacKey: Buffer,
    expectedPodTokens: Record<string, string>,
    opts?: {
      readonly adminHmacKey?: Buffer
      readonly customFetch?: (req: Request, pathWithQuery: string, podIp: string, rest: string, srv: any) => Response | Promise<Response> | null
      readonly customWsOpen?: (ws: any) => boolean
    },
  ) => {
    const claimedPods = new Set<string>()
    const rollingBackPods = new Set<string>()
    const seenPaths: string[] = []
    const rollbackBodies: Array<Record<string, unknown>> = []
    const claimSessionCalls: Array<{ podIp: string; body: Record<string, unknown>; validAdminSig: boolean }> = []
    let claimSession404Once = false
    let releaseNextChunk: (() => void) | undefined
    let releaseRollbackChunk: (() => void) | undefined

    const srv = Bun.serve<{ readonly podIp: string; readonly port: number }, never>({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req, server) => {
        const url = new URL(req.url)
        const pathWithQuery = `${url.pathname}${url.search}`
        const m = /^\/pods\/([^/]+)\/v1\/(.+)$/.exec(url.pathname)
        if (!m) return new Response("not found", { status: 404 })
        const podIp = m[1]!
        const rest = m[2]!

        if (opts?.customFetch) {
          const custom = await opts.customFetch(req, pathWithQuery, podIp, rest, server)
          if (custom !== null) return custom
        }

        const bodyText = req.method === "GET" ? "" : await req.text()
        if (!verifyHmac(gatewayHmacKey, req.method, pathWithQuery, bodyText, req.headers)) return new Response("invalid gateway hmac", { status: 403 })
        const expectedTok = expectedPodTokens[podIp]
        const sentAuth = req.headers.get("x-sbx-agent-auth") ?? req.headers.get("authorization")
        if (!expectedTok || sentAuth !== `Bearer ${expectedTok}`) return new Response("invalid pod token", { status: 401 })

        seenPaths.push(`${req.method} ${pathWithQuery}`)

        if (rest === "health") return Response.json({ ok: true, state: claimedPods.has(podIp) ? "ready" : "standby", pod: `pod-${podIp}` })

        if (rest === "claim-session") {
          if (claimSession404Once) {
            claimSession404Once = false
            return new Response("not found", { status: 404 })
          }
          let validAdminSig = false
          if (opts?.adminHmacKey) {
            const ts = req.headers.get("x-sbx-timestamp") ?? ""
            const adminSig = req.headers.get("x-sbx-admin-signature") ?? ""
            validAdminSig = Boolean(ts && adminSig && signSbxAdminRequest(opts.adminHmacKey, req.method, pathWithQuery, bodyText, Number(ts))["X-Sbx-Signature"] === adminSig)
          }
          claimSessionCalls.push({ podIp, body: JSON.parse(bodyText), validAdminSig })
          if (claimedPods.has(podIp)) return new Response('{"error":"already claimed"}', { status: 409 })
          claimedPods.add(podIp)
          return new Response("S:booting\nS:ready\n", { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } })
        }

        if (rest === "claim") {
          if (claimedPods.has(podIp)) return new Response('{"error":"already claimed"}', { status: 409 })
          claimedPods.add(podIp)
          const encoder = new TextEncoder()
          const stream = new ReadableStream<Uint8Array>({
            async start(controller) {
              controller.enqueue(encoder.encode("S:booting\nE:git:ready\n"))
              await new Promise<void>((r) => (releaseNextChunk = r))
              controller.enqueue(encoder.encode("P:https://pair.example/tok\nS:ready\n"))
              controller.close()
            },
          })
          return new Response(stream, { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } })
        }

        if (rest === "rollback") {
          const parsed = JSON.parse(bodyText) as Record<string, unknown>
          rollbackBodies.push(parsed)
          if (parsed.simulateStatus === 503) return new Response('{"error":"agent unreachable"}', { status: 503 })
          if (parsed.simulateStatus === 400) return new Response('{"error":"invalid bundle"}', { status: 400 })
          if (rollingBackPods.has(podIp)) return new Response('{"error":"rollback already in progress"}', { status: 409 })
          rollingBackPods.add(podIp)
          const encoder = new TextEncoder()
          const stream = new ReadableStream<Uint8Array>({
            async start(controller) {
              controller.enqueue(encoder.encode("S:restoring\nE:ts:ip=100.64.0.12\n"))
              await new Promise<void>((r) => (releaseRollbackChunk = r))
              controller.enqueue(encoder.encode("P:https://pair.example/rb\nS:ready\n"))
              rollingBackPods.delete(podIp)
              controller.close()
            },
          })
          return new Response(stream, { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } })
        }

        if (rest === "exec") {
          const parsed = JSON.parse(bodyText) as { cmd: string[]; stdinB64?: string }
          const rocket = Buffer.from("hello 🚀\n", "utf8")
          const stdinDecoded = parsed.stdinB64 ? Buffer.from(parsed.stdinB64, "base64").toString("utf8") : ""
          const frames = [
            JSON.stringify({ t: "k" }),
            JSON.stringify({ t: "o", d: rocket.subarray(0, 7).toString("base64") }),
            JSON.stringify({ t: "k" }),
            JSON.stringify({ t: "o", d: rocket.subarray(7).toString("base64") }),
            JSON.stringify({ t: "e", d: Buffer.from(`err:${stdinDecoded}`, "utf8").toString("base64") }),
            JSON.stringify({ t: "x", code: parsed.cmd.includes("fail") ? 42 : 0 }),
          ]
          return new Response(`${frames.join("\n")}\n`, { status: 200, headers: { "content-type": "application/x-ndjson" } })
        }

        if (rest === "tunnel") {
          const port = Number(url.searchParams.get("port") ?? "0")
          if (!server.upgrade(req, { data: { podIp, port } })) return new Response("upgrade failed", { status: 426 })
          return undefined as unknown as Response
        }

        return new Response("not found", { status: 404 })
      },
      websocket: {
        open(ws) {
          if (opts?.customWsOpen?.(ws)) return
          ws.send(Buffer.from(`BANNER:${ws.data.podIp}:${ws.data.port}\n`))
        },
        message(ws, msg) {
          ws.send(Buffer.concat([Buffer.from("ECHO:"), typeof msg === "string" ? Buffer.from(msg) : Buffer.from(msg)]))
        },
      },
    })
    scope.add(() => srv.stop(true))
    return {
      port: srv.port!,
      seenPaths,
      rollbackBodies,
      claimSessionCalls,
      setClaimSession404Once: (v: boolean) => (claimSession404Once = v),
      releaseNextChunk: () => releaseNextChunk?.(),
      releaseRollbackChunk: () => releaseRollbackChunk?.(),
      stop: () => srv.stop(true),
    }
  }

  test("Topology A (direct): health, streaming claimStream + 409 race, NDJSON exec (with keepalive + split UTF-8), and WS openTunnel", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "warm-1", "n1")
    const gw = startMockGateway(masterKey, { "10.77.1.10": podToken })
    let probeCount = 0
    const client = mkAgentClient({ gatewayHmacKey: masterKey, gatewayPort: gw.port, tcpProbe: async () => (probeCount++, true) })
    const target = { clusterKey: "c-direct", podIp: "10.77.1.10", podToken, nodeInternalIp: "127.0.0.1" }

    expect(await client.health(target)).toEqual({ ok: true, status: 200, state: "standby", pod: "pod-10.77.1.10", topology: "direct" })
    expect(client.cachedTopology("c-direct")).toBe("direct")

    const lines: string[] = []
    const claim = await client.claimStream(target, { sandbox: "api" }, (line) => lines.push(line))
    if (claim.status !== 200) throw new Error("expected 200")
    await waitUntil(() => lines.length >= 2)
    expect(lines).toEqual(["S:booting", "E:git:ready"])
    expect((await client.claimStream(target, { sandbox: "other" }, () => {})).status).toBe(409)
    gw.releaseNextChunk()
    await claim.done
    expect(lines).toEqual(["S:booting", "E:git:ready", "P:https://pair.example/tok", "S:ready"])

    const [outChunks, errChunks]: [string[], string[]] = [[], []]
    const execOk = await client.exec(target, { cmd: ["bash", "-lc", "echo hi"], stdin: "payload" }, { onStdout: (c) => outChunks.push(c), onStderr: (c) => errChunks.push(c) })
    expect(execOk).toEqual({ exitCode: 0, stdout: "hello 🚀\n", stderr: "err:payload", topology: "direct" })
    expect(outChunks.join("")).toBe("hello 🚀\n")
    expect(errChunks.join("")).toBe("err:payload")
    expect((await client.exec(target, { cmd: ["fail"] })).exitCode).toBe(42)

    const tunnel = await client.openTunnel(target, 2222)
    await Bun.sleep(15)
    const received: string[] = []
    let closed = false
    tunnel.onData((c) => received.push(Buffer.from(c).toString("utf8")))
    tunnel.onClose(() => (closed = true))
    tunnel.send(Buffer.from("ping-1"))
    await waitUntil(() => received.length >= 2)
    expect(received).toEqual(["BANNER:10.77.1.10:2222\n", "ECHO:ping-1"])
    tunnel.close()
    await waitUntil(() => closed)
    expect(closed).toBe(true)
    expect(probeCount).toBe(1)
  })

  test("claimWithSession signs dual HMACs, caches 404 until resetTopology, and guards CrossNodeGatewayError; rollbackStream handles stream/409/503/400", async () => {
    const [masterKey, adminKey] = [randomBytes(32), randomBytes(32)]
    const [tok1, tok2, tokRb] = [
      derivePodAgentToken(masterKey, "sbx", "warm-1", "n1").podToken,
      derivePodAgentToken(masterKey, "sbx", "warm-2", "n2").podToken,
      derivePodAgentToken(masterKey, "sbx", "sbx-rb", "n-rb").podToken,
    ]
    const gw = startMockGateway(masterKey, { "10.77.1.50": tok1, "10.77.1.51": tok2, "10.77.2.20": tokRb }, { adminHmacKey: adminKey })
    const client = mkAgentClient({ gatewayHmacKey: masterKey, gatewayPort: gw.port, tcpProbe: async () => true })

    const t1 = { clusterKey: "c-cs", podIp: "10.77.1.50", podToken: tok1, nodeInternalIp: "127.0.0.1" }
    const t2 = { clusterKey: "c-cs", podIp: "10.77.1.51", podToken: tok2, nodeInternalIp: "127.0.0.1" }
    gw.setClaimSession404Once(true)
    expect((await client.claimWithSession(t1, { claim: { sandbox: "a" }, sessionId: "s1", session: { podIp: "10.77.1.50" }, adminKey })).status).toBe(404)
    const pathsBefore = gw.seenPaths.length
    expect((await client.claimWithSession(t2, { claim: { sandbox: "b" }, sessionId: "s2", session: { podIp: "10.77.1.51" }, adminKey })).status).toBe(404)
    expect(gw.seenPaths.length).toBe(pathsBefore)

    client.resetTopology("c-cs")
    const csLines: string[] = []
    const ok = await client.claimWithSession(t1, { claim: { sandbox: "a" }, sessionId: "s1", session: { podIp: "10.77.1.50" }, adminKey, autoStart: true, onLine: (l) => csLines.push(l) })
    expect(ok.status).toBe(200)
    if (ok.status === 200) await ok.done
    expect(csLines).toEqual(["S:booting", "S:ready"])
    expect(gw.claimSessionCalls[0]?.validAdminSig).toBe(true)
    expect((await client.claimWithSession(t1, { claim: { sandbox: "a" }, sessionId: "s1", session: { podIp: "10.77.1.50" }, adminKey })).status).toBe(409)

    const tunnelClient = mkAgentClient({ gatewayHmacKey: masterKey, tcpProbe: async () => false, portForwardFn: async () => ({ localPort: gw.port }), pickGatewayPod: () => "sbx-node-proxy-other" })
    expect(await tunnelClient.claimWithSession({ clusterKey: "c-xnode", podIp: "10.77.1.51", podToken: tok2 }, { claim: { sandbox: "b" }, sessionId: "s2", session: { podIp: "10.77.1.51" }, adminKey, expectedGatewayPodName: "sbx-node-proxy-expected" })).toEqual({ status: 404, topology: "tunnel" })

    const tRb = { clusterKey: "c-rb", podIp: "10.77.2.20", podToken: tokRb, nodeInternalIp: "127.0.0.1" }
    const payload = { snapshotId: "nitro:s3:snap-rb-1", snapKeyId: "snap-rb-1", directRestoreJson: '{"layers":[]}', bundleB64: "H4sIAAAAAAAA/rb", env: { FOO: "bar" }, command: ["bash", "/run/sbx/boot.sh"], boot: "b1234", snapshotToken: "tok-rb", exitId: "sbx-rb-b1234-exit" }
    const rbLines: string[] = []
    const rb = await client.rollbackStream(tRb, payload, (l) => rbLines.push(l))
    if (rb.status !== 200) throw new Error("expected 200")
    await waitUntil(() => rbLines.length >= 2)
    expect(await client.rollbackStream(tRb, payload)).toEqual({ status: 409, topology: "direct" })
    gw.releaseRollbackChunk()
    await rb.done
    expect(rbLines).toEqual(["S:restoring", "E:ts:ip=100.64.0.12", "P:https://pair.example/rb", "S:ready"])
    expect(gw.rollbackBodies[0]).toEqual(payload)
    await expect(client.rollbackStream(tRb, { ...payload, simulateStatus: 503 })).rejects.toBeInstanceOf(AgentUnavailableError)
    await expect(client.rollbackStream(tRb, { ...payload, simulateStatus: 400 })).rejects.toBeInstanceOf(AgentRequestError)
  })

  test("Topology B multiplexes & auto-reconnects, Topology C throws AgentUnavailableError, and VPC-CNI prefers gatewayPodIp", async () => {
    const masterKey = randomBytes(32)
    const [tokA, tokB] = [derivePodAgentToken(masterKey, "sbx", "pod-a", "na").podToken, derivePodAgentToken(masterKey, "sbx", "pod-b", "nb").podToken]
    const [gw1, gw2] = [startMockGateway(masterKey, { "10.77.2.1": tokA, "10.77.2.2": tokB }), startMockGateway(masterKey, { "10.77.2.1": tokA, "10.77.2.2": tokB })]

    let [pfCalls, closedCount, failDead, inFlight, maxConc] = [0, 0, true, 0, 0]
    const bClient = mkAgentClient({
      gatewayHmacKey: masterKey, tcpProbe: async () => false, pickGatewayPod: () => "sbx-node-proxy-1",
      portForwardFn: async () => (pfCalls++, { localPort: pfCalls === 1 ? gw1.port : gw2.port, close: () => closedCount++ }),
    })
    const [hA, hB] = await Promise.all([
      bClient.health({ clusterKey: "c-tunnel", podIp: "10.77.2.1", podToken: tokA, nodeInternalIp: "10.77.0.5" }),
      bClient.health({ clusterKey: "c-tunnel", podIp: "10.77.2.2", podToken: tokB, nodeInternalIp: "10.77.0.6" }),
    ])
    expect([hA.topology, hB.topology, pfCalls]).toEqual(["tunnel", "tunnel", 1])
    gw1.stop()
    expect((await bClient.health({ clusterKey: "c-tunnel", podIp: "10.77.2.2", podToken: tokB, nodeInternalIp: "10.77.0.6" })).topology).toBe("tunnel")
    expect([pfCalls, closedCount]).toEqual([2, 1])

    const cClient = mkAgentClient({ gatewayHmacKey: masterKey, tcpProbe: async () => false })
    await expect(cClient.health({ clusterKey: "c-laptop", podIp: "10.77.3.1", podToken: tokA, nodeInternalIp: "10.77.0.9" })).rejects.toBeInstanceOf(AgentUnavailableError)
    expect(cClient.cachedTopology("c-laptop")).toBe("unavailable")

    const gwVpc = startMockGateway(masterKey, { "10.77.1.10": tokA })
    const probed: string[] = []
    const vpcClient = mkAgentClient({
      gatewayHmacKey: masterKey, gatewayPort: gwVpc.port, tcpProbe: async (h) => (probed.push(h), h === "127.0.0.1"),
      fetch: async (url, init) => (failDead && String(url).includes("://127.0.0.254:")) ? Promise.reject(Object.assign(new Error("ECONNREFUSED"), { code: "ECONNREFUSED" })) : globalThis.fetch(url, init),
      portForwardFn: async () => ({ localPort: gwVpc.port }), pickGatewayPod: () => "sbx-node-proxy-1",
    })
    const healthyPeer = { clusterKey: "c-vpc", podIp: "10.77.1.10", podToken: tokA, gatewayPodIp: "127.0.0.1", nodeInternalIp: "10.0.1.50" }
    expect((await vpcClient.health(healthyPeer)).topology).toBe("direct")
    expect(probed).toEqual(["127.0.0.1", "10.0.1.50"])
    expect((await vpcClient.health({ ...healthyPeer, gatewayPodIp: "127.0.0.254" })).topology).toBe("tunnel")
    expect((await vpcClient.health(healthyPeer)).topology).toBe("direct")
    failDead = false

    const hpProbes: string[] = []
    const hpClient = mkAgentClient({ gatewayHmacKey: masterKey, gatewayPort: gwVpc.port, tcpProbe: async (h) => (hpProbes.push(h), h === "127.0.0.1") })
    const hpTarget = { clusterKey: "c-hp", podIp: "10.77.1.10", podToken: tokA, gatewayPodIp: "10.77.9.99", nodeInternalIp: "127.0.0.1" }
    expect((await hpClient.health(hpTarget)).topology).toBe("direct")
    expect((await hpClient.health(hpTarget)).topology).toBe("direct")
    expect(hpProbes).toEqual(["10.77.9.99", "127.0.0.1"])

    const parClient = mkAgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => { inFlight++; maxConc = Math.max(maxConc, inFlight); await Bun.sleep(20); inFlight--; return false },
      portForwardFn: async () => ({ localPort: gwVpc.port }), pickGatewayPod: () => "sbx-node-proxy-1",
    })
    expect((await parClient.health({ clusterKey: "c-out", podIp: "10.77.1.10", podToken: tokA, gatewayPodIp: "10.77.9.99", nodeInternalIp: "10.0.1.99" })).topology).toBe("tunnel")
    expect(maxConc).toBe(2)
  })

  test("PR 5 & #67 error regressions: A1 TimeoutError, A2 partial EOF, A3 close race, #12 invalidateTunnel/failover, A5/A6 certSha256 & 403 tunnel, #13 pre-onData drain & 2MiB cap", async () => {
    const masterKey = randomBytes(32)
    const tok = derivePodAgentToken(masterKey, "sbx", "pod-reg", "nr").podToken

    let a1Fetches = 0
    const a1Client = mkAgentClient({
      gatewayHmacKey: masterKey, tcpProbe: async () => true,
      fetch: async () => { a1Fetches++; throw Object.assign(new Error("timed out"), { name: "TimeoutError" }) },
      portForwardFn: async () => ({ localPort: 19999 }),
    })
    let a1Err: unknown
    try { await a1Client.exec({ clusterKey: "c-a1", podIp: "10.77.0.1", podToken: tok, nodeInternalIp: "10.0.0.1" }, { cmd: ["sleep", "10"] }) } catch (e) { a1Err = e }
    expect(a1Fetches).toBe(1)
    expect((a1Err as Error).name).toBe("TimeoutError")
    expect(a1Err).not.toBeInstanceOf(AgentUnavailableError)

    let wsMode: "normal" | "earlyClose" | "overflow" = "normal"
    const seenCerts: string[] = []
    const gw = startMockGateway(masterKey, { "10.77.0.2": tok, "10.77.0.5": tok }, {
      customFetch: (req, _pwq, podIp, rest) => {
        if (podIp === "10.77.0.2" && rest === "exec") return new Response(`${JSON.stringify({ t: "o", d: Buffer.from("partial").toString("base64") })}\n`, { status: 200, headers: { "content-type": "application/x-ndjson" } })
        if (podIp === "10.77.0.99" && rest === "tunnel") return new Response("Forbidden", { status: 403 })
        const cert = req.headers.get("x-sbx-agent-cert-sha256")
        if (cert) seenCerts.push(cert)
        return null
      },
      customWsOpen: (ws) => {
        if (wsMode === "earlyClose") { ws.send(Buffer.from("buffered-banner-before-close")); setTimeout(() => ws.close(1000, "done"), 5); return true }
        if (wsMode === "overflow") { const chunk = Buffer.alloc(512 * 1024, 0x41); for (let i = 0; i < 5; i++) ws.send(chunk); return true }
        return false
      },
    })

    const regClient = mkAgentClient({ gatewayHmacKey: masterKey, gatewayPort: gw.port, tcpProbe: async () => true })
    await expect(regClient.exec({ clusterKey: "c-a2", podIp: "10.77.0.2", podToken: tok, nodeInternalIp: "127.0.0.1" }, { cmd: ["echo"] })).rejects.toBeInstanceOf(AgentRequestError)

    let resolvePf!: (val: { localPort: number; close: () => void }) => void
    let closedAfterResolve = 0
    const a3Client = mkAgentClient({ gatewayHmacKey: masterKey, tcpProbe: async () => false, portForwardFn: () => new Promise((r) => (resolvePf = r)), pickGatewayPod: () => "sbx-node-proxy-1" })
    const a3P = a3Client.health({ clusterKey: "c-a3", podIp: "10.77.0.3", podToken: tok, nodeInternalIp: "10.0.0.3" }).catch((e) => e)
    await waitUntil(() => Boolean(resolvePf))
    a3Client.close()
    resolvePf({ localPort: 54321, close: () => closedAfterResolve++ })
    expect(await a3P).toBeInstanceOf(AgentUnavailableError)
    expect(closedAfterResolve).toBe(1)

    let resolveFirst!: (v: { localPort: number; close?: () => void }) => void
    let closedStale = 0
    const pfCalls: string[] = []
    const client12a = mkAgentClient({
      gatewayHmacKey: masterKey, tcpProbe: async () => false,
      portForwardFn: async (pod) => (pfCalls.push(pod), pfCalls.length === 1 ? new Promise((r) => (resolveFirst = r)) : { localPort: gw.port }),
    })
    const p12 = client12a.health({ clusterKey: "c-pf", podIp: "10.77.0.5", podToken: tok, gatewayPodName: "gw-1" })
    await Bun.sleep(10)
    client12a.invalidateTunnel("c-pf")
    expect((await client12a.health({ clusterKey: "c-pf", podIp: "10.77.0.5", podToken: tok, gatewayPodName: "gw-2" })).topology).toBe("tunnel")
    expect(pfCalls).toEqual(["gw-1", "gw-2"])
    resolveFirst({ localPort: 19999, close: () => closedStale++ })
    await expect(p12).rejects.toThrow(AgentUnavailableError)
    expect(closedStale).toBe(1)

    const gwPods: string[] = []
    const client12b = mkAgentClient({
      gatewayHmacKey: masterKey, tcpProbe: async () => false,
      portForwardFn: async (pod) => (gwPods.push(pod), { localPort: pod === "gw-healthy" ? gw.port : 1 }),
      pickGatewayPod: async () => ({ podName: "gw-healthy", namespace: "sbx-system" }),
    })
    expect((await client12b.health({ clusterKey: "c-b", podIp: "10.77.0.5", podToken: tok, gatewayPodName: "gw-dead" })).topology).toBe("tunnel")
    expect(gwPods).toEqual(["gw-dead", "gw-healthy"])

    let a5Pf = 0
    const a5Client = mkAgentClient({
      gatewayHmacKey: masterKey, gatewayPort: gw.port, tcpProbe: async () => true,
      portForwardFn: async () => (a5Pf++, { localPort: gw.port }), pickGatewayPod: () => "sbx-node-proxy-1",
    })
    await a5Client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken: tok, nodeInternalIp: "127.0.0.1" })
    expect((await a5Client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken: tok, certSha256: "ab".repeat(32) })).topology).toBe("tunnel")
    expect(a5Client.cachedTopology("c-a5")).toBe("direct")
    expect(seenCerts).toEqual(["ab".repeat(32)])
    const pfBefore = a5Pf
    await expect(a5Client.openTunnel({ clusterKey: "c-a5", podIp: "10.77.0.99", podToken: tok, certSha256: "cd".repeat(32) }, 8080)).rejects.toBeInstanceOf(AgentRequestError)
    await a5Client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken: tok })
    expect(a5Pf).toBe(pfBefore)

    wsMode = "earlyClose"
    const tun1 = await regClient.openTunnel({ clusterKey: "c-13", podIp: "10.77.0.5", podToken: tok, nodeInternalIp: "127.0.0.1" }, 2222)
    let closed1 = 0
    tun1.onClose(() => closed1++)
    await Bun.sleep(150)
    expect(closed1).toBe(0)
    const rx: string[] = []
    tun1.onData((c) => rx.push(Buffer.from(c).toString("utf8")))
    expect(rx.join("")).toBe("buffered-banner-before-close")
    expect(closed1).toBe(1)

    wsMode = "overflow"
    const tun2 = await regClient.openTunnel({ clusterKey: "c-13b", podIp: "10.77.0.5", podToken: tok, nodeInternalIp: "127.0.0.1" }, 2222)
    let closed2 = false
    tun2.onClose(() => (closed2 = true))
    await waitUntil(() => closed2)
    expect(closed2).toBe(true)
  })
})


