import { afterEach, describe, expect, test } from "bun:test"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { connect as tcpConnect } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { serve } from "../src/control/server.ts"
import { rootFromInput, type ProfileConfig } from "../src/core/config.ts"
import { makeEngine } from "../src/core/engine.ts"
import type { Capability, Instance, SandboxContext } from "../src/core/plugin.ts"
import { SandboxProvider, type DirectTunnel, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../src/core/provider.ts"
import { Store } from "../src/core/state.ts"
import { github } from "../src/plugins/github/index.ts"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  SharedProxyClient,
  SharedProxyError,
  derivePodAgentToken,
  signSbxAdminRequest,
} from "../src/providers/nitro/agent-client.ts"
import { createK8sClient } from "../src/providers/nitro/k8s.ts"
import { AGENT_CONTROL_PORT, AgentPortForbiddenError } from "../src/providers/nitro/shared-proxies.ts"
import {
  NitroSchedulerRegistry,
  createInProcessSchedulerClient,
  createNitroSchedulerClient,
  projectNode,
  projectPod,
  startNitroSchedulerServer,
  type InformerK8sSource,
  type ProxyRestartEvent,
} from "../src/providers/nitro/scheduler.ts"

const cleanups: Array<() => void> = []
afterEach(() => {
  while (cleanups.length > 0) {
    try {
      cleanups.pop()!()
    } catch {
      // ignore cleanup errors
    }
  }
})

const verifyHmac = (key: Buffer | string, method: string, pathWithQuery: string, rawBody: Buffer | Uint8Array | string, headers: Headers): boolean => {
  const ts = headers.get("x-sbx-timestamp") ?? ""
  const sig = headers.get("x-sbx-signature") ?? ""
  if (!ts || !sig) return false
  const expected = signSbxAdminRequest(key, method, pathWithQuery, rawBody, Number(ts))
  return expected["X-Sbx-Signature"] === sig
}

// ---------------------------------------------------------------- crypto contracts

describe("admin HMAC signing & pod agent token derivation", () => {
  test("signSbxAdminRequest matches exact METHOD\\nPATH_WITH_QUERY\\nTS\\nsha256Hex(rawBody) contract", () => {
    const key = Buffer.from("0123456789abcdef0123456789abcdef", "utf8")
    const body = Buffer.from('{"sessionId":"sbx-a:1"}', "utf8")
    const signed = signSbxAdminRequest(key, "put", "/admin/sessions/sbx-a%3A1?force=1", body, 1700000123)
    expect(signed["X-Sbx-Timestamp"]).toBe("1700000123")

    const expectedBodyHash = createHash("sha256").update(body).digest("hex")
    const canonical = `PUT\n/admin/sessions/sbx-a%3A1?force=1\n1700000123\n${expectedBodyHash}`
    const expectedSig = createHmac("sha256", key).update(canonical, "utf8").digest("hex")
    expect(signed["X-Sbx-Signature"]).toBe(expectedSig)
    expect(signed["X-Sbx-Signature"]).toMatch(/^[0-9a-f]{64}$/)

    // String body and Uint8Array body produce identical signatures.
    const fromStr = signSbxAdminRequest(key.toString("utf8"), "PUT", "/admin/sessions/sbx-a%3A1?force=1", body.toString("utf8"), 1700000123)
    expect(fromStr).toEqual(signed)
  })

  test("derivePodAgentToken is deterministic, unique per (ns, pod, nonce), and hashes podToken via SHA-256", () => {
    const master = randomBytes(32)
    const a1 = derivePodAgentToken(master, "sbx", "sbx-api", "nonce-1")
    const a2 = derivePodAgentToken(master, "sbx", "sbx-api", "nonce-1")
    const diffNs = derivePodAgentToken(master, "other", "sbx-api", "nonce-1")
    const diffPod = derivePodAgentToken(master, "sbx", "sbx-web", "nonce-1")
    const diffNonce = derivePodAgentToken(master, "sbx", "sbx-api", "nonce-2")

    expect(a1).toEqual(a2)
    expect(a1.podToken).toMatch(/^[0-9a-f]{64}$/)
    expect(a1.podTokenHash).toBe(createHash("sha256").update(a1.podToken, "utf8").digest("hex"))
    expect(a1.podToken).not.toBe(a1.podTokenHash)
    expect(a1.podToken).not.toBe(diffNs.podToken)
    expect(a1.podToken).not.toBe(diffPod.podToken)
    expect(a1.podToken).not.toBe(diffNonce.podToken)
  })
})

// ---------------------------------------------------------------- k8s.proxyPod

describe("k8s.proxyPod", () => {
  test("routes to /api/v1/namespaces/<ns>/pods/<pod>:<port>/proxy<path>, preserves X-Sbx-* headers, and refreshes EKS token on 401", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-k8s-proxy-"))
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }))

    let tokenCalls = 0
    const seenRequests: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = []
    const k8s = createK8sClient({
      cluster: "test-cluster",
      namespace: "sbx-ns",
      ownKubeconfig: join(dir, "kubeconfig"),
      tokenFile: join(dir, "token"),
      tokenKeptMs: 60_000,
      aws: {
        describeCluster: async () => ({
          endpoint: "https://eks.example.internal",
          certificateAuthority: { data: Buffer.from("FAKE-CA").toString("base64") },
        }),
        eksToken: async () => `eks-tok-${++tokenCalls}`,
      } as any,
      fetch: async (url, init = {}) => {
        seenRequests.push({
          url,
          method: init.method ?? "GET",
          headers: { ...(init.headers ?? {}) },
          ...(init.body !== undefined ? { body: init.body } : {}),
        })
        if (seenRequests.length === 1) {
          return {
            status: 401,
            headers: new Headers({ "content-type": "application/json" }),
            text: async () => '{"message":"Unauthorized"}',
            body: null,
          }
        }
        return {
          status: 200,
          headers: new Headers({ "content-type": "application/json", "x-proxy-echo": "ok" }),
          text: async () => '{"ok":true}',
          body: null,
        }
      },
    })

    const res = await k8s.proxyPod("sbx-node-proxy-abc", 8445, "PUT", "/admin/sessions/sbx-1:boot1", {
      headers: {
        "X-Sbx-Timestamp": "1700000000",
        "X-Sbx-Signature": "deadbeef",
        Authorization: "Bearer should-not-overwrite-eks-token",
        "content-type": "application/json",
      },
      body: new TextEncoder().encode('{"hello":"world"}'),
    })

    expect(res.status).toBe(200)
    expect(res.body).toBe('{"ok":true}')
    expect(res.headers.get("x-proxy-echo")).toBe("ok")
    expect(seenRequests.length).toBe(2)
    expect(seenRequests[0]!.url).toBe("https://eks.example.internal/api/v1/namespaces/sbx-ns/pods/sbx-node-proxy-abc:8445/proxy/admin/sessions/sbx-1:boot1")
    expect(seenRequests[0]!.headers.authorization).toBe("Bearer eks-tok-1")
    expect(seenRequests[1]!.headers.authorization).toBe("Bearer eks-tok-2")
    expect(seenRequests[1]!.headers["X-Sbx-Timestamp"]).toBe("1700000000")
    expect(seenRequests[1]!.headers["X-Sbx-Signature"]).toBe("deadbeef")
    expect(seenRequests[1]!.body).toBe('{"hello":"world"}')
  })
})

// ---------------------------------------------------------------- SharedProxyClient

describe("SharedProxyClient", () => {
  test("uses direct in-VPC HTTP with valid HMAC headers for all admin endpoints", async () => {
    const adminKey = randomBytes(32)
    const recorded: Array<{ method: string; path: string; body: string }> = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const url = new URL(req.url)
        const pathWithQuery = `${url.pathname}${url.search}`
        const body = await req.text()
        if (!verifyHmac(adminKey, req.method, pathWithQuery, body, req.headers)) {
          return new Response("invalid hmac", { status: 403 })
        }
        recorded.push({ method: req.method, path: pathWithQuery, body })
        if (url.pathname === "/admin/health") {
          return Response.json({ ok: true, bootId: "b1", sessions: 2, egressCaSha256: "abc123" })
        }
        if (req.method === "DELETE" && url.pathname.endsWith("/missing")) {
          return new Response("not found", { status: 404 })
        }
        return Response.json({ ok: true })
      },
    })
    cleanups.push(() => srv.stop(true))

    let proxyPodCalls = 0
    const client = new SharedProxyClient({
      adminKey,
      proxyPod: async () => {
        proxyPodCalls++
        return { status: 200, headers: new Headers(), body: '{"ok":true}' }
      },
    })

    const target = { podName: "sbx-node-proxy-1", podIp: "127.0.0.1", port: srv.port! }
    const put = await client.putSession(target, "sbx-a:1", { podIp: "10.77.1.2" })
    expect(put.ok).toBe(true)
    expect(put.transport).toBe("direct")

    const patch = await client.patchEdgePerson(target, "sbx-a:1", "alice", { token: "gho_123", login: "alice" })
    expect(patch.ok).toBe(true)

    const bulk = await client.bulkSessions(target, [{ sessionId: "sbx-a:1" }])
    expect(bulk.ok).toBe(true)

    const delOk = await client.deleteSession(target, "sbx-a:1")
    expect(delOk.status).toBe(200)
    const del404 = await client.deleteSession(target, "missing")
    expect(del404.status).toBe(404)

    const health = await client.health(target)
    expect(health.ok).toBe(true)
    expect(health.data?.egressCaSha256).toBe("abc123")

    expect(proxyPodCalls).toBe(0)
    expect(recorded.map((r) => `${r.method} ${r.path}`)).toEqual([
      "PUT /admin/sessions/sbx-a%3A1",
      "PATCH /admin/sessions/sbx-a%3A1/people/alice",
      "POST /admin/sessions/bulk",
      "DELETE /admin/sessions/sbx-a%3A1",
      "DELETE /admin/sessions/missing",
      "GET /admin/health",
    ])
  })

  test("falls back to k8s.proxyPod when direct HTTP fails and caches direct-unreachable cooldown", async () => {
    const adminKey = randomBytes(32)
    let directAttempts = 0
    const proxyCalls: Array<{ podName: string; port: number; method: string; path: string; validHmac: boolean }> = []

    const client = new SharedProxyClient({
      adminKey,
      directConnectTimeoutMs: 50,
      directRetryAfterMs: 30_000,
      fetch: async () => {
        directAttempts++
        throw new Error("ECONNREFUSED")
      },
      proxyPod: async (podName, port, method, path, opts) => {
        const hdrs = new Headers(opts?.headers)
        proxyCalls.push({
          podName,
          port,
          method,
          path,
          validHmac: verifyHmac(adminKey, method, path, opts?.body ?? "", hdrs),
        })
        if (path.includes("bad")) return { status: 403, headers: new Headers(), body: '{"error":"denied"}' }
        return { status: 200, headers: new Headers(), body: '{"ok":true}' }
      },
    })

    const target = { podName: "sbx-snapshot-proxy-xyz", podIp: "10.77.9.9", port: 8081 }
    const first = await client.putSession(target, "sbx-1:b1", { token: "t1" })
    expect(first.transport).toBe("proxyPod")
    expect(directAttempts).toBe(1)

    // Second call skips direct attempt immediately because direct-unreachable cooldown is active.
    const second = await client.deleteSession(target, "sbx-1:b1")
    expect(second.transport).toBe("proxyPod")
    expect(directAttempts).toBe(1)
    expect(proxyCalls.every((c) => c.validHmac)).toBe(true)

    // Non-2xx throws typed SharedProxyError with status.
    await expect(client.putSession(target, "bad", {})).rejects.toBeInstanceOf(SharedProxyError)
  })

  test("falls back to portForwardFn when proxyPod fails with 502/503/504, caches cooldown, and reuses tunnel", async () => {
    const adminKey = randomBytes(32)
    const received: Array<{ method: string; path: string; validHmac: boolean }> = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const url = new URL(req.url)
        const body = req.method === "GET" ? "" : await req.text()
        received.push({
          method: req.method,
          path: `${url.pathname}${url.search}`,
          validHmac: verifyHmac(adminKey, req.method, `${url.pathname}${url.search}`, body, req.headers),
        })
        return Response.json({ ok: true })
      },
    })
    cleanups.push(() => srv.stop(true))

    let pfOpens = 0
    let proxyAttempts = 0
    const client = new SharedProxyClient({
      adminKey,
      preferDirect: false,
      proxyPod: async () => {
        proxyAttempts++
        return { status: 503, headers: new Headers(), body: "networkpolicy blocked" }
      },
      portForwardFn: async () => {
        pfOpens++
        return { localPort: srv.port! }
      },
    })
    cleanups.push(() => client.close())

    const target = { podName: "sbx-node-proxy-1", podIp: "10.77.9.11", port: 8445 }
    const r1 = await client.putSession(target, "s1", { podIp: "10.77.1.5" })
    const r2 = await client.deleteSession(target, "s1")
    expect(r1.transport).toBe("portForward")
    expect(r2.transport).toBe("portForward")
    expect(proxyAttempts).toBe(1) // proxyPod cooldown avoids repeated 503 waits!
    expect(pfOpens).toBe(1) // reused cached port-forward tunnel!
    expect(received.every((r) => r.validHmac)).toBe(true)
  })

  test("bounds hanging proxyPod timeout so portForward is never starved on NetworkPolicy drops", async () => {
    const adminKey = randomBytes(32)
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        await new Promise((r) => setTimeout(r, 80))
        return Response.json({ ok: true, path: new URL(req.url).pathname })
      },
    })
    cleanups.push(() => srv.stop(true))

    let proxyAttempts = 0
    const seenProxyTimeouts: number[] = []
    let pfOpens = 0
    const client = new SharedProxyClient({
      adminKey,
      preferDirect: false,
      requestTimeoutMs: 220,
      proxyPodTimeoutMs: 60,
      proxyPod: async (_podName, _port, _method, _path, opts) => {
        proxyAttempts++
        seenProxyTimeouts.push(opts?.timeoutMs ?? -1)
        await new Promise((_, reject) => {
          const timer = setTimeout(() => reject(new DOMException("The operation timed out.", "TimeoutError")), opts?.timeoutMs ?? 60)
          timer.unref?.()
        })
        return { status: 504, headers: new Headers(), body: "" }
      },
      portForwardFn: async () => {
        pfOpens++
        return { localPort: srv.port! }
      },
    })
    cleanups.push(() => client.close())

    const target = { podName: "sbx-snapshot-proxy-1", namespace: "sbx-system", podIp: "10.77.9.12", port: 8081 }
    const r1 = await client.putSession(target, "s-timeout", { podIp: "10.77.1.6" })
    const r2 = await client.deleteSession(target, "s-timeout")
    expect(r1.transport).toBe("portForward")
    expect(r2.transport).toBe("portForward")
    expect(proxyAttempts).toBe(1)
    expect(seenProxyTimeouts[0]).toBe(60)
    expect(pfOpens).toBe(1)
  })
})

// ---------------------------------------------------------------- AgentClient (Topologies A, B, C)

describe("AgentClient (Topologies A, B, C + streaming claim/exec/tunnel)", () => {
  const startMockGateway = (gatewayHmacKey: Buffer, expectedPodTokens: Record<string, string>) => {
    const claimedPods = new Set<string>()
    const rollingBackPods = new Set<string>()
    const seenPaths: string[] = []
    const rollbackBodies: Array<Record<string, unknown>> = []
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

        const bodyText = req.method === "GET" ? "" : await req.text()
        if (!verifyHmac(gatewayHmacKey, req.method, pathWithQuery, bodyText, req.headers)) {
          return new Response("invalid gateway hmac", { status: 403 })
        }
        const expectedTok = expectedPodTokens[podIp]
        const sentAuth = req.headers.get("x-sbx-agent-auth") ?? req.headers.get("authorization")
        if (!expectedTok || sentAuth !== `Bearer ${expectedTok}`) {
          return new Response("invalid pod token", { status: 401 })
        }

        seenPaths.push(`${req.method} ${pathWithQuery}`)

        if (rest === "health") {
          return Response.json({ ok: true, state: claimedPods.has(podIp) ? "ready" : "standby", pod: `pod-${podIp}` })
        }

        if (rest === "claim") {
          if (claimedPods.has(podIp)) {
            return new Response('{"error":"already claimed"}', { status: 409 })
          }
          claimedPods.add(podIp)
          const encoder = new TextEncoder()
          const stream = new ReadableStream<Uint8Array>({
            async start(controller) {
              controller.enqueue(encoder.encode("S:booting\nE:git:ready\n"))
              await new Promise<void>((resolve) => {
                releaseNextChunk = resolve
              })
              controller.enqueue(encoder.encode("P:https://pair.example/tok\nS:ready\n"))
              controller.close()
            },
          })
          return new Response(stream, {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
          })
        }

        if (rest === "rollback") {
          const parsed = JSON.parse(bodyText) as Record<string, unknown>
          rollbackBodies.push(parsed)
          if (parsed.simulateStatus === 503) {
            return new Response('{"error":"agent unreachable"}', { status: 503 })
          }
          if (parsed.simulateStatus === 400) {
            return new Response('{"error":"invalid bundle"}', { status: 400 })
          }
          if (rollingBackPods.has(podIp)) {
            return new Response('{"error":"rollback already in progress"}', { status: 409 })
          }
          rollingBackPods.add(podIp)
          const encoder = new TextEncoder()
          const stream = new ReadableStream<Uint8Array>({
            async start(controller) {
              controller.enqueue(encoder.encode("S:restoring\nE:ts:ip=100.64.0.12\n"))
              await new Promise<void>((resolve) => {
                releaseRollbackChunk = resolve
              })
              controller.enqueue(encoder.encode("P:https://pair.example/rb\nS:ready\n"))
              rollingBackPods.delete(podIp)
              controller.close()
            },
          })
          return new Response(stream, {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
          })
        }

        if (rest === "exec") {
          const parsed = JSON.parse(bodyText) as { cmd: string[]; stdinB64?: string }
          // Test split multi-byte UTF-8 ("🚀") across two frames + stderr + exit code.
          const rocket = Buffer.from("hello 🚀\n", "utf8")
          const splitAt = 7 // splits the 4-byte emoji
          const part1 = rocket.subarray(0, splitAt).toString("base64")
          const part2 = rocket.subarray(splitAt).toString("base64")
          const stdinDecoded = parsed.stdinB64 ? Buffer.from(parsed.stdinB64, "base64").toString("utf8") : ""
          const errB64 = Buffer.from(`err:${stdinDecoded}`, "utf8").toString("base64")
          const frames = [
            JSON.stringify({ t: "o", d: part1 }),
            JSON.stringify({ t: "o", d: part2 }),
            JSON.stringify({ t: "e", d: errB64 }),
            JSON.stringify({ t: "x", code: parsed.cmd.includes("fail") ? 42 : 0 }),
          ]
          return new Response(`${frames.join("\n")}\n`, {
            status: 200,
            headers: { "content-type": "application/x-ndjson" },
          })
        }

        if (rest === "tunnel") {
          const port = Number(url.searchParams.get("port") ?? "0")
          if (!server.upgrade(req, { data: { podIp, port } })) {
            return new Response("upgrade failed", { status: 426 })
          }
          return undefined as unknown as Response
        }

        return new Response("not found", { status: 404 })
      },
      websocket: {
        open(ws) {
          // Immediately push a server banner to verify pre-attach buffering!
          ws.send(Buffer.from(`BANNER:${ws.data.podIp}:${ws.data.port}\n`))
        },
        message(ws, msg) {
          const bytes = typeof msg === "string" ? Buffer.from(msg) : Buffer.from(msg)
          ws.send(Buffer.concat([Buffer.from("ECHO:"), bytes]))
        },
      },
    })
    cleanups.push(() => srv.stop(true))
    return {
      port: srv.port!,
      seenPaths,
      rollbackBodies,
      releaseNextChunk: () => releaseNextChunk?.(),
      releaseRollbackChunk: () => releaseRollbackChunk?.(),
      stop: () => srv.stop(true),
    }
  }

  test("Topology A (direct): health, live streaming claimStream + 409 race, NDJSON exec, and WS openTunnel", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "warm-1", "n1")
    const gw = startMockGateway(masterKey, { "10.77.1.10": podToken })

    let probeCount = 0
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: gw.port,
      tcpProbe: async () => {
        probeCount++
        return true
      },
    })
    cleanups.push(() => client.close())

    const target = { clusterKey: "c-direct", podIp: "10.77.1.10", podToken, nodeInternalIp: "127.0.0.1" }

    // Health check probes once and caches Topology A ("direct").
    const h = await client.health(target)
    expect(h).toEqual({ ok: true, status: 200, state: "standby", pod: "pod-10.77.1.10", topology: "direct" })
    expect(client.cachedTopology("c-direct")).toBe("direct")
    expect(probeCount).toBe(1)

    // claimStream resolves on HTTP 200 headers BEFORE the final chunk arrives!
    const lines: string[] = []
    const claim = await client.claimStream(target, { sandbox: "api" }, (line) => lines.push(line))
    expect(claim.status).toBe(200)
    if (claim.status !== 200) throw new Error("expected 200")

    // Wait briefly for first chunk to arrive before releasing second chunk.
    for (let i = 0; i < 40 && lines.length < 2; i++) await Bun.sleep(5)
    expect(lines).toEqual(["S:booting", "E:git:ready"])

    // Racing claim on same pod gets atomic 409 immediately!
    const race = await client.claimStream(target, { sandbox: "other" }, () => {})
    expect(race.status).toBe(409)

    // Release rest of stream and await completion.
    gw.releaseNextChunk()
    await claim.done
    expect(lines).toEqual(["S:booting", "E:git:ready", "P:https://pair.example/tok", "S:ready"])

    // NDJSON exec with split multi-byte UTF-8 + stdinB64 + live callbacks + non-zero exit code.
    const outChunks: string[] = []
    const errChunks: string[] = []
    const execOk = await client.exec(
      target,
      { cmd: ["bash", "-lc", "echo hi"], stdin: "payload" },
      { onStdout: (c) => outChunks.push(c), onStderr: (c) => errChunks.push(c) },
    )
    expect(execOk).toEqual({ exitCode: 0, stdout: "hello 🚀\n", stderr: "err:payload", topology: "direct" })
    expect(outChunks.join("")).toBe("hello 🚀\n")
    expect(errChunks.join("")).toBe("err:payload")

    const execFail = await client.exec(target, { cmd: ["fail"] })
    expect(execFail.exitCode).toBe(42)

    // Bidirectional WebSocket tunnel with pre-attach banner buffering.
    const tunnel = await client.openTunnel(target, 2222)
    await Bun.sleep(15) // Let server banner arrive before registering onData.
    const received: string[] = []
    let closed = false
    tunnel.onData((chunk) => received.push(Buffer.from(chunk).toString("utf8")))
    tunnel.onClose(() => {
      closed = true
    })
    tunnel.send(Buffer.from("ping-1"))
    for (let i = 0; i < 40 && received.length < 2; i++) await Bun.sleep(5)
    expect(received).toEqual(["BANNER:10.77.1.10:2222\n", "ECHO:ping-1"])
    tunnel.close()
    for (let i = 0; i < 40 && !closed; i++) await Bun.sleep(5)
    expect(closed).toBe(true)

    // Still only 1 TCP probe for the entire cluster session!
    expect(probeCount).toBe(1)
  })

  test("AgentClient.rollbackStream: streams live S:/E:/P: lines, handles 409 conflict, 503 AgentUnavailableError, and 400 AgentRequestError", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "sbx-rb", "n-rb")
    const gw = startMockGateway(masterKey, { "10.77.2.20": podToken })

    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: gw.port,
      tcpProbe: async () => true,
    })
    cleanups.push(() => client.close())

    const target = { clusterKey: "c-rb", podIp: "10.77.2.20", podToken, nodeInternalIp: "127.0.0.1" }
    const payload = {
      snapshotId: "nitro:s3:snap-rb-1",
      snapKeyId: "snap-rb-1",
      directRestoreJson: '{"layers":[]}',
      bundleB64: "H4sIAAAAAAAA/rb",
      env: { FOO: "bar" },
      command: ["bash", "/run/sbx/boot.sh"],
      boot: "b1234",
      snapshotToken: "tok-rb",
      exitId: "sbx-rb-b1234-exit",
    }

    const lines: string[] = []
    const rb = await client.rollbackStream(target, payload, (line) => lines.push(line))
    expect(rb.status).toBe(200)
    expect(rb.topology).toBe("direct")
    if (rb.status !== 200) throw new Error("expected 200")

    for (let i = 0; i < 40 && lines.length < 2; i++) await Bun.sleep(5)
    expect(lines).toEqual(["S:restoring", "E:ts:ip=100.64.0.12"])

    // Concurrent rollback on same pod returns atomic 409!
    const conflict = await client.rollbackStream(target, payload)
    expect(conflict).toEqual({ status: 409, topology: "direct" })

    gw.releaseRollbackChunk()
    await rb.done
    expect(lines).toEqual(["S:restoring", "E:ts:ip=100.64.0.12", "P:https://pair.example/rb", "S:ready"])
    expect(gw.seenPaths).toContain("POST /pods/10.77.2.20/v1/rollback?stream=1")
    expect(gw.rollbackBodies[0]).toEqual(payload)

    // 503 throws AgentUnavailableError (clean fallback), 400 throws AgentRequestError.
    await expect(client.rollbackStream(target, { ...payload, simulateStatus: 503 })).rejects.toBeInstanceOf(AgentUnavailableError)
    await expect(client.rollbackStream(target, { ...payload, simulateStatus: 400 })).rejects.toBeInstanceOf(AgentRequestError)
  })

  test("Topology B (outside-VPC): multiplexes multiple pods over ONE persistent tunnel and auto-reconnects on failure", async () => {
    const masterKey = randomBytes(32)
    const tokA = derivePodAgentToken(masterKey, "sbx", "pod-a", "na").podToken
    const tokB = derivePodAgentToken(masterKey, "sbx", "pod-b", "nb").podToken
    const gw1 = startMockGateway(masterKey, { "10.77.2.1": tokA, "10.77.2.2": tokB })
    const gw2 = startMockGateway(masterKey, { "10.77.2.1": tokA, "10.77.2.2": tokB })

    let portForwardCalls = 0
    let closedCount = 0
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => false, // Simulate outside VPC (direct nodeInternalIp unreachable)
      portForwardFn: async (_podName, _port) => {
        portForwardCalls++
        const localPort = portForwardCalls === 1 ? gw1.port : gw2.port
        return {
          localPort,
          close: () => {
            closedCount++
          },
        }
      },
      pickGatewayPod: () => "sbx-node-proxy-1",
    })
    cleanups.push(() => client.close())

    // Two distinct pods share the exact same single persistent tunnel!
    const [hA, hB] = await Promise.all([
      client.health({ clusterKey: "c-tunnel", podIp: "10.77.2.1", podToken: tokA, nodeInternalIp: "10.77.0.5" }),
      client.health({ clusterKey: "c-tunnel", podIp: "10.77.2.2", podToken: tokB, nodeInternalIp: "10.77.0.6" }),
    ])
    expect(hA.ok && hA.topology === "tunnel").toBe(true)
    expect(hB.ok && hB.topology === "tunnel").toBe(true)
    expect(portForwardCalls).toBe(1)

    // Kill first gateway to simulate tunnel drop -> AgentClient auto-reconnects via portForwardFn!
    gw1.stop()
    const hAfterReconnect = await client.health({ clusterKey: "c-tunnel", podIp: "10.77.2.2", podToken: tokB, nodeInternalIp: "10.77.0.6" })
    expect(hAfterReconnect.ok).toBe(true)
    expect(hAfterReconnect.topology).toBe("tunnel")
    expect(portForwardCalls).toBe(2)
    expect(closedCount).toBe(1)
  })

  test("Topology C (unavailable): throws typed AgentUnavailableError for clean K8s WS fallback", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-c", "nc")
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => false,
    })

    await expect(
      client.health({ clusterKey: "c-laptop", podIp: "10.77.3.1", podToken, nodeInternalIp: "10.77.0.9" }),
    ).rejects.toBeInstanceOf(AgentUnavailableError)
    expect(client.cachedTopology("c-laptop")).toBe("unavailable")
  })

  test("Topology A (VPC-CNI): prefers gatewayPodIp when nodeInternalIp refuses, isolates single-pod failure, supports hostPort fallback and parallel probing", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-vpc", "nvpc")
    const { podToken: claimToken } = derivePodAgentToken(masterKey, "sbx", "pod-claim-vpc", "ncv")
    const gw = startMockGateway(masterKey, { "10.77.1.10": podToken, "10.77.1.11": claimToken })

    const probedHosts: string[] = []
    let pfCalls = 0
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: gw.port,
      tcpProbe: async (host) => {
        probedHosts.push(host)
        return host === "127.0.0.1"
      },
      portForwardFn: async () => {
        pfCalls++
        return { localPort: gw.port }
      },
      pickGatewayPod: () => "sbx-node-proxy-1",
    })
    cleanups.push(() => client.close())

    // nodeInternalIp refuses (ECONNREFUSED), gatewayPodIp (127.0.0.1) is reachable -> selects directPodIp!
    const targetPodPreferred = {
      clusterKey: "c-vpc",
      podIp: "10.77.1.10",
      podToken,
      gatewayPodIp: "127.0.0.1",
      nodeInternalIp: "10.0.1.50",
    }
    const h = await client.health(targetPodPreferred)
    expect(h.topology).toBe("direct")
    expect(client.cachedTopology("c-vpc")).toBe("direct")
    expect(probedHosts).toEqual(["127.0.0.1", "10.0.1.50"])

    // Subsequent claimStream, rollbackStream, exec, and openTunnel reuse directPrefer:"pod" with zero extra probes or tunnels.
    const claimLines: string[] = []
    const claim = await client.claimStream(
      { ...targetPodPreferred, podIp: "10.77.1.11", podToken: claimToken },
      { sandbox: "vpc-claim" },
      (l) => claimLines.push(l),
    )
    expect(claim.status).toBe(200)
    expect(claim.topology).toBe("direct")
    for (let i = 0; i < 40 && claimLines.length < 2; i++) await Bun.sleep(5)
    gw.releaseNextChunk()
    if (claim.status === 200) await claim.done
    expect(claimLines).toEqual(["S:booting", "E:git:ready", "P:https://pair.example/tok", "S:ready"])

    const rbLines: string[] = []
    const rb = await client.rollbackStream(
      { ...targetPodPreferred, podIp: "10.77.1.11", podToken: claimToken },
      { snapshotId: "nitro:s3:snap-1" },
      (l) => rbLines.push(l),
    )
    expect(rb.status).toBe(200)
    expect(rb.topology).toBe("direct")
    for (let i = 0; i < 40 && rbLines.length < 2; i++) await Bun.sleep(5)
    gw.releaseRollbackChunk()
    if (rb.status === 200) await rb.done
    expect(rbLines).toEqual(["S:restoring", "E:ts:ip=100.64.0.12", "P:https://pair.example/rb", "S:ready"])

    const execRes = await client.exec(targetPodPreferred, { cmd: ["echo", "ok"] })
    expect(execRes.topology).toBe("direct")
    const tun = await client.openTunnel(targetPodPreferred, 2222)
    tun.close()
    expect(probedHosts).toHaveLength(2)
    expect(pfCalls).toBe(0)

    // Failing ONE node-proxy podIp retries via Topology B tunnel without poisoning a healthy peer gatewayPodIp.
    const deadPodTarget = {
      clusterKey: "c-vpc",
      podIp: "10.77.1.10",
      podToken,
      gatewayPodIp: "127.0.0.254",
      nodeInternalIp: "10.0.1.50",
    }
    let failDeadHost = true
    const clientWithFail = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: gw.port,
      tcpProbe: async (host) => host === "127.0.0.1",
      fetch: async (url, init) => {
        if (failDeadHost && String(url).includes("://127.0.0.254:")) {
          const err = new Error("connect ECONNREFUSED 127.0.0.254")
          ;(err as any).code = "ECONNREFUSED"
          throw err
        }
        return globalThis.fetch(url, init)
      },
      portForwardFn: async () => {
        pfCalls++
        return { localPort: gw.port }
      },
      pickGatewayPod: () => "sbx-node-proxy-1",
    })
    cleanups.push(() => clientWithFail.close())

    await clientWithFail.health(targetPodPreferred)
    const afterSinglePodFail = await clientWithFail.health(deadPodTarget)
    expect(afterSinglePodFail.topology).toBe("tunnel")
    expect(clientWithFail.cachedTopology("c-vpc")).toBe("direct")
    const healthyPeerAgain = await clientWithFail.health(targetPodPreferred)
    expect(healthyPeerAgain.topology).toBe("direct")
    failDeadHost = false

    // Legacy hostPort fallback: gatewayPodIp unreachable, nodeInternalIp reachable -> caches directPrefer:"node".
    const hostPortProbes: string[] = []
    const hostPortClient = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: gw.port,
      tcpProbe: async (host) => {
        hostPortProbes.push(host)
        return host === "127.0.0.1"
      },
    })
    cleanups.push(() => hostPortClient.close())
    const hpTarget = {
      clusterKey: "c-hostport",
      podIp: "10.77.1.10",
      podToken,
      gatewayPodIp: "10.77.9.99",
      nodeInternalIp: "127.0.0.1",
    }
    expect((await hostPortClient.health(hpTarget)).topology).toBe("direct")
    expect((await hostPortClient.health(hpTarget)).topology).toBe("direct")
    expect(hostPortProbes).toEqual(["10.77.9.99", "127.0.0.1"])

    // Outside-VPC parallel probe: probes both candidates concurrently before opening Topology B tunnel.
    let inFlight = 0
    let maxConcurrent = 0
    const parallelClient = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => {
        inFlight++
        maxConcurrent = Math.max(maxConcurrent, inFlight)
        await Bun.sleep(20)
        inFlight--
        return false
      },
      portForwardFn: async () => ({ localPort: gw.port }),
      pickGatewayPod: () => "sbx-node-proxy-1",
    })
    cleanups.push(() => parallelClient.close())
    const outRes = await parallelClient.health({
      clusterKey: "c-outside",
      podIp: "10.77.1.10",
      podToken,
      gatewayPodIp: "10.77.9.99",
      nodeInternalIp: "10.0.1.99",
    })
    expect(outRes.topology).toBe("tunnel")
    expect(maxConcurrent).toBe(2)
  })
})

// ---------------------------------------------------------------- scheduler extensions

describe("NitroSchedulerRegistry projections, proxy discovery, waitForPod, and restart re-sync", () => {
  test("projectNode projects internalIP (without status.addresses) and projectPod projects podIP, uid, ready, restartCount", () => {
    const projN = projectNode({
      kind: "Node",
      metadata: { name: "node-1", labels: { "kubernetes.io/arch": "arm64" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        addresses: [
          { type: "Hostname", address: "ip-10-77-1-5.internal" },
          { type: "InternalIP", address: "10.77.1.5" },
        ],
      },
    })
    expect(projN.internalIP).toBe("10.77.1.5")
    expect(projN.status.addresses).toBeUndefined()
    // Idempotent re-projection preserves internalIP.
    expect(projectNode(projN).internalIP).toBe("10.77.1.5")

    const projP = projectPod({
      kind: "Pod",
      metadata: { name: "np-1", uid: "uid-np-1", labels: { "sbxctl.dev/role": "node-proxy" } },
      spec: { nodeName: "node-1" },
      status: {
        phase: "Running",
        podIP: "10.77.1.50",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 2 }],
      },
    })
    expect(projP.podIP).toBe("10.77.1.50")
    expect(projP.uid).toBe("uid-np-1")
    expect(projP.ready).toBe(true)
    expect(projP.restartCount).toBe(2)
    expect(projectPod(projP)).toMatchObject({ podIP: "10.77.1.50", uid: "uid-np-1", ready: true, restartCount: 2 })
  })

  test("planCreate exposes nodeProxyByNode/snapshotProxyByNode, waitForPod resolves immediately/async/timeout/abort, and onProxyRestart fires on UID or restartCount change", async () => {
    const reg = new NitroSchedulerRegistry()
    cleanups.push(() => reg.stop())
    const restarts: ProxyRestartEvent[] = []
    const unsub = reg.onProxyRestart((ev) => restarts.push(ev))

    const rawNode = {
      kind: "Node",
      metadata: { name: "node-a", labels: { "kubernetes.io/arch": "arm64" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        addresses: [{ type: "InternalIP", address: "10.77.10.1" }],
      },
    }
    const npInitial = {
      kind: "Pod",
      metadata: { name: "sbx-node-proxy-1", uid: "uid-np-1", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
      spec: { nodeName: "node-a" },
      status: {
        phase: "Running",
        podIP: "10.77.10.20",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 0 }],
      },
    }
    const spInitial = {
      kind: "Pod",
      metadata: { name: "sbx-snapshot-proxy-1", uid: "uid-sp-1", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
      spec: { nodeName: "node-a" },
      status: {
        phase: "Running",
        podIP: "10.77.10.21",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 0 }],
      },
    }

    await reg.ensureInformer("c1", {
      list: async (kind) => ({
        items: kind === "node" ? [rawNode] : [npInitial, spInitial],
        resourceVersion: "1",
      }),
      watch: async () => new Promise<undefined>(() => {}),
    })
    // Initial discovery must NOT fire restart callbacks.
    expect(restarts).toEqual([])

    const plan = reg.planCreate("c1", {
      podName: "sbx-new",
      app: "sbx",
      arch: "arm64",
      cpu: 2,
      memoryMiB: 4096,
      image: "img:1",
    })
    expect(plan.nodeProxyByNode).toEqual({
      "node-a": {
        podName: "sbx-node-proxy-1",
        podIp: "10.77.10.20",
        podUid: "uid-np-1",
        nodeName: "node-a",
        nodeInternalIp: "10.77.10.1",
        ready: true,
      },
    })
    expect(plan.snapshotProxyByNode).toEqual({
      "node-a": {
        podName: "sbx-snapshot-proxy-1",
        podIp: "10.77.10.21",
        podUid: "uid-sp-1",
        nodeName: "node-a",
        nodeInternalIp: "10.77.10.1",
        ready: true,
      },
    })

    // waitForPod resolves immediately if cached pod already matches.
    const immediate = await reg.waitForPod("c1", "sbx-node-proxy-1", (p) => p.ready && p.podIP === "10.77.10.20", 1_000)
    expect(immediate?.uid).toBe("uid-np-1")

    // waitForPod resolves asynchronously on upsertPod (and via createInProcessSchedulerClient).
    const client = createInProcessSchedulerClient(reg)
    const waiting = client.waitForPod!("c1", "sbx-cold-1", (p) => p.status.phase === "Running" && Boolean(p.podIP), 2_000)
    reg.upsertPod("c1", { kind: "Pod", metadata: { name: "sbx-cold-1", uid: "u-c1" }, status: { phase: "Pending" } })
    reg.upsertPod("c1", {
      kind: "Pod",
      metadata: { name: "sbx-cold-1", uid: "u-c1" },
      spec: { nodeName: "node-a" },
      status: { phase: "Running", podIP: "10.77.10.99" },
    })
    const resolved = await waiting
    expect(resolved?.podIP).toBe("10.77.10.99")

    // waitForPod returns null on timeout and on AbortSignal abort.
    expect(await reg.waitForPod("c1", "sbx-never", () => true, 25)).toBeNull()
    const ac = new AbortController()
    const abortWait = reg.waitForPod("c1", "sbx-aborted", () => true, 5_000, ac.signal)
    ac.abort()
    expect(await abortWait).toBeNull()

    // DaemonSet pod UID replacement: Pending replacement doesn't fire; Ready replacement with podIP fires once!
    reg.upsertPod("c1", {
      ...npInitial,
      metadata: { ...npInitial.metadata, name: "sbx-node-proxy-2", uid: "uid-np-2" },
      status: { phase: "Pending", conditions: [{ type: "Ready", status: "False" }] },
    })
    expect(restarts.length).toBe(0)
    reg.upsertPod("c1", {
      ...npInitial,
      metadata: { ...npInitial.metadata, name: "sbx-node-proxy-2", uid: "uid-np-2" },
      status: {
        phase: "Running",
        podIP: "10.77.10.30",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 0 }],
      },
    })
    expect(restarts).toEqual([
      {
        clusterKey: "c1",
        role: "node-proxy",
        nodeName: "node-a",
        podName: "sbx-node-proxy-2",
        podUid: "uid-np-2",
        podIp: "10.77.10.30",
      },
    ])

    // Container restart inside same snapshot-proxy pod (restartCount 0 -> 1) fires once; duplicate does not!
    const spRestarted = {
      ...spInitial,
      status: {
        phase: "Running",
        podIP: "10.77.10.21",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 1 }],
      },
    }
    reg.upsertPod("c1", spRestarted)
    reg.upsertPod("c1", spRestarted)
    expect(restarts.length).toBe(2)
    expect(restarts[1]).toMatchObject({ role: "snapshot-proxy", podUid: "uid-sp-1", podIp: "10.77.10.21" })

    unsub()
    reg.upsertPod("c1", {
      ...spRestarted,
      status: { ...spRestarted.status, containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 2 }] },
    })
    expect(restarts.length).toBe(2)
  })
})

// ---------------------------------------------------------------- engine streamBoot priority + github admitEdgePerson + server /v1/carry

describe("core integration: engine.streamBoot priority, github.admitEdgePerson, and server in-process /v1/carry", () => {
  test("engine checks streamBoot before bundleDelivered without requiring supportsStdinBoot, skipping waitReady polling", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-engine-stream-"))
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }))

    const store = new Store(join(dir, "state.db"))
    cleanups.push(() => store.db.close())

    let streamBootCalls = 0
    let execCalls = 0
    const seenEvents: string[] = []

    const inst: ProviderInstance = {
      id: "nitro:pod:sbx-demo:b1",
      bundleDelivered: true,
      streamBoot: (_payload, onLine) =>
        Effect.sync(() => {
          streamBootCalls++
          onLine("S:booting")
          onLine("E:git:ready")
          onLine("P:https://pair.example/xyz")
          onLine("S:ready")
          return { ok: true }
        }),
      exec: () =>
        Effect.sync(() => {
          execCalls++
          return { code: 0, stdout: "", stderr: "" }
        }),
      alive: Effect.succeed(true),
      snapshot: Effect.succeed("snap-1"),
      terminate: Effect.void,
      tunnelUrl: () => Effect.fail({} as any),
      connectToken: () => Effect.fail({} as any),
      sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
    }

    const providerShape: SandboxProviderShape = {
      name: "fake-nitro",
      description: "Fake Nitro",
      app: "sbx",
      capabilities: new Set<Capability>(["snapshots", "secrets", "sidecars", "connectTokens"]),
      check: Effect.void,
      create: () => Effect.succeed(inst),
      find: () => Effect.succeed(inst),
      deleteSnapshot: () => Effect.void,
      exitSnapshot: () => Effect.succeed({ none: "no" }),
      discardExitSnapshot: () => Effect.void,
      hasSecret: () => Effect.succeed(false),
      putSecret: () => Effect.void,
      readSecret: () => Effect.succeed({}),
      identity: () => Effect.succeed({ issuer: "", audience: "", subjects: [], account: "" }),
    }

    const profile: ProfileConfig = {
      name: "test",
      base: "test",
      dir,
      shared: false,
      source: join(dir, "config.ts"),
      provider: { kind: "provider", name: "fake-nitro", description: "Fake Nitro", layer: Layer.succeed(SandboxProvider, providerShape) },
      plugins: [],
      settings: {
        cpu: 2,
        memoryMiB: 2048,
        timeoutHours: 4,
        idleMinutes: 30,
        keepSnapshots: 2,
        git: { name: "Test", email: "test@example.com" },
        welcome: { enabled: false, prompt: "" },
        repos: [],
        repoPanes: {},
        image: [],
        ports: [],
        preview: {},
      },
    }

    await Effect.runPromise(
      Effect.gen(function* () {
        const engine = yield* makeEngine(profile, store)
        yield* engine.up("demo", { unattended: true, onBootEvent: (ev) => seenEvents.push(ev) })
      }).pipe(Effect.provide(profile.provider.layer)),
    )

    expect(streamBootCalls).toBe(1)
    expect(execCalls).toBe(0)
    expect(seenEvents).toContain("git:ready")
    expect(seenEvents).toContain("t3:pair-url:https://pair.example/xyz")
  })

  test("github.admit calls instance.admitEdgePerson when present and falls back to sidecarExec otherwise", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-gh-admit-"))
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }))

    const plugin = github(
      { perPerson: true },
      {
        token: () => "gho_test_token_123",
        login: async () => "octocat",
      },
    )

    const ctx = {
      profile: { name: "test", base: `test-${randomBytes(4).toString("hex")}`, dir, providerDir: dir, flags: "-p test" },
      settings: {} as any,
      provider: {
        name: "nitro",
        description: "Nitro",
        app: "sbx",
        capabilities: new Set<Capability>(["sidecars", "secrets"]),
        hasSecret: async () => true,
        putSecret: async () => {},
        readSecret: async () => ({}),
        identity: async () => ({ issuer: "", audience: "", subjects: [], account: "" }),
      },
      registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
      say: () => {},
      sandbox: { name: "api", repo: null, branch: null, workdir: "/work", repos: [], firstBoot: false, kind: "dev", owner: "other" },
      state: { get: () => ({}), set: () => {} },
      local: { get: () => ({}), set: () => {} },
      planning: false,
    } as unknown as SandboxContext

    const admitted: Array<{ person: string; creds: { token: string; login: string } }> = []
    let sidecarCalls = 0
    const directInst: Instance & { admitEdgePerson: (person: string, creds: { token: string; login: string }) => Promise<void> } = {
      id: "nitro:pod:sbx-api:b1",
      exec: async () => ({ code: 0, stdout: "", stderr: "" }),
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async () => {
        sidecarCalls++
        return { code: 0, stdout: "", stderr: "" }
      },
      admitEdgePerson: async (person, creds) => {
        admitted.push({ person, creds })
      },
    }

    await plugin.admit!(ctx, directInst)
    expect(admitted.length).toBe(1)
    expect(admitted[0]!.creds).toEqual({ token: "gho_test_token_123", login: "octocat" })
    expect(sidecarCalls).toBe(0)

    const legacyInst: Instance = {
      id: "nitro:pod:sbx-api:b2",
      exec: async () => ({ code: 0, stdout: "", stderr: "" }),
      tunnelUrl: async () => "",
      connectToken: async () => ({ url: "", token: "" }),
      sidecarExec: async (sidecar, _cmd, opts) => {
        sidecarCalls++
        expect(sidecar).toBe("edge")
        expect(JSON.parse(opts?.stdin ?? "{}")).toEqual({ token: "gho_test_token_123", login: "octocat" })
        return { code: 0, stdout: "", stderr: "" }
      },
    }
    await plugin.admit!(ctx, legacyInst)
    expect(sidecarCalls).toBe(1)
  })

  test("server.ts /v1/connect bridges /v1/carry directly to openDirectTunnel in-process without spawning _connect, enforces profile isolation, and falls back when null", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-srv-direct-carry-"))
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(join(dir, "state.db"))
    cleanups.push(() => store.db.close())

    store.put({
      name: "demo",
      profile: "own",
      repo: null,
      branch: null,
      workdir: "/work",
      status: "awake",
      instanceId: "i-direct-1",
      snapshotId: null,
      snapshotHistory: [],
      createdAt: Date.now() / 1000,
      wokeAt: Date.now() / 1000,
      sleptAt: null,
      kind: "dev",
      owner: "me",
      rev: 0,
      plugins: {},
    })

    let openDirectCalls = 0
    let directClosed = 0
    let returnNull = false
    let capturedUserDataHeader: string | null = null

    // Simulate in-sandbox relay WS server (relay.py:<port>) reached through DirectTunnel TCP bytes.
    const relaySrv = Bun.serve<{ readonly port: number }>({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, bun) {
        capturedUserDataHeader = req.headers.get("x-verified-user-data")
        if (bun.upgrade(req, { data: { port: Number(new URL(req.url).searchParams.get("p") ?? "2222") } })) return undefined
        return new Response("upgrade required", { status: 400 })
      },
      websocket: {
        open(ws) {
          ws.send(Buffer.from(`SSH-BANNER:${ws.data.port}\n`))
        },
        message(ws, msg) {
          const txt = typeof msg === "string" ? msg : Buffer.from(msg).toString("utf8")
          ws.send(Buffer.from(`DIRECT:${txt}`))
        },
      },
    })
    cleanups.push(() => relaySrv.stop(true))

    const makeDirectTunnel = (_port: number): DirectTunnel => {
      let onDataCb: ((chunk: Uint8Array) => void) | undefined
      let onCloseCb: (() => void) | undefined
      let closed = false
      const pendingFromRelay: Uint8Array[] = []
      const sock = tcpConnect({ host: "127.0.0.1", port: relaySrv.port! })
      sock.on("data", (chunk: Buffer) => {
        if (closed) return
        if (onDataCb) onDataCb(new Uint8Array(chunk))
        else pendingFromRelay.push(new Uint8Array(chunk))
      })
      sock.on("close", () => {
        if (closed) return
        closed = true
        directClosed++
        onCloseCb?.()
      })
      sock.on("error", () => {
        if (!closed) {
          closed = true
          directClosed++
          onCloseCb?.()
        }
      })
      return {
        send(data: Uint8Array) {
          if (!closed && !sock.destroyed) sock.write(data)
        },
        onData(cb) {
          onDataCb = cb
          while (pendingFromRelay.length > 0 && !closed) cb(pendingFromRelay.shift()!)
        },
        onClose(cb) {
          onCloseCb = cb
        },
        close() {
          if (closed) return
          closed = true
          directClosed++
          sock.destroy()
          onCloseCb?.()
        },
      }
    }

    const fakeInst: ProviderInstance = {
      id: "i-direct-1",
      exec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
      alive: Effect.succeed(true),
      snapshot: Effect.succeed("s-1"),
      terminate: Effect.void,
      tunnelUrl: () => Effect.fail({} as any),
      connectToken: () => Effect.succeed({ url: "http://127.0.0.1:9999", token: "legacy" }),
      sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
      openDirectTunnel: async (port) => {
        openDirectCalls++
        if (port === AGENT_CONTROL_PORT) throw new AgentPortForbiddenError(`port ${port} is reserved for the sandbox agent control plane`)
        if (returnNull) return null
        return makeDirectTunnel(port)
      },
    }

    const makeFakeDef = (name: string, ownedId: string): ProviderDefinition => ({
      kind: "provider",
      name,
      description: `Fake ${name}`,
      layer: Layer.succeed(SandboxProvider, {
        name,
        description: `Fake ${name}`,
        app: "sbx",
        capabilities: new Set<Capability>(["connectTokens"]),
        check: Effect.void,
        create: () => Effect.succeed(fakeInst),
        find: (id) => Effect.succeed(id === ownedId ? fakeInst : null),
        deleteSnapshot: () => Effect.void,
        exitSnapshot: () => Effect.succeed({ none: "" }),
        discardExitSnapshot: () => Effect.void,
        hasSecret: () => Effect.succeed(false),
        putSecret: () => Effect.void,
        readSecret: () => Effect.succeed({}),
        identity: () => Effect.succeed({ issuer: "", audience: "", subjects: [], account: "" }),
      }),
    })

    const root = rootFromInput(join(dir, "config.ts"), {
      profiles: {
        own: {
          provider: makeFakeDef("fake-direct", "i-direct-1"),
          cpu: 2,
          memoryMiB: 2048,
          timeoutHours: 4,
          idleMinutes: 30,
          keepSnapshots: 2,
          git: { name: "Test", email: "test@example.com" },
        },
        other: {
          provider: makeFakeDef("fake-other", "i-direct-other"),
          cpu: 2,
          memoryMiB: 2048,
          timeoutHours: 4,
          idleMinutes: 30,
          keepSnapshots: 2,
          git: { name: "Test", email: "test@example.com" },
        },
      },
    })

    const fallbackScript = join(dir, "fallback-self.mjs")
    writeFileSync(
      fallbackScript,
      `process.stdout.write(JSON.stringify({ url: "https://fallback.example/i-direct-1", token: "fallback-tok" }) + "\\n")\n`,
    )
    const fallbackSelf = [process.execPath, fallbackScript]
    const srv = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      self: fallbackSelf,
      inProcess: true,
      store,
      wakeEveryMs: 0,
    })
    cleanups.push(() => srv.stop())

    const baseUrl = `http://127.0.0.1:${srv.server.port}`

    // Cross-profile / non-existent instance MUST fail with 404 before openDirectTunnel!
    const crossRes = await fetch(`${baseUrl}/v1/connect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ profile: "other", instance: "i-direct-1", port: 2222 }),
    })
    expect(crossRes.status).toBe(404)
    expect(openDirectCalls).toBe(0)

    // 1. Direct tunnel succeeds: returns /v1/carry/<id> WITHOUT spawning fallbackSelf!
    const connectRes = await fetch(`${baseUrl}/v1/connect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ instance: "i-direct-1", port: 2222, metadata: JSON.stringify({ from: "test-cli" }) }),
    })
    expect(connectRes.status).toBe(200)
    const connectBody = (await connectRes.json()) as { carry?: string; token?: string }
    expect(connectBody.carry).toMatch(/^\/v1\/carry\//)
    expect(connectBody.token).toBeTruthy()
    expect(openDirectCalls).toBe(1)

    await Bun.sleep(10)

    const wsFrames = await new Promise<string[]>((resolve, reject) => {
      const frames: string[] = []
      const ws = new WebSocket(`ws://127.0.0.1:${srv.server.port}${connectBody.carry}`, {
        headers: { Authorization: `Bearer ${connectBody.token}` },
      } as unknown as string[])
      ws.binaryType = "arraybuffer"
      ws.onopen = () => ws.send(Buffer.from("hello-direct"))
      ws.onmessage = (ev) => {
        const chunk = typeof ev.data === "string" ? ev.data : Buffer.from(ev.data as ArrayBuffer).toString("utf8")
        frames.push(chunk)
        if (frames.length >= 2) {
          ws.close()
          resolve(frames)
        }
      }
      ws.onerror = () => reject(new Error("carry websocket failed"))
    })
    expect(wsFrames).toEqual(["SSH-BANNER:2222\n", "DIRECT:hello-direct"])
    expect(capturedUserDataHeader).toBeTruthy()
    expect(JSON.parse(capturedUserDataHeader!)).toMatchObject({ user: expect.any(String), from: "test-cli" })
    for (let i = 0; i < 40 && directClosed === 0; i++) await Bun.sleep(5)
    expect(directClosed).toBe(1)

    // Port 19222 (AGENT_CONTROL_PORT) returns 403 directly and NEVER falls back to `_connect`!
    const forbiddenRes = await fetch(`${baseUrl}/v1/connect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ instance: "i-direct-1", port: AGENT_CONTROL_PORT }),
    })
    expect(forbiddenRes.status).toBe(403)
    expect((await forbiddenRes.json()) as { error?: string }).toMatchObject({ error: expect.stringContaining("19222") })

    // 2. When openDirectTunnel returns null, server.ts seamlessly falls back to `_connect` subprocess!
    returnNull = true
    const fallbackRes = await fetch(`${baseUrl}/v1/connect`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ instance: "i-direct-1", port: 8080 }),
    })
    expect(fallbackRes.status).toBe(200)
    expect(await fallbackRes.json()).toEqual({ url: "https://fallback.example/i-direct-1", token: "fallback-tok" })
  })
})

// ---------------------------------------------------------------- PR 5 Audit Hardening Regressions (A1-A6, S3, C5, S6)

describe("PR 5 audit hardening regressions", () => {
  test("A1: AgentClient.exec never retries TimeoutError or wraps it in AgentUnavailableError", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-a1", "n1")
    let fetchCalls = 0
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => true,
      fetch: async () => {
        fetchCalls++
        const err = new Error("timed out")
        err.name = "TimeoutError"
        throw err
      },
      portForwardFn: async () => ({ localPort: 19999 }),
    })

    let caught: unknown
    try {
      await client.exec({ clusterKey: "c-a1", podIp: "10.77.0.1", podToken, nodeInternalIp: "10.0.0.1" }, { cmd: ["sleep", "10"] })
    } catch (e) {
      caught = e
    }
    expect(fetchCalls).toBe(1)
    expect(caught).toBeInstanceOf(Error)
    expect((caught as Error).name).toBe("TimeoutError")
    expect(caught).not.toBeInstanceOf(AgentUnavailableError)
  })

  test("A2: AgentClient.exec throws AgentRequestError (not exitCode=1) when stream ends cleanly without exit frame", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-a2", "n1")
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () =>
        new Response(`${JSON.stringify({ t: "o", d: Buffer.from("partial").toString("base64") })}\n`, {
          status: 200,
          headers: { "content-type": "application/x-ndjson" },
        }),
    })
    cleanups.push(() => srv.stop(true))

    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: srv.port!,
      tcpProbe: async () => true,
    })

    await expect(
      client.exec({ clusterKey: "c-a2", podIp: "10.77.0.2", podToken, nodeInternalIp: "127.0.0.1" }, { cmd: ["echo", "hi"] }),
    ).rejects.toBeInstanceOf(AgentRequestError)
  })

  test("A3: PortForwardPool closes in-flight resolved tunnel if client.close() ran first", async () => {
    const masterKey = randomBytes(32)
    let resolvePf!: (val: { localPort: number; close: () => void }) => void
    let closedAfterResolve = 0

    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => false,
      portForwardFn: () =>
        new Promise((resolve) => {
          resolvePf = resolve
        }),
      pickGatewayPod: () => "sbx-node-proxy-1",
    })

    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-a3", "n1")
    const reqP = client
      .health({ clusterKey: "c-a3", podIp: "10.77.0.3", podToken, nodeInternalIp: "10.0.0.3" })
      .catch((e) => e)

    for (let i = 0; i < 20 && !resolvePf; i++) await Bun.sleep(5)
    expect(resolvePf).toBeDefined()

    client.close()
    resolvePf({
      localPort: 54321,
      close: () => {
        closedAfterResolve++
      },
    })

    const err = await reqP
    expect(err).toBeInstanceOf(AgentUnavailableError)
    expect(closedAfterResolve).toBe(1)
  })

  test("A4: SharedProxyClient distinguishes K8s RBAC 403 (falls back to portForward) vs daemon HMAC 403 (fails closed) and isolates per-IP direct checks", async () => {
    const adminKey = randomBytes(32)
    let pfCalls = 0
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ ok: true }),
    })
    cleanups.push(() => srv.stop(true))

    let mode: "rbac403" | "daemon403" = "rbac403"
    const client = new SharedProxyClient({
      adminKey,
      preferDirect: false,
      proxyPod: async () =>
        mode === "rbac403"
          ? {
              status: 403,
              headers: new Headers(),
              body: JSON.stringify({ kind: "Status", status: "Failure", reason: "Forbidden", code: 403 }),
            }
          : { status: 403, headers: new Headers(), body: '{"error":"forbidden"}' },
      portForwardFn: async () => {
        pfCalls++
        return { localPort: srv.port! }
      },
    })
    cleanups.push(() => client.close())

    const rbacRes = await client.putSession({ podName: "np-1", port: 8445 }, "s1", {})
    expect(rbacRes.transport).toBe("portForward")
    expect(pfCalls).toBe(1)

    // Fresh client with daemon HMAC 403 must NOT fall back to portForward!
    mode = "daemon403"
    const strictClient = new SharedProxyClient({
      adminKey,
      preferDirect: false,
      proxyPod: async () => ({ status: 403, headers: new Headers(), body: '{"error":"forbidden"}' }),
      portForwardFn: async () => {
        pfCalls++
        return { localPort: srv.port! }
      },
    })
    cleanups.push(() => strictClient.close())
    await expect(strictClient.putSession({ podName: "np-1", port: 8445 }, "s1", {})).rejects.toMatchObject({ status: 403 })
    expect(pfCalls).toBe(1)

    // Single-IP direct failure must NOT block direct HTTP on a second healthy IP!
    let failedFirstIp = false
    const multiIpClient = new SharedProxyClient({
      adminKey,
      fetch: async (url) => {
        const u = String(url)
        if (u.includes("10.0.0.1")) {
          failedFirstIp = true
          throw new Error("ECONNREFUSED")
        }
        return new Response('{"ok":true}', { status: 200 })
      },
      proxyPod: async () => ({ status: 200, headers: new Headers(), body: '{"ok":true}' }),
    })
    const res1 = await multiIpClient.health({ podName: "np-1", podIp: "10.0.0.1", port: 8445 })
    expect(res1.transport).toBe("proxyPod")
    expect(failedFirstIp).toBe(true)
    const res2 = await multiIpClient.health({ podName: "np-2", podIp: "10.0.0.2", port: 8445 })
    expect(res2.transport).toBe("direct")
  })

  test("A5 & A6: omitted nodeInternalIp does not poison cluster direct topology, openTunnel keeps tunnel on 403, and forwards certSha256", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-a5", "n1")
    const seenCerts: string[] = []
    const srv = Bun.serve<{ podIp: string }, never>({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (req, server) => {
        const url = new URL(req.url)
        if (url.pathname.includes("/10.77.0.99/v1/tunnel")) {
          return new Response("Forbidden", { status: 403 })
        }
        const cert = req.headers.get("x-sbx-agent-cert-sha256")
        if (cert) seenCerts.push(cert)
        if (url.pathname.endsWith("/v1/health")) return Response.json({ ok: true, state: "ready" })
        if (server.upgrade(req, { data: { podIp: "ok" } })) return undefined as unknown as Response
        return new Response("err", { status: 400 })
      },
      websocket: {
        message(ws, msg) {
          ws.send(msg)
        },
      },
    })
    cleanups.push(() => srv.stop(true))

    let pfOpens = 0
    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: srv.port!,
      tcpProbe: async () => true,
      portForwardFn: async () => {
        pfOpens++
        return { localPort: srv.port! }
      },
      pickGatewayPod: () => "sbx-node-proxy-1",
    })
    cleanups.push(() => client.close())

    // Prime direct topology on c-a5.
    await client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken, nodeInternalIp: "127.0.0.1" })
    expect(client.cachedTopology("c-a5")).toBe("direct")

    // Call omitting nodeInternalIp uses tunnel once WITHOUT overwriting cachedTopology("c-a5")!
    const noNode = await client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken, certSha256: "ab".repeat(32) })
    expect(noNode.topology).toBe("tunnel")
    expect(client.cachedTopology("c-a5")).toBe("direct")
    expect(seenCerts).toEqual(["ab".repeat(32)])

    // A6: 403 on openTunnel throws AgentRequestError without invalidating cached tunnel!
    const pfBefore = pfOpens
    await expect(
      client.openTunnel({ clusterKey: "c-a5", podIp: "10.77.0.99", podToken, certSha256: "cd".repeat(32) }, 8080),
    ).rejects.toBeInstanceOf(AgentRequestError)
    // Tunnel was NOT invalidated -> next call without nodeInternalIp reuses same pfOpens!
    await client.health({ clusterKey: "c-a5", podIp: "10.77.0.5", podToken })
    expect(pfOpens).toBe(pfBefore)
  })

  test("S3 & C5: k8s.proxyPod blocks port/path traversal and does NOT refresh EKS token on upstream pod 401", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-s3c5-"))
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }))

    let tokenCalls = 0
    let fetchCalls = 0
    const k8s = createK8sClient({
      cluster: "test-cluster",
      namespace: "sbx-ns",
      ownKubeconfig: join(dir, "kubeconfig"),
      tokenFile: join(dir, "token"),
      tokenKeptMs: 60_000,
      aws: {
        describeCluster: async () => ({
          endpoint: "https://eks.example.internal",
          certificateAuthority: { data: Buffer.from("FAKE-CA").toString("base64") },
        }),
        eksToken: async () => `eks-tok-${++tokenCalls}`,
      } as any,
      fetch: async () => {
        fetchCalls++
        return {
          status: 401,
          headers: new Headers({ "content-type": "application/json" }),
          text: async () => '{"error":"unauthorized"}',
          body: null,
        }
      },
    })

    // S3: Reject invalid ports & path traversal.
    await expect(k8s.proxyPod("sbx-np-1", 0, "GET", "/admin/health")).rejects.toThrow(/port/)
    await expect(k8s.proxyPod("sbx-np-1", 70000, "GET", "/admin/health")).rejects.toThrow(/port/)
    await expect(k8s.proxyPod("sbx-np-1", 8445, "GET", "/../../../api/v1/secrets")).rejects.toThrow(/traversal/)
    await expect(k8s.proxyPod("sbx-np-1", 8445, "GET", "/admin/%2e%2e/secrets")).rejects.toThrow(/traversal/)
    await expect(k8s.proxyPod("../evil", 8445, "GET", "/admin/health")).rejects.toThrow(/podName/)

    // C5: Upstream pod JSON `{"error":"unauthorized"}` 401 must NOT replay POST or refresh EKS token!
    const upstream401 = await k8s.proxyPod("sbx-np-1", 8445, "POST", "/admin/sessions/bulk", { body: '{"sessions":[]}' })
    expect(upstream401.status).toBe(401)
    expect(fetchCalls).toBe(1)
    expect(tokenCalls).toBe(1)
  })

  test("S6: trackProxyPod isolates multi-app pods, ignores stale rolling-update pods, prunes on delete, and stop() clears listeners", () => {
    const reg = new NitroSchedulerRegistry()
    const events: ProxyRestartEvent[] = []
    reg.onProxyRestart((ev) => events.push(ev))

    const mkProxy = (app: string, name: string, uid: string, ip: string, createdAt: string) => ({
      kind: "Pod",
      metadata: {
        name,
        uid,
        creationTimestamp: createdAt,
        labels: { "sbxctl.dev/app": app, "sbxctl.dev/role": "node-proxy" },
      },
      spec: { nodeName: "node-shared" },
      status: {
        phase: "Running",
        podIP: ip,
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: [{ state: { running: {} }, ready: true, restartCount: 0 }],
      },
    })

    const newerPod = mkProxy("app-a", "app-a-np-new", "uid-new", "10.0.1.2", "2026-01-02T00:00:00Z")
    const olderPod = mkProxy("app-a", "app-a-np-old", "uid-old", "10.0.1.1", "2026-01-01T00:00:00Z")
    const otherAppPod = mkProxy("app-b", "app-b-np", "uid-b1", "10.0.1.9", "2026-01-02T00:00:00Z")

    reg.updateSnapshot("c1", [], [newerPod, otherAppPod])
    // Distinct app-b update must NOT fire restart for app-a!
    expect(events).toEqual([])
    // Older rolling-update pod arriving later must NOT ping-pong restart!
    reg.upsertPod("c1", olderPod)
    expect(events).toEqual([])

    // PR #67 #2: Removing the tracked pod marks it terminated so OnDelete replacement emits ProxyRestartEvent!
    reg.removePod("c1", "app-a-np-new")
    const freshPod = mkProxy("app-a", "app-a-np-3", "uid-3", "10.0.1.3", "2026-01-03T00:00:00Z")
    reg.upsertPod("c1", freshPod)
    expect(events).toEqual([
      {
        clusterKey: "c1",
        nodeName: "node-shared",
        role: "node-proxy",
        podName: "app-a-np-3",
        podUid: "uid-3",
        podIp: "10.0.1.3",
      },
    ])

    // Node removal in snapshot prunes stale terminated entries so a later node-shared discovery emits no spurious restart.
    events.length = 0
    reg.removePod("c1", "app-a-np-3")
    reg.updateSnapshot(
      "c1",
      [{ kind: "Node", metadata: { name: "node-other" }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "4", memory: "8Gi", pods: "50" } } }],
      [otherAppPod],
    )
    const afterNodeRemoval = mkProxy("app-a", "app-a-np-4", "uid-4", "10.0.1.4", "2026-01-04T00:00:00Z")
    reg.upsertPod("c1", afterNodeRemoval)
    expect(events).toEqual([])

    reg.stop()
    const freshPod2 = mkProxy("app-a", "app-a-np-5", "uid-5", "10.0.1.5", "2026-01-05T00:00:00Z")
    reg.upsertPod("c1", freshPod2)
    expect(events).toEqual([]) // stop() cleared listeners!
  })
})

describe("PR #67 review regressions", () => {
  test("#7: AgentClient.exec ignores keepalive {t:k} frames without polluting stdout/stderr or exit code", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-k", "nk")
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () =>
        new Response(
          [
            JSON.stringify({ t: "k" }),
            JSON.stringify({ t: "o", d: Buffer.from("hello ").toString("base64") }),
            JSON.stringify({ t: "k" }),
            JSON.stringify({ t: "e", d: Buffer.from("warn\n").toString("base64") }),
            JSON.stringify({ t: "o", d: Buffer.from("world\n").toString("base64") }),
            JSON.stringify({ t: "x", code: 0 }),
          ].join("\n") + "\n",
          { status: 200, headers: { "content-type": "application/x-ndjson" } },
        ),
    })
    cleanups.push(() => srv.stop(true))

    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: srv.port!,
      tcpProbe: async () => true,
    })
    const outChunks: string[] = []
    const errChunks: string[] = []
    const res = await client.exec(
      { clusterKey: "c-k", podIp: "10.77.0.9", podToken, nodeInternalIp: "127.0.0.1" },
      { cmd: ["echo", "hello world"] },
      { onStdout: (c) => outChunks.push(c), onStderr: (c) => errChunks.push(c) },
    )
    expect(res).toEqual({ exitCode: 0, stdout: "hello world\n", stderr: "warn\n", topology: "direct" })
    expect(outChunks.join("")).toBe("hello world\n")
    expect(errChunks.join("")).toBe("warn\n")
  })

  test("#12: invalidateTunnel clears in-flight portForwardFn and Topology B retry fails over via pickGatewayPod", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-pf", "npf")

    // Part A: invalidateTunnel while first portForwardFn is pending clears inFlight so next call opens a new tunnel.
    let resolveFirst!: (v: { localPort: number; close?: () => void }) => void
    let closedStale = 0
    const pfCalls: string[] = []
    const goodSrv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ ok: true, state: "ready", pod: "pod-pf" }),
    })
    cleanups.push(() => goodSrv.stop(true))

    const clientA = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => false,
      portForwardFn: async (pod) => {
        pfCalls.push(pod)
        if (pfCalls.length === 1) {
          return new Promise<{ localPort: number; close?: () => void }>((r) => {
            resolveFirst = r
          })
        }
        return { localPort: goodSrv.port! }
      },
    })
    const firstP = clientA.health({ clusterKey: "c-pf", podIp: "10.77.0.1", podToken, gatewayPodName: "gw-1" })
    await Bun.sleep(10)
    expect(pfCalls).toEqual(["gw-1"])
    clientA.invalidateTunnel("c-pf")

    const secondP = clientA.health({ clusterKey: "c-pf", podIp: "10.77.0.1", podToken, gatewayPodName: "gw-2" })
    const secondRes = await secondP
    expect(pfCalls).toEqual(["gw-1", "gw-2"])
    expect(secondRes).toMatchObject({ ok: true, topology: "tunnel" })

    // Resolving the invalidated first in-flight portForward must discard/close it and fail firstP cleanly.
    resolveFirst({ localPort: 19999, close: () => { closedStale++ } })
    await expect(firstP).rejects.toThrow(AgentUnavailableError)
    expect(closedStale).toBe(1)

    // Part B: Dead first gateway in Topology B triggers invalidate + pickGatewayPod failover on retry.
    const gwPods: string[] = []
    const pickCalls: string[] = []
    const clientB = new AgentClient({
      gatewayHmacKey: masterKey,
      tcpProbe: async () => false,
      portForwardFn: async (pod) => {
        gwPods.push(pod)
        // Return an unreachable port on first attempt ("gw-dead"), healthy port on failover ("gw-healthy").
        return { localPort: pod === "gw-healthy" ? goodSrv.port! : 1 }
      },
      pickGatewayPod: async (ck) => {
        pickCalls.push(ck)
        return { podName: "gw-healthy", namespace: "sbx-system" }
      },
    })
    const resB = await clientB.health({ clusterKey: "c-b", podIp: "10.77.0.2", podToken, gatewayPodName: "gw-dead" })
    expect(resB).toMatchObject({ ok: true, topology: "tunnel" })
    expect(pickCalls).toEqual(["c-b"])
    expect(gwPods).toEqual(["gw-dead", "gw-healthy"])
  })

  test("#13: AgentClient.openTunnel drains pre-onData bytes after remote ws.onclose and enforces 2 MiB buffer cap", async () => {
    const masterKey = randomBytes(32)
    const { podToken } = derivePodAgentToken(masterKey, "sbx", "pod-tun13", "nt")
    let scenario: "earlyClose" | "overflow" = "earlyClose"

    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, bun) {
        if (bun.upgrade(req)) return undefined
        return new Response("upgrade required", { status: 400 })
      },
      websocket: {
        open(ws) {
          if (scenario === "earlyClose") {
            ws.send(Buffer.from("buffered-banner-before-close"))
            setTimeout(() => ws.close(1000, "done"), 5)
          } else {
            // Exceed MAX_PENDING_TUNNEL_BYTES (2 MiB) immediately in 512 KiB frames.
            const chunk = Buffer.alloc(512 * 1024, 0x41)
            for (let i = 0; i < 5; i++) ws.send(chunk)
          }
        },
        message() {},
      },
    })
    cleanups.push(() => srv.stop(true))

    const client = new AgentClient({
      gatewayHmacKey: masterKey,
      gatewayPort: srv.port!,
      tcpProbe: async () => true,
    })

    // Case 1: remote WS sends data and closes BEFORE caller registers onData(cb).
    const tun = await client.openTunnel({ clusterKey: "c-13", podIp: "10.77.0.3", podToken, nodeInternalIp: "127.0.0.1" }, 2222)
    let closedCount = 0
    tun.onClose(() => {
      closedCount++
    })
    // Wait until remote open+send+close finishes while onData has not been registered yet.
    for (let i = 0; i < 40; i++) await Bun.sleep(5)
    expect(closedCount).toBe(0) // Must NOT fire onClose before pre-close bytes are drained!

    const received: string[] = []
    tun.onData((chunk) => received.push(Buffer.from(chunk).toString("utf8")))
    expect(received.join("")).toBe("buffered-banner-before-close")
    expect(closedCount).toBe(1)

    // Case 2: overflowing >2 MiB before onData is attached closes the tunnel cleanly.
    scenario = "overflow"
    const tun2 = await client.openTunnel({ clusterKey: "c-13b", podIp: "10.77.0.4", podToken, nodeInternalIp: "127.0.0.1" }, 2222)
    let closed2 = false
    tun2.onClose(() => {
      closed2 = true
    })
    for (let i = 0; i < 50 && !closed2; i++) await Bun.sleep(10)
    expect(closed2).toBe(true)
  })

  test("#10 & #66-sys: scheduler GET /v1/proxy-pods and InformerK8sSource systemNamespace isolation", async () => {
    const srv = startNitroSchedulerServer({ snapshotTtlMs: 30_000 })
    cleanups.push(() => srv.stop())
    const client = createNitroSchedulerClient(srv.url, srv.token)

    srv.registry.updateSnapshot(
      "us-west-2:eks:sbx",
      [{ kind: "Node", metadata: { name: "n-1" }, status: { addresses: [{ type: "InternalIP", address: "10.0.1.50" }], conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } } }],
      [
        {
          kind: "Pod",
          metadata: { name: "sbx-np-1", namespace: "sbx-system", uid: "uid-np", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
          spec: { nodeName: "n-1" },
          status: { phase: "Running", podIP: "10.77.1.10", conditions: [{ type: "Ready", status: "True" }] },
        },
        {
          kind: "Pod",
          metadata: { name: "sbx-sp-1", namespace: "sbx-system", uid: "uid-sp", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
          spec: { nodeName: "n-1" },
          status: { phase: "Running", podIP: "10.77.1.11", conditions: [{ type: "Ready", status: "True" }] },
        },
      ],
    )

    const fetched = await client.fetchProxyPods!("us-west-2:eks:sbx", "sbx")
    expect(fetched).not.toBeNull()
    expect(fetched!.nodeProxyByNode["n-1"]).toMatchObject({ podName: "sbx-np-1", namespace: "sbx-system", podIp: "10.77.1.10", nodeInternalIp: "10.0.1.50" })
    expect(fetched!.snapshotProxyByNode["n-1"]).toMatchObject({ podName: "sbx-sp-1", namespace: "sbx-system", podIp: "10.77.1.11" })

    // InformerK8sSource with systemNamespace lists/watches proxy pods separately without evicting primary sandbox pods!
    const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 })
    cleanups.push(() => reg.stop())
    const ac = new AbortController()
    cleanups.push(() => ac.abort())
    const src: InformerK8sSource = {
      systemNamespace: "sbx-system",
      list: async (kind, opts) => {
        if (kind === "node") {
          return {
            items: [{ kind: "Node", metadata: { name: "n-sys" }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } } }],
            resourceVersion: "1",
          }
        }
        if (opts?.namespace === "sbx-system") {
          return {
            items: [
              {
                kind: "Pod",
                metadata: { name: "sys-np", namespace: "sbx-system", uid: "u-sys-np", resourceVersion: "2", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
                spec: { nodeName: "n-sys" },
                status: { phase: "Running", podIP: "10.88.0.10", conditions: [{ type: "Ready", status: "True" }] },
              },
            ],
            resourceVersion: "2",
          }
        }
        return {
          items: [
            {
              kind: "Pod",
              metadata: { name: "primary-sbx", namespace: "sbx", uid: "u-sbx", resourceVersion: "3", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox" } },
              spec: { nodeName: "n-sys" },
              status: { phase: "Running", podIP: "10.88.0.20", conditions: [{ type: "Ready", status: "True" }] },
            },
          ],
          resourceVersion: "3",
        }
      },
      watch: async <T>(_kind: "node" | "pod", opts: { readonly signal?: AbortSignal }): Promise<T | undefined> => {
        await new Promise<void>((r) => {
          if (opts.signal?.aborted) return r()
          opts.signal?.addEventListener("abort", () => r(), { once: true })
        })
        return undefined
      },
    }
    expect(await reg.ensureInformer("c-sys", src)).toBe(true)
    expect(reg.getPod("c-sys", "primary-sbx")?.metadata?.namespace).toBe("sbx")
    expect(reg.getPod("c-sys", "sys-np")?.metadata?.namespace).toBe("sbx-system")
    expect(reg.getProxyPods("c-sys", "sbx").nodeProxyByNode["n-sys"]).toMatchObject({ podName: "sys-np", namespace: "sbx-system" })
    reg.stop()
  })
})
