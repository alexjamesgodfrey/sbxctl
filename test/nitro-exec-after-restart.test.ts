/** `sbx run` on Nitro once the control plane has restarted: by the pod's agent again, and never twice. */
import { afterEach, describe, expect, test } from "bun:test"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { AgentClient, AgentRequestError, AgentUnavailableError } from "../src/providers/nitro/agent-client.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { NitroSchedulerRegistry, setInProcessNitroScheduler } from "../src/providers/nitro/scheduler.ts"
import { instanceId, resolveNitroOptions } from "../src/providers/nitro/types.ts"
import { fakeNitro } from "./fake-nitro.ts"
import { createFakeK8sServer, makeK8sTransport, makeStubProxyAndAgentClients, mkNode, seedSharedProxiesOnFakeK8s } from "./helpers/nitro-cluster.ts"

const IMG = "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-base"
const cleanups: Array<() => void> = []
afterEach(() => { for (const one of cleanups.splice(0)) one() })

let clusters = 0
/** A sandbox made by one control plane, and `restarted()`: another one, that knows nothing. */
const world = async (opts: { onExec?: (req: any) => any; onHealth?: () => any } = {}) => {
  const srv = createFakeK8sServer({ initialNodes: [mkNode("n1", { cpu: "64", memory: "256Gi", internalIp: "10.0.2.10", images: [IMG] })], newPodPhase: "Running", newPodNodeName: "n1" })
  seedSharedProxiesOnFakeK8s(srv, { nodeNames: ["n1"] })
  const seen = { api: [] as string[] }
  const stubs = makeStubProxyAndAgentClients(srv, {
    onExec: (_target: any, req: any) => opts.onExec?.(req) ?? { code: 0, stdout: "agent" },
    ...(opts.onHealth ? { onHealth: opts.onHealth } : {}),
  } as any)
  const config = resolveNitroOptions({ region: "us-west-2", cluster: `after-restart-${process.pid}-${++clusters}` })
  const transport = makeK8sTransport(srv, fakeNitro(), {
    sharedProxyClient: stubs.sharedProxyClient,
    agentClient: stubs.agentClient,
    execWs: async (url) => (seen.api.push(new URL(url).pathname), { code: 0, stdout: "api", stderr: "" }),
  })
  const make = (registry = true) => {
    const reg = registry ? new NitroSchedulerRegistry() : null
    setInProcessNitroScheduler(reg)
    const cluster = createCluster(config, createAwsServices(config, transport), { ensure: async () => IMG, find: async () => IMG, invalidate: () => {} } as any, transport)
    cleanups.push(() => { cluster.dispose(); reg?.stop(); setInProcessNitroScheduler(null) })
    return { cluster, reg, run: async (id: string, more = {}) => (await cluster.directExec(id, "true", more))?.stdout }
  }
  cleanups.push(() => srv.stop())
  const first = make()
  const made = await first.cluster.create({ name: "sbx-api", image: { spec: { base: "python:3.12-slim-bookworm", steps: [] } }, command: ["bash", "-c", "true"], spec: { env: {}, egress: [], sidecars: [] }, cpu: 2, memoryMiB: 4096, timeoutSeconds: 3600 } as any, () => {})
  await first.cluster.flushPendingPatches()
  const id = instanceId(made.pod, made.boot)
  const calls = (op: string) => stubs.agentCalls.filter((c) => c.op === op).length
  return { srv, seen, stubs, calls, first, made, id, restarted: (registry = true) => (first.reg!.stop(), make(registry)) }
}
const settle = async (done: () => boolean) => { for (let i = 0; i < 200 && !done(); i++) await Bun.sleep(5); await Bun.sleep(20) }

describe("sbx run on Nitro after the control plane restarted", () => {
  test("the first command goes as before, with one look behind it for all who ask, and the next go to the agent", async () => {
    const w = await world()
    const after = w.restarted()
    const before = w.srv.requests.length
    expect(await Promise.all(Array.from({ length: 20 }, () => after.run(w.id)))).toEqual(Array(20).fill("api"))
    await settle(() => w.calls("health") > 0)
    expect(w.calls("health")).toBe(1)
    const lists = w.srv.requests.slice(before).filter((r) => r.method === "GET" && r.path.endsWith("/namespaces/sbx/pods") && !r.query.includes("watch"))
    expect(lists).toHaveLength(1)
    const looked = w.srv.requests.length
    expect(await Promise.all(Array.from({ length: 20 }, () => after.run(w.id)))).toEqual(Array(20).fill("agent"))
    expect(w.srv.requests.length).toBe(looked)
  })

  test("a command never waits for the look: an agent that hangs costs it nothing, and is not asked again at once", async () => {
    const w = await world({ onHealth: () => new Promise(() => {}) })
    const after = w.restarted()
    for (let i = 0; i < 5; i++) expect(await after.run(w.id)).toBe("api")
    await settle(() => w.calls("health") > 0)
    for (let i = 0; i < 5; i++) expect(await after.run(w.id)).toBe("api")
    expect(w.calls("health")).toBe(1)
    expect(w.calls("exec")).toBe(0)
  })

  for (const [what, onHealth] of [
    ["can't be reached", () => { throw new AgentUnavailableError("agent gateway unavailable") }],
    ["has a certificate that does not match", () => ({ ok: false, status: 502, topology: "direct" })],
    ["has no such route", () => ({ ok: false, status: 404, topology: "direct" })],
    ["is another pod's", () => ({ ok: true, status: 200, pod: "someone-else", topology: "direct" })],
    ["is only reached through the API server", () => ({ ok: true, status: 200, topology: "tunnel" })],
  ] as const) {
    test(`an agent that ${what} gets no command, and is asked once`, async () => {
      const w = await world({ onHealth })
      const after = w.restarted()
      expect(await after.run(w.id)).toBe("api")
      await settle(() => w.calls("health") > 0)
      for (let i = 0; i < 5; i++) expect(await after.run(w.id)).toBe("api")
      expect([w.calls("health"), w.calls("exec")]).toEqual([1, 0])
    })
  }

  test("a pod that went and came back under the same name is not the one that was asked for", async () => {
    let answer!: (health: unknown) => void
    const w = await world({ onHealth: () => new Promise((resolve) => (answer = resolve)) })
    const after = w.restarted()
    expect(await after.run(w.id)).toBe("api")
    await settle(() => w.calls("health") > 0)
    const again = structuredClone(w.srv.pods.get(w.made.pod)!)
    again.metadata.uid = "another"
    again.metadata.labels["sbxctl.dev/boot"] = "another"
    again.metadata.resourceVersion = "999999"
    after.reg!.upsertPod(`us-west-2:after-restart-${process.pid}-${clusters}:sbx`, again)
    answer({ ok: true, status: 200, topology: "direct" })
    await Bun.sleep(20)
    expect(await after.run(w.id)).toBe("api")
    expect(w.calls("exec")).toBe(0)
  })

  test("a person's own sbx (no control plane) goes as it did, and asks for nothing more", async () => {
    const w = await world()
    const own = w.restarted(false)
    const before = w.srv.requests.length
    for (let i = 0; i < 3; i++) expect(await own.run(w.id)).toBe("api")
    expect([w.calls("health"), w.srv.requests.length - before]).toEqual([0, 0])
  })
})

describe("a command is never run a second time", () => {
  test("one that may have run says so, and is not given to the Kubernetes API", async () => {
    const w = await world({ onExec: () => { throw new AgentRequestError("agent gateway transport dropped mid-request (direct): reset", 502) } })
    let started = 0
    await expect(w.first.run(w.id, { onStarted: () => started++ })).rejects.toThrow("dropped mid-request")
    expect([started, w.seen.api.length]).toEqual([1, 0])
  })

  for (const status of [400, 401, 404, 413]) {
    test(`one the agent refused with ${status} never ran, and goes the other way`, async () => {
      const w = await world({ onExec: () => { throw new AgentRequestError(`agent exec failed (HTTP ${status})`, status) } })
      let started = 0
      expect(await w.first.run(w.id, { onStarted: () => started++ })).toBe("api")
      expect([started, w.seen.api.length]).toEqual([0, 1])
    })
  }

  test("a 502 of the gateway is told apart: the agent was not reached, or the command may be running", async () => {
    const said = async (error: string) => {
      const client = new AgentClient({ gatewayHmacKey: "k", tcpProbe: async () => true, fetch: async () => Response.json({ error: `agent gateway error: ${error}` }, { status: 502 }) })
      return client.exec({ podIp: "10.0.0.2", podToken: "t", gatewayPodIp: "10.0.0.1" }, { cmd: ["true"] }).then(() => null, (cause) => cause)
    }
    for (const never of [
      "agent gateway connect timeout (10.0.0.2:19222)",
      "agent gateway TLS handshake failed: x",
      "pod agent TLS certificate fingerprint mismatch",
      "failed writing to pod agent",
      "empty response from pod agent",
      "read error: peer closed connection without sending TLS close_notify: https://docs.rs/x",
    ]) expect(await said(never)).toBeInstanceOf(AgentUnavailableError)
    for (const maybe of ["read error: Connection reset by peer (os error 104)", "timed out reading HTTP head", "connection closed inside HTTP head", "something new"]) {
      expect(await said(maybe)).toBeInstanceOf(AgentRequestError)
    }
  })
})
