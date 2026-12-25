/**
 * Uploads through the gateway (control/gateway.ts) to an app: real connections on both sides, since
 * what matters is what is on the wire, and when. How large a request may be is control/body-limit.ts.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync, rmSync } from "node:fs"
import { connect, createServer, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-gateway-upload-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")

import type { ProfileConfig } from "../src/core/config.ts"
import { BRIDGE_AUTH_HEADER } from "../src/core/loopback-bridge.ts"
import type { Sandbox } from "../src/core/state.ts"
import { answered, atMost, bounded, MOST_CARRIED, MOST_HELD, TooLarge } from "../src/control/body-limit.ts"
import { gateway, WHOLE, type WayIn } from "../src/control/gateway.ts"

const ends: Array<() => void> = []
afterAll(() => {
  for (const end of ends) end()
  rmSync(TMP, { recursive: true, force: true })
})

const until = async (what: () => boolean, ms = 5_000) => {
  for (const end = Date.now() + ms; !what() && Date.now() < end; ) await Bun.sleep(5)
  expect(what()).toBe(true)
}

interface Seen {
  readonly socket: Socket
  head: string
  body: number
  closed: boolean
}

/** An app of raw connections, a public profile's gateway in front of it, and clients of it. */
const world = async (onRequest: (seen: Seen) => void = () => undefined, way: Partial<WayIn> = {}) => {
  const seen: Seen[] = []
  const app = createServer((socket) => {
    const one: Seen = { socket, head: "", body: 0, closed: false }
    socket.on("error", () => undefined)
    socket.on("close", () => (one.closed = true))
    socket.on("data", (data) => {
      if (one.head) return void (one.body += data.length)
      const text = data.toString("latin1")
      const end = text.indexOf("\r\n\r\n")
      if (text.includes("/__sbx/forwarder")) return void socket.end("HTTP/1.1 204 No Content\r\nX-Sbx-Forwarder: ok\r\nConnection: close\r\n\r\n")
      one.head = text.slice(0, end).toLowerCase()
      one.body = data.length - end - 4
      seen.push(one)
      onRequest(one)
    })
  })
  await new Promise<void>((done) => app.listen(0, "127.0.0.1", done))
  const at = app.address()
  const profile = { name: "open", auth: { kind: "auth" }, settings: { ports: [{ name: "web", port: 5733 }], preview: {} }, gateway: { domain: "sbx.example.com", clientId: "", public: true } } as unknown as ProfileConfig
  const sandbox = { name: "app", owner: "ada", profile: "open", status: "awake", instanceId: "i-1", createdAt: 1, workdir: "/work", kind: "dev", plugins: { gateway: { secret: "f".repeat(43) } } } as unknown as Sandbox
  const gate = gateway({
    profiles: async () => [profile],
    sandboxes: async () => [sandbox],
    runAs: async () => ({ exit: 0, stdout: "{}", stderr: "" }),
    wayIn: async () => ({ url: `http://127.0.0.1:${typeof at === "object" ? at!.port : 0}`, token: "t", ...way }),
    admit: () => {
      throw new Error("nobody signs in here")
    },
    barred: () => undefined,
    keyPath: join(TMP, `key-${Math.random()}`),
    say: () => undefined,
  })
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    maxRequestBodySize: MOST_CARRIED,
    fetch: async (request) => {
      try {
        return answered(request, (await gate.handle(request, () => false)) as Response)
      } catch {
        return new Response(null, { status: 500 })
      }
    },
  })
  ends.push(() => (gate.stop(), server.stop(true), app.close(), seen.forEach((one) => one.socket.destroy())))
  /** A client that sent this much of an upload of `length`, and may send more. */
  const upload = (length: number, first = 0) => {
    const client = { socket: connect(server.port!, "127.0.0.1"), answer: "", closed: false }
    client.socket.on("data", (data) => (client.answer += data))
    client.socket.on("error", () => undefined)
    client.socket.on("close", () => (client.closed = true))
    client.socket.write(`POST /up HTTP/1.1\r\nHost: app.sbx.example.com\r\nContent-Length: ${length}\r\n\r\n`)
    if (first) client.socket.write(Buffer.alloc(first, 97))
    return client
  }
  return { seen, upload }
}
const says = (seen: Seen, status: string, text: string) => void seen.socket.write(`HTTP/1.1 ${status}\r\nContent-Length: ${text.length}\r\n\r\n${text}`)

describe("an upload through the gateway", () => {
  test("a long one reaches the app before all of it is there, with its length and not chunked", async () => {
    const { seen, upload } = await world()
    const length = 3 * WHOLE
    const client = upload(length, 1000)
    await until(() => seen[0]?.body === 1000)
    expect(seen[0]!.head).toContain(`content-length: ${length}`)
    expect(seen[0]!.head).not.toContain("transfer-encoding")
    client.socket.write(Buffer.alloc(length - 1000, 98))
    await until(() => seen[0]!.body === length)
    says(seen[0]!, "200 OK", "got it")
    await until(() => client.answer.endsWith("got it"))
    client.socket.destroy()
  })

  test("a short one still goes on only when all of it is there", async () => {
    const { seen, upload } = await world()
    const client = upload(WHOLE, 1000)
    await Bun.sleep(150)
    expect(seen).toHaveLength(0)
    client.socket.write(Buffer.alloc(WHOLE - 1000, 98))
    await until(() => seen[0]?.body === WHOLE)
    expect(seen[0]!.head).toContain(`content-length: ${WHOLE}`)
    client.socket.destroy()
  })

  test("a client that goes away in the middle ends it to the app too, short of the length it promised", async () => {
    const { seen, upload } = await world()
    const client = upload(3 * WHOLE, 5000)
    await until(() => seen[0]?.body === 5000)
    client.socket.destroy()
    await until(() => seen[0]!.closed)
    expect(seen[0]!.body).toBe(5000)
    expect(seen).toHaveLength(1)
  })

  test("an app that answers early is heard, while the client still sends", async () => {
    const { upload } = await world((seen) => says(seen, "413 Payload Too Large", "too big for the app"))
    const client = upload(3 * WHOLE, 5000)
    await until(() => client.answer.endsWith("too big for the app"))
    expect(client.answer).toStartWith("HTTP/1.1 413")
    client.socket.destroy()
  })

  test("it is never sent twice, whatever becomes of the connection", async () => {
    const { seen, upload } = await world((one) => (seen.length === 1 ? setTimeout(() => says(one, "200 OK", "ok"), 50) : one.socket.destroy()))
    const first = upload(10, 10)
    await until(() => first.answer.endsWith("ok"))
    // The connection to the app is kept now: a long upload does not go on it, and is not tried again.
    const second = upload(2 * WHOLE, 2 * WHOLE)
    await until(() => second.answer.startsWith("HTTP/1.1 502"))
    expect(seen).toHaveLength(2)
    first.socket.destroy()
    second.socket.destroy()
  })

  test("a slow app holds the client back", async () => {
    const { seen, upload } = await world((one) => void one.socket.pause())
    const length = 100 * WHOLE
    const client = upload(length)
    let sent = 0
    const chunk = Buffer.alloc(WHOLE / 4)
    const pump = () => {
      while (sent < length) {
        sent += chunk.length
        if (!client.socket.write(chunk)) return void client.socket.once("drain", pump)
      }
    }
    pump()
    await until(() => seen.length === 1)
    await Bun.sleep(700)
    expect(sent).toBeLessThan(length / 2)
    seen[0]!.socket.resume()
    await until(() => seen[0]!.body === length, 15_000)
    client.socket.destroy()
  }, 20_000)

  test("where the way in can't hold back, it is as it was: held whole, and no more than before", async () => {
    for (const way of [{ held: true }, { header: BRIDGE_AUTH_HEADER }]) {
      const { seen, upload } = await world(undefined, way)
      const whole = upload(3 * WHOLE, 1000)
      await Bun.sleep(150)
      expect(seen).toHaveLength(0)
      whole.socket.write(Buffer.alloc(3 * WHOLE - 1000, 98))
      await until(() => seen[0]?.body === 3 * WHOLE)
      whole.socket.destroy()
      seen.length = 0
      const client = upload(MOST_HELD + 1, 1000)
      await until(() => client.closed)
      expect(client.answer).toStartWith("HTTP/1.1 413")
      expect(seen).toHaveLength(0)
    }
  })
})

describe("how large a request may be", () => {
  const post = (headers: Record<string, string>, body?: ReadableStream<Uint8Array>) => new Request("http://x/", { method: "POST", headers, ...(body ? { body, duplex: "half" } : {}) } as RequestInit)
  const chunks = (n: number, size: number) => {
    let left = n
    return new ReadableStream<Uint8Array>({ pull: (to) => (left-- > 0 ? to.enqueue(new Uint8Array(size)) : to.close()) })
  }

  test("what is read whole is the same request up to the limit, and fails over it", async () => {
    for (const same of [post({}), post({ "content-length": "0" }), post({ "content-length": String(MOST_HELD) }), new Request("http://x/")]) expect(bounded(same)).toBe(same)
    await expect(bounded(post({ "content-length": String(MOST_HELD + 1) }, chunks(1, 10))).arrayBuffer()).rejects.toBeInstanceOf(TooLarge)
    expect(await bounded(post({ "transfer-encoding": "chunked" }, chunks(3, 10))).arrayBuffer()).toHaveProperty("byteLength", 30)
  })

  test("a body without a length is counted as it comes", async () => {
    const body = (n: number) => new Response(atMost(() => chunks(n, 10), 30)).arrayBuffer()
    expect((await body(3)).byteLength).toBe(30)
    await expect(body(4)).rejects.toBeInstanceOf(TooLarge)
  })

  test("the connection ends with the answer only where a large body may still be coming", () => {
    const ends = (request: Request) => answered(request, new Response("no")).headers.get("connection")
    expect(ends(post({ "content-length": String(MOST_HELD + 1) }))).toBe("close")
    expect(ends(post({ "transfer-encoding": "chunked" }, chunks(1, 10)))).toBe("close")
    expect(ends(post({ "content-length": String(MOST_HELD) }))).toBeNull()
    expect(ends(post({}))).toBeNull()
    expect(ends(new Request("http://x/"))).toBeNull()
  })
})
