/**
 * What the control plane does with a WebSocket it carries (control/socket-relay.ts): every message
 * arrives in order or the connection is closed with a reason, and what waits here stays bounded.
 * Real sockets on loopback, through a server that only relays.
 */
import { afterAll, describe, expect, test } from "bun:test"
import type { ServerWebSocket } from "bun"
import { connect } from "node:net"
import { BACKPRESSURE_LIMIT, RELAY_LIMITS, SocketRelay, type Link, type RelayLimits } from "../src/control/socket-relay.ts"

const FRAME = 65_536
const stops: Array<() => void> = []
afterAll(() => stops.forEach((stop) => stop()))

const until = async (what: () => boolean, ms = 8000) => {
  for (const end = Date.now() + ms; Date.now() < end; await Bun.sleep(5)) if (what()) return
  throw new Error("it did not happen in time")
}

interface App {
  left: number
  next: number
  sent: number
  got: number
  code?: number
  closed?: { code: number; reason: string }
  hash: Bun.CryptoHasher
}

/** Frame `i` of what the app sends: no two are the same, so one left out or moved shows in the hash. */
const frame = (i: number) => {
  const bytes = Buffer.alloc(FRAME, i & 255)
  bytes.writeUInt32LE(i, 0)
  return bytes
}
const hashOf = (frames: number) => {
  const hash = new Bun.CryptoHasher("sha256")
  for (let i = 0; i < frames; i++) hash.update(frame(i))
  return hash.digest("hex")
}

/** A sandbox's app, and a relay in front of it. "down N [CODE]": N frames, then a close with CODE. "stop": it reads no more. */
const world = (limits: Partial<RelayLimits> = {}, bridged = false) => {
  const apps: Array<ServerWebSocket<App>> = []
  const pump = (socket: ServerWebSocket<App>) => {
    const app = socket.data
    while (app.left > 0) {
      app.left--
      app.sent++
      if (socket.send(frame(app.next++)) <= 0) return
    }
    if (app.code) {
      const code = app.code
      delete app.code
      socket.close(code, "the app is done")
    }
  }
  const sandbox = Bun.serve<App, never>({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request, server) => (server.upgrade(request, { data: { left: 0, next: 0, sent: 0, got: 0, hash: new Bun.CryptoHasher("sha256") } }) ? undefined : new Response("no")) as Response,
    websocket: {
      backpressureLimit: 1 << 30,
      open: (socket) => void apps.push(socket),
      drain: pump,
      message(socket, message) {
        const app = socket.data
        if (typeof message !== "string") {
          app.got += message.length
          app.hash.update(message)
          return
        }
        const [what, count, code] = message.split(" ")
        if (what === "stop") return void socket.pause()
        if (what === "echo") return void socket.send("echo")
        app.left = Number(count)
        if (code) app.code = Number(code)
        pump(socket)
      },
      close: (socket, code, reason) => {
        socket.data.left = 0
        socket.data.closed = { code, reason }
      },
    },
  })
  const relay = new SocketRelay(limits)
  const links: Link[] = []
  const front = Bun.serve<{ link?: Link }, never>({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (request, server) => (server.upgrade(request, { data: {} }) ? undefined : new Response("no")) as Response,
    websocket: {
      backpressureLimit: BACKPRESSURE_LIMIT,
      open(socket) {
        const upstream = new WebSocket(`ws://127.0.0.1:${sandbox.port}`)
        upstream.binaryType = "arraybuffer"
        socket.data.link = relay.link(socket, upstream, { bridged })
        links.push(socket.data.link)
      },
      message: (socket, message) => socket.data.link?.fromClient(message),
      drain: (socket) => socket.data.link?.drain(),
      close: (socket, code, reason) => socket.data.link?.clientClosed(code, reason),
    },
  })
  stops.push(() => (front.stop(true), sandbox.stop(true)))
  /** A client that reads until `pauseAt` bytes, then not until it is told to go on. */
  const client = async (pauseAt = Infinity) => {
    const socket = new WebSocket(`ws://127.0.0.1:${front.port}`)
    socket.binaryType = "arraybuffer"
    const seen = { got: 0, texts: [] as string[], hash: new Bun.CryptoHasher("sha256"), closed: undefined as { code: number; reason: string } | undefined }
    socket.onmessage = (event) => {
      if (typeof event.data === "string") return void seen.texts.push(event.data)
      seen.got += (event.data as ArrayBuffer).byteLength
      seen.hash.update(event.data as ArrayBuffer)
      if (seen.got >= pauseAt) socket.pause()
    }
    socket.onclose = (event) => (seen.closed = { code: event.code, reason: event.reason })
    await new Promise((opened) => (socket.onopen = opened))
    return { socket, seen, goOn: () => ((pauseAt = Infinity), socket.resume()) }
  }
  return { apps, relay, links, client, front }
}

describe("a client that reads more slowly than the sandbox sends", () => {
  test("holds the sandbox back, then gets every byte in order and the app's own close", async () => {
    const { apps, relay, client } = world({ high: 256 << 10 })
    const { socket, seen, goOn } = await client(1)
    const frames = 1200
    socket.send(`down ${frames} 4007`)
    await until(() => relay.waiting > 0)
    // Until nothing moves any more: the sandbox is held back long before it has sent everything.
    for (let before = -1; before !== apps[0]!.data.sent; await Bun.sleep(150)) before = apps[0]!.data.sent
    expect(apps[0]!.data.sent).toBeLessThan(frames)
    expect(relay.waiting).toBeLessThan(4 << 20)
    goOn()
    await until(() => seen.closed !== undefined)
    expect(seen.closed).toEqual({ code: 4007, reason: "the app is done" })
    expect(seen.got).toBe(frames * FRAME)
    expect(seen.hash.digest("hex")).toBe(hashOf(frames))
    expect([relay.waiting, relay.size]).toEqual([0, 0])
  }, 20_000)

  test("does not hold up another connection", async () => {
    const { relay, client } = world({ high: 256 << 10 })
    const slow = await client(1)
    slow.socket.send("down 1200")
    await until(() => relay.waiting > 0)
    const other = await client()
    other.socket.send("down 200 4000")
    await until(() => other.seen.closed !== undefined)
    expect(other.seen.hash.digest("hex")).toBe(hashOf(200))
    slow.socket.terminate()
    await until(() => relay.size === 0)
  }, 20_000)

  test("is let go when it reads nothing for too long, and so is the sandbox's side", async () => {
    const { apps, relay, client } = world({ high: 256 << 10, clientStallMs: 300 })
    const { socket } = await client(1)
    socket.send("down 1200")
    await until(() => apps[0]?.data.closed !== undefined)
    await until(() => relay.size === 0)
    expect(relay.waiting).toBe(0)
  })

  test("that goes away while the sandbox is paused leaves nothing behind", async () => {
    const { apps, relay, front } = world({ high: 256 << 10 })
    const raw = connect({ port: front.port!, host: "127.0.0.1" })
    raw.on("error", () => undefined)
    raw.write(`GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${Buffer.alloc(16).toString("base64")}\r\nSec-WebSocket-Version: 13\r\n\r\n`)
    await new Promise((answered) => raw.once("data", answered))
    raw.pause()
    const ask = Buffer.from("down 1200")
    raw.write(Buffer.concat([Buffer.from([0x81, 0x80 | ask.length, 0, 0, 0, 0]), ask]))
    await until(() => relay.waiting > 0)
    raw.resetAndDestroy()
    await until(() => relay.size === 0 && apps[0]?.data.closed !== undefined)
    expect(relay.waiting).toBe(0)
  })
})

describe("where the sandbox's side can't be held back", () => {
  test("a client too far behind is closed with 1013, after all that came before the gap", async () => {
    const { relay, client } = world({ limit: 4 << 20 }, true)
    const { socket, seen, goOn } = await client(1)
    socket.send("down 1200")
    await until(() => relay.waiting > 4 << 20)
    goOn()
    await until(() => seen.closed !== undefined)
    expect(seen.closed).toEqual({ code: 1013, reason: "the client reads more slowly than the sandbox sends" })
    expect(seen.got).toBeGreaterThan(4 << 20)
    expect(seen.got % FRAME).toBe(0)
    // A whole beginning of it: nothing is missing before the end.
    expect(seen.hash.digest("hex")).toBe(hashOf(seen.got / FRAME))
  }, 20_000)

  test("all of them together hold no more than the total", async () => {
    const { relay, client } = world({ limit: 64 << 20, total: 24 << 20 }, true)
    const all = await Promise.all(Array.from({ length: 6 }, () => client(1)))
    let most = 0
    const look = setInterval(() => (most = Math.max(most, relay.waiting)), 1)
    for (const { socket } of all) socket.send("down 400")
    await Bun.sleep(1000)
    clearInterval(look)
    expect(most).toBeGreaterThan(0)
    expect(most).toBeLessThanOrEqual((24 << 20) + 6 * FRAME)
    for (const { goOn } of all) goOn()
    await until(() => all.every(({ seen }) => seen.closed !== undefined || seen.got === 400 * FRAME))
    // Each has everything, or was told.
    for (const { seen } of all) expect(seen.got === 400 * FRAME || seen.closed !== undefined).toBe(true)
    for (const { socket } of all) socket.terminate()
    await until(() => relay.size === 0)
    expect(relay.waiting).toBe(0)
  }, 20_000)
})

describe("what the client sends", () => {
  test("holds the client back when the sandbox does not read, and is let go in the end", async () => {
    const { relay, client } = world({ high: 256 << 10, sandboxStallMs: 500 })
    const { socket, seen } = await client()
    socket.send("stop")
    for (let i = 0; i < 800; i++) socket.send(frame(i))
    await until(() => relay.waiting > 0)
    expect(relay.waiting).toBeLessThan(8 << 20)
    await until(() => seen.closed !== undefined)
    expect(seen.closed!.code).toBe(1013)
    expect(relay.size).toBe(0)
  })

  test("all reaches the sandbox when the client closes right after it, with its code", async () => {
    const { apps, client } = world({ high: 256 << 10 })
    const { socket } = await client()
    for (let i = 0; i < 400; i++) socket.send(frame(i))
    socket.close(4001, "that was all")
    await until(() => apps[0]?.data.closed !== undefined)
    expect(apps[0]!.data.closed).toEqual({ code: 4001, reason: "that was all" })
    expect(apps[0]!.data.hash.digest("hex")).toBe(hashOf(400))
  })

  test("before the sandbox's side is open waits for it, up to a limit", async () => {
    const sent: unknown[] = []
    const closes: unknown[] = []
    const make = () => {
      const upstream = { readyState: WebSocket.CONNECTING as number, bufferedAmount: 0, send: (one: unknown) => sent.push(one), close: () => undefined, terminate: () => undefined, pause: () => true, resume: () => true } as unknown as WebSocket & { readyState: number }
      const client = { send: () => 1, close: (code: number, reason: string) => closes.push([code, reason]), terminate: () => undefined, pause: () => undefined, resume: () => undefined, getBufferedAmount: () => 0 }
      return { upstream, link: new SocketRelay({ early: 10 }).link(client as never, upstream) }
    }
    const kept = make()
    kept.link.fromClient("one")
    kept.link.fromClient("two")
    expect(sent).toEqual([])
    ;(kept.upstream as { readyState: number }).readyState = WebSocket.OPEN
    kept.upstream.onopen!({} as never)
    expect(sent).toEqual(["one", "two"])
    const over = make()
    over.link.fromClient("0123456789a")
    expect(closes).toEqual([[1009, "buffered frame limit exceeded"]])
    expect(sent).toHaveLength(2)
  })
})

test("an empty message is a message, not one that was dropped", async () => {
  const { client, links } = world()
  const { socket, seen } = await client()
  socket.send("echo")
  await until(() => seen.texts.length === 1)
  links[0]!.fromSandbox("")
  links[0]!.fromSandbox("after")
  await until(() => seen.texts.length === 3)
  expect(seen.texts).toEqual(["echo", "", "after"])
})

test("this file's limits come before Bun's own, which drops what is over it", () => {
  expect(BACKPRESSURE_LIMIT).toBeGreaterThan(RELAY_LIMITS.limit)
})
