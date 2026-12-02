/**
 * The model gateway (src/plugins/gateway/server.ts) against fake upstreams on localhost.
 * Neither the real gateway nor the real key file is involved: every key here is a made-up
 * string, and the key file is a temp file.
 */
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test"
import { createHash, randomBytes } from "node:crypto"
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs"
import http from "node:http"
import net, { type AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import zlib from "node:zlib"
import type { ProfileContext } from "../src/core/plugin.ts"
import type { GatewayServer } from "../src/plugins/gateway/server.ts"

// core/host.ts reads these when it is first imported (the gateway plugin imports it): point them
// at a temp dir before anything loads it.
const TMP = mkdtempSync(join(tmpdir(), "sbx-gateway-test-"))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { startGateway } = await import("../src/plugins/gateway/server.ts")
const { gateway: gatewayPlugin } = await import("../src/plugins/gateway/index.ts")

const REAL_KEY = "real-key-0123456789"
const CLIENT_KEY = "sbx-placeholder-from-the-sandbox"
const KEY_FILE = join(TMP, "model-key")

// ---------------------------------------------------------------- helpers

const until = async (check: () => unknown, what: string, ms = 3000) => {
  const deadline = Date.now() + ms
  while (!(await check())) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await new Promise((r) => setTimeout(r, 5))
  }
}

const within = async <A>(promise: Promise<A>, what: string, ms = 3000): Promise<A> => {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([promise, new Promise<never>((_, reject) => (timer = setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), ms)))])
  } finally {
    clearTimeout(timer)
  }
}

const listening = (server: net.Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)))

/** A port nothing listens on (it was free a moment ago). */
const closedPort = async () => {
  const server = net.createServer()
  const port = await listening(server)
  await new Promise((r) => server.close(r))
  return port
}

/** Talk to a port in raw HTTP; resolves with everything it sent once it closes the connection. */
const raw = (port: number, write: (socket: net.Socket) => void | Promise<void>) =>
  within(
    new Promise<string>((resolve, reject) => {
      let got = ""
      const socket = net.connect(port, "127.0.0.1", () => void Promise.resolve(write(socket)).catch(reject))
      socket.on("data", (d) => (got += d.toString("latin1")))
      socket.on("close", () => resolve(got))
      socket.on("error", reject)
    }),
    "the raw exchange to end",
  )

// ---------------------------------------------------------------- the fake upstream

interface Seen {
  readonly method: string
  readonly url: string
  readonly headers: http.IncomingHttpHeaders
  /** Names and values as they arrived: [name, value, name, value, ...] */
  readonly raw: ReadonlyArray<string>
  readonly chunks: Buffer[]
  ended: boolean
  /** The gateway dropped the connection before the answer was complete. */
  abandoned: boolean
}

const body = (seen: Seen) => Buffer.concat(seen.chunks).toString("utf8")
const names = (seen: Seen) => seen.raw.filter((_, i) => i % 2 === 0).map((n) => n.toLowerCase())

const startUpstream = async () => {
  const seen: Seen[] = []
  const held: Array<() => void> = []
  const server = http.createServer((req, res) => {
    const record: Seen = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, raw: req.rawHeaders, chunks: [], ended: false, abandoned: false }
    seen.push(record)
    req.on("data", (chunk: Buffer) => record.chunks.push(chunk))
    res.on("close", () => (record.abandoned = !res.writableEnded))
    const path = record.url.split("?")[0]!
    if (path === "/stream") {
      // Two server-sent events; the second only once the test says so.
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" })
      res.write("data: one\n\n")
      held.push(() => res.end("data: two\n\n"))
      return
    }
    req.on("end", () => {
      record.ended = true
      const status = /^\/status\/(\d+)$/.exec(path)
      if (status) {
        res.writeHead(Number(status[1]), "Because I Say So", { "Content-Type": "application/json", "Retry-After": "7", "X-Request-Id": "req_123" })
        res.end(JSON.stringify({ error: { type: "made_up", status: Number(status[1]) } }))
      } else if (path === "/redirect") {
        res.writeHead(302, { Location: "http://elsewhere.invalid/landing", "Content-Length": "0" })
        res.end()
      } else if (path === "/gzip") {
        const packed = zlib.gzipSync("a body the upstream compressed")
        res.writeHead(200, { "Content-Type": "text/plain", "Content-Encoding": "gzip", "Content-Length": String(packed.length) })
        res.end(packed)
      } else if (path === "/digest") {
        res.writeHead(200, { "Content-Type": "application/json" })
        const all = Buffer.concat(record.chunks)
        res.end(JSON.stringify({ bytes: all.length, sha256: createHash("sha256").update(all).digest("hex") }))
      } else {
        res.writeHead(200, { "Content-Type": "application/json", "X-Upstream": "yes" })
        res.end(JSON.stringify({ ok: true, method: record.method, url: record.url }))
      }
    })
  })
  const port = await listening(server)
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    seen,
    last: () => seen.at(-1)!,
    /** Let the held `/stream` answers finish. */
    release: () => held.splice(0).forEach((finish) => finish()),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  }
}

/** An upstream that answers every connection with exactly these bytes. */
const startRawUpstream = async (answer: string) => {
  const requests: string[] = []
  const server = net.createServer((socket) => {
    socket.on("error", () => {})
    socket.once("data", (d) => {
      requests.push(d.toString("latin1"))
      socket.end(answer)
    })
  })
  const port = await listening(server)
  return { port, url: `http://127.0.0.1:${port}`, requests, close: () => new Promise<void>((r) => server.close(() => r())) }
}

// ---------------------------------------------------------------- one gateway for most tests

let upstream: Awaited<ReturnType<typeof startUpstream>>
let gw: GatewayServer
let base: string
const lines: string[] = []
const problems: string[] = []

beforeAll(async () => {
  writeFileSync(KEY_FILE, `${REAL_KEY}\n`, { mode: 0o600 })
  upstream = await startUpstream()
  gw = await startGateway({ upstream: upstream.url, keyFile: KEY_FILE, port: 0, log: (l) => lines.push(l), problem: (l) => problems.push(l) })
  base = `http://127.0.0.1:${gw.port}`
})

afterAll(async () => {
  upstream.release()
  await gw.close()
  await upstream.close()
  rmSync(TMP, { recursive: true, force: true })
})

// ---------------------------------------------------------------- the key

describe("the key", () => {
  test("the real key replaces the client's in both headers; the client's never reaches the upstream", async () => {
    expect(statSync(KEY_FILE).mode & 0o777).toBe(0o600)
    const res = await fetch(`${base}/v1/messages?beta=true`, {
      method: "POST",
      headers: { Authorization: `Bearer ${CLIENT_KEY}`, "x-api-key": CLIENT_KEY, "Content-Type": "application/json", "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model: "some-model", messages: [] }),
    })
    expect(res.status).toBe(200)
    const got = upstream.last()
    expect(got.headers.authorization).toBe(`Bearer ${REAL_KEY}`)
    expect(got.headers["x-api-key"]).toBe(REAL_KEY)
    expect(names(got).filter((n) => n === "authorization")).toHaveLength(1)
    expect(names(got).filter((n) => n === "x-api-key")).toHaveLength(1)
    expect(JSON.stringify([got.raw, got.url, body(got)])).not.toContain(CLIENT_KEY)
    // Everything else is the client's own.
    expect(got.headers["anthropic-version"]).toBe("2023-06-01")
    expect(got.headers["content-type"]).toBe("application/json")
  })

  test("however the client spells or repeats the headers", async () => {
    const before = upstream.seen.length
    const answer = await raw(gw.port, (socket) => {
      socket.write(
        `GET /v1/models HTTP/1.1\r\nHost: gateway.example\r\nAUTHORIZATION: Bearer ${CLIENT_KEY}\r\nauthorization: Basic ${CLIENT_KEY}\r\n` +
          `X-API-KEY: ${CLIENT_KEY}\r\nX-Api-Key: ${CLIENT_KEY}-2\r\nConnection: close\r\n\r\n`,
      )
    })
    expect(answer).toStartWith("HTTP/1.1 200 ")
    expect(upstream.seen).toHaveLength(before + 1)
    const got = upstream.last()
    expect(JSON.stringify(got.raw)).not.toContain(CLIENT_KEY)
    expect(got.raw.filter((_, i) => i % 2 === 1).filter((v) => v.includes(REAL_KEY)).sort()).toEqual([`Bearer ${REAL_KEY}`, REAL_KEY].sort())
  })

  test("a request without credentials still goes out with the real key (as Authorization only)", async () => {
    await fetch(`${base}/v1/models`)
    const got = upstream.last()
    expect(got.headers.authorization).toBe(`Bearer ${REAL_KEY}`)
    expect(names(got)).not.toContain("x-api-key")
  })

  test("the key file is read again for every request, so a rotated key needs no restart", async () => {
    try {
      writeFileSync(KEY_FILE, "  rotated-key-abc \n\n")
      await fetch(`${base}/v1/models`, { headers: { "x-api-key": CLIENT_KEY } })
      expect(upstream.last().headers.authorization).toBe("Bearer rotated-key-abc")
      expect(upstream.last().headers["x-api-key"]).toBe("rotated-key-abc")
    } finally {
      writeFileSync(KEY_FILE, `${REAL_KEY}\n`)
      chmodSync(KEY_FILE, 0o600)
    }
    await fetch(`${base}/v1/models`)
    expect(upstream.last().headers.authorization).toBe(`Bearer ${REAL_KEY}`)
  })

  test("a missing key file is a 500 for that request, and nothing is sent upstream", async () => {
    const before = upstream.seen.length
    rmSync(KEY_FILE)
    try {
      const res = await fetch(`${base}/v1/models`, { headers: { Authorization: `Bearer ${CLIENT_KEY}` } })
      expect(res.status).toBe(500)
      expect(await res.text()).toContain("can't read the model key file")
      expect(upstream.seen).toHaveLength(before)
    } finally {
      writeFileSync(KEY_FILE, `${REAL_KEY}\n`, { mode: 0o600 })
    }
    expect((await fetch(`${base}/v1/models`)).status).toBe(200)
  })
})

// ---------------------------------------------------------------- bodies, both ways

describe("streaming", () => {
  test("a streamed answer arrives piece by piece, not when it is complete", async () => {
    const res = await fetch(`${base}/stream`, { headers: { Accept: "text/event-stream" } })
    expect(res.status).toBe(200)
    expect(res.headers.get("content-type")).toBe("text/event-stream")
    const reader = res.body!.getReader()
    const decoder = new TextDecoder()
    // The upstream holds the second event back until told: this read can only succeed if the
    // gateway passes the first one on while the answer is still open.
    const first = await within(reader.read(), "the first event while the upstream is still answering")
    expect(decoder.decode(first.value)).toBe("data: one\n\n")
    expect(upstream.last().abandoned).toBe(false)
    upstream.release()
    let rest = ""
    for (;;) {
      const next = await within(reader.read(), "the rest of the stream")
      if (next.done) break
      rest += decoder.decode(next.value)
    }
    expect(rest).toBe("data: two\n\n")
  })

  test("a POST body is forwarded as it is", async () => {
    const payload = JSON.stringify({ model: "some-model", max_tokens: 5, messages: [{ role: "user", content: "héllo ✓" }] })
    const res = await fetch(`${base}/v1/messages`, { method: "POST", headers: { "Content-Type": "application/json" }, body: payload })
    expect(await res.json()).toEqual({ ok: true, method: "POST", url: "/v1/messages" })
    const got = upstream.last()
    expect(got.method).toBe("POST")
    expect(body(got)).toBe(payload)
    expect(got.headers["content-length"]).toBe(String(Buffer.byteLength(payload)))
  })

  test("a large binary body survives the trip unchanged", async () => {
    const payload = randomBytes(3 * 1024 * 1024)
    const res = await fetch(`${base}/digest`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: payload })
    expect(await res.json()).toEqual({ bytes: payload.length, sha256: createHash("sha256").update(payload).digest("hex") })
  })

  test("a streamed request body reaches the upstream piece by piece", async () => {
    const before = upstream.seen.length
    const answer = await raw(gw.port, async (socket) => {
      socket.write("POST /v1/upload HTTP/1.1\r\nHost: gateway.example\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\npart-one\r\n")
      // The rest is only sent once the upstream has the first part: a gateway that collected
      // the body first would never get there.
      await until(() => upstream.seen.length > before && body(upstream.last()) === "part-one", "the first part at the upstream")
      expect(upstream.last().ended).toBe(false)
      socket.write("8\r\npart-two\r\n0\r\n\r\n")
    })
    expect(answer).toStartWith("HTTP/1.1 200 ")
    expect(body(upstream.last())).toBe("part-onepart-two")
    expect(upstream.last().headers["transfer-encoding"]).toBe("chunked")
  })

  test("when the client goes away mid-answer, the upstream request is dropped too", async () => {
    const abort = new AbortController()
    const res = await fetch(`${base}/stream`, { signal: abort.signal })
    const reader = res.body!.getReader()
    await within(reader.read(), "the first event")
    const mine = upstream.last()
    expect(mine.abandoned).toBe(false)
    abort.abort()
    await reader.read().catch(() => {})
    await until(() => mine.abandoned, "the gateway to drop its upstream request")
    await until(() => problems.some((p) => p.includes("GET /stream: the client left")), "the reason to be reported")
    upstream.release()
  })

  test("a compressed answer is passed on as it is, not unpacked", async () => {
    const got = await within(
      new Promise<{ headers: http.IncomingHttpHeaders; bytes: Buffer }>((resolve, reject) => {
        http
          .get(`${base}/gzip`, { headers: { "Accept-Encoding": "gzip" } }, (res) => {
            const chunks: Buffer[] = []
            res.on("data", (c: Buffer) => chunks.push(c))
            res.on("end", () => resolve({ headers: res.headers, bytes: Buffer.concat(chunks) }))
          })
          .on("error", reject)
      }),
      "the compressed answer",
    )
    expect(got.headers["content-encoding"]).toBe("gzip")
    expect(got.headers["content-length"]).toBe(String(got.bytes.length))
    expect(zlib.gunzipSync(got.bytes).toString()).toBe("a body the upstream compressed")
    expect(upstream.last().headers["accept-encoding"]).toBe("gzip")
  })
})

// ---------------------------------------------------------------- what is passed on, and what is not

describe("status, headers and paths", () => {
  test.each([201, 400, 401, 404, 429, 500, 529])("status %d passes through with its headers and body", async (status) => {
    const res = await fetch(`${base}/status/${status}`, { method: "POST", body: "{}" })
    expect(res.status).toBe(status)
    expect(res.statusText).toBe("Because I Say So")
    expect(res.headers.get("retry-after")).toBe("7")
    expect(res.headers.get("x-request-id")).toBe("req_123")
    expect(await res.json()).toEqual({ error: { type: "made_up", status } })
  })

  test("a redirect is the client's to follow, not the gateway's", async () => {
    const res = await fetch(`${base}/redirect`, { redirect: "manual" })
    expect(res.status).toBe(302)
    expect(res.headers.get("location")).toBe("http://elsewhere.invalid/landing")
  })

  test("the path and query go out exactly as they came in", async () => {
    await fetch(`${base}/v1/models/a%2Fb?limit=5&q=x%20y&q=z`, { method: "DELETE" })
    expect(upstream.last().method).toBe("DELETE")
    expect(upstream.last().url).toBe("/v1/models/a%2Fb?limit=5&q=x%20y&q=z")
  })

  test("an upstream with a path gets it in front of every request", async () => {
    const prefixed = await startGateway({ upstream: `${upstream.url}/proxy/v9/`, keyFile: KEY_FILE, port: 0, log: () => {}, problem: () => {} })
    try {
      await fetch(`http://127.0.0.1:${prefixed.port}/v1/models?limit=1`)
      expect(upstream.last().url).toBe("/proxy/v9/v1/models?limit=1")
    } finally {
      await prefixed.close()
    }
  })

  test("connection-level request headers stay behind; the upstream sees its own Host", async () => {
    await raw(gw.port, (socket) => {
      socket.write(
        "GET /v1/models HTTP/1.1\r\nHost: gateway.example:8318\r\nTE: trailers\r\nProxy-Connection: keep-alive\r\nKeep-Alive: timeout=99\r\n" +
          "X-Custom-Thing: Kept\r\nAccept: text/a\r\nAccept: text/b\r\nConnection: close\r\n\r\n",
      )
    })
    const got = upstream.last()
    expect(got.headers.host).toBe(`127.0.0.1:${upstream.port}`)
    for (const name of ["te", "proxy-connection", "trailer", "upgrade"]) expect(names(got)).not.toContain(name)
    expect(JSON.stringify(got.raw)).not.toContain("timeout=99")
    expect(JSON.stringify(got.raw)).not.toContain("gateway.example")
    expect(got.headers["x-custom-thing"]).toBe("Kept")
    // Repeated headers stay repeated.
    expect(got.raw.filter((_, i) => i % 2 === 1).filter((v) => v.startsWith("text/"))).toEqual(["text/a", "text/b"])
  })

  test("connection-level answer headers stay behind; the rest arrive, repeats included", async () => {
    const odd = await startRawUpstream(
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Kept: yes\r\n" +
        "Proxy-Connection: keep-alive\r\nKeep-Alive: timeout=77\r\nTE: trailers\r\nTrailer: X-Later\r\nConnection: close\r\n\r\nok",
    )
    const through = await startGateway({ upstream: odd.url, keyFile: KEY_FILE, port: 0, log: () => {}, problem: () => {} })
    try {
      const answer = await raw(through.port, (socket) => void socket.write("GET /x HTTP/1.1\r\nHost: gateway.example\r\nConnection: close\r\n\r\n"))
      const [head, text] = answer.split("\r\n\r\n")
      const headers = head!.split("\r\n").slice(1).map((line) => line.toLowerCase())
      expect(head).toStartWith("HTTP/1.1 200 OK")
      expect(text).toBe("ok")
      expect(headers).toContain("content-type: text/plain")
      expect(headers).toContain("content-length: 2")
      expect(headers).toContain("x-kept: yes")
      expect(headers.filter((h) => h.startsWith("set-cookie:"))).toEqual(["set-cookie: a=1", "set-cookie: b=2"])
      for (const name of ["proxy-connection", "te", "trailer", "transfer-encoding"]) expect(headers.some((h) => h.startsWith(`${name}:`))).toBe(false)
      expect(answer).not.toContain("timeout=77")
      expect(odd.requests[0]).toContain(`Authorization: Bearer ${REAL_KEY}\r\n`)
    } finally {
      await through.close()
      await odd.close()
    }
  })

  test("a request line that is not a path is refused, and goes nowhere", async () => {
    const before = upstream.seen.length
    const answer = await raw(gw.port, (socket) => void socket.write("GET http://elsewhere.invalid/v1/models HTTP/1.1\r\nHost: elsewhere.invalid\r\nConnection: close\r\n\r\n"))
    expect(answer).toStartWith("HTTP/1.1 400 ")
    expect(upstream.seen).toHaveLength(before)
  })
})

// ---------------------------------------------------------------- when the upstream is not there

describe("upstream trouble", () => {
  test("an upstream that is down gives 502, request after request, without stopping the gateway", async () => {
    const said: string[] = []
    const why: string[] = []
    const orphan = await startGateway({ upstream: `http://127.0.0.1:${await closedPort()}`, keyFile: KEY_FILE, port: 0, log: (l) => said.push(l), problem: (l) => why.push(l) })
    try {
      for (const attempt of [1, 2]) {
        const res = await fetch(`http://127.0.0.1:${orphan.port}/v1/messages`, { method: "POST", body: JSON.stringify({ attempt }), headers: { Authorization: `Bearer ${CLIENT_KEY}` } })
        expect(res.status).toBe(502)
        const text = await res.text()
        expect(text).toContain("can't be reached")
        expect(text).not.toContain(REAL_KEY)
      }
      expect(said).toEqual(["POST /v1/messages -> 502 (-)", "POST /v1/messages -> 502 (-)"])
      expect(why).toHaveLength(2)
      expect(why.join("\n")).not.toContain(REAL_KEY)
    } finally {
      await orphan.close()
    }
  })

  test("an upstream that hangs up without answering gives 502", async () => {
    const rude = net.createServer((socket) => {
      socket.on("error", () => {})
      socket.once("data", () => socket.destroy())
    })
    const through = await startGateway({ upstream: `http://127.0.0.1:${await listening(rude)}`, keyFile: KEY_FILE, port: 0, log: () => {}, problem: () => {} })
    try {
      expect((await fetch(`http://127.0.0.1:${through.port}/v1/models`)).status).toBe(502)
    } finally {
      await through.close()
      await new Promise((r) => rude.close(r))
    }
  })

  test("an upstream that does not accept the connection in time gives 502", async () => {
    // A listener that never accepts would need a full backlog; an address that routes nowhere
    // is the same thing as far as the gateway can tell. Skipped where that address answers.
    const why: string[] = []
    const through = await startGateway({ upstream: "http://10.255.255.1:81", keyFile: KEY_FILE, port: 0, connectTimeoutMs: 300, log: () => {}, problem: (l) => why.push(l) })
    try {
      const res = await fetch(`http://127.0.0.1:${through.port}/v1/models`)
      expect(res.status).toBe(502)
      expect(why[0]).toMatch(/can't be reached \((no connection within 0\.3s|E[A-Z]+)\)/)
    } finally {
      await through.close()
    }
  })

  test("an upstream that is not an http(s) URL is refused at start", async () => {
    await expect(startGateway({ upstream: "ftp://127.0.0.1:21", keyFile: KEY_FILE, port: 0 })).rejects.toThrow(/must be an http\(s\) URL/)
    await expect(startGateway({ upstream: "not a url", keyFile: KEY_FILE, port: 0 })).rejects.toThrow(/must be an http\(s\) URL/)
  })

  test("a port that is taken is said so", async () => {
    await expect(startGateway({ upstream: upstream.url, keyFile: KEY_FILE, port: gw.port })).rejects.toThrow(/in use/)
  })
})

// ---------------------------------------------------------------- the log

describe("the log", () => {
  const lineFor = async (path: string, headers: Record<string, string> = {}, method = "GET") => {
    const before = lines.length
    const res = await fetch(`${base}${path}`, { method, headers })
    await res.arrayBuffer()
    await until(() => lines.length > before, "the log line")
    return lines.at(-1)!
  }

  test("one line per request, as the Python gateway wrote them: METHOD path -> status (who)", async () => {
    expect(await lineFor("/v1/messages", { "Tailscale-User-Login": "alex@example.com", "X-Forwarded-For": "100.64.0.7" }, "POST")).toBe("POST /v1/messages -> 200 (alex@example.com)")
    expect(await lineFor("/status/429", { "X-Forwarded-For": "100.64.0.7" }, "POST")).toBe("POST /status/429 -> 429 (100.64.0.7)")
    expect(await lineFor("/v1/models")).toBe("GET /v1/models -> 200 (-)")
  })

  test("the path is shown decoded, without its query, and cut at 60 characters", async () => {
    expect(await lineFor("/v1/files/my%20file?key=should-not-be-logged")).toBe("GET /v1/files/my file -> 200 (-)")
    const long = `/${"a".repeat(80)}`
    expect(await lineFor(long)).toBe(`GET ${long.slice(0, 60)} -> 200 (-)`)
  })

  test("the key is never logged", () => {
    expect([...lines, ...problems].join("\n")).not.toContain(REAL_KEY)
  })

  test("by default lines go to stdout with a timestamp like Python's logging", async () => {
    const plain = await startGateway({ upstream: upstream.url, keyFile: KEY_FILE, port: 0 })
    const stdout = spyOn(process.stdout, "write").mockImplementation(() => true)
    try {
      await (await fetch(`http://127.0.0.1:${plain.port}/v1/models`, { headers: { "Tailscale-User-Login": "alex@example.com" } })).text()
      await until(() => stdout.mock.calls.length > 0, "a line on stdout")
      const written = stdout.mock.calls.map((call) => String(call[0])).join("")
      expect(written).toMatch(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} GET \/v1\/models -> 200 \(alex@example\.com\)\n$/)
    } finally {
      stdout.mockRestore()
      await plain.close()
    }
  })
})

// ---------------------------------------------------------------- `sbx gateway`

describe("the plugin's gateway command", () => {
  const context = {} as ProfileContext // the command needs nothing from the profile
  const command = (options: Parameters<typeof gatewayPlugin>[0]) => gatewayPlugin(options).commands!.find((c) => c.name === "gateway")!
  const run = (options: Parameters<typeof gatewayPlugin>[0]) => Promise.resolve(command(options).run(context, { values: {}, positionals: [] }) as Promise<void | number>)

  test("is called `gateway`", () => {
    expect(gatewayPlugin({}).commands?.map((c) => [c.name, c.summary])).toEqual([["gateway", "run the model gateway (next to your model proxy)"]])
  })

  test("refuses to start without the key file", async () => {
    await expect(run({ upstream: upstream.url, port: await closedPort(), keyFile: join(TMP, "no-such-key") })).rejects.toThrow(/model key file missing: .*no-such-key/)
  })

  test("serves with the plugin's upstream, port and key file until it is interrupted", async () => {
    const port = await closedPort()
    const stderr = spyOn(process.stderr, "write").mockImplementation(() => true)
    const stdout = spyOn(process.stdout, "write").mockImplementation(() => true)
    let over = false
    try {
      const running = run({ upstream: upstream.url, port, keyFile: KEY_FILE }).then(() => (over = true))
      await until(async () => (await fetch(`http://127.0.0.1:${port}/v1/models`, { headers: { "x-api-key": CLIENT_KEY } }).catch(() => null))?.status === 200, "the command's gateway to answer")
      expect(upstream.last().headers["x-api-key"]).toBe(REAL_KEY)
      expect(over).toBe(false)
      expect(stderr.mock.calls.map((call) => String(call[0])).join("")).toContain(`model gateway on http://127.0.0.1:${port} -> ${upstream.url}`)
      expect(stdout.mock.calls.map((call) => String(call[0])).join("")).toContain("GET /v1/models -> 200 (-)")
      // What Ctrl-C or `kill` does, without signalling the test runner itself.
      process.emit("SIGTERM", "SIGTERM")
      await within(running, "the command to return after the signal")
      expect(over).toBe(true)
      expect(await fetch(`http://127.0.0.1:${port}/v1/models`).then(() => "answered", () => "refused")).toBe("refused")
    } finally {
      stderr.mockRestore()
      stdout.mockRestore()
    }
  })
})
