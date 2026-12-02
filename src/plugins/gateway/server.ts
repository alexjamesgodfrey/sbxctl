/**
 * The model gateway itself: sandboxes reach your model proxy through it without holding its key.
 *
 * It listens on 127.0.0.1 and is published to the tailnet with `tailscale serve --https=<port>`.
 * The tailnet policy lets only the profiles' sandbox tags (and your own devices) reach it. Every
 * request has its Authorization / x-api-key replaced with the real key, read from a 0600 file,
 * and is streamed to the upstream (the model proxy on this machine) and back.
 */
import { existsSync, readFileSync } from "node:fs"
import http from "node:http"
import https from "node:https"
import type { AddressInfo } from "node:net"
import { fail } from "../../core/provider.ts"

/** Headers that belong to one connection and are never forwarded, in either direction. */
const HOP = new Set(["connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "host"])
const MAX_UPSTREAM_CONNECTIONS = 128

export interface GatewayServerOptions {
  /** The model proxy, e.g. http://127.0.0.1:8317. A path here is put in front of every request's. */
  readonly upstream: string
  /** File holding the real key. Read on every request, so rotating the key needs no restart. */
  readonly keyFile: string
  /** 0 picks a free port (see `GatewayServer.port`). */
  readonly port: number
  /** How long the upstream may take to accept a connection. Default: 15 s. */
  readonly connectTimeoutMs?: number
  /** One line per request answered. Default: stdout, with a timestamp. */
  readonly log?: (line: string) => void
  /** Why a request was not answered by the upstream in full. Default: stderr, with a timestamp. */
  readonly problem?: (line: string) => void
}

export interface GatewayServer {
  readonly port: number
  /** Stop listening and drop the open connections. */
  readonly close: () => Promise<void>
}

type HeaderBag = Record<string, string | string[]>

const two = (n: number) => String(n).padStart(2, "0")
/** Like Python's logging `%(asctime)s`: local time, 2026-01-31 09:05:07,042 */
const asctime = (d = new Date()) =>
  `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())},${String(d.getMilliseconds()).padStart(3, "0")}`

/** The headers of a message as received (names as sent, repeats kept), without those in `drop`. */
const forwardable = (raw: ReadonlyArray<string>, drop: ReadonlySet<string>): HeaderBag => {
  const out: HeaderBag = {}
  const names = new Map<string, string>() // lowercase -> the name as first sent
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const lower = raw[i]!.toLowerCase()
    if (HOP.has(lower) || drop.has(lower)) continue
    const name = names.get(lower) ?? raw[i]!
    names.set(lower, name)
    const had = out[name]
    out[name] = had === undefined ? raw[i + 1]! : [...(Array.isArray(had) ? had : [had]), raw[i + 1]!]
  }
  return out
}

/** The request path as people read it: decoded, without the query string. */
const shownPath = (url: string) => {
  const path = url.split("?")[0]!
  try {
    return decodeURIComponent(path)
  } catch {
    return path
  }
}

const single = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value)

export const startGateway = async (options: GatewayServerOptions): Promise<GatewayServer> => {
  const upstream = URL.parse(options.upstream.replace(/\/+$/, ""))
  if (!upstream || (upstream.protocol !== "http:" && upstream.protocol !== "https:")) throw fail(`the gateway's upstream must be an http(s) URL, got "${options.upstream}"`)
  const secure = upstream.protocol === "https:"
  const transport = secure ? https : http
  const agent = new (secure ? https.Agent : http.Agent)({ keepAlive: true, maxSockets: MAX_UPSTREAM_CONNECTIONS })
  // Only ever this host and port, whatever a request line says: the key goes nowhere else.
  const target = { hostname: upstream.hostname.replace(/^\[|\]$/g, ""), port: upstream.port || (secure ? 443 : 80) }
  const prefix = upstream.pathname.replace(/\/+$/, "")
  const connectTimeoutMs = options.connectTimeoutMs ?? 15_000
  const log = options.log ?? ((line: string) => process.stdout.write(`${asctime()} ${line}\n`))
  const problem = options.problem ?? ((line: string) => process.stderr.write(`${asctime()} ${line}\n`))

  const handle = (request: http.IncomingMessage, response: http.ServerResponse) => {
    const method = request.method ?? "GET"
    const url = request.url ?? "/"
    const what = `${method} ${shownPath(url).slice(0, 60)}`
    const who = single(request.headers["tailscale-user-login"]) || single(request.headers["x-forwarded-for"]) || "-"
    const done = (status: number) => log(`${what} -> ${status} (${who})`)
    /** The gateway's own answer, when there is nothing of the upstream's to pass on. */
    const refuse = (status: number, message: string) => {
      problem(`${what}: ${message}`)
      request.resume()
      response.writeHead(status, { "Content-Type": "text/plain; charset=utf-8" })
      response.end(`sbx gateway: ${message}\n`)
      done(status)
    }

    if (!url.startsWith("/")) return refuse(400, "only paths are forwarded")
    let key: string
    try {
      key = readFileSync(options.keyFile, "utf8").trim()
    } catch (cause) {
      return refuse(500, `can't read the model key file ${options.keyFile} (${(cause as NodeJS.ErrnoException).code ?? "error"})`)
    }

    const headers = forwardable(request.rawHeaders, new Set(["authorization", "x-api-key"]))
    headers["Authorization"] = `Bearer ${key}`
    // Clients of Anthropic's API send their key as x-api-key: the real one goes there as well.
    if (request.headers["x-api-key"] !== undefined) headers["x-api-key"] = key
    const chunked = request.headers["transfer-encoding"] !== undefined
    const hasBody = chunked || Number(request.headers["content-length"] ?? 0) > 0
    if (chunked) headers["Transfer-Encoding"] = "chunked"

    let forward: http.ClientRequest
    try {
      forward = transport.request({ ...target, agent, method, path: prefix + url, headers })
    } catch (cause) {
      return refuse(400, `can't forward this request (${(cause as Error).message})`)
    }
    // How the request ended is said once: a line for an answer passed on in full, else the reason.
    let answered = false
    let over = false
    const broke = (message: string) => {
      if (over) return
      over = true
      problem(`${what}: ${message}`)
    }
    // No limit on how long the model takes to answer; only on reaching the upstream at all.
    const connecting = setTimeout(() => forward.destroy(new Error(`no connection within ${connectTimeoutMs / 1000}s`)), connectTimeoutMs)
    forward.on("socket", (socket) => {
      if (!socket.connecting) return void clearTimeout(connecting)
      socket.once(secure ? "secureConnect" : "connect", () => clearTimeout(connecting))
    })
    forward.on("response", (answer) => {
      answered = true
      clearTimeout(connecting)
      const status = answer.statusCode ?? 502
      response.writeHead(status, answer.statusMessage, forwardable(answer.rawHeaders, new Set()))
      // Passed on as it arrives, never collected: model responses are server-sent events.
      answer.pipe(response)
      answer.on("error", (cause) => {
        broke(`the upstream's answer broke off (${cause.message})`)
        response.destroy()
      })
      response.on("finish", () => {
        if (over) return
        over = true
        done(status)
      })
    })
    forward.on("error", (cause) => {
      clearTimeout(connecting)
      const reason = (cause as NodeJS.ErrnoException).code ?? cause.message
      if (answered) {
        broke(`the upstream's answer broke off (${reason})`)
        return void response.destroy()
      }
      if (over) return
      over = true
      refuse(502, `the upstream ${upstream.origin} can't be reached (${reason})`)
    })
    response.on("close", () => {
      clearTimeout(connecting)
      if (response.writableEnded) return
      // The client went away: stop the upstream too (it may be generating tokens for nobody).
      broke("the client left before the answer ended")
      forward.destroy()
    })
    if (hasBody) request.pipe(forward)
    else forward.end()
  }

  const server = http.createServer(handle)
  server.requestTimeout = 0 // uploads and answers take as long as they take
  server.on("clientError", (_cause, socket) => socket.destroy())
  return new Promise<GatewayServer>((resolve, reject) => {
    server.once("error", (cause: NodeJS.ErrnoException) =>
      reject(
        cause.code === "EADDRINUSE"
          ? fail(`port ${options.port} on 127.0.0.1 is in use: is the gateway already running?`, cause)
          : fail(`the gateway can't listen on 127.0.0.1:${options.port}: ${cause.message}`, cause),
      ),
    )
    server.listen(options.port, "127.0.0.1", () =>
      resolve({
        port: (server.address() as AddressInfo).port,
        close: () =>
          new Promise<void>((closed) => {
            server.close(() => closed())
            server.closeAllConnections()
            agent.destroy()
          }),
      }),
    )
  })
}

/** `sbx gateway`: run until interrupted (Ctrl-C or SIGTERM). */
export const serve = async (options: GatewayServerOptions): Promise<void> => {
  if (!existsSync(options.keyFile)) throw fail(`model key file missing: ${options.keyFile}`)
  const gateway = await startGateway(options)
  process.stderr.write(`sbx: model gateway on http://127.0.0.1:${gateway.port} -> ${options.upstream}\n`)
  await new Promise<void>((stop) => {
    const stopped = () => {
      process.off("SIGINT", stopped)
      process.off("SIGTERM", stopped)
      stop()
    }
    process.on("SIGINT", stopped)
    process.on("SIGTERM", stopped)
  })
  await gateway.close()
}
