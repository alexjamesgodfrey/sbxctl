/**
 * What a WebSocket the control plane carries does with its two sides: the client's (a browser, ssh)
 * and the one to the sandbox. Every message arrives in order, or the connection is closed with a
 * reason, after what came before the gap: nothing is left out in silence.
 *
 * Whoever reads slowly slows down whoever sends to them. What waits here for one side is counted,
 * and past HIGH the other side is not read any more, so TCP holds it back where it is sent, until
 * most of what waited is gone. So a slow reader costs about HIGH and what was on its way, however
 * much there is to send. When all of them together hold much, each may hold less.
 *
 * A sandbox's side that leads through a bridge in this process (`bridged`: core/loopback-bridge.ts)
 * is not paused: the bridge would go on reading, and keep it all without a limit. There up to LIMIT
 * waits for the client, and past that the connection is closed with 1013.
 */
import type { ServerWebSocket } from "bun"

const MB = 1 << 20

export interface RelayLimits {
  /** What may wait for one side before the other is paused. */
  readonly high: number
  /** What may wait for a client before its connection is given up: only reached where the sandbox's side can't be paused. */
  readonly limit: number
  /** What may wait in all connections together. From half of it on each is paused at once; past three quarters the largest gets no more, and past all of it the largest is cut off. */
  readonly total: number
  /** What a client may send before the sandbox's side is open. */
  readonly early: number
  /** How long a client may read nothing of what waits for it, in milliseconds. */
  readonly clientStallMs: number
  /** The same for the sandbox's side. Longer: an app may well be busy, and nothing is lost while it is. */
  readonly sandboxStallMs: number
}

export const RELAY_LIMITS: RelayLimits = { high: MB, limit: 64 * MB, total: 256 * MB, early: 2 * MB, clientStallMs: 120_000, sandboxStallMs: 600_000 }

/** Bun's own limit for a server's socket, over which it drops what is sent: over ours, which closes first. */
export const BACKPRESSURE_LIMIT = 2 * RELAY_LIMITS.limit

type Message = string | Uint8Array | ArrayBuffer
type Client = Pick<ServerWebSocket<unknown>, "send" | "close" | "terminate" | "pause" | "resume" | "getBufferedAmount">

const sizeOf = (message: Message) => (typeof message === "string" ? Buffer.byteLength(message) : message.byteLength)
/** The codes an endpoint may send. The others (1005, 1006, 1015) only say how a connection ended. */
const maySend = (code: number) => (code >= 1000 && code <= 1014 && code !== 1004 && code !== 1005 && code !== 1006) || (code >= 3000 && code <= 4999)

/** Every connection that shares one bound on memory, and the clock that looks after those where something waits. */
export class SocketRelay {
  readonly limits: RelayLimits
  /** What waits in all of them, in bytes. */
  waiting = 0
  readonly #links = new Set<Link>()
  /** Those with something waiting. */
  readonly #busy = new Set<Link>()
  #timer: ReturnType<typeof setTimeout> | undefined
  #wait = 0

  constructor(limits: Partial<RelayLimits> = {}) {
    this.limits = { ...RELAY_LIMITS, ...limits }
  }

  /** `upstream` may still be connecting. `bridged`: it can't be held back (see above). */
  link(client: Client, upstream: WebSocket, options: { readonly bridged?: boolean } = {}): Link {
    const link = new Link(this, client, upstream, options.bridged === true)
    this.#links.add(link)
    return link
  }

  get size() {
    return this.#links.size
  }

  /** What one side may have waiting now before the other is paused. */
  high() {
    return this.waiting > this.limits.total / 2 ? 0 : this.limits.high
  }

  /** Too much in all: the connection that holds the most gets no more, and is cut off when even that is not enough. */
  relieve() {
    const { total } = this.limits
    if (this.waiting <= (total * 3) / 4) return
    let [live, most, mostLive]: [number, Link | undefined, Link | undefined] = [0, undefined, undefined]
    for (const link of this.#busy) {
      if (link.held > (most?.held ?? 0)) most = link
      if (link.ending) continue
      live += link.held
      if (link.held > (mostLive?.held ?? 0)) mostLive = link
    }
    if (this.waiting > total) most?.cutOff()
    else if (live > (total * 3) / 4) mostLive?.giveUp(1013, "too much waits to be read on this server")
  }

  forget(link: Link) {
    this.#links.delete(link)
    this.#busy.delete(link)
  }

  /**
   * Bun says when a server's socket has room again, not when a client's has. So where something
   * waits for a sandbox that is looked at: often while it moves, seldom while it does not. For the
   * others the clock only finds who has stopped reading.
   */
  watch(link: Link) {
    this.#busy.add(link)
    if (this.#timer && (!link.sending || this.#wait <= 2)) return
    this.#arm(link.sending ? 1 : this.#idle())
  }

  unwatch(link: Link) {
    this.#busy.delete(link)
  }

  #idle() {
    return Math.min(1000, this.limits.clientStallMs / 4, this.limits.sandboxStallMs / 4)
  }

  #arm(wait: number) {
    clearTimeout(this.#timer)
    this.#wait = wait
    this.#timer = setTimeout(() => {
      this.#timer = undefined
      let [moved, sending] = [false, false]
      for (const link of [...this.#busy]) {
        moved = link.look() || moved
        sending ||= link.sending
      }
      if (this.#busy.size) this.#arm(!sending ? this.#idle() : moved ? 1 : Math.min(this.#wait * 2, 50))
    }, wait)
  }
}

/** One carried connection. */
export class Link {
  /** What waits for both sides, as last counted into the relay's total. */
  held = 0
  /** How the client's side is closed once it has everything that came before. */
  ending: { readonly code: number; readonly reason: string } | undefined
  #early: Message[] | undefined
  #earlyBytes = 0
  #forClient = 0
  #forSandbox = 0
  #clientMoved = 0
  #sandboxMoved = 0
  #upstreamPaused = false
  #clientPaused = false
  /** The client is gone: what it sent still goes to the sandbox. */
  #left: { readonly code: number; readonly reason: string } | undefined
  #done = false

  constructor(
    readonly relay: SocketRelay,
    readonly client: Client,
    readonly upstream: WebSocket,
    readonly bridged: boolean,
  ) {
    if (upstream.readyState === WebSocket.CONNECTING) {
      this.#early = []
      upstream.onopen = () => this.#opened()
    }
    upstream.onmessage = (event) => this.fromSandbox(event.data as Message)
    upstream.onclose = (event) => this.sandboxClosed(event.code, event.reason)
    upstream.onerror = () => this.#end(1011, this.#early ? "the sandbox's port did not answer" : "the sandbox's port went away")
  }

  /** Something waits for the sandbox. */
  get sending() {
    return this.#forSandbox > 0
  }

  /** For a sandbox's side that was open, and paused, before the client's was: what it sent until then, and how it closed if it did. */
  start(before: ReadonlyArray<Message>, closed?: { readonly code: number; readonly reason: string }) {
    for (const message of before) this.fromSandbox(message)
    if (closed) this.sandboxClosed(closed.code, closed.reason)
    else if (!this.#upstreamPaused) this.upstream.resume()
  }

  #opened() {
    const early = this.#early ?? []
    this.#early = undefined
    this.#earlyBytes = 0
    for (const message of early) this.#toSandbox(message)
    this.look()
  }

  /** A message from the sandbox, for the client. */
  fromSandbox(message: Message) {
    if (this.ending || this.#left || this.#done) return
    if (this.client.getBufferedAmount() > this.relay.limits.limit) return this.giveUp(1013, "the client reads more slowly than the sandbox sends")
    const sent = this.client.send(message as string)
    // 0 is a message Bun dropped, or an empty one.
    if (sent === 0 && sizeOf(message) > 0) return this.giveUp(1013, "the client reads more slowly than the sandbox sends")
    if (sent > 0 && !this.held) return
    this.#count()
    if (!this.bridged && !this.#upstreamPaused && this.#forClient > this.relay.high()) {
      this.#upstreamPaused = true
      this.upstream.pause()
    }
    this.relay.relieve()
  }

  /** A message from the client, for the sandbox. */
  fromClient(message: string | Buffer) {
    if (this.ending || this.#left || this.#done) return
    if (this.#early) {
      this.#earlyBytes += sizeOf(message)
      if (this.#earlyBytes > this.relay.limits.early) return this.giveUp(1009, "buffered frame limit exceeded")
      this.#early.push(typeof message === "string" ? message : new Uint8Array(message))
      this.#count()
    } else this.#toSandbox(message)
    if (!this.#clientPaused && this.#forSandbox > (this.#early ? this.relay.limits.early / 4 : this.relay.high())) {
      this.#clientPaused = true
      this.client.pause()
    }
    this.relay.relieve()
  }

  #toSandbox(message: Message) {
    try {
      this.upstream.send(message as string)
    } catch {
      return this.#end(1011, "the sandbox's port went away")
    }
    if (this.upstream.bufferedAmount || this.held) this.#count()
  }

  /** The client's socket has room again. */
  drain() {
    this.look()
  }

  /** Looks at what still waits, and lets go on what waited for that. True when some of what waits for the sandbox went. */
  look(): boolean {
    if (this.#done) return false
    const before = this.#forSandbox
    this.#count()
    const moved = this.#forSandbox < before
    const now = Date.now()
    if (this.#forClient && now - this.#clientMoved > this.relay.limits.clientStallMs) {
      this.cutOff()
      return moved
    }
    if (this.#forSandbox && now - this.#sandboxMoved > this.relay.limits.sandboxStallMs) {
      this.upstream.terminate()
      if (this.#left) this.#finish()
      else this.#end(1013, "the sandbox's port reads nothing of what was sent to it")
      return moved
    }
    if (this.#left) {
      if (!this.#forSandbox) this.#finish()
      return moved
    }
    if (this.ending) {
      if (!this.#forClient) this.#finish()
      return moved
    }
    const low = this.relay.high() / 4
    if (this.#upstreamPaused && this.#forClient <= low) {
      this.#upstreamPaused = false
      this.upstream.resume()
    }
    if (this.#clientPaused && !this.#early && this.#forSandbox <= low) {
      this.#clientPaused = false
      this.client.resume()
    }
    return moved
  }

  #count() {
    const forClient = this.#left ? 0 : this.client.getBufferedAmount()
    const forSandbox = this.#early ? this.#earlyBytes : this.upstream.readyState === WebSocket.CLOSED ? 0 : this.upstream.bufferedAmount
    const now = Date.now()
    if (!this.#forClient || forClient < this.#forClient) this.#clientMoved = now
    if (!this.#forSandbox || forSandbox < this.#forSandbox) this.#sandboxMoved = now
    this.#forClient = forClient
    this.#forSandbox = forSandbox
    this.relay.waiting += forClient + forSandbox - this.held
    this.held = forClient + forSandbox
    if (this.held) this.relay.watch(this)
    else this.relay.unwatch(this)
  }

  sandboxClosed(code: number, reason: string) {
    if (this.#left) return this.#finish()
    // 1006: it ended without saying so, and what it sent may not be all there was.
    if (code === 1006) this.#end(1011, "the connection to the sandbox was cut off")
    else this.#end(maySend(code) ? code : 1000, reason)
  }

  /** A client that reads nothing gets no close frame either. What it has not read is let go. */
  cutOff() {
    this.client.terminate()
    this.clientClosed(1006, "")
    this.upstream.terminate()
    this.#finish()
  }

  /** No more is carried: what came so far still reaches the client, then why. */
  giveUp(code: number, reason: string) {
    this.#end(code, reason)
    this.upstream.terminate()
  }

  #end(code: number, reason: string) {
    if (this.ending || this.#left || this.#done) return
    this.ending = { code, reason }
    this.#early = undefined
    this.#earlyBytes = 0
    // Read again, so that a client that closes or goes away is noticed.
    if (this.#clientPaused) {
      this.#clientPaused = false
      this.client.resume()
    }
    this.look()
  }

  /** The client's side is closed: what it sent before still goes on, then how it closed. */
  clientClosed(code: number, reason: string) {
    if (this.#left || this.#done) return
    this.#left = { code, reason }
    if (this.ending) return this.#finish()
    // Nobody is there to read what the sandbox sends, and an app that can't send may not read.
    if (this.#upstreamPaused) {
      this.#upstreamPaused = false
      this.upstream.resume()
    }
    this.look()
  }

  #finish() {
    if (this.#done) return
    this.#done = true
    this.relay.waiting -= this.held
    this.held = 0
    this.relay.forget(this)
    if (this.#left) {
      const { code, reason } = this.#left
      try {
        if (maySend(code)) this.upstream.close(code, reason)
        else this.upstream.close()
      } catch {
        // Already closed.
      }
    } else if (this.ending) {
      this.client.close(this.ending.code, this.ending.reason)
      this.upstream.close()
    }
  }
}

/** The one every connection of this process shares, since its memory is one. */
export const relay = new SocketRelay()
