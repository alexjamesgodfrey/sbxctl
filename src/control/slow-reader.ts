/**
 * A WebSocket the control plane carries, when the client reads more slowly than the sandbox sends.
 *
 * Up to MOST_WAITING waits here for a client, as much as Bun's own limit let wait before it dropped
 * what came next in silence. Past that the sandbox's side is not read until the client caught up, so
 * TCP holds back whoever sends. Below it nothing is held back or ended: the sandbox's side goes on
 * being read, and its pings answered.
 *
 * One that leads through a bridge in this process (`bridged`: core/loopback-bridge.ts) can't be held
 * back, since the bridge would go on reading and keep it all. There the connection is closed with
 * 1013, after all that came before. That is a while after messages used to be lost, so that a
 * connection that only just got by still does.
 */
import type { ServerWebSocket } from "bun"

export const MOST_WAITING = 16 << 20
export const MOST_WAITING_BRIDGED = 24 << 20

type Client = Pick<ServerWebSocket<unknown>, "send" | "close" | "getBufferedAmount">

/** A message from the sandbox, for the client. The server's sockets have no limit of Bun's (`backpressureLimit: 0`): this is it. */
export const passOn = (client: Client, upstream: WebSocket, message: string | ArrayBuffer, bridged = false): void => {
  if (client.getBufferedAmount() > (bridged ? MOST_WAITING_BRIDGED : MOST_WAITING)) {
    if (bridged) return void client.close(1013, "the client reads more slowly than the sandbox sends")
    // What was read already still comes, and is kept.
    if (!upstream.isPaused) upstream.pause()
  }
  client.send(message)
}

/** Some of what waited for the client went out. */
export const drained = (client: Client, upstream: WebSocket | undefined): void => {
  if (upstream?.isPaused && client.getBufferedAmount() <= MOST_WAITING) upstream.resume()
}
