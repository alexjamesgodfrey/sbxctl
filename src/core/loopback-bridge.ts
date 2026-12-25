/**
 * Expose an in-process `DirectTunnel` on a loopback TCP port so `ProxyCarry`'s WebSocket client
 * performs a real RFC 6455 Upgrade handshake over the direct byte stream.
 */
import { timingSafeEqual } from "node:crypto"
import { createServer, type Socket } from "node:net"
import type { DirectTunnel } from "./provider.ts"

/** The most a request's line and headers may take, with the empty line that ends them. What follows them is not counted. */
export const MAX_BRIDGE_HEAD_BYTES = 16 * 1024
const HEAD_END = Buffer.from("\r\n\r\n")
export const BRIDGE_AUTH_HEADER = "X-Sbx-Bridge-Auth"
const BRIDGE_AUTH_HEADER_LC = BRIDGE_AUTH_HEADER.toLowerCase()

const verifyAndStripUpgradeSecret = (merged: Buffer, endIdx: number, expected: Buffer): Buffer | null => {
  const lines = merged.subarray(0, endIdx).toString("latin1").split("\r\n")
  if (lines.length === 0) return null
  const kept: string[] = [lines[0]!]
  let matched = false
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!
    const colon = line.indexOf(":")
    if (colon > 0 && line.slice(0, colon).trim().toLowerCase() === BRIDGE_AUTH_HEADER_LC) {
      const token = /^Bearer\s+(\S+)$/i.exec(line.slice(colon + 1).trim())?.[1]
      if (!token) return null
      const given = Buffer.from(token)
      if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null
      matched = true
      continue
    }
    kept.push(line)
  }
  if (!matched) return null
  return Buffer.concat([Buffer.from(kept.join("\r\n"), "latin1"), merged.subarray(endIdx)])
}

export const bridgeDirectTunnelLoopback = async (
  first: DirectTunnel,
  openTunnel: () => Promise<DirectTunnel | null>,
  options?: { readonly halfCloseIdleMs?: number; readonly secret?: string },
): Promise<{ readonly url: string; readonly close: () => void }> => {
  let preopened: DirectTunnel | null = first
  const activeSockets = new Set<Socket>()
  const activeTunnels = new Set<DirectTunnel>([first])
  const halfCloseIdleMs = options?.halfCloseIdleMs
  const expectedSecret = options?.secret ? Buffer.from(options.secret) : null

  const attach = (socket: Socket, tunnel: DirectTunnel) => {
    activeTunnels.add(tunnel)
    let halfCloseTimer: ReturnType<typeof setTimeout> | null = null
    const clearTimer = () => {
      if (halfCloseTimer) {
        clearTimeout(halfCloseTimer)
        halfCloseTimer = null
      }
    }
    const closeBoth = () => {
      clearTimer()
      activeTunnels.delete(tunnel)
      if (!socket.destroyed) socket.destroy()
      tunnel.close()
    }
    const armTimer = () => {
      if (halfCloseIdleMs === undefined) return
      clearTimer()
      halfCloseTimer = setTimeout(closeBoth, halfCloseIdleMs)
      halfCloseTimer.unref?.()
    }
    if (socket.destroyed) {
      closeBoth()
      return
    }
    socket.on("error", closeBoth)
    socket.on("close", () => {
      clearTimer()
      activeTunnels.delete(tunnel)
      tunnel.close()
    })
    if (halfCloseIdleMs !== undefined) {
      socket.on("end", () => {
        if (!socket.destroyed) armTimer()
      })
    }
    tunnel.onData((chunk) => {
      if (halfCloseTimer !== null) armTimer()
      if (!socket.destroyed) socket.write(chunk)
    })
    tunnel.onClose(((err?: Error) => {
      clearTimer()
      activeTunnels.delete(tunnel)
      if (err && !socket.destroyed) socket.destroy(err)
      else if (!socket.destroyed) socket.end()
    }) as () => void)
    socket.on("data", (data: Buffer) => tunnel.send(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)))
  }

  const connectTunnel = (socket: Socket, buffered?: Buffer) => {
    const deliver = (tunnel: DirectTunnel) => {
      attach(socket, tunnel)
      if (buffered && buffered.length > 0) {
        tunnel.send(new Uint8Array(buffered.buffer, buffered.byteOffset, buffered.byteLength))
      }
    }
    if (preopened) {
      const tunnel = preopened
      preopened = null
      deliver(tunnel)
      if (buffered) socket.resume()
      return
    }
    socket.pause()
    void openTunnel()
      .then((tunnel) => {
        if (!tunnel || socket.destroyed) {
          tunnel?.close()
          if (!socket.destroyed) socket.destroy()
          return
        }
        deliver(tunnel)
        socket.resume()
      })
      .catch(() => {
        if (!socket.destroyed) socket.destroy()
      })
  }

  const tcpServer = createServer({ allowHalfOpen: true }, (socket) => {
    activeSockets.add(socket)
    socket.once("close", () => void activeSockets.delete(socket))
    // From the start to the end, also while a tunnel is being opened: Bun 1.4 forgets a client's reset that
    // nothing listens for, and the socket then looks open, and its tunnel stays open, for good.
    socket.on("error", () => { if (!socket.destroyed) socket.destroy() })
    if (!expectedSecret) {
      connectTunnel(socket)
      return
    }
    let head: Buffer = Buffer.alloc(0)
    const timeout = setTimeout(() => {
      cleanup()
      if (!socket.destroyed) socket.destroy()
    }, 5_000)
    timeout.unref?.()
    const cleanup = () => {
      clearTimeout(timeout)
      socket.off("data", onHeadData)
      socket.off("end", onHandshakeFail)
      socket.off("error", onHandshakeFail)
    }
    const onHandshakeFail = () => {
      cleanup()
      if (!socket.destroyed) socket.destroy()
    }
    const onHeadData = (chunk: Buffer) => {
      // The end of the headers comes first: one chunk can hold them and the start of a large body.
      // Bytes seen before are looked at again only where the end could be split across two chunks.
      const from = Math.max(0, head.length - (HEAD_END.length - 1))
      head = head.length === 0 ? chunk : Buffer.concat([head, chunk])
      const endIdx = head.indexOf(HEAD_END, from)
      const tooLarge = endIdx < 0 ? head.length >= MAX_BRIDGE_HEAD_BYTES : endIdx + HEAD_END.length > MAX_BRIDGE_HEAD_BYTES
      if (tooLarge) {
        onHandshakeFail()
        return
      }
      if (endIdx < 0) return
      cleanup()
      socket.pause()
      const stripped = verifyAndStripUpgradeSecret(head, endIdx, expectedSecret)
      if (!stripped) {
        if (!socket.destroyed) socket.destroy()
        return
      }
      connectTunnel(socket, stripped)
    }
    socket.on("data", onHeadData)
    socket.once("end", onHandshakeFail)
    socket.once("error", onHandshakeFail)
  })

  const localPort = await new Promise<number>((resolve, reject) => {
    tcpServer.once("error", reject)
    tcpServer.listen(0, "127.0.0.1", () => {
      const addr = tcpServer.address()
      if (!addr || typeof addr === "string") reject(new Error("failed to bind loopback direct carry bridge"))
      else resolve(addr.port)
    })
  })
  tcpServer.unref()

  const close = () => {
    try { tcpServer.close() } catch {}
    if (preopened) {
      try { preopened.close() } catch {}
      preopened = null
    }
    for (const tunnel of [...activeTunnels]) {
      try { tunnel.close() } catch {}
    }
    activeTunnels.clear()
    for (const sock of [...activeSockets]) {
      try { sock.destroy() } catch {}
    }
    activeSockets.clear()
  }

  return { url: `http://127.0.0.1:${localPort}`, close }
}
