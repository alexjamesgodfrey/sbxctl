/**
 * Expose an in-process `DirectTunnel` on a loopback TCP port so `ProxyCarry`'s WebSocket client
 * performs a real RFC 6455 Upgrade handshake over the direct byte stream.
 */
import { createServer, type Socket } from "node:net"
import type { DirectTunnel } from "./provider.ts"

export const bridgeDirectTunnelLoopback = async (
  first: DirectTunnel,
  openTunnel: () => Promise<DirectTunnel | null>,
  options?: { readonly halfCloseIdleMs?: number },
): Promise<{ readonly url: string; readonly close: () => void }> => {
  let preopened: DirectTunnel | null = first
  const activeSockets = new Set<Socket>()
  const activeTunnels = new Set<DirectTunnel>([first])
  const halfCloseIdleMs = options?.halfCloseIdleMs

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

  const tcpServer = createServer({ allowHalfOpen: true }, (socket) => {
    activeSockets.add(socket)
    socket.once("close", () => void activeSockets.delete(socket))
    if (preopened) {
      const tunnel = preopened
      preopened = null
      attach(socket, tunnel)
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
        attach(socket, tunnel)
        socket.resume()
      })
      .catch(() => {
        if (!socket.destroyed) socket.destroy()
      })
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
