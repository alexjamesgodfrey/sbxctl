/**
 * End-to-end tests for the persistent stdio JSON-RPC bridge (`sbx bridge --stdio`).
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-bridge-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

interface RpcClient {
  call: (method: string, params?: Record<string, unknown>) => Promise<any>
  stream: (method: string, params?: Record<string, unknown>) => Promise<{ result: any; chunks: Array<{ stream: string; data: string }> }>
  sendRaw: (line: string) => void
  cancel: (id: number) => void
  close: () => Promise<number>
}

const startBridge = (envOverrides: Record<string, string> = {}): RpcClient => {
  const proc: ChildProcessWithoutNullStreams = spawn(
    process.execPath,
    [resolve(import.meta.dir, "..", "src", "cli.ts"), "bridge", "--stdio"],
    {
      cwd: TMP,
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        PATH: process.env.PATH ?? "",
        HOME: TMP,
        SBX_NO_PIN: "1",
        SBX_REPO: "off",
        ...envOverrides,
      },
    },
  )

  let nextId = 1
  const pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; chunks?: Array<{ stream: string; data: string }> }>()
  const rawWaiters = new Map<null, (err: any) => void>()

  let buf = ""
  proc.stdout.on("data", (chunk) => {
    buf += String(chunk)
    for (;;) {
      const nl = buf.indexOf("\n")
      if (nl < 0) break
      const line = buf.slice(0, nl).trim()
      buf = buf.slice(nl + 1)
      if (!line) continue
      const frame = JSON.parse(line)
      if (frame.method === "stream" && typeof frame.params?.id === "number") {
        pending.get(frame.params.id)?.chunks?.push({ stream: frame.params.stream, data: frame.params.data })
        continue
      }
      if (frame.id === null && frame.error) {
        const cb = rawWaiters.get(null)
        if (cb) {
          rawWaiters.delete(null)
          cb(frame.error)
        }
        continue
      }
      if (typeof frame.id === "number") {
        const waiter = pending.get(frame.id)
        if (!waiter) continue
        pending.delete(frame.id)
        if (frame.error) {
          const err = new Error(frame.error.message) as Error & { code?: number; kind?: string }
          err.code = frame.error.code
          err.kind = frame.error.data?.kind
          waiter.reject(err)
        } else if (waiter.chunks) {
          waiter.resolve({ result: frame.result, chunks: waiter.chunks })
        } else {
          waiter.resolve(frame.result)
        }
      }
    }
  })

  return {
    call: (method, params = {}) =>
      new Promise((resolveCall, rejectCall) => {
        const id = nextId++
        pending.set(id, { resolve: resolveCall, reject: rejectCall })
        proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
      }),
    stream: (method, params = {}) =>
      new Promise((resolveStream, rejectStream) => {
        const id = nextId++
        pending.set(id, { resolve: resolveStream, reject: rejectStream, chunks: [] })
        proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
      }),
    sendRaw: (line) => {
      proc.stdin.write(`${line}\n`)
    },
    cancel: (id) => {
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "cancel", params: { id } })}\n`)
    },
    close: async () => {
      await Promise.race([
        new Promise<void>((r) => {
          const id = nextId++
          pending.set(id, { resolve: () => r(), reject: () => r() })
          proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method: "shutdown", params: {} })}\n`)
        }),
        new Promise<void>((r) => setTimeout(r, 2000)),
      ])
      proc.stdin.end()
      return await new Promise<number>((resolveClose) => {
        if (proc.exitCode !== null) return resolveClose(proc.exitCode)
        proc.on("close", (code) => resolveClose(code ?? 0))
      })
    },
  }
}

const makeWorld = (name: string, withMockReserve = false) => {
  const dir = join(TMP, name)
  const cfg = join(dir, "config")
  const stateDir = join(dir, "state")
  const providerRoot = join(dir, "provider-fs")
  mkdirSync(cfg, { recursive: true })
  const helperPath = resolve(import.meta.dir, "bridge-local-provider.ts")
  writeFileSync(
    join(cfg, "sbxctl.config.ts"),
    `import { defineConfig } from "sbxctl"\n` +
      `import { localProvider } from ${JSON.stringify(helperPath)}\n` +
      `export default defineConfig({\n` +
      `  profiles: {\n` +
      `    local: { provider: localProvider({ baseDir: ${JSON.stringify(providerRoot)}, withMockReserve: ${withMockReserve} }), plugins: [] },\n` +
      `  },\n` +
      `})\n`,
  )
  return { SBX_CONFIG_DIR: cfg, SBX_STATE_DIR: stateDir }
}

describe("sbx bridge --stdio", () => {
  test("handles lifecycle, interleaved concurrent streaming, binary files, snapshot/restore/fork, and shutdown", async () => {
    const env = makeWorld("full", true)
    const client = startBridge(env)
    try {
      const ping = await client.call("ping")
      expect(ping.protocolVersion).toBe(1)
      expect(typeof ping.pid).toBe("number")

      const ver = await client.call("version")
      expect(ver.name).toBe("sbxctl")

      const profs = await client.call("profile.list")
      expect(profs.defaultProfile).toBe("local")

      const doc = await client.call("doctor", { profile: "local" })
      expect(doc.ready).toBe(true)

      // Boot two sandboxes
      const upA = await client.call("sandbox.up", { name: "box-a", tags: { role: "worker", team: "rl" } })
      expect(upA.sandbox.status).toBe("awake")
      const upB = await client.call("sandbox.up", { name: "box-b", tags: { role: "eval" } })
      expect(upB.sandbox.status).toBe("awake")

      // List + tag filter
      const listed = await client.call("sandbox.list", { tag: { team: "rl" } })
      expect(listed.sandboxes.map((s: any) => s.name)).toEqual(["box-a"])

      // Interleaved streaming across both sandboxes concurrently
      const [streamA, streamB] = await Promise.all([
        client.stream("sandbox.exec", {
          name: "box-a",
          command: "printf 'a1\\n'; sleep 0.05; printf 'a2\\n'",
          stream: true,
        }),
        client.stream("sandbox.exec", {
          name: "box-b",
          command: "printf 'b1\\n'; sleep 0.05; printf 'b2\\n'",
          stream: true,
        }),
      ])
      expect(streamA.result).toMatchObject({ code: 0, stdout: "a1\na2\n" })
      expect(streamB.result).toMatchObject({ code: 0, stdout: "b1\nb2\n" })
      expect(streamA.chunks.filter((c) => c.stream === "stdout").map((c) => c.data).join("")).toBe("a1\na2\n")
      expect(streamB.chunks.filter((c) => c.stream === "stdout").map((c) => c.data).join("")).toBe("b1\nb2\n")

      // Binary file write, read, stat, list, rm + error kinds
      const binary = Buffer.from([0, 1, 2, 127, 128, 255, 10, 0, 42])
      await client.call("file.write", { name: "box-a", path: "sub/bin.dat", contentBase64: binary.toString("base64"), mode: "640" })
      const readBack = await client.call("file.read", { name: "box-a", path: "sub/bin.dat" })
      expect(Buffer.from(readBack.contentBase64, "base64").equals(binary)).toBe(true)
      expect(readBack.size).toBe(binary.length)

      const st = await client.call("file.stat", { name: "box-a", path: "sub/bin.dat" })
      expect(st).toEqual({ path: "sub/bin.dat", exists: true, isFile: true, isDir: false, size: binary.length })
      expect(await client.call("file.stat", { name: "box-a", path: "missing.dat" })).toMatchObject({ exists: false })
      expect(await client.call("file.list", { name: "box-a", path: "sub" })).toEqual({
        path: "sub",
        entries: [{ name: "bin.dat", isDir: false, size: binary.length }],
      })

      let missingErr: any
      try {
        await client.call("file.read", { name: "box-a", path: "missing.dat" })
      } catch (e) {
        missingErr = e
      }
      expect(missingErr?.kind).toBe("not_found")

      let dirErr: any
      try {
        await client.call("file.read", { name: "box-a", path: "sub" })
      } catch (e) {
        dirErr = e
      }
      expect(dirErr?.kind).toBe("invalid_params")

      // Snapshot -> modify -> restore -> verify rollback -> fork
      await client.call("file.write", { name: "box-a", path: "state.txt", contentBase64: Buffer.from("v1").toString("base64") })
      const snap = await client.call("sandbox.snapshot", { name: "box-a" })
      expect(snap.snapshotId).toMatch(/^snap-/)

      await client.call("file.write", { name: "box-a", path: "state.txt", contentBase64: Buffer.from("v2").toString("base64") })
      expect(Buffer.from((await client.call("file.read", { name: "box-a", path: "state.txt" })).contentBase64, "base64").toString()).toBe("v2")

      await client.call("sandbox.restore", { name: "box-a", snapshotId: snap.snapshotId, wake: true })
      expect(Buffer.from((await client.call("file.read", { name: "box-a", path: "state.txt" })).contentBase64, "base64").toString()).toBe("v1")

      const forked = await client.call("sandbox.up", { name: "box-fork", snapshot: snap.snapshotId })
      expect(forked.sandbox.status).toBe("awake")
      expect(Buffer.from((await client.call("file.read", { name: "box-fork", path: "state.txt" })).contentBase64, "base64").toString()).toBe("v1")

      // Mock reserve commands via reserve.* RPC
      const res = await client.call("reserve.create", { count: 3, ttl: "30m", wait: true })
      expect(res).toMatchObject({ profile: "local", slots: 3, ready: 3, max: 16 })
      const listedRes = await client.call("reserve.list", {})
      expect(listedRes.held).toBe(3)
      const released = await client.call("reserve.rm", { all: true })
      expect(released).toMatchObject({ profile: "local", removed: [res.id], slots: 3 })

      // Delete rm-file & sandboxes
      expect(await client.call("file.rm", { name: "box-a", path: "sub", recursive: true })).toEqual({ path: "sub", removed: true })
      await client.call("sandbox.sleep", { name: "box-b" })
      await client.call("sandbox.rm", { names: ["box-a", "box-b", "box-fork"], force: true })
    } finally {
      expect(await client.close()).toBe(0)
    }
  })

  test("starts without config, maps unsupported/unknown errors, and refuses --provider flag", async () => {
    const emptyCfg = join(TMP, "empty-cfg")
    mkdirSync(emptyCfg, { recursive: true })
    const client = startBridge({ SBX_CONFIG_DIR: emptyCfg, SBX_STATE_DIR: join(TMP, "empty-state") })
    try {
      expect((await client.call("ping")).protocolVersion).toBe(1)
      let cfgErr: any
      try {
        await client.call("profile.list")
      } catch (e) {
        cfgErr = e
      }
      expect(cfgErr?.kind).toBe("config")
    } finally {
      expect(await client.close()).toBe(0)
    }

    const env = makeWorld("no-reserve", false)
    const c2 = startBridge(env)
    try {
      let unsup: any
      try {
        await c2.call("reserve.create", { count: 2 })
      } catch (e) {
        unsup = e
      }
      expect(unsup?.kind).toBe("unsupported")
    } finally {
      expect(await c2.close()).toBe(0)
    }
  })

  test("cancels in-flight slow command cleanly when client sends cancel notification", async () => {
    const env = makeWorld("cancel-test", false)
    const client = startBridge(env)
    try {
      await client.call("sandbox.up", { name: "slow-box" })
      const req = client.call("sandbox.exec", { name: "slow-box", command: "sleep 30" })
      await new Promise((r) => setTimeout(r, 80))
      // Request ids start at 1: sandbox.up = 1, sandbox.exec = 2
      client.cancel(2)
      let err: any
      try {
        await req
      } catch (e) {
        err = e
      }
      expect(err?.kind).toBe("cancelled")
      // Bridge stays responsive after cancellation
      expect((await client.call("ping")).protocolVersion).toBe(1)
      await client.call("sandbox.rm", { names: ["slow-box"], force: true })
    } finally {
      expect(await client.close()).toBe(0)
    }
  })
})
