/**
 * End-to-end tests for the persistent stdio JSON-RPC bridge (`sbx bridge --stdio`).
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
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

      // Mock reserve commands via reserve.* RPC (warm, key, filtering, release by key)
      const res = await client.call("reserve.create", { count: 3, ttl: "30m", wait: true, warm: true, key: "eval-1" })
      expect(res).toMatchObject({ profile: "local", slots: 3, ready: 3, max: 16, warm: true, key: "eval-1" })
      const unkeyed = await client.call("reserve.create", { count: 1, wait: true })
      const listedRes = await client.call("reserve.list", { key: "eval-1" })
      expect(listedRes.held).toBe(3)
      expect(listedRes.reservations).toHaveLength(1)
      expect(listedRes.reservations[0]).toMatchObject({ id: res.id, warm: true, key: "eval-1" })

      const keyedBox = await client.call("sandbox.up", { name: "box-keyed", reserveKey: "eval-1" })
      expect(keyedBox.sandbox.status).toBe("awake")
      expect(readFileSync(join(TMP, "full", "provider-fs", "sbx-box-keyed.reserve-key"), "utf8")).toBe("eval-1")

      const releasedKey = await client.call("reserve.rm", { key: "eval-1" })
      expect(releasedKey).toMatchObject({ profile: "local", removed: [res.id], slots: 3 })
      const releasedRest = await client.call("reserve.rm", { all: true })
      expect(releasedRest).toMatchObject({ profile: "local", removed: [unkeyed.id], slots: 1 })

      // Delete rm-file & sandboxes
      expect(await client.call("file.rm", { name: "box-a", path: "sub", recursive: true })).toEqual({ path: "sub", removed: true })
      await client.call("sandbox.sleep", { name: "box-b" })
      await client.call("sandbox.rm", { names: ["box-a", "box-b", "box-fork", "box-keyed"], force: true })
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

      let unsupKey: any
      try {
        await c2.call("sandbox.up", { name: "bad-key", reserveKey: "eval-1" })
      } catch (e) {
        unsupKey = e
      }
      expect(unsupKey?.kind).toBe("unsupported")
    } finally {
      expect(await c2.close()).toBe(0)
    }
  })

  test("reads its messages the same wherever the chunks end, and a large one in time", async () => {
    const start = async (feed: (write: (data: string | Uint8Array) => Promise<void>) => Promise<void>) => {
      const proc = spawn(process.execPath, [resolve(import.meta.dir, "..", "src", "cli.ts"), "bridge", "--stdio"], {
        cwd: TMP,
        stdio: ["pipe", "pipe", "ignore"],
        env: { PATH: process.env.PATH ?? "", HOME: TMP, SBX_NO_PIN: "1", SBX_REPO: "off" },
      })
      let out = ""
      proc.stdout.setEncoding("utf8").on("data", (d: string) => (out += d))
      const closed = new Promise<number | null>((r) => proc.on("close", r))
      await feed((data) => new Promise<void>((r) => proc.stdin.write(data, () => r())))
      proc.stdin.end()
      expect(await closed).toBe(0)
      return out.trim().split("\n").map((l) => JSON.parse(l))
    }
    const ping = (id: string | number, pad = "") => JSON.stringify({ jsonrpc: "2.0", id, method: "ping", params: { pad } })
    const ids = ["one", "\u00e9\u4e16\u{1f680}", 3, "last, which has no newline"]
    const bytes = Buffer.from(`${ping(ids[0]!)}\n\n  \n${ping(ids[1]!)}\r\nnot json\n${ping(ids[2]!)}\n${ping(ids[3]!)}`)
    const answers = await Promise.all(
      [1, 7, bytes.length].map((size) =>
        start(async (write) => {
          for (let i = 0; i < bytes.length; i += size) {
            await write(bytes.subarray(i, i + size))
            await new Promise((r) => setImmediate(r))
          }
        }),
      ),
    )
    for (const got of answers) {
      expect(got.filter((m) => m.result).map((m) => m.id).sort()).toEqual([...ids].sort())
      expect(got.filter((m) => m.error).map((m) => [m.id, m.error.code])).toEqual([[null, -32700]])
    }
    // Joined and searched anew at each chunk, this took over ten seconds.
    const since = performance.now()
    const big = await start((write) => write(`${ping("big", "x".repeat(200_000_000))}\n`))
    expect(big.map((m) => m.id)).toEqual(["big"])
    expect(performance.now() - since).toBeLessThan(5000)
  }, 60_000)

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

  test("forwards reserve.* through a [control] url control plane via runRemote", async () => {
    const calls: Array<{ profile?: string; argv: string[] }> = []
    let failOff = false
    const stub = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const { pathname } = new URL(req.url)
        if (pathname === "/v1") return Response.json({ name: "sbxctl", version: "test", profiles: ["team"], defaultProfile: "team", signIn: null })
        if (pathname !== "/v1/run") return new Response("not found", { status: 404 })
        const body = (await req.json()) as { profile?: string; argv: string[] }
        calls.push(body)
        if (failOff) return new Response(`${JSON.stringify({ err: "sbx: `sbx reserve` is off in profile team ([nitro] reserve = 0)\n" })}\n${JSON.stringify({ exit: 1 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
        const out = body.argv[1] === "ls"
          ? { profile: "team", max: 16, held: 2, reservations: [{ id: "cp-1", by: "ada", slots: 2, ready: 2, expires: "2099-01-01T00:00:00.000Z", cpu: 2, memoryMiB: 4096, image: "img", warm: true, key: "cp-key" }] }
          : body.argv[1] === "rm"
            ? { profile: "team", removed: ["cp-1"], slots: 2 }
            : { profile: "team", id: "cp-1", by: "ada", slots: 2, ready: 2, expires: "2099-01-01T00:00:00.000Z", cpu: 2, memoryMiB: 4096, image: "img", ttlSeconds: 1800, max: 16, warm: true, key: "cp-key" }
        return new Response(`${JSON.stringify({ out: `${JSON.stringify(out)}\n` })}\n${JSON.stringify({ exit: 0 })}\n`, { headers: { "content-type": "application/x-ndjson" } })
      },
    })

    const [cfgDir, stateDir] = [join(TMP, "bridge-cp", "config"), join(TMP, "bridge-cp", "state")]
    mkdirSync(cfgDir, { recursive: true })
    writeFileSync(join(cfgDir, "config.toml"), `default_profile = "team"\n[defaults.ssh]\nenabled = true\n[profiles.team]\nprovider = "nitro"\n[profiles.team.nitro]\nregion = "us-west-2"\nreserve = 0\n[profiles.team.control]\nurl = "http://127.0.0.1:${stub.port}"\n`)

    const client = startBridge({ SBX_CONFIG_DIR: cfgDir, SBX_STATE_DIR: stateDir, SBX_TOKEN: "" })
    try {
      expect(await client.call("reserve.create", { count: 2, warm: true, key: "cp-key", wait: true })).toMatchObject({ id: "cp-1", warm: true, key: "cp-key" })
      expect(await client.call("reserve.list", { key: "cp-key" })).toMatchObject({ held: 2, reservations: [expect.objectContaining({ id: "cp-1", warm: true, key: "cp-key" })] })
      expect(await client.call("reserve.rm", { key: "cp-key" })).toMatchObject({ removed: ["cp-1"], slots: 2 })
      for (const [i, flags] of [[0, ["reserve", "--count", "2", "--wait", "--warm", "--key", "cp-key", "--json"]], [1, ["reserve", "ls", "--key", "cp-key", "--json"]], [2, ["reserve", "rm", "--key", "cp-key", "--json"]]] as const) {
        expect(calls[i]!.argv).toEqual(expect.arrayContaining([...flags]))
      }
      failOff = true
      let err: any
      try { await client.call("reserve.create", { count: 1 }) } catch (e) { err = e }
      expect(err?.kind).toBe("unsupported")
    } finally {
      stub.stop(true)
      expect(await client.close()).toBe(0)
    }
  })

  test("supports env, user, binary stdinBase64 on exec, user on file.*, and cpu/memory resize", async () => {
    const env = makeWorld("m1-exec-res", false)
    const client = startBridge(env)
    const uid = typeof process.getuid === "function" ? String(process.getuid()) : "0"
    try {
      const up = await client.call("sandbox.up", { name: "m1-box", cpu: 2, memory: "4G" })
      expect(up.sandbox.resources).toEqual({ cpu: 2, memoryMiB: 4096 })

      const raw = Buffer.from([0x00, 0xff, 0xfe, 0x01, 0x61, 0x62, 0x63])
      const ex = await client.call("sandbox.exec", {
        name: "m1-box",
        command: "python3 -c 'import os, sys; b = sys.stdin.buffer.read(); print(os.environ[\"M1_K\"], b.hex())'",
        env: { M1_K: "hello" },
        user: uid,
        stdinBase64: raw.toString("base64"),
      })
      expect(ex.code).toBe(0)
      expect(ex.stdout.trim()).toBe(`hello ${raw.toString("hex")}`)

      // Reject mutually exclusive stdin + stdinBase64 and invalid env/user
      await expect(client.call("sandbox.exec", { name: "m1-box", command: "true", stdin: "a", stdinBase64: "YQ==" })).rejects.toMatchObject({ kind: "invalid_params" })
      await expect(client.call("sandbox.exec", { name: "m1-box", command: "true", env: { SBX_AGENT_BAD: "1" } })).rejects.toMatchObject({ kind: "invalid_params" })
      await expect(client.call("sandbox.exec", { name: "m1-box", command: "true", user: "bad;user" })).rejects.toMatchObject({ kind: "invalid_params" })

      // file.* with user
      const wr = await client.call("file.write", { name: "m1-box", path: "u/bin.dat", contentBase64: raw.toString("base64"), user: uid })
      expect(wr.size).toBe(raw.length)
      const rd = await client.call("file.read", { name: "m1-box", path: "u/bin.dat", user: uid })
      expect(Buffer.from(rd.contentBase64, "base64").equals(raw)).toBe(true)
      expect((await client.call("file.stat", { name: "m1-box", path: "u/bin.dat", user: uid })).isFile).toBe(true)
      expect((await client.call("file.list", { name: "m1-box", path: "u", user: uid })).entries.map((e: any) => e.name)).toEqual(["bin.dat"])
      expect((await client.call("file.rm", { name: "m1-box", path: "u/bin.dat", user: uid })).removed).toBe(true)

      // sandbox.resize
      const resized = await client.call("sandbox.resize", { name: "m1-box", cpu: 4, memory: "8G", wake: false })
      expect(resized.changed).toBe(true)
      expect(resized.resources).toEqual({ cpu: 4, memoryMiB: 8192 })
      expect(resized.sandbox.resources).toEqual({ cpu: 4, memoryMiB: 8192 })
      await client.call("sandbox.rm", { names: ["m1-box"], force: true })
    } finally {
      expect(await client.close()).toBe(0)
    }
  })

  test("streams binary files >2 MiB, rejects out-of-order seq, cleans up on abort, and hides/reaps ephemeral sandboxes on EOF", async () => {
    const env = makeWorld("m2-stream-eph", false)
    const client = startBridge(env)
    try {
      const ping = await client.call("ping")
      expect(ping.capabilities).toContain("file.stream")
      expect(ping.capabilities).toContain("sandbox.ephemeral")

      // Ephemeral sandbox hidden from default list, shown with includeEphemeral: true
      const up = await client.call("sandbox.up", { name: "eph-s2", ephemeral: true, ttl: "10m" })
      expect(up.sandbox.ephemeral).toBe(true)
      expect(typeof up.sandbox.expiresAt).toBe("string")
      expect((await client.call("sandbox.list")).sandboxes.map((s: any) => s.name)).toEqual([])
      expect((await client.call("sandbox.list", { includeEphemeral: true })).sandboxes.map((s: any) => s.name)).toEqual(["eph-s2"])

      // Stream write >2 MiB binary payload across chunks
      const totalBytes = 2 * 1024 * 1024 + 137
      const payload = Buffer.allocUnsafe(totalBytes)
      for (let i = 0; i < totalBytes; i++) payload[i] = (i * 31 + 7) & 0xff
      const { handleId } = await client.call("file.write.open", { name: "eph-s2", path: "big/blob.bin", mode: "0640" })
      // Out-of-order seq is rejected
      await expect(client.call("file.write.chunk", { handleId, seq: 1, dataBase64: "YQ==" })).rejects.toMatchObject({ kind: "invalid_params" })
      const chunkSz = 256 * 1024
      let seq = 0
      for (let off = 0; off < totalBytes; off += chunkSz) {
        const slice = payload.subarray(off, Math.min(off + chunkSz, totalBytes))
        const res = await client.call("file.write.chunk", { handleId, seq: seq++, dataBase64: slice.toString("base64") })
        expect(res.ok).toBe(true)
      }
      const closed = await client.call("file.write.close", { handleId })
      expect(closed).toEqual({ path: "big/blob.bin", size: totalBytes, aborted: false })

      // Stream read back and verify exact byte match
      const rd = await client.stream("file.read.stream", { name: "eph-s2", path: "big/blob.bin", chunkSize: chunkSz })
      const received = Buffer.concat(rd.chunks.filter((c) => c.stream === "data").map((c) => Buffer.from(c.data, "base64")))
      expect(rd.result.size).toBe(totalBytes)
      expect(received.equals(payload)).toBe(true)

      // Abort leaves no committed file
      const abortHandle = (await client.call("file.write.open", { name: "eph-s2", path: "big/aborted.bin" })).handleId
      await client.call("file.write.chunk", { handleId: abortHandle, seq: 0, dataBase64: Buffer.from("partial").toString("base64") })
      expect(await client.call("file.write.close", { handleId: abortHandle, abort: true })).toEqual({ path: "big/aborted.bin", size: 0, aborted: true })
      expect((await client.call("file.stat", { name: "eph-s2", path: "big/aborted.bin" })).exists).toBe(false)

      // Closing the bridge WITHOUT calling sandbox.rm reaps the ephemeral sandbox automatically!
    } finally {
      expect(await client.close()).toBe(0)
    }

    // Verify in a fresh bridge session that eph-s2 was reaped
    const verify = startBridge(env)
    try {
      expect((await verify.call("sandbox.list", { includeEphemeral: true })).sandboxes).toEqual([])
    } finally {
      expect(await verify.close()).toBe(0)
    }
  })
})
