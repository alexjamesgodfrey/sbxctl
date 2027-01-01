/**
 * Streaming binary `/v1/files` (PUT/GET) and internal `_image` RPCs on `sbx serve`.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import type { ProfileConfig } from "../src/core/config.ts"
import type { ProviderInstance, SandboxProviderShape } from "../src/core/provider.ts"
import { SandboxProvider, SbxError } from "../src/core/provider.ts"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-control-files-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_TOKEN
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL

const { rootFromInput } = await import("../src/core/config.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { serve } = await import("../src/control/server.ts")
const { resolveSigningKey, signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { Store } = await import("../src/core/state.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

function makeFileFake() {
  const base = fakeProvider({ name: "fake" })
  const files = new Map<string, Uint8Array>()

  const wrapInstance = (inner: ProviderInstance): ProviderInstance => ({
    ...inner,
    openFileWrite: (filePath) =>
      Effect.sync(() => {
        const chunks: Uint8Array[] = []
        let aborted = false
        return {
          write: async (chunk: Uint8Array) => {
            chunks.push(new Uint8Array(chunk))
          },
          close: async () => {
            if (aborted) return { size: 0 }
            const total = chunks.reduce((n, c) => n + c.byteLength, 0)
            const merged = new Uint8Array(total)
            let off = 0
            for (const c of chunks) {
              merged.set(c, off)
              off += c.byteLength
            }
            files.set(filePath, merged)
            return { size: total }
          },
          abort: async () => {
            aborted = true
          },
        }
      }),
    readFileStream: (filePath) =>
      Effect.suspend(() => {
        const data = files.get(filePath)
        if (!data) return Effect.fail(new SbxError({ message: `no such file: ${filePath}` }))
        return Effect.succeed(
          new ReadableStream<Uint8Array>({
            start(controller) {
              const step = 4
              for (let off = 0; off < data.byteLength; off += step) {
                controller.enqueue(data.subarray(off, Math.min(off + step, data.byteLength)))
              }
              controller.close()
            },
          }),
        )
      }),
  })

  const wrappedLayer = Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      const inner = yield* SandboxProvider
      const shape: SandboxProviderShape = {
        ...inner,
        create: (req, opts) => inner.create(req, opts).pipe(Effect.map(wrapInstance)),
        find: (id) => inner.find(id).pipe(Effect.map((inst) => (inst ? wrapInstance(inst) : null))),
      }
      return shape
    }),
  ).pipe(Layer.provide(base.layer))

  return {
    base,
    files,
    definition: { ...base.definition, layer: wrappedLayer },
  }
}

describe("control plane /v1/files and _image", () => {
  test("PUT/GET /v1/files streams raw binary bytes, returns 404 on missing, blocks sandbox tokens, and runs _image build/rm", async () => {
    const fake = makeFileFake()
    const store = new Store(":memory:")
    const root = rootFromInput(join(TMP, "sbxctl.config.ts"), {
      defaultProfile: "dev",
      profiles: {
        dev: {
          provider: fake.definition,
          cpu: 2,
          memoryMiB: 4096,
          timeoutHours: 24,
          idleMinutes: 30,
          keepSnapshots: 2,
          git: { name: "Test", email: "test@example.com" },
          welcome: { enabled: false, prompt: "" },
          repos: [],
          repoPanes: {},
          image: [],
          ports: [],
          preview: {},
          adHocImages: true,
        },
      },
    })

    // Boot one awake sandbox in the store so /v1/files resolves it cleanly.
    const profile: ProfileConfig = root.profile("dev")
    const eng = await Effect.runPromise(makeEngine(profile, store).pipe(Effect.provide(fake.definition.layer)))
    await Effect.runPromise(eng.up("box1", { open: false }))

    const srv = serve({
      root,
      store,
      host: "127.0.0.1",
      port: 0,
      wakeEveryMs: 0,
      say: () => {},
    })
    try {
      const baseUrl = `http://127.0.0.1:${srv.server.port}`

      // 1. PUT binary bytes (with NUL and high bytes)
      const payload = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x41, 0x42, 0x43, 0x00])
      const putResp = await fetch(`${baseUrl}/v1/files?name=box1&path=/tmp/bin.dat&profile=dev`, {
        method: "PUT",
        headers: { "content-type": "application/octet-stream" },
        body: payload,
      })
      expect(putResp.status).toBe(200)
      expect(await putResp.json()).toEqual({ ok: true, path: "/tmp/bin.dat", size: payload.byteLength })
      expect(fake.files.get("/tmp/bin.dat")).toEqual(payload)

      // 2. GET streams back exact binary bytes
      const getResp = await fetch(`${baseUrl}/v1/files?name=box1&path=/tmp/bin.dat&profile=dev`)
      expect(getResp.status).toBe(200)
      expect(getResp.headers.get("content-type")).toBe("application/octet-stream")
      expect(new Uint8Array(await getResp.arrayBuffer())).toEqual(payload)

      // 3. GET missing file returns 404
      const missResp = await fetch(`${baseUrl}/v1/files?name=box1&path=/tmp/nope.dat&profile=dev`)
      expect(missResp.status).toBe(404)

      // 4. Sandbox token (v1.*) is refused with 403 on PUT and GET /v1/files
      const key = resolveSigningKey({ stateDir: process.env.SBX_STATE_DIR })
      const sbTok = signSandboxToken({ profile: "dev", sandbox: "box1", owner: "test", bootId: "boot-1" }, key)
      const blockedGet = await fetch(`${baseUrl}/v1/files?name=box1&path=/tmp/bin.dat&profile=dev`, {
        headers: { authorization: `Bearer ${sbTok}` },
      })
      expect(blockedGet.status).toBe(403)
      const blockedPut = await fetch(`${baseUrl}/v1/files?name=box1&path=/tmp/bin.dat&profile=dev`, {
        method: "PUT",
        headers: { authorization: `Bearer ${sbTok}` },
        body: payload,
      })
      expect(blockedPut.status).toBe(403)

      // 5. Internal _image build and _image rm via POST /v1/call
      const buildResp = await fetch(`${baseUrl}/v1/call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile: "dev",
          argv: ["_image", "build"],
          stdin: JSON.stringify({ base: "debian:bookworm", commands: ["RUN echo hi"] }),
        }),
      })
      expect(buildResp.status).toBe(200)
      const buildCall = (await buildResp.json()) as { exit: number; stdout: string; stderr: string }
      expect(buildCall.exit, buildCall.stderr + buildCall.stdout).toBe(0)
      const built = JSON.parse(buildCall.stdout) as { imageId: string; provider: string; hash: string; cached: boolean }
      expect(built.imageId).toBe("built-1")
      expect(built.cached).toBe(false)

      const rmResp = await fetch(`${baseUrl}/v1/call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          profile: "dev",
          argv: ["_image", "rm", built.imageId],
        }),
      })
      expect(rmResp.status).toBe(200)
      const rmCall = (await rmResp.json()) as { exit: number; stdout: string; stderr: string }
      expect(rmCall.exit, rmCall.stderr + rmCall.stdout).toBe(0)
      expect(JSON.parse(rmCall.stdout)).toEqual({ imageId: built.imageId, removed: true })
    } finally {
      await srv.stop()
      store.close()
    }
  })
})
