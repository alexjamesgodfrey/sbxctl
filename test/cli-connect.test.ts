import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const REPO = resolve(import.meta.dir, "..")
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-cli-connect-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const readFirstLine = async (stream: ReadableStream<Uint8Array>): Promise<string> => {
  const reader = stream.getReader()
  const decoder = new TextDecoder()
  let buf = ""
  while (true) {
    const { value, done } = await reader.read()
    if (value) buf += decoder.decode(value, { stream: true })
    const nl = buf.indexOf("\n")
    if (nl !== -1) {
      reader.releaseLock()
      return buf.slice(0, nl)
    }
    if (done) {
      reader.releaseLock()
      throw new Error(`process exited before writing a line (partial stdout: ${JSON.stringify(buf)})`)
    }
  }
}

describe("sbx _connect provider scope lifetime", () => {
  const setupCase = (name: string, opts: { readonly sandboxName: string; readonly instanceId: string; readonly held: boolean }) => {
    const rootDir = join(TMP, name)
    const configDir = join(rootDir, "config")
    const stateDir = join(rootDir, "state")
    const disposedMarker = join(rootDir, "disposed")
    mkdirSync(configDir, { recursive: true })
    mkdirSync(stateDir, { recursive: true })

    const configTs = `
import { writeFileSync } from "node:fs"
// By its path: this file is outside the repo, and "effect" there is one Bun downloads (90 MB).
import { Effect, Layer } from ${JSON.stringify(import.meta.resolve("effect"))}
import { SandboxProvider, type ProviderDefinition, type ProviderInstance } from ${JSON.stringify(join(REPO, "src/core/provider.ts"))}

const makeInstance = (id: string, portUrl: string): ProviderInstance => ({
  id,
  exec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
  alive: Effect.succeed(true),
  snapshot: Effect.succeed("snap-1"),
  terminate: Effect.void,
  tunnelUrl: (p) => Effect.succeed("https://tunnel.example/" + p),
  connectToken: (p) => Effect.succeed({ url: portUrl || "https://proxy.example/" + id + "/" + p, token: "port-forward" }),
  sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
})

const provider: ProviderDefinition = {
  kind: "provider",
  name: "scoped-test",
  description: "scoped loopback provider",
  layer: Layer.effect(
    SandboxProvider,
    Effect.gen(function* () {
      let portUrl = ""
      if (${JSON.stringify(opts.held)}) {
        const srv = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("tunnel-ok") })
        portUrl = "http://127.0.0.1:" + srv.port
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => {
            writeFileSync(${JSON.stringify(disposedMarker)}, "1")
            srv.stop(true)
          }),
        )
      } else {
        yield* Effect.addFinalizer(() => Effect.sync(() => writeFileSync(${JSON.stringify(disposedMarker)}, "1")))
      }
      return {
        name: "scoped-test",
        description: "scoped loopback provider",
        app: "test",
        capabilities: new Set(["snapshots", "connectTokens"]),
        check: Effect.void,
        create: () => Effect.succeed(makeInstance(${JSON.stringify(opts.instanceId)}, portUrl)),
        find: (id) => Effect.succeed(id === ${JSON.stringify(opts.instanceId)} ? makeInstance(id, portUrl) : null),
        deleteSnapshot: () => Effect.void,
        validateRestoreSnapshot: () => Effect.void,
        exitSnapshot: () => Effect.succeed({ none: "unused" }),
        discardExitSnapshot: () => Effect.void,
        hasSecret: () => Effect.succeed(false),
        putSecret: () => Effect.void,
        readSecret: () => Effect.succeed({}),
      }
    }),
  ),
}

export default {
  defaultProfile: "test",
  profiles: {
    test: { provider },
  },
}
`
    writeFileSync(join(configDir, "sbxctl.config.ts"), configTs, "utf8")

    const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("SBX_") && k !== "SBXCTL_PROG"))
    const env = {
      ...cleanEnv,
      SBX_CONFIG_DIR: configDir,
      SBX_STATE_DIR: stateDir,
      SBX_NO_PIN: "1",
    }
    const seed = Bun.spawnSync(
      [
        "bun",
        "-e",
        `
        import { Store } from ${JSON.stringify(join(REPO, "src/core/state.ts"))};
        const store = new Store();
        store.put({
          name: ${JSON.stringify(opts.sandboxName)},
          profile: "test",
          repo: null,
          branch: null,
          workdir: "/work/work",
          snapshotId: null,
          snapshotHistory: [],
          createdAt: Date.now() / 1000,
          sleptAt: null,
          status: "awake",
          instanceId: ${JSON.stringify(opts.instanceId)},
          wokeAt: Date.now() / 1000,
          plugins: { core: { provider: "scoped-test" } },
          kind: "dev",
          owner: "tester",
          rev: 1,
        });
        `,
      ],
      { cwd: REPO, env, stdout: "pipe", stderr: "pipe" },
    )
    if (seed.exitCode !== 0) {
      throw new Error(`seed Store failed: ${seed.stderr.toString()}`)
    }
    return { env, disposedMarker }
  }

  test("keeps provider scope and loopback listener alive while held until SIGTERM", async () => {
    const { env, disposedMarker } = setupCase("held", { sandboxName: "sb-held", instanceId: "i-held", held: true })
    const proc = Bun.spawn(["bun", join(REPO, "src/cli.ts"), "-p", "test", "_connect", "i-held", "--port", "9933"], {
      cwd: REPO,
      env,
      stdout: "pipe",
      stderr: "pipe",
    })
    try {
      const line = await readFirstLine(proc.stdout)
      const parsed = JSON.parse(line) as { url: string; token: string; held?: boolean }
      expect(parsed.held).toBe(true)
      expect(parsed.token).toBe("port-forward")
      expect(parsed.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)

      // Verify provider finalizer did NOT close the loopback tunnel prematurely.
      expect(existsSync(disposedMarker)).toBe(false)
      const res = await fetch(parsed.url)
      expect(res.status).toBe(200)
      expect(await res.text()).toBe("tunnel-ok")

      proc.kill("SIGTERM")
      const code = await proc.exited
      expect(code).toBe(0)
      expect(existsSync(disposedMarker)).toBe(true)
    } finally {
      if (proc.exitCode === null) proc.kill("SIGKILL")
    }
  })

  test("exits immediately and tears down provider scope when remote URL is not held", async () => {
    const { env, disposedMarker } = setupCase("remote", { sandboxName: "sb-remote", instanceId: "i-remote", held: false })
    const proc = Bun.spawn(["bun", join(REPO, "src/cli.ts"), "-p", "test", "_connect", "i-remote", "--port", "8080"], {
      cwd: REPO,
      env,
      stdout: "pipe",
      stderr: "pipe",
    })
    const code = await proc.exited
    const stdout = await new Response(proc.stdout).text()
    const stderr = await new Response(proc.stderr).text()
    expect(code, stderr).toBe(0)
    const parsed = JSON.parse(stdout.trim()) as { url: string; token: string; held?: boolean }
    expect(parsed).toEqual({ url: "https://proxy.example/i-remote/8080", token: "port-forward" })
    expect(existsSync(disposedMarker)).toBe(true)
  })
})
