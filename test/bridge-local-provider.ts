/**
 * Real local-filesystem ProviderDefinition used only by bridge & Python SDK integration tests.
 * Runs real bash commands and real file/snapshot operations under an isolated `baseDir`.
 */
import { spawn } from "node:child_process"
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { NameInUse, SandboxProvider, SbxError, type Capability, type ExecResult, type PluginCommand, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../src/index.ts"
import { wrapExecArgv } from "../src/core/exec.ts"

export interface LocalProviderOptions {
  readonly baseDir: string
  readonly name?: string
  readonly withMockReserve?: boolean
  /** Keep secrets as files under baseDir/secrets, so a test can see where `sbx secret` put them. */
  readonly keepSecrets?: boolean
}

const CAPS: ReadonlySet<Capability> = new Set([
  "egress.headerInjection",
  "sidecars",
  "snapshots",
  "secrets",
  "tunnels",
  "connectTokens",
  "images",
])

export const localProvider = (options: LocalProviderOptions): ProviderDefinition => {
  const name = options.name ?? "local"
  const instancesDir = join(options.baseDir, "instances")
  const snapshotsDir = join(options.baseDir, "snapshots")
  mkdirSync(instancesDir, { recursive: true })
  mkdirSync(snapshotsDir, { recursive: true })

  let seq = 0
  let snapSeq = 0
  const active = new Map<string, { id: string; sandboxName: string; fsDir: string; alive: boolean }>()
  const heldReservations = new Map<string, { id: string; by: string; slots: number; ready: number; expires: string; cpu: number; memoryMiB: number; image: string; warm?: boolean; key?: string }>()

  const runShell = (
    fsDir: string,
    command: string,
    opts?: { timeoutSeconds?: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void },
  ): Effect.Effect<ExecResult, SbxError> => {
    if (command.includes("cat /run/sbx/state")) {
      opts?.onStdout?.("S:ready\n")
      return Effect.succeed({ code: 0, stdout: "S:ready\n", stderr: "" })
    }
    if (command.includes("/run/sbx/setup-done")) {
      return Effect.succeed({ code: 0, stdout: "done\n0\n", stderr: "" })
    }
    if (command === "[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*") {
      return Effect.succeed({ code: 0, stdout: "", stderr: "" })
    }
    if (command === "bash -s" && typeof opts?.stdin === "string" && opts.stdin.includes("/run/sbx/")) {
      opts?.onStdout?.("__SBX_UPLOADED__\n")
      return Effect.succeed({ code: 0, stdout: "__SBX_UPLOADED__\n", stderr: "" })
    }

    return Effect.callback<ExecResult, SbxError>((resume) => {
      const argv = opts?.user ? wrapExecArgv(["bash", "-c", command], { user: opts.user, env: opts.env }) : ["bash", "-c", command]
      const child = spawn(argv[0]!, argv.slice(1), {
        cwd: fsDir,
        env: opts?.env ? { ...process.env, ...opts.env } : process.env,
        stdio: ["pipe", "pipe", "pipe"],
      })
      let stdout = ""
      let stderr = ""
      let settled = false
      const finish = (res: ExecResult | SbxError) => {
        if (settled) return
        settled = true
        if (timer) clearTimeout(timer)
        if (res instanceof SbxError) resume(Effect.fail(res))
        else resume(Effect.succeed(res))
      }
      const timer =
        opts?.timeoutSeconds !== undefined
          ? setTimeout(() => {
              try {
                child.kill("SIGKILL")
              } catch {}
              finish(new SbxError({ message: `command timed out after ${opts.timeoutSeconds}s` }))
            }, opts.timeoutSeconds * 1000)
          : undefined

      child.stdout.on("data", (d) => {
        const s = String(d)
        stdout += s
        opts?.onStdout?.(s)
      })
      child.stderr.on("data", (d) => {
        stderr += String(d)
      })
      child.on("error", (err) => finish(new SbxError({ message: err.message, cause: err })))
      child.on("close", (code) => finish({ code: code ?? 1, stdout, stderr }))
      child.stdin.on("error", () => {})
      child.stdin.end(opts?.stdin ?? "")

      return Effect.sync(() => {
        try {
          child.kill("SIGKILL")
        } catch {}
        if (timer) clearTimeout(timer)
      })
    })
  }

  const wrap = (rec: { id: string; sandboxName: string; fsDir: string; alive: boolean }): ProviderInstance => ({
    id: rec.id,
    exec: (command, opts) =>
      Effect.suspend(() => {
        if (!rec.alive) return Effect.fail(new SbxError({ message: `${name}: instance ${rec.id} is not running` }))
        return runShell(rec.fsDir, command, opts)
      }),
    alive: Effect.sync(() => rec.alive),
    snapshot: Effect.try({
      try: () => {
        const snapId = `snap-${++snapSeq}`
        const dest = join(snapshotsDir, snapId)
        cpSync(rec.fsDir, dest, { recursive: true })
        return snapId
      },
      catch: (cause) => new SbxError({ message: `snapshot failed: ${cause instanceof Error ? cause.message : String(cause)}`, cause }),
    }),
    terminate: Effect.sync(() => {
      rec.alive = false
    }),
    tunnelUrl: (port) => Effect.succeed(`https://local.test:${port}`),
    connectToken: (port) => Effect.succeed({ url: `http://127.0.0.1:${port}`, token: "local-tok" }),
    sidecarExec: () => Effect.fail(new SbxError({ message: "no sidecars" })),
  })

  const service: SandboxProviderShape = {
    name,
    description: `local test (${options.baseDir})`,
    app: "sbx-test",
    capabilities: CAPS,
    supportsReserveKey: Boolean(options.withMockReserve),
    check: Effect.void,
    create: (request) =>
      Effect.try({
        try: () => {
          for (const existing of active.values()) {
            if (existing.alive && existing.sandboxName === request.name) {
              throw new NameInUse({ name: request.name })
            }
          }
          const id = `loc-${++seq}`
          const fsDir = join(instancesDir, id)
          if ("snapshot" in request.image) {
            const src = join(snapshotsDir, request.image.snapshot)
            if (!existsSync(src)) throw new SbxError({ message: `snapshot ${request.image.snapshot} does not exist` })
            cpSync(src, fsDir, { recursive: true })
          } else {
            mkdirSync(fsDir, { recursive: true })
          }
          const rec = { id, sandboxName: request.name, fsDir, alive: true }
          writeFileSync(join(options.baseDir, `${request.name}.reserve-key`), request.reserveKey ?? "")
          active.set(id, rec)
          return wrap(rec)
        },
        catch: (cause) => (cause instanceof NameInUse || cause instanceof SbxError ? cause : new SbxError({ message: String(cause), cause })),
      }),
    find: (id) =>
      Effect.sync(() => {
        const rec = active.get(id)
        return rec?.alive ? wrap(rec) : null
      }),
    deleteSnapshot: (id) =>
      Effect.sync(() => {
        rmSync(join(snapshotsDir, id), { recursive: true, force: true })
      }),
    exitSnapshot: () => Effect.succeed({ none: "local provider only snapshots explicitly" }),
    discardExitSnapshot: () => Effect.void,
    hasSecret: (secret) => Effect.sync(() => options.keepSecrets === true && existsSync(join(options.baseDir, "secrets", secret))),
    putSecret: (secret, values) =>
      Effect.sync(() => {
        if (!options.keepSecrets) return
        mkdirSync(join(options.baseDir, "secrets"), { recursive: true })
        writeFileSync(join(options.baseDir, "secrets", secret), JSON.stringify(values))
      }),
    deleteSecret: (secret) =>
      Effect.sync(() => {
        const at = join(options.baseDir, "secrets", secret)
        if (!options.keepSecrets || !existsSync(at)) return false
        rmSync(at)
        return true
      }),
    readSecret: () => Effect.succeed({}),
    identity: () => Effect.succeed({ issuer: "https://local.test", audience: "test", subjects: ["test"], account: "local" }),
  }

  const commands: ReadonlyArray<PluginCommand> | undefined = options.withMockReserve
    ? [
        {
          name: "reserve",
          summary: "mock reserve",
          remote: true,
          options: {
            count: { type: "string" as const },
            ttl: { type: "string" as const },
            wait: { type: "boolean" as const },
            warm: { type: "boolean" as const },
            key: { type: "string" as const },
            "no-image": { type: "boolean" as const },
            json: { type: "boolean" as const },
          },
          run: async (ctx: any, { values }: any) => {
            const count = Number(values.count)
            const id = `r-${heldReservations.size + 1}`
            const item = {
              id,
              by: "tester",
              slots: count,
              ready: values.wait ? count : 0,
              expires: "2099-01-01T00:00:00.000Z",
              cpu: 2,
              memoryMiB: 4096,
              image: values["no-image"] ? "small" : "main",
              ...(values.warm ? { warm: true } : {}),
              ...(values.key ? { key: String(values.key) } : {}),
            }
            heldReservations.set(id, item)
            if (values.json) console.log(JSON.stringify({ profile: ctx.profile.name, ...item, ttlSeconds: 1800, max: 16 }))
            else console.log(id)
          },
        },
        {
          name: "reserve ls",
          summary: "mock reserve ls",
          remote: true,
          options: { key: { type: "string" as const }, json: { type: "boolean" as const } },
          run: async (ctx: any, { values }: any) => {
            const list = [...heldReservations.values()].filter((r) => !values.key || r.key === values.key)
            const held = list.reduce((n, r) => n + r.slots, 0)
            if (values.json) console.log(JSON.stringify({ profile: ctx.profile.name, max: 16, held, reservations: list }))
          },
        },
        {
          name: "reserve rm",
          summary: "mock reserve rm",
          remote: true,
          positionals: "ID...",
          options: { all: { type: "boolean" as const }, key: { type: "string" as const }, json: { type: "boolean" as const } },
          run: async (ctx: any, { values, positionals }: any) => {
            const targets = values.key
              ? [...heldReservations.values()].filter((r) => r.key === values.key).map((r) => r.id)
              : values.all
                ? [...heldReservations.keys()]
                : positionals
            const removed: string[] = []
            let slots = 0
            for (const tid of targets) {
              const found = heldReservations.get(tid)
              if (found) {
                removed.push(tid)
                slots += found.slots
                heldReservations.delete(tid)
              }
            }
            if (values.json) console.log(JSON.stringify({ profile: ctx.profile.name, removed, slots }))
          },
        },
      ]
    : undefined

  return {
    kind: "provider",
    name,
    description: `local test (${options.baseDir})`,
    layer: Layer.succeed(SandboxProvider, service),
    ...(commands ? { commands } : {}),
  }
}
