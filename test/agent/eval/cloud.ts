/**
 * The eval's stand-in for Modal: the same provider, as sbx sees it, with nothing behind it but a
 * directory of the world ($EVAL_CLOUD). Unlike test/fake-provider.ts it is kept between processes,
 * since an agent runs `sbx` once per command. bundle.ts puts it in the place of `modal`.
 *
 * What sbx itself runs in a sandbox (boot, state, activity) gets a canned answer; what a person or
 * an agent runs there (`sbx run`) runs for real, in the sandbox's own directory, where /work is.
 * `faults.json` in $EVAL_CLOUD makes a create fail: { "create": { "NAME or *": "message" } }.
 */
import { spawnSync } from "node:child_process"
import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import type { Capability, ExecResult } from "../../../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance } from "../../../src/core/provider.ts"

interface Kept { name: string; running: boolean }
interface Cloud { next: number; instances: Record<string, Kept>; secrets: Record<string, Record<string, string>> }

// What ssh runs to reach a sandbox (its ProxyCommand) is given the state directory and nothing of the eval's.
const ROOT = process.env.EVAL_CLOUD ?? join(process.env.SBX_STATE_DIR ?? "", "../cloud")
const CAPABILITIES: ReadonlySet<Capability> = new Set<Capability>([
  "egress.headerInjection", "sidecars", "sidecars.identity", "snapshots", "runtime.vm", "secrets", "tunnels", "connectTokens", "images", "egress.allowlist",
])

const read = (): Cloud => {
  try {
    return JSON.parse(readFileSync(join(ROOT, "cloud.json"), "utf8")) as Cloud
  } catch {
    return { next: 1, instances: {}, secrets: {} }
  }
}
const change = <A>(f: (cloud: Cloud) => A): A => {
  const cloud = read()
  const result = f(cloud)
  mkdirSync(ROOT, { recursive: true })
  const tmp = join(ROOT, `cloud.${process.pid}.tmp`)
  writeFileSync(tmp, JSON.stringify(cloud, null, 1))
  renameSync(tmp, join(ROOT, "cloud.json"))
  return result
}
const fault = (kind: string, name: string): string | undefined => {
  if (!existsSync(join(ROOT, "faults.json"))) return undefined
  const faults = JSON.parse(readFileSync(join(ROOT, "faults.json"), "utf8")) as Record<string, Record<string, string>>
  return faults[kind]?.[name] ?? faults[kind]?.["*"]
}
const disk = (id: string) => join(ROOT, "disks", id)
const b64 = (text: string) => Buffer.from(text).toString("base64")

/** What a person's command prints, with the sandbox's paths and not this machine's. */
const inside = (id: string, command: string, stdin: string | undefined, seconds: number): ExecResult => {
  const work = join(disk(id), "work")
  mkdirSync(work, { recursive: true })
  const there = (text: string) => text.replace(/(^|[\s"'=:(])\/(work|root|tmp|var\/log)(?=[/\s"');:&|]|$)/gm, (_, before: string, dir: string) => `${before}${join(disk(id), dir)}`)
  for (const dir of ["root", "tmp", "var/log"]) mkdirSync(join(disk(id), dir), { recursive: true })
  const r = spawnSync("bash", ["-c", there(command)], {
    cwd: join(disk(id), "root"), input: stdin ?? "", encoding: "utf8", timeout: seconds * 1000,
    env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: join(disk(id), "root"), LANG: "C.UTF-8", GIT_AUTHOR_NAME: "Ada", GIT_AUTHOR_EMAIL: "ada@example.com", GIT_COMMITTER_NAME: "Ada", GIT_COMMITTER_EMAIL: "ada@example.com" },
  })
  const back = (text: string) => text.replaceAll(disk(id), "")
  return { code: r.status ?? 124, stdout: back(r.stdout ?? ""), stderr: back(r.stderr ?? "") }
}

const exec = (id: string, command: string, stdin: string | undefined, seconds: number): ExecResult => {
  const ok = (stdout = ""): ExecResult => ({ code: 0, stdout, stderr: "" })
  if (command.includes("part cat /run/sbx/state")) {
    return ok(JSON.stringify({ state: b64("ready"), setup: b64("0 2026-12-20T10:00:00Z"), threads: b64("[]"), docker: false, containers: b64("") }) + "\n")
  }
  if (command.includes("cat /run/sbx/state")) return ok("ready\n")
  if (command.includes("activity.sh")) {
    const at = Math.floor(Date.now() / 1000) - 120
    return ok(`terminal ${at}\nverdict: idle 120 terminal 1800\n`)
  }
  if (command.includes("cat /run/sbx/setup-done")) return ok("done\n0\n")
  // Everything sbx runs for itself names its own directories, or is a script on stdin.
  if (/\/(run|var\/lib|etc)\/sbx|sbx-(boot|setup|sleep)\.log|SBX_B64/.test(command) || command === "bash -s") return ok()
  return inside(id, command, stdin, seconds)
}

export const modal = (options: { readonly profile?: string; readonly workspace?: string; readonly environment?: string; readonly app?: string }): ProviderDefinition => {
  const failed = (message: string) => Effect.fail(new SbxError({ message }))
  const copy = (from: string, to: string) => {
    rmSync(to, { recursive: true, force: true })
    if (existsSync(from)) cpSync(from, to, { recursive: true })
  }
  const wrap = (id: string): ProviderInstance => ({
    id,
    exec: (command, opts) =>
      Effect.suspend(() => {
        if (!read().instances[id]?.running) return failed(`Modal exec: sandbox ${id} is not running`)
        const r = exec(id, command, typeof opts?.stdin === "string" ? opts.stdin : opts?.stdin ? Buffer.from(opts.stdin).toString("utf8") : undefined, opts?.timeoutSeconds ?? 120)
        if (opts?.onStdout && r.stdout) opts.onStdout(r.stdout)
        return Effect.succeed(r)
      }),
    alive: Effect.sync(() => read().instances[id]?.running ?? false),
    snapshot: Effect.sync(() => {
      const image = change((c) => `im-${c.next++}`)
      copy(disk(id), disk(image))
      return image
    }),
    terminate: Effect.sync(() => change((c) => void delete c.instances[id])),
    tunnelUrl: (port) => Effect.succeed(`https://${id}-${port}.modal.example`),
    connectToken: (port) => Effect.succeed({ url: `https://${id}-${port}.connect.example`, token: `token-${id}` }),
    sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
  })
  const layer = Layer.succeed(SandboxProvider, {
    name: "modal",
    description: `Modal ${options.workspace ?? options.profile ?? "acme"}/${options.environment ?? "dev"}`,
    app: options.app ?? "sbx",
    capabilities: CAPABILITIES,
    check: Effect.void,
    prepare: () => Effect.succeed(null),
    buildImage: () => Effect.sync(() => change((c) => `im-${c.next++}`)),
    create: (request) =>
      Effect.suspend((): Effect.Effect<ProviderInstance, SbxError | NameInUse> => {
        const why = fault("create", request.name.replace(/^sbx-/, ""))
        if (why) return failed(why)
        if (Object.values(read().instances).some((i) => i.running && i.name === request.name)) return Effect.fail(new NameInUse({ name: request.name }))
        const id = change((c) => {
          const made = `sb-${c.next++}`
          c.instances[made] = { name: request.name, running: true }
          return made
        })
        if ("snapshot" in request.image) copy(disk(request.image.snapshot), disk(id))
        return Effect.succeed(wrap(id))
      }),
    find: (id) => Effect.sync(() => (read().instances[id]?.running ? wrap(id) : null)),
    deleteSnapshot: (id) => Effect.sync(() => rmSync(disk(id), { recursive: true, force: true })),
    exitSnapshot: () => Effect.succeed({ none: "it left none" }),
    discardExitSnapshot: () => Effect.void,
    hasSecret: (name) => Effect.sync(() => name in read().secrets),
    putSecret: (name, values) => Effect.sync(() => change((c) => void (c.secrets[name] = { ...values }))),
    deleteSecret: (name) => Effect.sync(() => change((c) => (name in c.secrets ? delete c.secrets[name] : false))),
    readSecret: (name) => Effect.suspend(() => (read().secrets[name] ? Effect.succeed(read().secrets[name]!) : failed(`Modal: no secret named ${name}`))),
    identity: (sidecar) => Effect.succeed({ issuer: "https://oidc.modal.example", audience: "acme", subjects: [`modal:sbx:${sidecar}`], account: "acme" }),
  })
  return { kind: "provider", name: "modal", description: `Modal ${options.workspace ?? options.profile ?? "acme"}/${options.environment ?? "dev"}`, layer }
}
