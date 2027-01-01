/**
 * exe.dev for tests: an in-memory stand-in for what the exe provider reaches through its
 * transport (src/providers/exe/client.ts). It keeps VMs, tags, integrations and keys the way the
 * provider's lobby commands change them, and answers commands run in a VM well enough for the
 * provider and the engine: uploads are kept as files, the vault keeps what it is asked to, a
 * launched main process is alive until the test ends it.
 *
 * Nothing leaves the process.
 */
import { gunzipSync } from "node:zlib"
import type { ExeTransport, VmResult } from "../src/providers/exe/client.ts"
import { readUpload } from "./fake-provider.ts"

export interface FakeVm {
  readonly name: string
  status: "running" | "paused"
  readonly tags: Set<string>
  comment: string
  cpus: number
  memoryGb: number
  readonly standalone: boolean
  readonly pool: string | null
  /** The image it was made from, or the VM it is a copy of. */
  readonly from: string
  readonly files: Map<string, string>
  /** The wake whose main process the launcher last started, and whether it still runs. */
  main: { boot: string; alive: boolean } | null
  sharePort: number | null
  /** How many times it was cold-booted (`restart`). */
  restarts: number
  /** When exe.dev made it, and when it last booted (ms): tests move these back to age a VM. */
  createdAt: number
  bootedAt: number
  /** For an image's VM whose build another sbx started: is that build's script still running? */
  building: boolean
}

export interface FakeIntegration {
  readonly name: string
  readonly type: string
  readonly target: string
  readonly attachments: Set<string>
  /** What it adds to requests, as given: the secrets a VM must never see. */
  readonly headers: string[]
  readonly bearer: string | null
  readonly peer: boolean
  readonly comment: string
  readonly issuer?: string
  readonly subject?: string
}

/** A lobby command's words, split the way a shell would (single quotes only). */
export const words = (command: string): string[] => {
  const out: string[] = []
  let current = ""
  let quoted = false
  let any = false
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!
    if (quoted) {
      if (c === "'") quoted = false
      else current += c
    } else if (c === "'") {
      quoted = true
      any = true
    } else if (c === "\\" && command[i + 1] === "'") {
      current += "'"
      i++
    } else if (/\s/.test(c)) {
      if (current || any) out.push(current)
      current = ""
      any = false
    } else current += c
  }
  if (current || any) out.push(current)
  return out
}

export const fakeExe = () => {
  const vms = new Map<string, FakeVm>()
  const integrations = new Map<string, FakeIntegration>()
  const keys = new Map<string, { tag: string; cmds: string; addedAt: number }>()
  /** VMs that don't answer ssh. */
  const unreachable = new Set<string>()
  /** Called before each lobby command: a test's way to have something else happen at exe.dev at
   * that very moment (another sbx making the same thing). */
  let before: (command: string) => void = () => {}
  const vault = { secrets: new Map<string, Record<string, string>>() }
  /** Lobby commands sent over ssh, where their text is an argument of a local process. */
  const lobbyCalls: string[] = []
  /** Lobby commands sent in a request's body. */
  const privateCalls: Array<{ command: string; verb: string }> = []
  const vmCalls: Array<{ vm: string; command: string; stdin?: string | Uint8Array }> = []
  const signed: Array<{ permissions: Readonly<Record<string, unknown>>; vm?: string }> = []
  /** Answers a command the engine or a plugin runs in a VM (after the provider's own wrapper). */
  let script: (vm: FakeVm, command: string, stdin: string | undefined) => Partial<VmResult> | undefined = (_vm, command) =>
    command.includes("cat /run/sbx/state") ? { stdout: "ready\n" } : undefined

  const need = (name: string) => {
    const vm = vms.get(name)
    if (!vm) throw new Error(`VM "${name}" not found`)
    return vm
  }
  const describe = (vm: FakeVm) => ({
    vm_name: vm.name, status: vm.status, tags: [...vm.tags].sort(), comment: vm.comment, allocated_cpus: vm.cpus,
    memory_capacity_bytes: vm.memoryGb * 1024 ** 3, type: vm.standalone ? "standalone" : "pool", pool_name: vm.pool,
    created_at: new Date(vm.createdAt).toISOString(),
  })
  const describeIntegration = (i: FakeIntegration) => ({
    name: i.name, type: i.type, target: i.target, attachments: [...i.attachments], hasHeader: i.headers.length > 0 || i.bearer !== null, comment: i.comment,
    ...(i.issuer ? { issuer: i.issuer, subject: i.subject } : {}),
  })
  const flags = (args: string[]) => {
    const values = new Map<string, string[]>()
    const rest: string[] = []
    for (const arg of args) {
      const found = /^--([a-z-]+)(?:=([\s\S]*))?$/.exec(arg)
      if (found) values.set(found[1]!, [...(values.get(found[1]!) ?? []), found[2] ?? "true"])
      else rest.push(arg)
    }
    return { get: (name: string) => values.get(name)?.[0], all: (name: string) => values.get(name) ?? [], has: (name: string) => values.has(name), rest }
  }
  const make = (name: string, from: string, f: ReturnType<typeof flags>, source?: FakeVm): FakeVm => {
    if (vms.has(name)) throw new Error(`VM name "${name}" is not available`)
    const vm: FakeVm = {
      // A copy starts with its source's comment, as at exe.dev; its tags only when asked.
      name, status: "running", tags: new Set(f.all("tag").flatMap((t) => t.split(","))), comment: f.get("comment") ?? source?.comment ?? "",
      cpus: Number(f.get("cpu") ?? source?.cpus ?? 2), memoryGb: Number((f.get("memory") ?? `${source?.memoryGb ?? 4}`).replace(/GB?$/i, "")),
      standalone: f.has("standalone"), pool: f.get("pool") ?? null, from, files: new Map(source?.files), main: null, sharePort: null, restarts: 0,
      createdAt: Date.now(), bootedAt: Date.now(), building: false,
    }
    vms.set(name, vm)
    return vm
  }

  const lobbyCommand = (command: string, input?: string): string => {
    before(command)
    const [verb, ...args] = words(command)
    const f = flags(args)
    const out = (value: unknown) => JSON.stringify(value)
    switch (verb) {
      case "whoami":
        return out({ email: "person@example.com" })
      case "ls":
        return out({ vms: f.rest[0] ? [describe(need(f.rest[0]))] : [...vms.values()].map(describe) })
      case "new":
        return out({ vm_name: make(f.get("name")!, f.get("image") ?? "exeuntu", f).name })
      case "cp": {
        const source = need(f.rest[0]!)
        return out({ name: make(f.rest[1]!, source.name, f, source).name, state: "starting" })
      }
      case "rm":
        for (const name of f.rest) {
          vms.delete(name)
          for (const i of integrations.values()) i.attachments.delete(`vm:${name}`)
        }
        return out({ deleted: f.rest })
      case "tag":
        for (const t of f.rest.slice(1)) need(f.rest[0]!).tags.add(t)
        return out({})
      case "comment":
        need(f.rest[0]!).comment = f.rest[1] ?? ""
        return ""
      case "pause": {
        const vm = need(f.rest[0]!)
        if (vm.status === "paused") throw new Error(`VM "${vm.name}" is already paused`)
        vm.status = "paused"
        return out({ status: "paused" })
      }
      case "resume":
        need(f.rest[0]!).status = "running"
        return out({ status: "running", cold_booted: "false" })
      case "restart": {
        const vm = need(f.rest[0]!)
        vm.status = "running"
        vm.restarts++
        vm.bootedAt = Date.now()
        // A cold boot: nothing that ran keeps running. What is on its disk stays.
        if (vm.main) vm.main.alive = false
        return out({ status: "restarted" })
      }
      case "resize": {
        const vm = need(f.rest[0]!)
        vm.cpus = Number(f.get("cpu"))
        vm.memoryGb = Number(f.get("memory")!.replace(/GB?$/i, ""))
        return out({ restart_required: true })
      }
      case "share":
        need(f.rest[1]!).sharePort = Number(f.rest[2])
        return out({ status: "updated" })
      case "ssh-key": {
        if (f.rest[0] === "generate-api-key") {
          keys.set(f.get("label")!, { tag: f.get("tag") ?? "", cmds: f.get("cmds") ?? "", addedAt: Date.now() })
          return out({ token: `exe1.KEY-OF-${f.get("label")}` })
        }
        if (f.rest[0] === "list") {
          return out({
            ssh_keys: [
              { name: "the account's own key", added_at: new Date(0).toISOString(), current: true },
              ...[...keys].map(([name, key]) => ({ name, added_at: new Date(key.addedAt).toISOString(), api_key_source: "api-key" })),
            ],
          })
        }
        if (f.rest[0] === "remove") {
          if (!keys.delete(f.rest[1]!)) throw new Error(`key "${f.rest[1]}" not found`)
          return out({})
        }
        break
      }
      case "integrations": {
        const [action, ...more] = f.rest
        const named = (name: string) => {
          const found = integrations.get(name)
          if (!found) throw new Error(`integration "${name}" not found`)
          return found
        }
        if (action === "list") return out([...integrations.values()].map(describeIntegration))
        if (action === "show") return out(describeIntegration(named(more[0]!)))
        if (action === "add") {
          const name = f.get("name")!
          if (integrations.has(name)) throw new Error(`name "${name}" is already in use`)
          const made: FakeIntegration = {
            name, type: more[0]!, target: f.get("target") ?? "", attachments: new Set(f.all("attach")), headers: f.all("header"),
            bearer: f.has("bearer") ? (f.get("bearer") === "-" ? (input ?? "") : f.get("bearer")!) : null, peer: f.has("peer"), comment: f.get("comment") ?? "",
            ...(more[0] === "wif" ? { issuer: "https://exe.dev/issuer/test-issuer", subject: `sub-${name}` } : {}),
          }
          integrations.set(name, made)
          return out(describeIntegration(made))
        }
        if (action === "attach") {
          named(more[0]!).attachments.add(more[1]!)
          return ""
        }
        if (action === "detach") {
          if (!named(more[0]!).attachments.delete(more[1]!)) throw new Error(`${more[0]} is not attached via ${more[1]}`)
          return ""
        }
        if (action === "remove") {
          named(more[0]!)
          integrations.delete(more[0]!)
          return ""
        }
        break
      }
    }
    throw new Error(`the fake exe.dev does not know: ${command}`)
  }

  const vaultCall = (vm: FakeVm, command: string, stdin: string): Partial<VmResult> => {
    const path = /python3 (\S+)/.exec(command)![1]!
    if (!vm.files.has(path)) return { code: 2, stderr: `python3: can't open file '${path}': [Errno 2] No such file or directory\n` }
    const request = JSON.parse(stdin) as Record<string, any>
    const answer = (() => {
      switch (request.op) {
        case "secret.has":
          return vault.secrets.has(request.name)
        case "secret.put":
          vault.secrets.set(request.name, request.values)
          return null
        case "secret.get":
          return vault.secrets.get(request.name) ?? null
        case "secret.delete":
          return vault.secrets.delete(request.name)
      }
      throw new Error(`unknown vault op ${request.op}`)
    })()
    return { stdout: JSON.stringify({ ok: answer }) }
  }

  const transport: ExeTransport = {
    lobby: async (command, options) => {
      lobbyCalls.push(command)
      return lobbyCommand(command, options?.input)
    },
    lobbyPrivately: async (command, verb) => {
      privateCalls.push({ command, verb })
      return lobbyCommand(command)
    },
    sign: async (permissions, vm) => {
      signed.push({ permissions, ...(vm ? { vm } : {}) })
      return `exe0.${Buffer.from(JSON.stringify(permissions)).toString("base64url")}.signature`
    },
    vm: async (name, command, options) => {
      const vm = need(name)
      if (vm.status !== "running") throw new Error(`VM "${name}" is paused.`)
      if (unreachable.has(name)) throw new Error(`ssh: connect to host ${name}.exe.xyz port 22: Operation timed out`)
      vmCalls.push({ vm: name, command, ...(options?.stdin !== undefined ? { stdin: options.stdin } : {}) })
      const done = (result: Partial<VmResult> = {}): VmResult => {
        // As ssh would: what the command prints is given as it comes, and again in the result.
        if (result.stdout) options?.onStdout?.(result.stdout)
        return { code: result.code ?? 0, stdout: result.stdout ?? "", stderr: result.stderr ?? "" }
      }
      const stdin = options?.stdin
      const stdinText = typeof stdin === "string" ? stdin : undefined
      if (/^python3 \/opt\/sbx-vault\//.test(command)) return done(vaultCall(vm, command, stdinText ?? "{}"))
      if (command.includes("echo replaced")) {
        const boot = /!= '([^']+)'/.exec(command)?.[1]
        return done({ stdout: `${!vm.main || vm.main.boot !== boot ? "replaced" : vm.main.alive ? "alive" : "over"}\n` })
      }
      // The provider's look inside a sandbox's VM: seconds up, whether an instance ever ran, whether one runs.
      if (command.includes("sbx-probe")) return done({ stdout: `sbx-probe ${Math.floor((Date.now() - vm.bootedAt) / 1000)} ${vm.main ? 1 : 0} ${vm.main?.alive ? 1 : 0}\n` })
      if (command.includes("/var/lib/sbx-exe/build/pid")) return done({ stdout: vm.building ? "going\n" : "over\n" })
      // What the provider itself runs is one of the above; the rest comes wrapped with the instance's environment.
      const inner = command.includes("; cd /; ") ? command.slice(command.indexOf("; cd /; ") + 8) : command
      if (inner === "bash -s" && stdinText !== undefined) {
        if (stdinText.includes("sbx-build:")) return done({ stdout: "sbx-build: done\n" })
        const upload = readUpload(stdinText)
        if (upload.clears) for (const path of [...vm.files.keys()]) if (path.startsWith("/run/sbx/")) vm.files.delete(path)
        for (const [path, file] of upload.files) vm.files.set(path, file.content)
        if (upload.flag) vm.files.set(upload.flag, "")
        const compact = /<<'SBX_GZ'\n([\s\S]*?)\nSBX_GZ\n/.exec(stdinText)?.[1]
        if (compact) for (const line of gunzipSync(Buffer.from(compact, "base64")).toString().split("\n")) {
          const [path, , content] = line.split("\0")
          if (path) vm.files.set(path, Buffer.from(content!, "base64").toString())
        }
        vm.files.set("(last upload's script)", stdinText)
        // The script that starts a sandbox's main process, and with the bundle watches its boot.
        if (stdinText.includes("/var/lib/sbx-exe/instance 2>/dev/null")) {
          const boot = /BOOT='([^']*)'/.exec(vm.files.get("/var/lib/sbx-exe/boot") ?? "")?.[1]
          if (!boot) return done({ code: 1, stdout: "no boot file" })
          vm.main = { boot, alive: true }
          if (stdinText.includes("__SBX_STARTED__")) {
            const said = script(vm, "cat /run/sbx/state", undefined)?.stdout ?? ""
            return done({ stdout: `__SBX_STARTED__\n${said.split("\n").filter(Boolean).map((l) => (/^[ES]:/.test(l) ? l : `S:${l}`)).join("\n")}\n` })
          }
        }
        return done()
      }
      return done(script(vm, inner, stdinText ?? (stdin ? Buffer.from(stdin).toString("utf8") : undefined)) ?? {})
    },
  }

  return {
    transport, vms, integrations, keys, vault, lobbyCalls, privateCalls, vmCalls, signed, unreachable,
    /** Replace to script what commands run in a VM answer. */
    set script(next: typeof script) {
      script = next
    },
    /** Replace to have something happen at exe.dev just before a lobby command is carried out. */
    set before(next: typeof before) {
      before = next
    },
    /** Make a VM as another sbx or a person would, straight at exe.dev. */
    make: (name: string, more: { tags?: string[]; comment?: string; status?: FakeVm["status"]; from?: string } = {}) => {
      const vm = make(name, more.from ?? "python:3.12-slim-trixie", flags([...(more.tags ?? []).map((t) => `--tag=${t}`), ...(more.comment !== undefined ? [`--comment=${more.comment}`] : [])]))
      vm.status = more.status ?? "running"
      return vm
    },
    vm: need,
    names: () => [...vms.keys()].sort(),
    /** The VM of a sandbox named `sandbox` (its name starts with `sbx-<sandbox>-`), not a sidecar's. */
    sandboxVm: (sandbox: string) => [...vms.values()].find((v) => new RegExp(`^sbx-${sandbox}-[0-9a-f]{6}$`).test(v.name)),
    /** The VM's main process ends, as when the sandbox puts itself to sleep; with `paused`, the
     * launcher got the VM (and its sidecars' VMs) paused, as it does. */
    exit: (name: string, paused = true) => {
      const vm = need(name)
      if (vm.main) vm.main.alive = false
      if (paused) for (const other of vms.values()) if (other.name === name || other.tags.has(name)) other.status = "paused"
    },
  }
}

export type FakeExe = ReturnType<typeof fakeExe>
