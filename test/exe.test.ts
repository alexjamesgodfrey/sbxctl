/**
 * The exe.dev provider (src/providers/exe), against an in-memory exe.dev (test/fake-exe.ts): what
 * it asks of exe.dev for each thing the engine asks of a provider, and the engine running on it.
 * Nothing leaves the process.
 */
import { afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { CoreSettings, EgressRule, SandboxPlugin, SandboxSpec, SidecarSpec } from "../src/core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import launchSh from "../src/providers/exe/guest/launch.sh" with { type: "text" }
import { makeTransport } from "../src/providers/exe/client.ts"
import { buildScript, DEV_LINKS, exe, exeWith, type ExeOptions } from "../src/providers/exe/index.ts"
import { layered, profileInput } from "../src/core/toml.ts"
import { fakeExe, words, type FakeExe, type FakeVm } from "./fake-exe.ts"

const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")
const { encodeCompactPayload, waitThenBoot } = await import("../src/core/guest.ts")

let stderr: Mock<typeof process.stderr.write>
let said: string[] = []
beforeEach(() => {
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
})
afterEach(() => stderr.mockRestore())

const noWait = async () => {}
/** The provider's service on a fake exe.dev. */
const provider = async (options: ExeOptions = {}, fake: FakeExe = fakeExe()) => {
  const definition = exeWith({ sshKey: "/dev/null", ...options }, fake.transport, noWait)
  const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(definition.layer)))
  return { fake, definition, service }
}
/** The same, with what the provider does while it waits: a test's way to let time pass at exe.dev. */
const providerWaiting = async (fake: FakeExe, whileWaiting: () => void) => {
  const definition = exeWith({ sshKey: "/dev/null" }, fake.transport, async () => whileWaiting())
  return Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(definition.layer)))
}
const run = <A>(effect: Effect.Effect<A, unknown>) => Effect.runPromise(effect as Effect.Effect<A, never>)
const refused = async (effect: Effect.Effect<unknown, unknown>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect as Effect.Effect<unknown, SbxError>)
  if (Exit.isSuccess(exit)) throw new Error("expected it to be refused, but it went through")
  return (Cause.squash(exit.cause) as Error).message
}

const IMAGE = { base: "python:3.12-slim-trixie", steps: [{ id: "base", order: 10, commands: ["RUN apt-get install -y git"] }] }
const SPEC: SandboxSpec = { env: { GIT_TERMINAL_PROMPT: "0" }, egress: [], sidecars: [] }
const request = (over: Partial<CreateRequest> = {}): CreateRequest => ({
  name: "sbx-api", image: { spec: IMAGE }, command: ["bash", "-c", "echo it's the runner"], spec: SPEC, cpu: 2, memoryMiB: 4096, timeoutSeconds: 86400, ...over,
})
/** As `sbx up` does: made, and what is set up while it boots is waited for. */
const create = async (service: SandboxProviderShape, over: Partial<CreateRequest> = {}) => {
  const instance = await run(service.create(request(over), { announceBuild: (m) => void said.push(m) }))
  if (instance.awaitSidecars) await run(instance.awaitSidecars)
  return instance
}
const vmOf = (id: string) => id.split(":")[1]!
const images = (fake: FakeExe) => [...fake.vms.values()].filter((v) => v.tags.has("sbx-image"))
/** The note on the VM of IMAGE while it is built: what another sbx building it would have written. */
const imageBeingBuilt = async () => {
  const { fake, service } = await provider()
  await create(service)
  return images(fake)[0]!.comment.replace(/ ready .*/, " building")
}
const LONG_AGO = 20 * 60_000
const aged = (vm: FakeVm) => {
  vm.createdAt -= LONG_AGO
  vm.bootedAt -= LONG_AGO
  return vm
}
const upload = (fake: FakeExe, vm: string) => fake.vm(vm).files

// ---------------------------------------------------------------- images

describe("an image", () => {
  test("its steps become a script that runs them in order, with what ENV and WORKDIR set", () => {
    const script = buildScript({
      base: "debian",
      steps: [
        { id: "late", order: 20, commands: ["RUN echo late"] },
        { id: "early", order: 10, commands: ["ENV NODE_ENV=production GREETING=\"hello world\"", "WORKDIR /srv/app", "RUN echo early && pwd"] },
      ],
    })
    const decoded = [...script.matchAll(/echo (\S+) \| base64 -d > (\S+)/g)].map((m) => [m[2]!.split("/").pop(), Buffer.from(m[1]!, "base64").toString()])
    expect(decoded).toEqual([["001-early.sh", "echo early && pwd"], ["002-late.sh", "echo late"]])
    expect(script).toContain(`printf '%s\\n' 'export NODE_ENV="production"' >> /etc/sbx-image.env`)
    expect(script).toContain(`printf '%s\\n' 'export GREETING="hello world"' >> /etc/sbx-image.env`)
    expect(script).toContain(`WORKDIR='/srv/app'; mkdir -p "$WORKDIR"`)
    // What an image usually sets, for programs under /usr/local.
    expect(script).toContain('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"')
    expect(script.trimEnd().endsWith("echo sbx-build: done")).toBe(true)
  })

  test("an instruction it can't run in a VM is refused by name", () => {
    expect(() => buildScript({ base: "debian", steps: [{ id: "x", order: 1, commands: ["COPY . /app"] }] })).toThrow('knows RUN, ENV and WORKDIR, not "COPY . /app"')
  })

  test("is built once, in a VM that is then paused and found again by what it was built from", async () => {
    const { fake, service } = await provider()
    const first = await create(service)
    const templates = () => [...fake.vms.values()].filter((v) => v.tags.has("sbx-image"))
    expect(templates()).toHaveLength(1)
    const template = templates()[0]!
    expect(template.from).toBe("python:3.12-slim-trixie")
    expect(template.status).toBe("paused")
    expect(template.comment).toMatch(/^sbx-image [0-9a-f]{16} ready 20/)
    expect(said).toContain("building the image in a VM at exe.dev (a few minutes, once per image)")
    // The sandbox is a copy of it.
    expect(fake.vm(vmOf(first.id)).from).toBe(template.name)

    said = []
    // Another process, another sandbox: no second build.
    const again = await provider({}, fake)
    await create(again.service, { name: "sbx-web" })
    expect(templates()).toHaveLength(1)
    expect(said).toEqual([])
    // A different image is another template.
    await create(again.service, { name: "sbx-other", image: { spec: { ...IMAGE, steps: [{ id: "base", order: 10, commands: ["RUN true"] }] } } })
    expect(templates()).toHaveLength(2)
  })

  test("one that another sbx is building is waited for, not built twice", async () => {
    const fake = fakeExe()
    const theirs = fake.make("sbx-img-0000aaaa", { tags: ["sbx-image"], comment: await imageBeingBuilt() })
    theirs.building = true
    said = []
    let waits = 0
    const service = await providerWaiting(fake, () => {
      // The other sbx finishes while this one waits.
      if (++waits !== 2) return
      theirs.building = false
      theirs.status = "paused"
      theirs.comment = theirs.comment.replace(" building", ` ready ${new Date().toISOString()}`)
    })
    const instance = await create(service)
    expect(images(fake).map((v) => v.name)).toEqual(["sbx-img-0000aaaa"])
    expect(fake.vm(vmOf(instance.id)).from).toBe("sbx-img-0000aaaa")
    expect(said).toContain("waiting for the image: another sbx is building it at exe.dev")
    expect(said).not.toContain("building the image in a VM at exe.dev (a few minutes, once per image)")
  })

  test("a build whose sbx was stopped is removed, and the image is built", async () => {
    const { fake, service } = await provider()
    // Not young, and its build's process is gone.
    aged(fake.make("sbx-img-0000dead", { tags: ["sbx-image"], comment: await imageBeingBuilt() }))
    await create(service)
    expect(fake.names()).not.toContain("sbx-img-0000dead")
    expect(images(fake).map((v) => v.comment)).toEqual([expect.stringMatching(/ ready 20/)])
  })

  test("a build that can't be asked once is not taken for stopped", async () => {
    const fake = fakeExe()
    const theirs = aged(fake.make("sbx-img-0000bbbb", { tags: ["sbx-image"], comment: await imageBeingBuilt() }))
    theirs.building = true
    fake.unreachable.add(theirs.name)
    let waits = 0
    const service = await providerWaiting(fake, () => {
      if (++waits === 1) fake.unreachable.delete(theirs.name)
      if (waits !== 3) return
      theirs.status = "paused"
      theirs.comment = theirs.comment.replace(" building", ` ready ${new Date().toISOString()}`)
    })
    await create(service)
    expect(images(fake).map((v) => v.name)).toEqual(["sbx-img-0000bbbb"])
  })

  test("two that begin at the same moment: one builds, and the other waits for it", async () => {
    const fake = fakeExe()
    const note = await imageBeingBuilt()
    let rival: FakeVm | undefined
    // Another sbx makes its VM for the same image just as this one does.
    fake.before = (command) => {
      if (rival || !command.startsWith("new ") || !command.includes("-img-")) return
      rival = fake.make("sbx-img-00000000", { tags: ["sbx-image"], comment: note })
      rival.building = true
    }
    const service = await providerWaiting(fake, () => {
      if (!rival || rival.status === "paused") return
      rival.building = false
      rival.status = "paused"
      rival.comment = rival.comment.replace(" building", ` ready ${new Date().toISOString()}`)
    })
    const instance = await create(service)
    expect(images(fake).map((v) => v.name)).toEqual(["sbx-img-00000000"])
    expect(fake.vm(vmOf(instance.id)).from).toBe("sbx-img-00000000")
  })

  test("a sandbox's image and its sidecars' are built at the same time, before anything is made for the sandbox", async () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-edge-ca", { SBX_CA_KEY: "key", SBX_CA_CERT: "cert" })
    const { service } = await provider({}, fake)
    const side: SidecarSpec = { name: "edge", image: { base: "python:3.12-slim-trixie", steps: [{ id: "edge", order: 1, commands: ["RUN pip install aiohttp"] }] }, command: ["python3", "/opt/sbx/edge.py"], env: {}, memoryMiB: 512, ports: [443] }
    await create(service, { spec: { ...SPEC, sidecars: [side] } })
    const made = fake.lobbyCalls.filter((c) => c.startsWith("new ") || c.startsWith("cp "))
    expect(made.map((c) => c.split(" ")[0])).toEqual(["new", "new", "cp", "cp"])
  })

  test("a build that fails leaves no VM, and says what the step printed", async () => {
    const fake = fakeExe()
    const inVm = fake.transport.vm
    const failing = exeWith(
      { sshKey: "/dev/null" },
      {
        ...fake.transport,
        vm: (name, command, options) =>
          typeof options?.stdin === "string" && options.stdin.includes("sbx-build:") ? Promise.resolve({ code: 1, stdout: "sbx-build: step 001-base FAILED\nE: no such package\n", stderr: "" }) : inVm(name, command, options),
      },
      noWait,
    )
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(failing.layer)))
    expect(await refused(service.create(request(), { announceBuild: () => {} }))).toContain("building the image failed:\nsbx-build: step 001-base FAILED\nE: no such package")
    expect(fake.names()).toEqual([])
  })
})

// ---------------------------------------------------------------- the lifecycle

describe("a sandbox's VM", () => {
  test("is a copy of the image with capacity of its own, tagged, and runs the main process through the launcher", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    expect(instance.id).toMatch(/^exe:sbx-api-[0-9a-f]{6}:[0-9a-f]{8}$/)
    const vm = fake.vm(vmOf(instance.id))
    expect({ status: vm.status, standalone: vm.standalone, cpus: vm.cpus, memoryGb: vm.memoryGb }).toEqual({ status: "running", standalone: true, cpus: 2, memoryGb: 4 })
    // Its own name is a tag: what its pause key is limited to.
    expect([...vm.tags].sort()).toEqual(["sbx", vm.name].sort())
    // The copy doesn't take the template's tags, or it would count as an image.
    expect(fake.lobbyCalls.find((c) => c.startsWith("cp "))).toContain("--copy-tags=false")

    const files = upload(fake, vm.name)
    expect(files.get("/var/lib/sbx-exe/env")).toBe("GIT_TERMINAL_PROMPT='0'\nSBX_CONNECT_METADATA_HEADER='X-Exedev-Token-Ctx'\n")
    expect(files.get("/var/lib/sbx-exe/boot")).toContain(`PAUSE_URL='https://${vm.name}-pause.int.exe.xyz/exec'`)
    expect(files.has("/opt/sbx-exe/launch.sh") && files.has("/opt/sbx-exe/guest.py")).toBe(true)
    const launch = files.get("(last upload's script)")!
    expect(launch).toContain(`/opt/sbx-exe/launch.sh 'bash' '-c' 'echo it'\\''s the runner'`)
    expect(vm.main).toEqual({ boot: instance.id.split(":")[2]!, alive: true })
    expect(await run(instance.alive)).toBe(true)
  })

  test("starts in one trip with the guest bundle, and its boot is watched over the same connection", async () => {
    const { fake, service } = await provider()
    const bundle = encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: "echo hi", mode: "700" }]]))
    fake.script = () => ({ stdout: "E:ssh:ready\nS:booting\nS:ready\n" })
    const instance = await run(service.create(request({ command: waitThenBoot("0a1b"), getCompactBundle: async () => bundle }), { announceBuild: () => {} }))
    const vm = vmOf(instance.id)
    const calls = fake.vmCalls.filter((c) => c.vm === vm)
    expect(calls.map((c) => c.command)).toEqual([DEV_LINKS, "bash -s"])
    const script = String(calls[1]!.stdin!)
    // The bundle, then its flag, then the main process, whose umask is the usual one.
    const at = (text: string) => { const i = script.indexOf(text); expect(i).toBeGreaterThan(-1); return i }
    expect(at("SBX_GZ")).toBeLessThan(at("touch '/run/sbx/go-0a1b'"))
    expect(at("touch '/run/sbx/go-0a1b'")).toBeLessThan(at("umask 022"))
    expect(at("umask 022")).toBeLessThan(at("/opt/sbx-exe/launch.sh 'bash'"))
    expect(upload(fake, vm).get("/run/sbx/boot.sh")).toBe("echo hi")
    expect(instance.bundleDelivered).toBe(true)
    const lines: string[] = []
    expect(await run(instance.streamBoot!("", (line) => lines.push(line)))).toEqual({ ok: true })
    expect(lines).toEqual(["E:ssh:ready", "S:booting", "S:ready"])
  })

  test("a boot whose connection ends early is handed back to be asked about; a failed one says so", async () => {
    const { fake, service } = await provider()
    const boot = async (stdout: string) => {
      fake.script = () => ({ stdout })
      const instance = await run(service.create(request({ command: waitThenBoot("0a1b"), getCompactBundle: async () => encodeCompactPayload(new Map([["/run/sbx/boot.sh", { content: "", mode: "700" }]])) }), { announceBuild: () => {} }))
      return run(instance.streamBoot!("", () => {}))
    }
    expect(await boot("S:booting\n")).toEqual({ ok: false, eof: true })
    expect(await boot("S:failed: no room\n")).toEqual({ ok: false, error: "failed: no room" })
  })

  test("everything it may ask exe.dev for is attached before anything in it runs that could ask", async () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-edge-ca", { SBX_CA_KEY: "k", SBX_CA_CERT: "c" })
    const { service } = await provider({}, fake)
    const side: SidecarSpec = { name: "edge", image: { base: "python:3.12-slim-trixie", steps: [] }, command: ["true"], env: {}, secrets: ["sbx-edge-ca"], memoryMiB: 512, ports: [443] }
    // exe.dev refuses a VM that asked too early for a minute: the order is what keeps that from happening.
    let attached: string[] | undefined
    const real = fake.transport.vm
    const instance = await run(exeWith({ sshKey: "k" }, { ...fake.transport, vm: async (name, command, options) => {
      if (typeof options?.stdin === "string" && options.stdin.includes("guest.py agent")) attached = [...fake.integrations.values()].filter((i) => i.attachments.has(`vm:${name}`)).map((i) => i.name)
      return real(name, command, options)
    } }).layer.pipe((layer) => Effect.gen(function* () {
      const s = yield* SandboxProvider
      return yield* s.create(request({ spec: { ...SPEC, sidecars: [side], egress: [{ domain: "api.example.com", headers: { "X-A": "1" } }] } }), { announceBuild: () => {} })
    }).pipe(Effect.provide(layer))))
    await run(instance.awaitSidecars!)
    expect(attached?.some((n) => /^sbx-e-/.test(n))).toBe(true)
    expect(attached?.some((n) => /-edge-/.test(n))).toBe(true)
    void service
  })

  test("a wake exe.dev refuses ends with what it said, also with a sidecar waiting for the VM", async () => {
    const fake = fakeExe()
    const { service } = await provider({}, fake)
    const side: SidecarSpec = { name: "edge", image: { base: "python:3.12-slim-trixie", steps: [] }, command: ["true"], env: {}, memoryMiB: 512, ports: [443] }
    const instance = await create(service, { spec: { ...SPEC, sidecars: [side] } })
    const vm = vmOf(instance.id)
    await run(instance.terminate)
    fake.before = (command) => {
      if (command.startsWith("restart ")) throw new Error("no capacity")
    }
    const ended = refused(service.create(request({ image: { snapshot: `exe:${vm}` }, spec: { ...SPEC, sidecars: [side] } }), { announceBuild: () => {} }))
    expect(await Promise.race([ended, new Promise((r) => setTimeout(() => r("never ended"), 2000))])).toContain("no capacity")
    expect(fake.names().filter((n) => n.includes("-edge-"))).toEqual([])
  })

  test("what exe.dev is too busy for is asked again when it says; another refusal is not", async () => {
    const fake = fakeExe()
    const waits: number[] = []
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(exeWith({ sshKey: "k" }, fake.transport, async (ms) => void waits.push(ms)).layer)) as Effect.Effect<SandboxProviderShape, never>)
    const instance = await create(service)
    waits.length = 0
    let refusals = 2
    fake.before = (command) => {
      if (command.startsWith("pause ") && refusals-- > 0) throw new Error("This VM's host is busy; try again in 44s")
    }
    await run(instance.terminate)
    expect(waits).toEqual([44_250, 44_250])
    expect(fake.vm(vmOf(instance.id)).status).toBe("paused")
    await fake.transport.lobby(`restart ${vmOf(instance.id)}`)
    fake.before = (command) => {
      if (command.startsWith("pause ")) throw new Error("no such thing")
    }
    expect(await refused(instance.terminate)).toContain("no such thing")
    expect(waits.length).toBe(2)
  })

  test("gets the /dev links a container has, before anything else runs in it, at every boot", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    const vm = vmOf(instance.id)
    const first = (name: string) => fake.vmCalls.find((call) => call.vm === name)!.command
    expect(DEV_LINKS).toContain("[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd")
    expect(first(vm)).toBe(DEV_LINKS)
    // The image's VM too: its steps are shell scripts like any other.
    expect(first(fake.names().find((n) => n.includes("-img-"))!)).toBe(DEV_LINKS)

    await run(instance.terminate)
    const before = fake.vmCalls.length
    await create(service, { image: { snapshot: `exe:${vm}` } })
    expect(fake.vmCalls.slice(before).find((call) => call.vm === vm)!.command).toBe(DEV_LINKS)
    expect(launchSh).toContain("[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd")
  })

  test("can have itself paused, and nothing else: the key is kept by exe.dev, not in the VM", async () => {
    const { fake, service } = await provider()
    const vm = vmOf((await create(service)).id)
    expect(fake.keys.get(`${vm}-pause`)).toMatchObject({ tag: vm, cmds: "pause" })
    const pause = fake.integrations.get(`${vm}-pause`)!
    expect({ target: pause.target, bearer: pause.bearer, attachments: [...pause.attachments] }).toEqual({ target: "https://exe.dev/", bearer: `exe1.KEY-OF-${vm}-pause`, attachments: [`vm:${vm}`] })
    // The key went to exe.dev on stdin: it is in no command line, and in nothing sent to the VM.
    expect(fake.lobbyCalls.some((c) => c.includes("KEY-OF"))).toBe(false)
    expect(fake.vmCalls.some((c) => c.command.includes("KEY-OF") || (typeof c.stdin === "string" && c.stdin.includes("KEY-OF")))).toBe(false)
  })

  test("pool placement, a disk size and fractional sizes", async () => {
    const { fake, service } = await provider({ placement: "pool", pool: "dev", disk: "50GB" })
    const vm = fake.vm(vmOf((await create(service, { cpu: 0.5, memoryMiB: 512 })).id))
    expect({ standalone: vm.standalone, pool: vm.pool, cpus: vm.cpus, memoryGb: vm.memoryGb }).toEqual({ standalone: false, pool: "dev", cpus: 1, memoryGb: 2 })
    expect(fake.lobbyCalls.find((c) => c.startsWith("cp "))).toContain("--disk=50GB")
  })

  test("sleeping pauses it and its id is the snapshot; waking restarts that VM with the new environment", async () => {
    const { fake, service } = await provider()
    const first = await create(service)
    const vm = vmOf(first.id)
    expect(await run(first.snapshot)).toBe(`exe:${vm}`)
    await run(first.terminate)
    expect(fake.vm(vm).status).toBe("paused")
    expect(await run(service.find(first.id))).toBeNull()

    const second = await create(service, { image: { snapshot: `exe:${vm}` }, spec: { ...SPEC, env: { CHANGED: "yes" } }, cpu: 4, memoryMiB: 8192 })
    expect(vmOf(second.id)).toBe(vm)
    expect(second.id).not.toBe(first.id)
    expect(fake.names().filter((n) => n.startsWith("sbx-api"))).toEqual([vm])
    // A cold boot, at the size now asked for.
    expect(fake.vm(vm)).toMatchObject({ status: "running", restarts: 1, cpus: 4, memoryGb: 8 })
    expect(upload(fake, vm).get("/var/lib/sbx-exe/env")).toContain("CHANGED='yes'")
    // The first wake's instance is over for good, the second's is the one running.
    expect(await run(service.find(first.id))).toBeNull()
    expect((await run(service.find(second.id)))?.id).toBe(second.id)
  })

  test("a snapshot of another provider's is refused in words, and a VM that is gone too", async () => {
    const { service } = await provider()
    expect(await refused(service.create(request({ image: { snapshot: "im-01ABC" } }), { announceBuild: () => {} }))).toContain("im-01ABC is not an exe.dev VM: this sandbox was made with another provider")
    expect(await refused(service.create(request({ image: { snapshot: "exe:sbx-api-000000" } }), { announceBuild: () => {} }))).toContain("the sandbox's VM sbx-api-000000 is gone at exe.dev")
  })

  test("removing it takes the VM, its pause integration and key; twice is fine", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    const vm = vmOf(instance.id)
    await run(instance.destroy!)
    expect(fake.vms.has(vm)).toBe(false)
    expect(fake.integrations.has(`${vm}-pause`)).toBe(false)
    expect(fake.keys.has(`${vm}-pause`)).toBe(false)
    await run(service.deleteSnapshot(`exe:${vm}`))
  })

  test("what it can't honour is refused: a region, public ports", async () => {
    const { service } = await provider()
    expect(await refused(service.create(request({ region: "us-east" }), { announceBuild: () => {} }))).toContain("take `region` out")
    expect(await refused(service.create(request({ spec: { ...SPEC, ports: [3000] } }), { announceBuild: () => {} }))).toContain("no public tunnels")
  })

  test("a new sandbox whose setup fails leaves nothing behind", async () => {
    const fake = fakeExe()
    const { service } = await provider({}, fake)
    const rule: EgressRule = { domain: "api.example.com", headers: { Authorization: "Bearer $TOKEN" }, secret: "missing" }
    fake.vault.secrets.set("other", {})
    expect(await refused(service.create(request({ spec: { ...SPEC, egress: [rule] } }), { announceBuild: () => {} }))).toContain("has no secret named missing")
    expect(fake.names().filter((n) => n.startsWith("sbx-api"))).toEqual([])
    expect([...fake.integrations.keys()]).toEqual([])
  })
})

describe("what an sbx that was stopped midway left at exe.dev", () => {
  /** As an sbx does up to where it was stopped: a copy of the image, with or without its tags, pause integration and key. */
  const halfMade = async (fake: FakeExe, name: string, far: "copied" | "tagged" | "integrated") => {
    await fake.transport.lobby(`cp ${images(fake)[0]!.name} ${name} --copy-tags=false --standalone`)
    if (far !== "copied") for (const tag of ["sbx", name]) await fake.transport.lobby(`tag ${name} ${tag}`)
    if (far === "integrated") {
      await fake.transport.lobby(`ssh-key generate-api-key --label=${name}-pause --tag=${name} --cmds=pause`)
      await fake.transport.lobby(`integrations add http-proxy --name=${name}-pause --target=https://exe.dev/ --bearer=- --attach=vm:${name} '--comment=sbxctl: lets this sandbox pause itself'`, { input: "key" })
    }
    return fake.vm(name)
  }

  test("a VM whose creation never finished is removed by the next creation, with what was made for it", async () => {
    const { fake, service } = await provider()
    const awake = fake.vm(vmOf((await create(service)).id))
    aged(awake)
    aged(await halfMade(fake, "sbx-web-0a0a0a", "integrated"))
    fake.keys.get("sbx-web-0a0a0a-pause")!.addedAt -= LONG_AGO
    said = []
    await create(service, { name: "sbx-other" })
    expect(fake.names()).not.toContain("sbx-web-0a0a0a")
    expect(fake.integrations.has("sbx-web-0a0a0a-pause")).toBe(false)
    expect(fake.keys.has("sbx-web-0a0a0a-pause")).toBe(false)
    expect(said).toEqual(["removed sbx-web-0a0a0a at exe.dev: a VM for a sandbox that was never finished (the sbx making it was stopped midway)"])
    // The sandbox that is in use, as old as it is, is as it was.
    expect(awake.status).toBe("running")
    expect(fake.integrations.has(`${awake.name}-pause`)).toBe(true)
  })

  test("one that was stopped before the VM had its tags is found by its name and its image's note", async () => {
    const { fake, service } = await provider()
    await create(service)
    aged(await halfMade(fake, "sbx-web-0b0b0b", "copied"))
    // A person's own VMs, also old and also without tags: one made by hand, one copied from the image.
    aged(fake.make("my-own-vm"))
    await fake.transport.lobby(`cp ${images(fake)[0]!.name} scratch --copy-tags=false`)
    aged(fake.vm("scratch"))
    await create(service, { name: "sbx-other" })
    expect(fake.names()).not.toContain("sbx-web-0b0b0b")
    expect(fake.names()).toEqual(expect.arrayContaining(["my-own-vm", "scratch"]))
  })

  test("a sandbox that was woken and left running is paused, and kept", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    const vm = fake.vm(vmOf(instance.id))
    await run(instance.terminate)
    // An sbx woke it and was stopped before it started anything in it.
    await fake.transport.lobby(`restart ${vm.name}`)
    aged(vm)
    said = []
    await create(service, { name: "sbx-other" })
    expect(vm.status).toBe("paused")
    expect(fake.integrations.has(`${vm.name}-pause`)).toBe(true)
    expect(said).toEqual([`paused ${vm.name} at exe.dev: it was up with no sandbox running in it (an sbx that woke it was stopped midway)`])
  })

  test("what is young, asleep or of another profile is left alone", async () => {
    const { fake, service } = await provider()
    const asleep = await create(service)
    await run(asleep.terminate)
    aged(fake.vm(vmOf(asleep.id)))
    // Being made right now by another sbx.
    await halfMade(fake, "sbx-web-0c0c0c", "integrated")
    // Another profile's, in the same account: its tag is its own.
    const other = aged(await halfMade(fake, "sbx-web-0d0d0d", "copied"))
    other.tags.add("sbx-elsewhere")
    await create(service, { name: "sbx-other" })
    expect(fake.names()).toEqual(expect.arrayContaining([vmOf(asleep.id), "sbx-web-0c0c0c", "sbx-web-0d0d0d"]))
    expect(fake.vm(vmOf(asleep.id)).status).toBe("paused")
    expect(fake.keys.has("sbx-web-0c0c0c-pause")).toBe(true)
  })

  test("a sidecar's VM with no sandbox awake next to it is removed, tagged or not", async () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-edge-ca", { SBX_CA_KEY: "key", SBX_CA_CERT: "cert" })
    const { service } = await provider({}, fake)
    const side: SidecarSpec = { name: "edge", image: IMAGE, command: ["python3", "/opt/sbx/edge.py"], env: {}, memoryMiB: 512, ports: [443] }
    const made = await create(service, { spec: { ...SPEC, sidecars: [side] } })
    const vm = vmOf(made.id)
    const sidecar = fake.names().find((n) => n.startsWith(`${vm}-edge-`))!
    // The sandbox put itself to sleep, and its sidecar's VM with it; nothing has looked since.
    fake.exit(vm)
    aged(fake.vm(sidecar))
    // And one of a sandbox that is gone, whose making was stopped before its tags.
    await fake.transport.lobby(`cp ${images(fake)[0]!.name} sbx-gone-0e0e0e-edge-1f1f --copy-tags=false`)
    aged(fake.vm("sbx-gone-0e0e0e-edge-1f1f"))
    await create(service, { name: "sbx-other", spec: { ...SPEC, sidecars: [side] } })
    expect(fake.names()).not.toContain(sidecar)
    expect(fake.names()).not.toContain("sbx-gone-0e0e0e-edge-1f1f")
    expect(fake.integrations.has(sidecar)).toBe(false)
    expect(fake.vm(vm).status).toBe("paused")
    // The sidecar of the sandbox just made stays, as it is that sandbox's.
    expect(fake.names().some((n) => /^sbx-other-[0-9a-f]{6}-edge-/.test(n))).toBe(true)
  })

  test("sbx's integrations that are attached to nothing go, and pause keys of VMs that are gone; nothing else", async () => {
    const { fake, service } = await provider()
    const put = (name: string, type: string, comment: string) => fake.integrations.set(name, { name, type, target: "https://example.com/", attachments: new Set(), headers: [], bearer: null, peer: false, comment })
    put("sbx-e-0123456789ab", "http-proxy", "sbxctl: headers for example.com")
    put("sbx-edge-id", "wif", "sbxctl: identity of the edge sidecars")
    put("a-persons-own", "http-proxy", "mine")
    fake.keys.set("sbx-gone-0f0f0f-pause", { tag: "sbx-gone-0f0f0f", cmds: "pause", addedAt: Date.now() - LONG_AGO })
    fake.keys.set("sbx-new-0f0f0f-pause", { tag: "sbx-new-0f0f0f", cmds: "pause", addedAt: Date.now() })
    await create(service)
    expect([...fake.integrations.keys()].filter((n) => !n.endsWith("-pause")).sort()).toEqual(["a-persons-own", "sbx-edge-id"])
    expect([...fake.keys.keys()].filter((n) => /-(gone|new)-/.test(n))).toEqual(["sbx-new-0f0f0f-pause"])
  })

  test("a new VM that never answers is removed, with what was made for it", async () => {
    const { fake, service } = await provider()
    await create(service)
    fake.before = (command) => {
      const made = /^tag (sbx-web-[0-9a-f]{6}) /.exec(command)?.[1]
      if (made) fake.unreachable.add(made)
    }
    expect(await refused(service.create(request({ name: "sbx-web" }), { announceBuild: () => {} }))).toContain("Operation timed out")
    expect(fake.names().filter((n) => n.startsWith("sbx-web-"))).toEqual([])
    expect([...fake.integrations.keys()].filter((n) => n.startsWith("sbx-web-"))).toEqual([])
  })
})

describe("an instance that stopped by itself", () => {
  test("paused itself: its VM is the snapshot", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    fake.exit(vmOf(instance.id))
    expect(await run(service.find(instance.id))).toBeNull()
    expect(await run(service.exitSnapshot(instance.id, { waitSeconds: 0 }))).toEqual({ snapshot: `exe:${vmOf(instance.id)}` })
  })

  test("its main process ended but the VM still runs: the provider pauses it", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    fake.exit(vmOf(instance.id), false)
    expect(await run(service.exitSnapshot(instance.id, { waitSeconds: 0 }))).toEqual({ snapshot: `exe:${vmOf(instance.id)}` })
    expect(fake.vm(vmOf(instance.id)).status).toBe("paused")
  })

  test("still running: asking fails, and changes nothing", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    expect(await refused(service.exitSnapshot(instance.id, { waitSeconds: 0 }))).toContain("is still running")
    expect(fake.vm(vmOf(instance.id)).status).toBe("running")
  })

  test("woken again since: the old instance's question never pauses the new one", async () => {
    const { fake, service } = await provider()
    const first = await create(service)
    const vm = vmOf(first.id)
    await run(first.terminate)
    await create(service, { image: { snapshot: `exe:${vm}` } })
    expect(await refused(service.exitSnapshot(first.id, { waitSeconds: 0 }))).toContain("has been woken again since")
    expect(fake.vm(vm).status).toBe("running")
  })

  test("its VM is gone: there is no snapshot", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    fake.vms.delete(vmOf(instance.id))
    expect(await run(service.exitSnapshot(instance.id, { waitSeconds: 0 }))).toEqual({ none: "its VM is gone" })
  })
})

// ---------------------------------------------------------------- outside the sandbox

describe("egress header rules", () => {
  const rules: EgressRule[] = [
    { domain: "github.com", secret: "sbx-github", headers: { Authorization: "Basic $GITHUB_BASIC" } },
    { domain: "api.github.com", secret: "sbx-github", headers: { Authorization: "Bearer $GITHUB_TOKEN", "X-Extra": "plain value" } },
  ]
  const withSecret = () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-github", { GITHUB_TOKEN: "ghp_SECRET", GITHUB_BASIC: "dXNlcjpnaHBfU0VDUkVU" })
    return fake
  }

  test("each domain gets an integration that adds the headers, and the sandbox is sent to it by the agent", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    const vm = vmOf((await create(service, { spec: { ...SPEC, egress: rules } })).id)
    const made = [...fake.integrations.values()].filter((i) => i.name.startsWith("sbx-e-"))
    expect(made.map((i) => [i.target, i.headers, [...i.attachments]]).sort()).toEqual([
      ["https://api.github.com/", ["Authorization:Bearer ghp_SECRET", "X-Extra:plain value"], [`vm:${vm}`]],
      ["https://github.com/", ["Authorization:Basic dXNlcjpnaHBfU0VDUkVU"], [`vm:${vm}`]],
    ])
    const agent = JSON.parse(upload(fake, vm).get("/var/lib/sbx-exe/agent.json")!) as { intercept: { listen: string; routes: Record<string, string> } }
    expect(agent.intercept.listen).toBe("127.77.0.1")
    expect(Object.keys(agent.intercept.routes).sort()).toEqual(["api.github.com", "github.com"])
    for (const [domain, host] of Object.entries(agent.intercept.routes)) expect(fake.integrations.get(host.replace(".int.exe.xyz", ""))!.target).toBe(`https://${domain}/`)
    const script = upload(fake, vm).get("(last upload's script)")!
    expect(script).toContain("echo '127.77.0.1 github.com api.github.com # sbx-exe' >> /etc/hosts")
    expect(script).toContain("guest.py agent /var/lib/sbx-exe/agent.json")
  })

  test("the secret travels in a request's body to exe.dev, never in a command line and never into the VM", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    await create(service, { spec: { ...SPEC, egress: rules } })
    expect(fake.privateCalls.map((c) => c.verb)).toEqual(["integrations add", "integrations add"])
    expect(fake.lobbyCalls.some((c) => c.includes("SECRET") || c.includes("dXNlcjpnaHBf"))).toBe(false)
    // In the VM: only the request for the secret itself is sent to the vault's VM, none to a sandbox.
    expect(fake.vmCalls.filter((c) => !c.vm.includes("vault")).some((c) => c.command.includes("SECRET") || (typeof c.stdin === "string" && c.stdin.includes("SECRET")))).toBe(false)
  })

  test("the same rules for another sandbox use the same integrations; removing a sandbox removes the ones nothing uses", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    const a = await create(service, { spec: { ...SPEC, egress: rules } })
    const b = await create(service, { name: "sbx-web", spec: { ...SPEC, egress: rules } })
    const egress = () => [...fake.integrations.values()].filter((i) => i.name.startsWith("sbx-e-"))
    expect(egress()).toHaveLength(2)
    expect(egress().every((i) => i.attachments.size === 2)).toBe(true)
    expect(fake.privateCalls).toHaveLength(2)
    await run(a.destroy!)
    expect(egress()).toHaveLength(2)
    await run(b.destroy!)
    expect(egress()).toHaveLength(0)
  })

  test("an integration another sbx made a moment ago is used, and one removed a moment ago is made again", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    // Another sbx, for another sandbox with the same rules, gets there first.
    fake.before = (command) => {
      const name = /^integrations add http-proxy --name=(sbx-e-[0-9a-f]+) /.exec(command)?.[1]
      if (name && !fake.integrations.has(name)) fake.integrations.set(name, { name, type: "http-proxy", target: "theirs", attachments: new Set(["vm:theirs"]), headers: [], bearer: null, peer: false, comment: "" })
    }
    const first = vmOf((await create(service, { spec: { ...SPEC, egress: rules } })).id)
    const made = () => [...fake.integrations.values()].filter((i) => i.name.startsWith("sbx-e-"))
    expect(made().map((i) => [i.target, [...i.attachments]])).toEqual([["theirs", ["vm:theirs", `vm:${first}`]], ["theirs", ["vm:theirs", `vm:${first}`]]])

    // And the other way: the last sandbox that used a rule is removed just as this one attaches to it.
    fake.before = (command) => {
      const name = /^integrations attach (sbx-e-[0-9a-f]+) /.exec(command)?.[1]
      if (name && fake.integrations.get(name)?.target === "theirs") fake.integrations.delete(name)
    }
    const second = vmOf((await create(service, { name: "sbx-web", spec: { ...SPEC, egress: rules } })).id)
    expect(made().map((i) => [i.target, [...i.attachments]]).sort()).toEqual([["https://api.github.com/", [`vm:${second}`]], ["https://github.com/", [`vm:${second}`]]])
  })

  test("a rule the sandbox had and has no more is taken off it on its next wake: a secret that changed", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    const instance = await create(service, { spec: { ...SPEC, egress: rules } })
    const vm = vmOf(instance.id)
    const before = [...fake.integrations.keys()].filter((n) => n.startsWith("sbx-e-")).sort()
    await run(instance.terminate)
    fake.vault.secrets.set("sbx-github", { GITHUB_TOKEN: "ghp_ROTATED", GITHUB_BASIC: "cm90YXRlZA==" })
    await create(service, { image: { snapshot: `exe:${vm}` }, spec: { ...SPEC, egress: rules } })
    const after = [...fake.integrations.values()].filter((i) => i.name.startsWith("sbx-e-"))
    expect(after.map((i) => i.name).some((n) => before.includes(n))).toBe(false)
    expect(after.map((i) => [i.headers.join(), [...i.attachments]]).sort()).toEqual([
      ["Authorization:Basic cm90YXRlZA==", [`vm:${vm}`]],
      ["Authorization:Bearer ghp_ROTATED,X-Extra:plain value", [`vm:${vm}`]],
    ])
  })

  test("a rule that names a key its secret doesn't have is refused", async () => {
    const fake = withSecret()
    const { service } = await provider({}, fake)
    const bad: EgressRule = { domain: "x.example.com", secret: "sbx-github", headers: { Authorization: "Bearer $NOPE" } }
    expect(await refused(service.create(request({ spec: { ...SPEC, egress: [bad] } }), { announceBuild: () => {} }))).toContain("uses $NOPE, which the secret sbx-github doesn't have")
  })
})

describe("a sidecar", () => {
  const edge: SidecarSpec = {
    name: "edge", image: { base: "python:3.12-slim-trixie", steps: [{ id: "edge", order: 1, commands: ["RUN pip install aiohttp"] }] },
    command: ["python3", "/opt/sbx/edge.py"], env: { AWS_ROLE_ARN: "arn:aws:iam::1:role/r" }, secrets: ["sbx-edge-ca"], identityToken: true, memoryMiB: 512, ports: [443],
  }
  const withCa = () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-edge-ca", { SBX_CA_KEY: "-----BEGIN KEY-----\nabc\n-----END KEY-----", SBX_CA_CERT: "cert" })
    return fake
  }

  test("is a VM of its own for this wake: its secrets and identity are there and nowhere in the sandbox's", async () => {
    const fake = withCa()
    const { service } = await provider({}, fake)
    const instance = await create(service, { spec: { ...SPEC, sidecars: [edge] } })
    const vm = vmOf(instance.id)
    const side = [...fake.vms.values()].find((v) => v.name.startsWith(`${vm}-edge-`))!
    expect([...side.tags].sort()).toEqual(["sbx-sidecar", vm].sort())
    expect({ standalone: side.standalone, cpus: side.cpus, memoryGb: side.memoryGb }).toEqual({ standalone: false, cpus: 1, memoryGb: 2 })
    const env = side.files.get("/var/lib/sbx-exe/env")!
    expect(env).toContain("AWS_ROLE_ARN='arn:aws:iam::1:role/r'")
    expect(env).toContain("SBX_CA_KEY='-----BEGIN KEY-----\nabc\n-----END KEY-----'")
    expect(env).toContain("SBX_IDENTITY_TOKEN_FILE='/var/lib/sbx-exe/identity-token'")
    expect(JSON.parse(side.files.get("/var/lib/sbx-exe/relay.json")!)).toEqual({ allow: vm, ports: [443], listen: 8000 })
    expect(side.files.get("(last upload's script)")).toContain("/opt/sbx-exe/launch.sh 'python3' '/opt/sbx/edge.py'")

    // The identity token is for the sidecar's VM only.
    expect([...fake.integrations.get("sbx-edge-id")!.attachments]).toEqual([`vm:${side.name}`])
    // The sandbox reaches it by name, through a link only it may use.
    const peer = fake.integrations.get(side.name)!
    expect({ target: peer.target, peer: peer.peer, attachments: [...peer.attachments] }).toEqual({ target: `https://${side.name}.exe.xyz:8000/`, peer: true, attachments: [`vm:${vm}`] })
    const agent = JSON.parse(upload(fake, vm).get("/var/lib/sbx-exe/agent.json")!) as { tunnels: unknown[] }
    expect(agent.tunnels).toEqual([{ name: "edge", listen: "127.77.1.1", ports: [443], peer: `${side.name}.int.exe.xyz` }])
    expect(upload(fake, vm).get("(last upload's script)")).toContain("echo '127.77.1.1 edge # sbx-exe' >> /etc/hosts")
    expect(upload(fake, vm).get("/var/lib/sbx-exe/boot")).toContain(`COMPANIONS='${side.name}'`)
    expect([...upload(fake, vm).values()].some((content) => content.includes("BEGIN KEY"))).toBe(false)

    // A command in the sidecar runs in its VM.
    await run(instance.sidecarExec("edge", "cat > /run/edge/people/me.json", { stdin: "{}" }))
    expect(fake.vmCalls.at(-1)).toMatchObject({ vm: side.name, stdin: "{}" })
  })

  test("goes when the sandbox sleeps, and a new one comes with each wake", async () => {
    const fake = withCa()
    const { service } = await provider({}, fake)
    const first = await create(service, { spec: { ...SPEC, sidecars: [edge] } })
    const vm = vmOf(first.id)
    const sides = () => fake.names().filter((n) => n.startsWith(`${vm}-edge-`))
    const before = sides()
    await run(first.terminate)
    expect(sides()).toEqual([])
    expect(fake.integrations.has(before[0]!)).toBe(false)
    await create(service, { image: { snapshot: `exe:${vm}` }, spec: { ...SPEC, sidecars: [edge] } })
    expect(sides()).toHaveLength(1)
    expect(sides()).not.toEqual(before)
  })

  test("one a sandbox left paused when it put itself to sleep is removed when that is noticed", async () => {
    const fake = withCa()
    const { service } = await provider({}, fake)
    const instance = await create(service, { spec: { ...SPEC, sidecars: [edge] } })
    const vm = vmOf(instance.id)
    fake.exit(vm)
    expect(fake.names().filter((n) => n.startsWith(`${vm}-edge-`))).toHaveLength(1)
    await run(service.exitSnapshot(instance.id, { waitSeconds: 0 }))
    expect(fake.names().filter((n) => n.startsWith(`${vm}-edge-`))).toEqual([])
  })

  test("must name its ports, since the provider carries the connections", async () => {
    const { service } = await provider({}, withCa())
    const { ports: _ports, ...unnamed } = edge
    const { fake, service: again } = await provider({}, withCa())
    expect(await refused(again.create(request({ spec: { ...SPEC, sidecars: [unnamed] } }), { announceBuild: () => {} }))).toContain("the edge sidecar names no ports")
    // Said before anything is made: no image is built for a sandbox that can't be.
    expect(fake.names()).toEqual([])
  })

  test("the identity integration is made once, also when two sbx make it at the same moment", async () => {
    const fake = withCa()
    const { service } = await provider({}, fake)
    fake.before = (command) => {
      if (command.startsWith("integrations add wif") && !fake.integrations.has("sbx-edge-id")) {
        fake.integrations.set("sbx-edge-id", { name: "sbx-edge-id", type: "wif", target: "", attachments: new Set(), headers: [], bearer: null, peer: false, comment: "", issuer: "https://exe.dev/issuer/test-issuer", subject: "sub-theirs" })
      }
    }
    const vm = vmOf((await create(service, { spec: { ...SPEC, sidecars: [edge] } })).id)
    const sidecar = fake.names().find((n) => n.startsWith(`${vm}-edge-`))!
    expect([...fake.integrations.get("sbx-edge-id")!.attachments]).toEqual([`vm:${sidecar}`])
  })

  test("its identity, for a role's trust policy: the integration's issuer and subject", async () => {
    const { fake, service } = await provider()
    expect(await run(service.identity("edge"))).toEqual({
      issuer: "https://exe.dev/issuer/test-issuer", audience: "sts.amazonaws.com", subjects: ["sub-sbx-edge-id"],
      account: "exe.dev account person@example.com, identity integration sbx-edge-id",
    })
    // Asking again makes no second one.
    await run(service.identity("edge"))
    expect([...fake.integrations.keys()]).toEqual(["sbx-edge-id"])
  })
})

describe("the vault", () => {
  test("is made on first use, shut off from the internet, and keeps secrets", async () => {
    const { fake, service } = await provider({ app: "team" })
    expect(await run(service.hasSecret("sbx-github"))).toBe(false)
    const vault = [...fake.vms.values()].find((v) => v.tags.has("sbx-team-vault"))!
    expect(fake.lobbyCalls.find((c) => c.startsWith("new ") && c.includes("vault"))).toContain("--egress=integrations")
    await run(service.putSecret("sbx-github", { TOKEN: "t", PEM: "a\nb" }))
    expect(await run(service.hasSecret("sbx-github"))).toBe(true)
    expect(await run(service.readSecret("sbx-github"))).toEqual({ TOKEN: "t", PEM: "a\nb" })
    expect(await refused(service.readSecret("nope"))).toContain("has no secret named nope")

    // One vault, found again by another process, and woken if it was paused.
    vault.status = "paused"
    const other = await provider({ app: "team" }, fake)
    expect(await run(other.service.hasSecret("sbx-github"))).toBe(true)
    expect([...fake.vms.values()].filter((v) => v.tags.has("sbx-team-vault"))).toHaveLength(1)
    expect(vault.status as string).toBe("running")

    // Taken away: whether there was one.
    expect(await run(other.service.deleteSecret!("sbx-github"))).toBe(true)
    expect(await run(other.service.hasSecret("sbx-github"))).toBe(false)
    expect(await run(other.service.deleteSecret!("sbx-github"))).toBe(false)
  })
})

describe("connect tokens", () => {
  test("a token signed for the VM, with what the relay may trust inside it, at the VM's own address", async () => {
    const { fake, service } = await provider()
    const instance = await create(service)
    const vm = vmOf(instance.id)
    const made = await run(instance.connectToken(2222, JSON.stringify({ user: "dana", from: "laptop" })))
    expect(made.url).toBe(`https://${vm}.exe.xyz`)
    expect(made.header).toBe("X-Exedev-Authorization")
    expect(fake.vm(vm).sharePort).toBe(2222)
    const signed = fake.signed.at(-1)!
    expect(signed.vm).toBe(vm)
    expect(signed.permissions.ctx).toEqual({ user: "dana", from: "laptop" })
    // Readable the way the ssh plugin reads a token's expiry.
    const claims = JSON.parse(Buffer.from(made.token.split(".")[1]!, "base64url").toString()) as { exp: number }
    expect(claims.exp - Date.now() / 1000).toBeGreaterThan(3000)
    // A port exe.dev's proxy carries by number needs no change to the VM.
    expect((await run(instance.connectToken(8443, "plain text"))).url).toBe(`https://${vm}.exe.xyz:8443`)
    expect(fake.signed.at(-1)!.permissions.ctx).toBe("plain text")
  })

  test("the VM's own address is given to the port again when another sbx gave it to another one", async () => {
    const { fake, service } = await provider()
    const { id } = await create(service)
    const way = async () => run((await run(service.find(id)))!.connectToken(2222, "{}"))
    await way()
    // Another process, a teammate's machine: this one hears nothing of it.
    fake.vm(vmOf(id)).sharePort = 22
    await way()
    expect(fake.vm(vmOf(id)).sharePort).toBe(2222)
  })
})

describe("the account's model gateway", () => {
  const gateway = (fake: FakeExe) => fake.integrations.set("llm", { name: "llm", type: "llm", target: "", attachments: new Set(["auto:all"]), headers: [], bearer: null, peer: false, comment: "" })

  test("is left alone unless the profile says", async () => {
    const fake = fakeExe()
    gateway(fake)
    const { service } = await provider({}, fake)
    await create(service)
    expect([...fake.integrations.get("llm")!.attachments]).toEqual(["auto:all"])
  })

  test("llm = false takes it off every VM, and says so", async () => {
    const fake = fakeExe()
    gateway(fake)
    const { service } = await provider({ llm: false }, fake)
    await create(service)
    expect([...fake.integrations.get("llm")!.attachments]).toEqual([])
    expect(said.join("\n")).toContain('detached exe.dev\'s model gateway (llm) from "every VM" of the account')
  })

  test("llm = true gives it to each sandbox when it isn't everywhere", async () => {
    const fake = fakeExe()
    gateway(fake)
    fake.integrations.get("llm")!.attachments.clear()
    const { service } = await provider({ llm: true }, fake)
    const vm = vmOf((await create(service)).id)
    expect([...fake.integrations.get("llm")!.attachments]).toEqual([`vm:${vm}`])
  })
})

// ---------------------------------------------------------------- configuration

describe("configuration", () => {
  test("exe() needs a key; an app name must be usable in names", () => {
    expect(() => exe()).toThrow("needs a key of your exe.dev account")
    expect(() => exe({ sshKey: "/dev/null", app: "Not OK" })).toThrow("app is lowercase letters")
  })

  const sections = (profile: Record<string, unknown>) => layered({ defaults: { ssh: { enabled: true } }, profiles: { p: profile } }, "p")

  test("config.toml: with exe.dev credentials only, exe.dev is the provider", () => {
    const input = profileInput("p", sections({ exe: { ssh_key: "/dev/null", app: "team", llm: false } }))
    expect(input.provider).toMatchObject({ name: "exe", description: "exe.dev (team)" })
  })

  test("config.toml: with both, a sandbox can be made on either, and the profile says which a new one gets", () => {
    const both = { modal: { profile: "acme" }, exe: { ssh_key: "/dev/null" } }
    expect(() => profileInput("p", sections(both))).toThrow('has settings for several providers (modal, exe): say which a new sandbox is made on unless another is asked for, [profiles.p] provider = "modal" or "exe"')
    const onExe = profileInput("p", sections({ ...both, provider: "exe" }))
    expect([onExe.provider!.name, ...onExe.providers!.map((p) => p.name)]).toEqual(["exe", "modal"])
    const onModal = profileInput("p", sections({ ...both, provider: "modal" }))
    expect([onModal.provider!.name, ...onModal.providers!.map((p) => p.name)]).toEqual(["modal", "exe"])
    // With one, there is no other.
    expect(profileInput("p", sections({ modal: { profile: "acme" } })).providers).toEqual([])
    expect(() => profileInput("p", sections({ ...both, provider: "gcp" }))).toThrow('provider is "modal", "exe" or "nitro", not "gcp"')
    expect(() => profileInput("p", sections({ modal: { profile: "acme" }, provider: "exe" }))).toThrow("needs exe.dev credentials")
    expect(() => profileInput("p", sections({ exe: { ssh_key: "/dev/null", llm: "no" } }))).toThrow('[exe] llm is true, false or ""')
  })

  test("config.toml: [github] broker is each person as themselves with no token kept, and needs no [aws]", () => {
    const broker = { token_endpoint: "https://auth.example.com/oauth2/token", audience: "https://auth.example.com" }
    const input = profileInput("p", sections({ exe: { ssh_key: "/dev/null" }, github: { enabled: true, broker } }))
    const plugins = (input.plugins ?? []).filter((one): one is SandboxPlugin => Boolean(one))
    const ids = plugins.map((one) => one.id)
    expect(ids).toContain("github")
    // An edge without AWS is there for it.
    expect(ids).toContain("aws")
    const gh = plugins.find((one) => one.id === "github")!
    expect(gh.requires).toEqual(["sidecars"])
    expect(() => profileInput("p", sections({ exe: { ssh_key: "/dev/null" }, github: { enabled: true, broker: { audience: "a" } } }))).toThrow("[github] broker needs token_endpoint")
    expect(() => profileInput("p", sections({ exe: { ssh_key: "/dev/null" }, github: { enabled: true, broker: { ...broker, tokenEndpoint: "x" } } }))).toThrow("tokenEndpoint is not a setting of it")
    expect(() => profileInput("p", sections({ exe: { ssh_key: "/dev/null" }, github: { enabled: true, broker: { token_endpoint: broker.token_endpoint } } }))).toThrow("[github] broker needs audience")
    // Without it, per_person still needs [aws].
    expect(() => profileInput("p", sections({ exe: { ssh_key: "/dev/null" }, github: { enabled: true, per_person: true } }))).toThrow("per_person = true needs [aws]")
  })
})

// ---------------------------------------------------------------- the engine on it

const SETTINGS: CoreSettings = {
  cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "Test Person", email: "test@example.com" },
  welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
}
const real = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = { ...real, currentTimeMillisUnsafe: () => real.currentTimeMillisUnsafe(), currentTimeNanosUnsafe: () => real.currentTimeNanosUnsafe(), monotonicTimeNanosUnsafe: () => real.monotonicTimeNanosUnsafe(), sleep: (duration) => real.sleep(Duration.millis(Duration.toMillis(duration) / 1000)) }
const go = <A>(effect: Effect.Effect<A, SbxError>) => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))

describe("the engine on exe.dev", () => {
  const engineOn = async (fake: FakeExe, plugins: ReadonlyArray<SandboxPlugin> = [], store = new state.Store(":memory:")) => {
    const definition = exeWith({ sshKey: "/dev/null" }, fake.transport, noWait)
    const engine = await Effect.runPromise(
      makeEngine({ name: "test", base: "test", dir: "/nonexistent", provider: definition, plugins, settings: SETTINGS, shared: false, source: "" }, store).pipe(Effect.provide(definition.layer)),
    )
    return { engine, store }
  }

  test("up, sleep, wake and rm: one VM throughout, and nothing left at the end", async () => {
    const fake = fakeExe()
    const { engine, store } = await engineOn(fake)
    await go(engine.up("api"))
    const vm = fake.sandboxVm("api")!
    expect(store.get("api")).toMatchObject({ status: "awake", snapshotId: null })
    expect(vm.files.has("/run/sbx/boot.sh")).toBe(true)

    await go(engine.sleep("api"))
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: `exe:${vm.name}`, snapshotHistory: [] })
    expect(vm.status).toBe("paused")

    await go(engine.up("api"))
    expect(store.get("api")!.status).toBe("awake")
    expect(fake.sandboxVm("api")).toBe(vm)
    expect(vm.restarts).toBe(1)

    await go(engine.rm("api"))
    expect(store.get("api")).toBeFalsy()
    expect(fake.names().filter((n) => n.startsWith("sbx-api"))).toEqual([])
    expect([...fake.integrations.keys()]).toEqual([])
    expect([...fake.keys.keys()]).toEqual([])
  })

  test("what a command prints is given as it comes, so a boot's milestones reach plugins while it boots", async () => {
    const fake = fakeExe()
    const { service } = await provider({}, fake)
    const instance = await create(service)
    fake.script = (_vm, command) => (command === "echo one; echo two" ? { stdout: "one\ntwo\n" } : undefined)
    const heard: string[] = []
    const result = await run(instance.exec("echo one; echo two", { onStdout: (text) => void heard.push(text) }))
    expect(heard.join("")).toBe("one\ntwo\n")
    expect(result.stdout).toBe("one\ntwo\n")

    const events: string[] = []
    const listener: SandboxPlugin = { id: "listener", kind: "tool", bootEvent: (_ctx, _instance, event) => void events.push(event) }
    const other = fakeExe()
    other.script = (_vm, command) => (command.includes("cat /run/sbx/state") ? { stdout: "E:ssh:ready\nS:ready\n" } : undefined)
    const { engine } = await engineOn(other, [listener])
    await go(engine.up("api"))
    expect(events).toEqual(["created", "ssh:ready"])
  })

  test("a boot that fails says that nothing will end the instance by itself here", async () => {
    const fake = fakeExe()
    fake.script = (_vm, command) => (command.includes("cat /run/sbx/state") ? { stdout: "S:failed: repos\n" } : undefined)
    const { engine } = await engineOn(fake)
    const exit = await Effect.runPromiseExit(engine.up("api") as Effect.Effect<unknown, SbxError>)
    expect(Exit.isFailure(exit)).toBe(true)
    const vm = fake.sandboxVm("api")!
    expect(said.find((m) => m.startsWith("boot failed"))).toMatch(new RegExp(`^boot failed; instance exe:${vm.name}:[0-9a-f]+ left running for inspection \\(\`sbx logs api\`, \`sbx rm api\`\\); on exe it stays up, and is paid for, until \`sbx sleep api\` or \`sbx rm api\`$`))
    expect(vm.status).toBe("running")
  })

  test("removing a sandbox that never slept removes its VM, which no snapshot id names yet", async () => {
    const fake = fakeExe()
    const { engine } = await engineOn(fake)
    await go(engine.up("api"))
    expect(fake.sandboxVm("api")).toBeDefined()
    await go(engine.rm("api"))
    expect(fake.sandboxVm("api")).toBeUndefined()
  })

  test("a sandbox that put itself to sleep is recorded with its VM as the snapshot, and wakes", async () => {
    const fake = fakeExe()
    const { engine, store } = await engineOn(fake)
    await go(engine.up("api"))
    const vm = fake.sandboxVm("api")!
    fake.exit(vm.name)
    await go(engine.check)
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: `exe:${vm.name}` })
    expect(said).toContain(`api went to sleep by itself (snapshot exe:${vm.name})`)
    await go(engine.up("api"))
    expect(store.get("api")!.status).toBe("awake")
    expect(vm.status).toBe("running")
  })

  test("no lifetime limit: a sandbox there doesn't sleep itself ahead of one", async () => {
    const fake = fakeExe()
    const { sleep } = await import("../src/plugins/sleep/index.ts")
    const { engine } = await engineOn(fake, [sleep()])
    await go(engine.up("api"))
    expect(fake.sandboxVm("api")!.files.get("/run/sbx/env")).toContain("SBX_SLEEP_LIFETIME_SECONDS='0'")
    expect((await go(engine.plan("api"))).resources.lifetimeLimit).toBe(false)
  })

  test("a sandbox made with another provider is refused here, and one made here is refused there", async () => {
    const fake = fakeExe()
    const store = new state.Store(":memory:")
    const here = await engineOn(fake, [], store)
    await go(here.engine.up("api"))
    await go(here.engine.sleep("api"))
    const { fakeProvider } = await import("./fake-provider.ts")
    const other = fakeProvider({ name: "modal" })
    const there = await Effect.runPromise(
      makeEngine({ name: "test", base: "test", dir: "/nonexistent", provider: other.definition, plugins: [], settings: SETTINGS, shared: false, source: "" }, store).pipe(Effect.provide(other.layer)),
    )
    const refused = async (engine: typeof there, message: string) => {
      for (const command of [engine.up("api"), engine.sleep("api"), engine.rm("api"), engine.run("api", "true")]) {
        const exit = await Effect.runPromiseExit(command.pipe(Effect.provideService(Clock.Clock, quick)))
        expect(Exit.isFailure(exit) && (Cause.squash(exit.cause) as Error).message).toBe(message)
      }
    }
    await refused(there, "api was made with the exe provider, which profile test no longer has: give the profile its [exe] section back to use or remove it")
    // A profile that has both: the sandbox is reached through its own provider's engine, not this one.
    const both = await Effect.runPromise(
      makeEngine({ name: "test", base: "test", dir: "/nonexistent", provider: other.definition, providers: [other.definition, here.engine.profile.provider], plugins: [], settings: SETTINGS, shared: false, source: "" }, store).pipe(Effect.provide(other.layer)),
    )
    await refused(both, "api runs on exe, not modal: a sandbox stays on the provider it was made on")
    // Looking at what is awake doesn't ask the wrong provider about it.
    await go(there.check)
    expect(other.timeline).toEqual([])
    expect(fake.sandboxVm("api")).toBeDefined()
  })
})

test("words: a lobby command is split the way a shell would", () => {
  expect(words("integrations add http-proxy --name=x --header='Authorization:Bearer a b' --comment='it'\\''s'")).toEqual(["integrations", "add", "http-proxy", "--name=x", "--header=Authorization:Bearer a b", "--comment=it's"])
})

describe("fast exe transport and isolation", () => {
  test("pure-JS Ed25519 SSHSIG signing is verified by ssh-keygen -Y verify", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-exe-sig-"))
    try {
      const key = join(dir, "id_ed25519")
      const gen = spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key], { encoding: "utf8" })
      expect(gen.status).toBe(0)
      const pub = readFileSync(`${key}.pub`, "utf8").trim()
      const allowed = join(dir, "allowed_signers")
      writeFileSync(allowed, `test@local ${pub}\n`)
      const transport = makeTransport({ sshKey: key })
      for (const [perms, vm] of [[{ exp: 123456, cmds: ["ls"] }, undefined], [{ exp: 123456, ctx: { user: "alex" } }, "my-vm"]] as const) {
        const token = await transport.sign(perms, vm)
        const parts = token.split(".")
        expect(parts[0]).toBe("exe0")
        const payload = Buffer.from(parts[1]!, "base64url").toString("utf8")
        const sigDer = Buffer.from(parts[2]!, "base64url").toString("base64")
        const sigFile = join(dir, vm ? "vm.sig" : "lobby.sig")
        writeFileSync(sigFile, `-----BEGIN SSH SIGNATURE-----\n${sigDer}\n-----END SSH SIGNATURE-----\n`)
        const verified = spawnSync(
          "ssh-keygen",
          ["-Y", "verify", "-f", allowed, "-I", "test@local", "-n", vm ? `v0@${vm}.exe.xyz` : "v0@exe.dev", "-s", sigFile],
          { input: payload, encoding: "utf8" },
        )
        expect(verified.status).toBe(0)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("awaitSidecars and multi-app tidy() isolation", async () => {
    const fake = fakeExe()
    fake.vault.secrets.set("sbx-edge-ca", { SBX_CA_KEY: "k", SBX_CA_CERT: "c" })
    const side: SidecarSpec = {
      name: "edge",
      image: { base: "python:3.12-slim-trixie", steps: [{ id: "edge", order: 1, commands: ["RUN pip install aiohttp"] }] },
      command: ["python3", "/opt/sbx/edge.py"],
      env: {},
      memoryMiB: 512,
      ports: [443],
    }
    const { service } = await provider({}, fake)
    let healthChecks = 0
    fake.script = (_vm, cmd) => {
      if (cmd.includes("tunnels.ready")) healthChecks++
      return undefined
    }

    const instance = await create(service, { name: "sbx-app1", spec: { ...SPEC, sidecars: [side] } })
    await run(instance.awaitSidecars!)
    await run(instance.awaitSidecars!)
    expect(healthChecks).toBe(1)

    const agentJson = JSON.parse(upload(fake, vmOf(instance.id)).get("/var/lib/sbx-exe/agent.json")!) as { tunnels: unknown[] }
    expect(agentJson.tunnels).toHaveLength(1)

    fake.integrations.set("sbx-other-e-111122223333", {
      name: "sbx-other-e-111122223333", type: "http-proxy", target: "https://example.com/", attachments: new Set(), headers: [], bearer: null, peer: false, comment: "sbxctl: other app",
    })
    fake.integrations.set("sbx-e-aaaabbbbcccc", {
      name: "sbx-e-aaaabbbbcccc", type: "http-proxy", target: "https://example.com/", attachments: new Set(), headers: [], bearer: null, peer: false, comment: "sbxctl: same app",
    })

    await create(service, { name: "sbx-app2" })
    expect(fake.integrations.has("sbx-other-e-111122223333")).toBe(true)
    expect(fake.integrations.has("sbx-e-aaaabbbbcccc")).toBe(false)
  })

  test("guest.py Intercept closes immediately on clean idle disconnect and returns 421 on Host mismatch", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-exe-guest-"))
    try {
      const py = join(import.meta.dir, "../src/providers/exe/guest/guest.py")
      const trustedCa = join(dir, "trusted-ca.crt")
      const stubBin = join(dir, "update-ca-certificates")
      writeFileSync(stubBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      const script = `
import asyncio, importlib.util, os, ssl, time
os.environ["SBX_EXE_TRUSTED_CA"] = ${JSON.stringify(trustedCa)}
spec = importlib.util.spec_from_file_location("exe_guest", ${JSON.stringify(py)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

async def up_handler(reader, writer):
    try:
        while True:
            head = await mod.read_head(reader)
            if not head:
                break
            writer.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: keep-alive\\r\\n\\r\\nOK")
            await writer.drain()
    except Exception:
        pass

async def run_test():
    tmp = ${JSON.stringify(dir)}
    ca_k, ca_c = mod.ensure_ca(tmp)
    hk, hc = mod.certificate_for(tmp, ca_k, ca_c, "upstream.test")
    up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    up_ctx.load_cert_chain(hc, hk)
    up_srv = await asyncio.start_server(up_handler, "127.0.0.1", 0, ssl=up_ctx)
    up_port = up_srv.sockets[0].getsockname()[1]

    inc = mod.Intercept({"good.test": "upstream.test", "other.test": "other-upstream.test"}, tmp)
    cctx = ssl.create_default_context(cafile=ca_c)

    orig_open = asyncio.open_connection
    async def fake_open(host, port, **kw):
        if host == "upstream.test" and port == 443:
            uctx = ssl.create_default_context(cafile=ca_c)
            uctx.set_alpn_protocols(["http/1.1"])
            return await orig_open("127.0.0.1", up_port, ssl=uctx, server_hostname="upstream.test", limit=kw.get("limit"))
        return await orig_open(host, port, **kw)
    asyncio.open_connection = fake_open

    done_events = []
    async def wrapped_handle(reader, writer):
        ev = asyncio.Event()
        done_events.append(ev)
        try:
            await inc.handle(reader, writer)
        finally:
            ev.set()

    srv = await asyncio.start_server(wrapped_handle, "127.0.0.1", 0, ssl=inc.base)
    port = srv.sockets[0].getsockname()[1]
    r, w = await orig_open("127.0.0.1", port, ssl=cctx, server_hostname="good.test")
    w.write(b"GET / HTTP/1.1\\r\\nHost: good.test\\r\\nContent-Length: 0\\r\\n\\r\\n")
    await w.drain()
    await r.readuntil(b"\\r\\n\\r\\n")
    assert await r.readexactly(2) == b"OK"

    w.write(b"GET / HTTP/1.1\\r\\nHost: other.test\\r\\nContent-Length: 0\\r\\n\\r\\n")
    await w.drain()
    head2 = await r.readuntil(b"\\r\\n\\r\\n")
    assert b"421 Misdirected Request" in head2, head2
    w.close()
    await asyncio.wait_for(done_events[-1].wait(), timeout=2.0)

    t0 = time.monotonic()
    r2, w2 = await orig_open("127.0.0.1", port, ssl=cctx, server_hostname="good.test")
    w2.write(b"GET / HTTP/1.1\\r\\nHost: good.test\\r\\nContent-Length: 0\\r\\n\\r\\n")
    await w2.drain()
    await r2.readuntil(b"\\r\\n\\r\\n")
    assert await r2.readexactly(2) == b"OK"
    w2.close()
    await asyncio.wait_for(done_events[-1].wait(), timeout=2.0)
    dt = time.monotonic() - t0
    assert dt < 2.0, f"took {dt}s"
    srv.close()
    up_srv.close()
    print("GUEST_OK")

asyncio.run(run_test())
`
      const out = spawnSync("python3", ["-c", script], {
        encoding: "utf8",
        timeout: 10_000,
        env: { ...process.env, PATH: `${dir}:${process.env.PATH ?? ""}` },
      })
      expect(out.stderr).toBe("")
      expect(out.status).toBe(0)
      expect(out.stdout).toContain("GUEST_OK")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
