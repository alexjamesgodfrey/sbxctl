/**
 * exe.dev as the sandbox provider.
 *
 * exe.dev gives VMs that last: a VM is created, paused, restarted and removed, and its disk stays
 * with it. So where another provider snapshots an instance and starts a new one from the
 * snapshot, here the VM is its own snapshot: sleeping pauses it, waking restarts it (a cold boot,
 * as every wake is elsewhere), and deleting the snapshot removes it.
 *
 * What exe.dev has no service for, the provider builds from what it has:
 *
 * - images: the image's steps are run once in a VM (a template), and each new sandbox is a copy
 *   of it, which takes under a second;
 * - the main process: exe.dev runs none of ours, so a launcher in the VM runs it and, when it
 *   ends, has the VM paused (guest/launch.sh). It asks through an integration that holds a key
 *   for pausing that VM and nothing else, so no key is in the sandbox;
 * - egress header rules: one exe.dev integration per rule adds the headers outside the VM, and
 *   an agent in the sandbox sends the rule's domain there (guest/guest.py);
 * - sidecars: a VM of its own for each, made on every wake and removed on every sleep, reached
 *   from the sandbox by its name through exe.dev's VM-to-VM integration. Its identity is an
 *   exe.dev identity token that only that VM can get;
 * - secrets: a small VM that nothing can reach but the holder of the profile's key
 *   (guest/vault.py).
 *
 * Not there: public tunnels (exe.dev publishes one port of a VM, not several).
 */
import { createHash, randomBytes } from "node:crypto"
import { Effect, Layer } from "effect"
import { wrapExecShell } from "../../core/exec.ts"
import { unpackCompact, uploadScript, WATCH_BOOT } from "../../core/guest.ts"
import { say, sleep as hostSleep, sq } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, EgressRule, ExecResult, ImageSpec, SidecarSpec } from "../../core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest, type ExitSnapshot, type PreparedInstance, type PrepareRequest, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"
import { describeSecret } from "../../core/secrets.ts"
import { keySecret, makeTransport, type ExeCredentials, type ExeTransport } from "./client.ts"
import guestPy from "./guest/guest.py" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import vaultPy from "./guest/vault.py" with { type: "text" }

export interface ExeOptions extends ExeCredentials {
  /** What this profile's VMs and integrations are grouped under (their tag and name prefix).
   * Default "sbx". Two profiles with one app share a vault, and so their secrets. */
  readonly app?: string
  /**
   * Where sandbox VMs run. "standalone" (default): each has capacity of its own, billed by the
   * second while it is awake and not while it sleeps. "pool": in a pool of the account, whose
   * capacity is paid for whether used or not.
   */
  readonly placement?: "standalone" | "pool"
  /** The pool for `placement: "pool"` and for the provider's own small VMs (templates, sidecars,
   * the vault). Default: where the account places VMs by itself. */
  readonly pool?: string
  /** Disk size of a sandbox's VM, e.g. "50GB". Default: exe.dev's. */
  readonly disk?: string
  /**
   * exe.dev's model gateway, its `llm` integration, which a new account has attached to every
   * VM: any program in a VM can then use models at the account's cost. false: detach it from
   * "every VM" (exe.dev has no way to leave out single VMs, so this is account-wide). true:
   * attach it to each sandbox. Left out: leave the account as it is.
   */
  readonly llm?: boolean
}

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "snapshots",
  "runtime.vm",
  "secrets",
  "egress.headerInjection",
  "sidecars",
  "sidecars.identity",
  "connectTokens",
])

const APP_RE = /^[a-z0-9][a-z0-9-]{0,20}$/
const D = "/var/lib/sbx-exe"
/** What a Docker image usually sets, and what programs installed under /usr/local need. */
const IMAGE_ENV = { PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LANG: "C.UTF-8" }
/** The loopback addresses the agent listens on: one for intercepted domains, one per sidecar. */
const INTERCEPT_IP = "127.77.0.1"
const sidecarIp = (index: number) => `127.77.1.${index + 1}`
/** The port a sidecar VM's relay listens on, behind exe.dev's proxy. */
const RELAY_PORT = 8000
/** How long a VM may be up with nothing of sbx's running in it before it is taken for left behind
 * by an sbx that was stopped while making or waking it. Setting one up takes a few minutes at most. */
const ABANDONED_AFTER_SECONDS = 600
/** A build's VM this young may not have started its script yet. */
const BUILD_STARTS_WITHIN_MS = 90_000
/** How long an `up` that is otherwise done waits for the look at what other sbx left behind (tidy). */
const TIDY_GRACE_MS = 1000
/** Fast stepped backoff while waiting for a newly booted VM to accept SSH. */
const WAIT_UP_BACKOFF_MS = [150, 200, 250, 350, 500, 750, 1000]
/** How long a command that exe.dev is too busy for is tried again. */
const BUSY_WITHIN_MS = 120_000
/** What the script that starts an instance prints once its main process runs. */
const STARTED = "__SBX_STARTED__"
/** How long one connection watches a boot; a longer one is watched by asking again. */
const BOOT_WATCH_SECONDS = 300
/** The names this provider gives a sandbox's VM, and a sidecar's next to it. */
const SANDBOX_VM_RE = /^sbx-[a-z0-9-]+-[0-9a-f]{6}$/
const SIDECAR_VM_RE = /^sbx-[a-z0-9-]+-[0-9a-f]{6}-[a-z0-9][a-z0-9-]{0,11}-[0-9a-f]{4}$/

const rand = (bytes: number) => randomBytes(bytes).toString("hex")
const sha = (text: string, length: number) => createHash("sha256").update(text).digest("hex").slice(0, length)
/** One argument of a lobby command, which exe.dev splits the way a shell would. */
const q = (value: string) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value) ? value : sq(value))
const message = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)
const notFound = (cause: unknown) => /not found|no such|does not exist/i.test(message(cause))
/** exe.dev's answer to a name that someone made a moment ago. */
const taken = (cause: unknown) => /already in use|already exists/i.test(message(cause))
/** Wait for `work`, but no longer than this: it goes on by itself after that. */
const within = async (work: Promise<unknown>, ms: number) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  await Promise.race([work, new Promise<void>((resolve) => (timer = setTimeout(resolve, ms)))])
  clearTimeout(timer)
}
const envFile = (env: Readonly<Record<string, string>>) => Object.entries(env).map(([k, v]) => `${k}=${sq(v)}\n`).join("")

interface VmInfo {
  readonly vm_name: string
  readonly status: string
  readonly tags?: ReadonlyArray<string>
  readonly comment?: string
  readonly allocated_cpus?: number
  readonly memory_capacity_bytes?: number
  readonly created_at?: string
}

interface IntegrationInfo {
  readonly name: string
  readonly type: string
  readonly attachments?: ReadonlyArray<string> | null
  readonly comment?: string
  readonly issuer?: string
  readonly subject?: string
}

/** An instance's id names the VM and the wake: a VM that was woken again is another instance. */
const instanceId = (vm: string, boot: string) => `exe:${vm}:${boot}`
const snapshotId = (vm: string) => `exe:${vm}`
const parseId = (id: string): { vm: string; boot?: string } | null => {
  const [kind, vm, boot] = id.split(":")
  return kind === "exe" && vm ? { vm, ...(boot ? { boot } : {}) } : null
}

/**
 * What a container runtime puts in /dev and exe.dev's init, booting a container image, doesn't.
 * Without /dev/fd, bash's `<(...)` reads nothing and only says so on stderr: the sleep watchdog
 * never hears a verdict, ssh sessions get none of the sandbox's environment, the boot log stays
 * empty. /dev is made anew at every boot, so this runs whenever a VM comes up.
 */
export const DEV_LINKS = [["fd", "/proc/self/fd"], ["stdin", "/proc/self/fd/0"], ["stdout", "/proc/self/fd/1"], ["stderr", "/proc/self/fd/2"]]
  .map(([name, target]) => `[ -e /dev/${name} ] || ln -s ${target} /dev/${name}`)
  .join("; ")

/** The image's steps as a script that runs them in a VM made from its base image. */
export const buildScript = (spec: ImageSpec): string => {
  const lines = [
    "set -u",
    "export DEBIAN_FRONTEND=noninteractive HOME=/root",
    "mkdir -p /var/lib/sbx-exe/build",
    // For an sbx that waits for this build: whether it is still going.
    "echo $$ > /var/lib/sbx-exe/build/pid",
    // What the image's ENV lines set, for every later step and for everything run in the VM.
    `printf '%s\\n' ${Object.entries(IMAGE_ENV).map(([k, v]) => sq(`export ${k}="${v}"`)).join(" ")} > /etc/sbx-image.env`,
    "WORKDIR=/",
    'step() { local n=$1 t=$(date +%s); if ( set -a; . /etc/sbx-image.env; set +a; cd "$WORKDIR" && /bin/sh "/var/lib/sbx-exe/build/$n.sh" ) > "/var/lib/sbx-exe/build/$n.out" 2>&1; then echo "sbx-build: step $n ok ($(( $(date +%s) - t ))s)"; else echo "sbx-build: step $n FAILED"; tail -n 40 "/var/lib/sbx-exe/build/$n.out"; exit 1; fi; }',
  ]
  let n = 0
  for (const step of orderedSteps(spec)) {
    for (const command of step.commands) {
      const [, instruction = "", rest = ""] = /^\s*([A-Za-z]+)\s+([\s\S]*)$/.exec(command) ?? []
      switch (instruction.toUpperCase()) {
        case "RUN": {
          const name = `${String(++n).padStart(3, "0")}-${step.id.replace(/[^A-Za-z0-9_.-]/g, "_")}`
          lines.push(`echo ${Buffer.from(rest).toString("base64")} | base64 -d > /var/lib/sbx-exe/build/${name}.sh`, `step ${name}`)
          break
        }
        case "ENV": {
          // `ENV NAME=value ...`, or the older `ENV NAME value`. A value may refer to $PATH and the like.
          const pairs = [...rest.matchAll(/([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)/g)].map((m) => [m[1]!, m[2]!.replace(/^(["'])([\s\S]*)\1$/, "$2")] as const)
          const legacy = /^([A-Za-z_][A-Za-z0-9_]*)\s+([\s\S]+)$/.exec(rest)
          const found = pairs.length ? pairs : legacy ? [[legacy[1]!, legacy[2]!] as const] : []
          if (!found.length) throw new SbxError({ message: `exe.dev image: can't read ${JSON.stringify(command)}` })
          for (const [name, value] of found) lines.push(`printf '%s\\n' ${sq(`export ${name}="${value.replace(/(["\\`])/g, "\\$1")}"`)} >> /etc/sbx-image.env`)
          break
        }
        case "WORKDIR":
          lines.push(`WORKDIR=${sq(rest.trim())}; mkdir -p "$WORKDIR"`)
          break
        default:
          throw new SbxError({
            message: `exe.dev builds a sandbox's image by running its steps in a VM, and knows RUN, ENV and WORKDIR, not ${JSON.stringify(command.slice(0, 80))}`,
          })
      }
    }
  }
  // What the provider's own agent in the VM needs.
  lines.push("command -v openssl >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq openssl ca-certificates; } >/dev/null 2>&1 || true", "sync", "echo sbx-build: done")
  return lines.join("\n") + "\n"
}

/** `exe`, with what reaches exe.dev given, and how it waits: tests pass stand-ins. */
export const exeWith = (options: ExeOptions, transport: ExeTransport, sleep: (ms: number) => Promise<void> = hostSleep): ProviderDefinition => {
  const app = options.app ?? "sbx"
  if (!APP_RE.test(app)) throw new SbxError({ message: `exe: app is lowercase letters, digits and dashes (max 21), not ${JSON.stringify(app)}` })
  if (options.placement !== undefined && !["standalone", "pool"].includes(options.placement)) throw new SbxError({ message: `exe: placement is "standalone" or "pool", not ${JSON.stringify(options.placement)}` })
  /** The tag of everything of this profile's at exe.dev, and the prefix of what it names. */
  const prefix = app.startsWith("sbx") ? app : `sbx-${app}`
  const description = `exe.dev (${app})`
  const helperPlacement = options.pool ? [`--pool=${q(options.pool)}`] : []
  const sandboxPlacement = (options.placement ?? "standalone") === "standalone" ? ["--standalone"] : helperPlacement

  const attempt = <A>(what: string, f: () => Promise<A>) =>
    Effect.tryPromise({ try: f, catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `exe.dev ${what}: ${message(cause)}`, cause })) })
  /** A command exe.dev turned down for now ("This VM's host is busy; try again in 44s") is given
   * again when it says: a sandbox that could not be paused would stay up, and be paid for. */
  const lobby = async (command: string, input?: string): Promise<string> => {
    const giveUpAt = Date.now() + BUSY_WITHIN_MS
    for (;;) {
      try {
        return await transport.lobby(command, input === undefined ? {} : { input })
      } catch (cause) {
        const seconds = Number(/\bbusy\b.*\btry again in (\d+)s/i.exec(message(cause))?.[1])
        if (!seconds || Date.now() + seconds * 1000 > giveUpAt) throw cause
        say(`exe.dev is busy; trying again in ${seconds}s, as it asks`)
        await sleep(seconds * 1000 + 250)
      }
    }
  }
  const json = async <A>(command: string): Promise<A> => JSON.parse(await lobby(`${command} --json`)) as A
  /** Something that is fine to find already done, or already gone. */
  const quietly = (work: Promise<unknown>) => work.then(() => undefined, () => undefined)

  // ---------------------------------------------------------------- VMs

  const vms = async () => (await json<{ vms: VmInfo[] }>("ls")).vms
  const vmInfo = async (vm: string): Promise<VmInfo | null> => {
    try {
      return (await json<{ vms: VmInfo[] }>(`ls ${q(vm)}`)).vms.find((v) => v.vm_name === vm) ?? null
    } catch (cause) {
      if (notFound(cause)) return null
      throw cause
    }
  }
  const tag = async (vm: string, ...tags: string[]) => {
    if (!tags.length) return
    await lobby(`tag ${q(vm)} ${tags.map(q).join(" ")}`)
  }
  const pause = async (vm: string) => {
    await transport.closeVm?.(vm)
    await lobby(`pause ${q(vm)}`).then(
      () => undefined,
      (cause) => {
        if (!/paused|not running|not found/i.test(message(cause))) throw cause
      },
    )
  }
  const remove = async (vm: string) => {
    await transport.closeVm?.(vm)
    await quietly(lobby(`rm ${q(vm)}`))
  }
  /** Write files and run a script in a VM, in one round trip. */
  const put = async (vm: string, files: ReadonlyArray<readonly [string, string, string?]>, then: string, timeoutSeconds = 120) => {
    const script = uploadScript(new Map(files.map(([path, content, mode]) => [path, { content, mode: mode ?? "600" }]))) + then
    const out = await transport.vm(vm, "bash -s", { stdin: script, timeoutSeconds })
    if (out.code !== 0) throw new Error(`setting up ${vm} failed: ${(out.stderr || out.stdout).trim().split("\n").slice(-3).join(" | ").slice(-400)}`)
    return out
  }

  // ---------------------------------------------------------------- integrations

  const integrations = () => json<IntegrationInfo[]>("integrations list")
  const integration = async (name: string): Promise<IntegrationInfo | null> => {
    try {
      return await json<IntegrationInfo>(`integrations show ${q(name)}`)
    } catch (cause) {
      if (notFound(cause)) return null
      throw cause
    }
  }
  const removeIntegration = (name: string) => quietly(lobby(`integrations remove ${q(name)}`))

  /** The integration through which a sandbox's VM (and nothing else) can have itself and its
   * sidecars' VMs paused: it holds a key for `pause` on VMs tagged with the sandbox VM's name. */
  const pauseName = (vm: string) => `${vm}-pause`
  const pauseUrlOf = (vm: string) => `https://${pauseName(vm)}.int.exe.xyz/exec`
  const pauseKey = (vm: string) => json<{ token: string }>(`ssh-key generate-api-key --label=${q(pauseName(vm))} --tag=${q(vm)} --cmds=pause --exp=never`)
  /** `key`: one already being made, for a VM that is new. */
  const pauseIntegration = async (vm: string, existing: ReadonlyArray<IntegrationInfo>, key?: Promise<{ token: string }>) => {
    const name = pauseName(vm)
    const found = existing.find((i) => i.name === name)
    if (!found) {
      if (!key) await quietly(lobby(`ssh-key remove ${q(name)}`))
      const made = await (key ?? pauseKey(vm))
      await lobby(`integrations add http-proxy --name=${q(name)} --target=https://exe.dev/ --bearer=- --attach=vm:${q(vm)} --comment=${q("sbxctl: lets this sandbox pause itself")}`, made.token)
    } else if (!found.attachments?.includes(`vm:${vm}`)) {
      await lobby(`integrations attach ${q(name)} vm:${q(vm)}`)
    }
  }

  // ---------------------------------------------------------------- the vault

  let vaultFound: Promise<string> | undefined
  const vaultScript = `/opt/sbx-vault/vault-${sha(vaultPy, 10)}.py`
  const vault = () =>
    (vaultFound ??= (async () => {
      const mine = `${prefix}-vault`
      const existing = (all: ReadonlyArray<VmInfo>) => all.filter((v) => v.tags?.includes(mine)).sort((a, b) => a.vm_name.localeCompare(b.vm_name))[0]
      let found = existing(await vms())
      let needsWait = false
      if (!found) {
        const name = `${mine}-${rand(3)}`
        say(`creating ${description}'s vault for secrets and shared sandboxes (${name})`)
        await lobby(`new --name=${q(name)} --image=python:3.12-slim-trixie --cpu=1 --memory=2GB --no-email --egress=integrations --tag=${q(mine)} --comment=${q("sbxctl vault: secrets and shared sandboxes")} ${helperPlacement.join(" ")} --json`)
        // Two people may have made one at the same moment: everyone settles on the same one.
        found = existing(await vms())
        if (found && found.vm_name !== name) await remove(name)
        if (!found) throw new Error("the vault VM is not listed after creating it")
        needsWait = true
      } else if (found.status === "paused") {
        await lobby(`resume ${q(found.vm_name)}`)
        needsWait = true
      }
      if (needsWait) await waitUp(found.vm_name)
      return found.vm_name
    })().catch((cause) => {
      vaultFound = undefined
      throw cause
    }))
  const vaultCall = async <A>(request: Record<string, unknown>): Promise<A> => {
    for (let attemptIdx = 0; ; attemptIdx++) {
      const vm = await vault()
      const ask = () => transport.vm(vm, `python3 ${vaultScript}`, { stdin: JSON.stringify(request), timeoutSeconds: 60 })
      try {
        let out = await ask()
        if (out.code !== 0 && /No such file|can't open file/.test(out.stderr)) {
          await put(vm, [[vaultScript, vaultPy, "700"]], "")
          out = await ask()
        }
        if (out.code !== 0) throw new Error(`the vault (${vm}) failed: ${out.stderr.trim().split("\n").pop()?.slice(-300) ?? `exit ${out.code}`}`)
        return (JSON.parse(out.stdout) as { ok: A }).ok
      } catch (cause) {
        if (attemptIdx === 0 && /paused|not running|not found|failed$/i.test(message(cause))) {
          vaultFound = undefined
          await transport.closeVm?.(vm)
          continue
        }
        throw cause
      }
    }
  }
  const secretValues = async (name: string) => {
    const values = await vaultCall<Record<string, string> | null>({ op: "secret.get", name })
    if (!values) throw new SbxError({ message: `${description} has no secret named ${name}` })
    return values
  }

  // ---------------------------------------------------------------- images

  const templateTag = `${prefix}-image`
  const building = new Map<string, Promise<string>>()
  const readyTemplates = new Map<string, string>()
  /** Milliseconds since exe.dev made the VM, when it says. */
  const age = (v: VmInfo) => (v.created_at ? Date.now() - Date.parse(v.created_at) : undefined)

  /**
   * Is the build in this VM, started by another sbx, still going? Its script wrote which process
   * it is, and a build whose sbx was stopped ends with it. `doubts` counts the times in a row it
   * could not be told: one answer that fails must not cost someone their build.
   */
  const buildGoing = async (v: VmInfo, doubts: Map<string, number>) => {
    const made = age(v)
    if (made !== undefined && made < BUILD_STARTS_WITHIN_MS) return true
    let going: boolean | undefined
    // Paused and not marked ready: its sbx is between the two, or was stopped there.
    if (v.status === "running") {
      try {
        going = (await transport.vm(v.vm_name, 'kill -0 "$(cat /var/lib/sbx-exe/build/pid 2>/dev/null)" 2>/dev/null && echo going || echo over', { timeoutSeconds: 20 })).stdout.includes("going")
      } catch {
        going = undefined
      }
    }
    if (going) {
      doubts.delete(v.vm_name)
      return true
    }
    const count = (doubts.get(v.vm_name) ?? 0) + 1
    doubts.set(v.vm_name, count)
    return count < 3
  }

  /**
   * The paused VM that holds an image: found by what it was built from, or built now. An image is
   * built once, whoever asks: an sbx that finds another one building it (another terminal, a
   * teammate) waits for that build.
   */
  const template = (spec: ImageSpec, announce: (message: string) => void, initialVms?: () => Promise<VmInfo[]>): Promise<string> => {
    const script = buildScript(spec)
    const hash = sha(`${spec.base}\n${script}`, 16)
    const cached = readyTemplates.get(hash)
    if (cached) return Promise.resolve(cached)
    const known = building.get(hash)
    if (known) return known
    const mark = (state: string) => `sbx-image ${hash} ${state}`
    const made = (async () => {
      const doubts = new Map<string, number>()
      let told = false
      for (let round = 0; ; round++) {
        const list = round === 0 && initialVms ? await initialVms() : await vms()
        const all = list.filter((v) => v.tags?.includes(templateTag))
        const ready = all.filter((v) => v.comment?.startsWith(mark("ready"))).sort((a, b) => (b.comment ?? "").localeCompare(a.comment ?? ""))[0]
        if (ready) {
          readyTemplates.set(hash, ready.vm_name)
          return ready.vm_name
        }
        let going = false
        for (const other of all.filter((v) => v.comment?.startsWith(mark("building")))) {
          if (await buildGoing(other, doubts)) going = true
          // Its sbx was stopped: nothing will finish it.
          else await remove(other.vm_name)
        }
        if (going) {
          if (!told) announce("waiting for the image: another sbx is building it at exe.dev")
          told = true
          await sleep(4000)
          continue
        }
        const name = `${prefix}-img-${rand(4)}`
        await lobby(`new --name=${q(name)} --image=${q(spec.base)} --cpu=2 --memory=4GB ${options.disk ? `--disk=${q(options.disk)}` : ""} --no-email --tag=${q(templateTag)} --comment=${q(mark("building"))} ${helperPlacement.join(" ")} --json`)
        try {
          // Two that began at the same moment have each made a VM: the first by name builds, and
          // the other waits for it.
          if ((await vms()).some((v) => v.vm_name < name && v.tags?.includes(templateTag) && v.comment?.startsWith(mark("building")))) {
            await remove(name)
            continue
          }
          announce("building the image in a VM at exe.dev (a few minutes, once per image)")
          await waitUp(name)
          const out = await transport.vm(name, "bash -s", { stdin: script, timeoutSeconds: 3600 })
          if (out.code !== 0 || !out.stdout.includes("sbx-build: done")) {
            const tail = out.stdout.trim().split("\n").slice(-12).join("\n")
            throw new SbxError({ message: `building the image failed:\n${tail || out.stderr.trim().slice(-600)}` })
          }
          await pause(name)
          await lobby(`comment ${q(name)} ${q(mark(`ready ${new Date().toISOString()}`))}`)
        } catch (cause) {
          await remove(name)
          throw cause
        }
        // Images this profile no longer asks for: gone after two weeks. A sandbox made from one
        // is a copy and doesn't need it.
        const old = new Date(Date.now() - 14 * 86400_000).toISOString()
        for (const v of all) {
          const built = / ready (\S+)$/.exec(v.comment ?? "")?.[1]
          if (built && built < old) await remove(v.vm_name)
        }
        readyTemplates.set(hash, name)
        return name
      }
    })()
    building.set(hash, made)
    made.then(
      () => building.delete(hash),
      () => building.delete(hash),
    )
    return made
  }

  const evictTemplate = (spec: ImageSpec) => {
    const hash = sha(`${spec.base}\n${buildScript(spec)}`, 16)
    readyTemplates.delete(hash)
    building.delete(hash)
  }

  // ---------------------------------------------------------------- what is next to a sandbox's VM

  /** The name of a sidecar's VM next to the sandbox VM `vm`. */
  const sidecarOf = (vm: string) => new RegExp(`^${vm}-[a-z0-9][a-z0-9-]{0,11}-[0-9a-f]{4}$`)
  /** The VMs of a sandbox's sidecars: tagged with the sandbox VM's name, or, where making one was
   * cut short before its tags, named after it and with no tag at all. */
  const companions = async (vm: string) => {
    const named = sidecarOf(vm)
    return (await vms()).filter((v) => v.vm_name !== vm && (v.tags?.includes(vm) || (!v.tags?.length && named.test(v.vm_name))))
  }
  const removeCompanions = async (vm: string, known?: ReadonlyArray<string>) => {
    const names = known ?? (await companions(vm)).map((c) => c.vm_name)
    await Promise.all(names.map((name) => Promise.all([remove(name), removeIntegration(name)])))
  }
  /** Everything a sandbox has at exe.dev, removed. Fine to run twice. */
  const removeAll = async (vm: string) => {
    await Promise.all([
      removeCompanions(vm),
      remove(vm),
      removeIntegration(`${vm}-pause`),
      quietly(lobby(`ssh-key remove ${q(`${vm}-pause`)}`)),
    ])
    // Egress rules nothing uses any more: exe.dev dropped this VM from them when it went.
    for (const found of await integrations().catch(() => [] as IntegrationInfo[])) {
      if (found.name.startsWith(`${prefix}-e-`) && !found.attachments?.length) await removeIntegration(found.name)
    }
  }

  /** One integration per domain that adds the rules' headers, attached to this VM. Returns
   * domain -> the integration's host name. Every one is attached once this resolves, which has to
   * be before the VM first asks for it: see `create`. */
  const egress = async (vm: string, rules: ReadonlyArray<EgressRule>, existing: ReadonlyArray<IntegrationInfo>) => {
    const byDomain = new Map<string, Array<readonly [string, string]>>()
    for (const rule of rules) {
      const values = rule.secret ? await secretValues(rule.secret) : {}
      const headers = Object.entries(rule.headers).map(([name, value]) => {
        const filled = value.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, key: string) => {
          if (values[key] === undefined) throw new SbxError({ message: `the egress rule for ${rule.domain} uses $${key}, which ${rule.secret ? `the secret ${rule.secret} doesn't have` : "needs a secret"}` })
          return values[key]!
        })
        return [name, filled] as const
      })
      byDomain.set(rule.domain.toLowerCase(), [...(byDomain.get(rule.domain.toLowerCase()) ?? []), ...headers])
    }
    const routes: Record<string, string> = {}
    const names = new Set<string>()
    await Promise.all(
      [...byDomain].map(async ([domain, headers]) => {
        const name = `${prefix}-e-${sha(JSON.stringify([domain, headers]), 12)}`
        names.add(name)
        const found = existing.find((i) => i.name === name)
        // In the request's body: these header values are the secrets.
        const add = () =>
          transport.lobbyPrivately(
            `integrations add http-proxy --name=${q(name)} --target=https://${q(domain)}/ ${headers.map(([k, v]) => `--header=${sq(`${k}:${v}`)}`).join(" ")} --attach=vm:${q(vm)} --comment=${q(`sbxctl: headers for ${domain}`)}`,
            "integrations add",
          )
        const attach = () => lobby(`integrations attach ${q(name)} vm:${q(vm)}`)
        // The list was read a moment ago, and other sandboxes use the same rule: another sbx may
        // have made the integration since, or removed it with the last sandbox that used it.
        if (!found) {
          await add().catch((cause) => (taken(cause) ? attach() : Promise.reject(cause)))
        } else if (!found.attachments?.includes(`vm:${vm}`)) {
          await attach().catch((cause) => (notFound(cause) ? add() : Promise.reject(cause)))
        }
        routes[domain] = `${name}.int.exe.xyz`
      }),
    )
    // Rules this VM had on an earlier wake and has no more: a secret that changed, a rule taken out.
    await Promise.all(
      existing
        .filter((old) => old.name.startsWith(`${prefix}-e-`) && !names.has(old.name) && old.attachments?.includes(`vm:${vm}`))
        .map(async (old) => {
          await quietly(lobby(`integrations detach ${q(old.name)} vm:${q(vm)}`))
          if ((old.attachments?.length ?? 0) <= 1) {
            const refreshed = await integration(old.name).catch(() => null)
            if (refreshed && !refreshed.attachments?.length) await removeIntegration(old.name)
          }
        }),
    )
    return { routes }
  }

  /** The identity integration of a profile's sidecar named `sidecar`: made on first use and cached. */
  const identityCache = new Map<string, Promise<{ readonly name: string; readonly issuer: string; readonly subject: string }>>()
  const identityIntegration = (sidecar: string) => {
    const cached = identityCache.get(sidecar)
    if (cached) return cached
    const pending = (async () => {
      const name = `${prefix}-${sidecar}-id`
      const found =
        (await integration(name)) ??
        (await json<IntegrationInfo>(`integrations add wif --name=${q(name)} --audience=sts.amazonaws.com --comment=${q(`sbxctl: identity of the ${sidecar} sidecars`)}`).catch((cause) => {
          // Another sbx made it at the same moment.
          if (!taken(cause)) throw cause
          return integration(name)
        }))
      if (!found?.issuer || !found.subject) throw new Error(`the identity integration ${name} has no issuer and subject`)
      return { name, issuer: found.issuer, subject: found.subject }
    })().catch((cause) => {
      identityCache.delete(sidecar)
      throw cause
    })
    identityCache.set(sidecar, pending)
    return pending
  }

  /** What a sidecar must say for it to be a VM of its own here. */
  const checkSidecar = (side: SidecarSpec) => {
    if (!/^[a-z0-9][a-z0-9-]{0,11}$/.test(side.name)) throw new SbxError({ message: `exe.dev: a sidecar's name is lowercase letters, digits and dashes (max 12), not ${JSON.stringify(side.name)}` })
    if (!side.ports?.length) throw new SbxError({ message: `exe.dev: the ${side.name} sidecar names no ports; a sidecar here is a VM of its own, and the provider carries the sandbox's connections to the ports it names` })
  }

  /**
   * A sidecar: a VM of its own next to the sandbox's, for this wake, copied from its image's VM.
   * `attached`: the sandbox's VM may ask for it (it need not answer yet). `ready`: its command runs.
   */
  const startSidecar = (
    vm: string,
    side: SidecarSpec,
    source: string,
    refreshSource: () => Promise<string>,
    awaitTargetVm: () => Promise<void>,
  ) => {
    const name = `${vm}-${side.name}-${rand(2)}`
    const gigabytes = Math.max(2, Math.ceil(side.memoryMiB / 1024))
    let nowAttached: () => void
    let notAttached: (cause: unknown) => void
    const attached = new Promise<void>((resolve, reject) => ((nowAttached = resolve), (notAttached = reject)))
    const start = async () => {
      const cp = (src: string) =>
        lobby(`cp ${q(src)} ${q(name)} --copy-tags=false --cpu=1 --memory=${gigabytes}GB ${helperPlacement.join(" ")} --json`)
      try {
        await cp(source)
      } catch (cause) {
        if (!notFound(cause)) throw cause
        await cp(await refreshSource())
      }
      const starts = [`(setsid nohup python3 /opt/sbx-exe/guest.py relay ${D}/relay.json >>/var/log/sbx-exe-relay.log 2>&1 &)`]
      const attachPeer = () =>
        awaitTargetVm()
          .then(() => lobby(`integrations add http-proxy --name=${q(name)} --target=https://${q(name)}.exe.xyz:${RELAY_PORT}/ --peer --attach=vm:${q(vm)} --comment=${q(`sbxctl: ${vm} to its ${side.name} sidecar`)}`))
          .then(() => nowAttached())
      const attachIdentity = async () => {
        if (!side.identityToken) return undefined
        let id = await identityIntegration(side.name)
        try {
          await lobby(`integrations attach ${q(id.name)} vm:${q(name)}`)
        } catch (cause) {
          if (!notFound(cause)) throw cause
          identityCache.delete(side.name)
          id = await identityIntegration(side.name)
          await lobby(`integrations attach ${q(id.name)} vm:${q(name)}`)
        }
        return id
      }
      const [, , , id, secretMaps] = await Promise.all([
        waitUp(name),
        tag(name, `${prefix}-sidecar`, vm).then(() => lobby(`comment ${q(name)} ${q(`sbx ${side.name} sidecar of ${vm}`)}`)),
        attachPeer(),
        attachIdentity(),
        Promise.all((side.secrets ?? []).map((secret) => secretValues(secret))),
      ])
      const env: Record<string, string> = { ...side.env }
      for (const loaded of secretMaps) Object.assign(env, loaded)
      if (id) {
        env.SBX_IDENTITY_TOKEN_FILE = `${D}/identity-token`
        starts.push(`(setsid nohup python3 /opt/sbx-exe/guest.py identity https://${id.name}.int.exe.xyz/token ${D}/identity-token >>/var/log/sbx-exe-identity.log 2>&1 &)`)
      }
      starts.push(`(setsid nohup /opt/sbx-exe/launch.sh ${side.command.map(sq).join(" ")} >/dev/null 2>&1 &)`)
      await put(
        name,
        [
          ["/opt/sbx-exe/guest.py", guestPy, "700"],
          ["/opt/sbx-exe/launch.sh", launchSh, "700"],
          [`${D}/env`, envFile(env)],
          [`${D}/boot`, envFile({ ROLE: "sidecar", VM: name, BOOT: "-" })],
          [`${D}/relay.json`, JSON.stringify({ allow: vm, ports: side.ports, listen: RELAY_PORT })],
        ],
        starts.join("\n") + "\n",
      )
    }
    const ready = start().catch((cause) => {
      notAttached(cause)
      throw cause
    })
    // Both are waited for by `create` or what it returns; until then a failure is not unhandled.
    ready.catch(() => undefined)
    attached.catch(() => undefined)
    return { name, attached, ready }
  }

  /** What `llm` asks for, about the account's model gateway. */
  const llm = async (vm: string, existing: ReadonlyArray<IntegrationInfo>) => {
    const gateway = existing.find((i) => i.type === "llm")
    if (options.llm === undefined || !gateway) return
    const everywhere = gateway.attachments?.includes("auto:all") ?? false
    if (options.llm === false && everywhere) {
      await lobby(`integrations detach ${q(gateway.name)} auto:all`)
      say(`detached exe.dev's model gateway (${gateway.name}) from "every VM" of the account, as this profile's llm = false asks; \`ssh exe.dev integrations attach ${gateway.name} auto:all\` puts it back`)
    }
    if (options.llm === true && !everywhere && !gateway.attachments?.includes(`vm:${vm}`)) await lobby(`integrations attach ${q(gateway.name)} vm:${q(vm)}`)
  }

  // ---------------------------------------------------------------- instances

  const inVm = (command: string) => `set -a; [ -f /etc/sbx-image.env ] && . /etc/sbx-image.env; [ -f ${D}/env ] && . ${D}/env; set +a; cd /; ${command}`
  const exec = (vm: string, what: string) => (command: string, opts?: { timeoutSeconds?: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void; onlyStream?: boolean }) =>
    attempt(
      what,
      (): Promise<ExecResult> => {
        const wrapped = wrapExecShell(command, { ...(opts?.user ? { user: opts.user } : {}), ...(opts?.env ? { env: opts.env } : {}) })
        return transport.vm(vm, inVm(wrapped), {
          ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}),
          ...(opts?.onStdout ? { onStdout: opts.onStdout, onlyStream: opts.onlyStream === true } : {}),
          timeoutSeconds: opts?.timeoutSeconds ?? 120,
        })
      })

  /**
   * What became of one wake's main process: "alive"; "over" (it ended, and the VM is still that
   * wake's); "replaced" (the VM has been woken again since, or is being: it is another
   * instance's now). null: the VM didn't answer.
   */
  const mainState = async (vm: string, boot: string): Promise<"alive" | "over" | "replaced" | null> => {
    try {
      const out = await transport.vm(
        vm,
        // A pid on the disk says nothing once the VM was booted again (by exe.dev, say): the
        // launcher wrote which boot of the VM it runs in.
        `kernel=$(cut -d" " -f2 ${D}/launcher 2>/dev/null); if [ "$(cat ${D}/instance 2>/dev/null)" != ${sq(boot)} ]; then echo replaced; elif { [ -z "$kernel" ] || [ "$kernel" = "$(cat /proc/sys/kernel/random/boot_id)" ]; } && kill -0 "$(cat ${D}/main.pid 2>/dev/null)" 2>/dev/null; then echo alive; else echo over; fi`,
        { timeoutSeconds: 30 },
      )
      const state = out.stdout.trim()
      return state === "alive" || state === "over" || state === "replaced" ? state : null
    } catch {
      return null
    }
  }
  /** A VM that was just made or restarted takes a moment before it runs commands. The first one
   * it runs gives it the /dev links everything after expects (DEV_LINKS). */
  const waitUp = async (vm: string) => {
    for (let i = 0; ; i++) {
      try {
        if ((await transport.vm(vm, DEV_LINKS, { timeoutSeconds: 20 })).code === 0) return
      } catch (cause) {
        if (i >= 30) throw cause
      }
      await sleep(WAIT_UP_BACKOFF_MS[Math.min(i, WAIT_UP_BACKOFF_MS.length - 1)]!)
    }
  }

  const wrap = (
    vm: string,
    boot: string,
    tunnels: ReadonlyArray<{ readonly name: string; readonly peer: string }> = [],
    /** What `create` left going on while the sandbox boots: `up` is over only once it is. */
    more: { readonly rest?: Promise<unknown>; readonly streamBoot?: ProviderInstance["streamBoot"] } = {},
  ): ProviderInstance => {
    /** The port this one shared as the VM's own address. Not kept for longer than the instance is
     * held: another sbx may share another port of the VM, and a token would then lead there. */
    let sharedPort: number | undefined
    let sidecarsReady: Promise<void> | undefined
    const ensureSidecarsReady = () =>
      (sidecarsReady ??= (async () => {
        await more.rest
        if (!tunnels.length) return
        // The agent opens the sidecars' ports in the sandbox once each of them answers, and says so.
        const check = `for _ in $(seq 1 2400); do [ -e ${D}/tunnels.ready ] && exit 0; sleep 0.05; done; tail -n 3 /var/log/sbx-exe-agent.log; exit 1`
        const out = await transport.vm(vm, check, { timeoutSeconds: 150 })
        if (out.code !== 0) throw new SbxError({ message: `the ${tunnels.map((t) => t.name).join(", ")} sidecar of ${vm} did not come up: ${out.stdout.trim().split("\n").pop() ?? ""}` })
      })().catch((cause) => {
        sidecarsReady = undefined
        throw cause
      }))

    return {
      id: instanceId(vm, boot),
      exec: exec(vm, "exec"),
      alive: attempt("status", async () => {
        const state = await mainState(vm, boot)
        if (state !== null) return state === "alive"
        const found = await vmInfo(vm)
        if (found?.status === "running") throw new Error(`${vm} is running but doesn't answer`)
        return false
      }),
      ...(tunnels.length || more.rest ? { awaitSidecars: attempt("setup", ensureSidecarsReady) } : {}),
      ...(more.streamBoot ? { bundleDelivered: true, streamBoot: more.streamBoot } : {}),
      // The VM is its own snapshot: what is on its disk is what it wakes with.
      snapshot: attempt("snapshot", async () => {
        await quietly(transport.vm(vm, "sync", { timeoutSeconds: 60 }))
        return snapshotId(vm)
      }),
      terminate: attempt("pause", async () => {
        await pause(vm)
        await removeCompanions(vm)
      }),
      destroy: attempt("remove", () => removeAll(vm)),
      tunnelUrl: () => Effect.fail(new SbxError({ message: "the exe.dev provider has no public tunnels: exe.dev publishes one port of a VM" })),
      connectToken: (port, metadata) =>
        attempt("connect token", async () => {
          // exe.dev's proxy carries ports 3000 to 9999 by number, and one other port as the VM's own address.
          const numbered = port >= 3000 && port <= 9999
          if (!numbered && sharedPort !== port) {
            await lobby(`share port ${q(vm)} ${port}`)
            sharedPort = port
          }
          let context: unknown = metadata
          try {
            context = JSON.parse(metadata)
          } catch {
            // not JSON: it is passed as the text it is
          }
          const token = await transport.sign({ exp: Math.floor(Date.now() / 1000) + 3600, ctx: context }, vm)
          return { url: `https://${vm}.exe.xyz${numbered ? `:${port}` : ""}`, token, header: "X-Exedev-Authorization" }
        }),
      sidecarExec: (sidecar, command, opts) =>
        attempt(`exec in ${sidecar}`, async (): Promise<ExecResult> => {
          await ensureSidecarsReady()
          const found = (await companions(vm)).find((v) => v.vm_name.startsWith(`${vm}-${sidecar}-`) && v.status === "running")
          if (!found) throw new Error(`${vm} has no running ${sidecar} sidecar`)
          return transport.vm(found.vm_name, inVm(command), { ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}), timeoutSeconds: opts?.timeoutSeconds ?? 60 })
        }),
    }
  }

  /**
   * Run the script that starts an instance's main process. With `watch` the script goes on to
   * print the boot's states, over the same connection: `started` is when the main process runs,
   * and `streamBoot` gives the lines after that.
   */
  const startMain = (vm: string, script: string, watch: boolean): { readonly started: Promise<void>; readonly streamBoot?: ProviderInstance["streamBoot"] } => {
    const why = (out: { code: number; stdout: string; stderr: string }) =>
      new Error(`setting up ${vm} failed: ${(out.stderr || out.stdout).trim().split("\n").slice(-3).join(" | ").slice(-400) || `exit ${out.code}`}`)
    if (!watch) {
      return {
        started: transport.vm(vm, "bash -s", { stdin: script, timeoutSeconds: 120 }).then((out) => {
          if (out.code !== 0) throw why(out)
        }),
      }
    }
    let running = false
    let pending = ""
    let give: ((line: string) => void) | undefined
    const early: string[] = []
    let nowRunning: () => void
    const marked = new Promise<void>((resolve) => (nowRunning = resolve))
    const over = transport.vm(vm, "bash -s", {
      stdin: script,
      timeoutSeconds: BOOT_WATCH_SECONDS,
      onStdout: (text) => {
        pending += text
        for (let nl = pending.indexOf("\n"); nl >= 0; nl = pending.indexOf("\n")) {
          const line = pending.slice(0, nl)
          pending = pending.slice(nl + 1)
          if (line === STARTED) {
            running = true
            nowRunning()
          } else if (running && line) give ? give(line) : early.push(line)
        }
      },
    })
    over.catch(() => undefined)
    const started = Promise.race([
      marked,
      over.then((out) => {
        if (!running) throw why(out)
      }),
    ])
    return {
      started,
      streamBoot: (_payload, onLine) =>
        attempt("boot stream", async () => {
          let state = ""
          give = (line) => {
            if (line.startsWith("S:")) state = line.slice(2)
            onLine(line)
          }
          for (const line of early.splice(0)) give(line)
          // Cut off, or over without a last word: the engine goes on asking by itself.
          await over.catch(() => undefined)
          if (state === "ready") return { ok: true }
          if (state.startsWith("failed")) return { ok: false, error: state }
          return { ok: false, eof: true }
        }),
    }
  }

  /**
   * What a look inside a sandbox's VM says: seconds since the VM booted, whether an instance has
   * ever run in it (the launcher's mark, or what an instance leaves), and whether one runs now.
   */
  const PROBE = [
    "up=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)",
    `ran=0; if [ -e ${D}/launched ] || [ -e ${D}/instance ] || [ -d /var/lib/sbx ]; then ran=1; fi`,
    `now=0; if [ -r ${D}/launcher ]; then read -r pid kernel < ${D}/launcher; [ "$kernel" = "$(cat /proc/sys/kernel/random/boot_id)" ] && kill -0 "$pid" 2>/dev/null && now=1; elif kill -0 "$(cat ${D}/main.pid 2>/dev/null)" 2>/dev/null; then now=1; fi`,
    'echo "sbx-probe $up $ran $now"',
  ].join("; ")

  /**
   * Take away what an sbx that was stopped midway left at exe.dev. A VM there runs, and is paid
   * for, until something pauses it: one that a stopped `sbx up` had just made or woken would stay
   * up for good, with nothing recorded anywhere that says so. So every creation looks, and:
   *
   * - a sandbox VM of this profile that has been up for a while with no instance running in it is
   *   paused if one ever ran there (it is a sandbox, asleep from now), and removed if none did (a
   *   creation that never finished);
   * - a sidecar's VM with no sandbox awake next to it is removed;
   * - integrations of sbx's that are attached to nothing, and pause keys of VMs that are gone, go.
   *
   * It never touches `current`, a VM that is asleep, or anything made in the last few minutes.
   */
  const tidy = async (current: string) => {
    // Keys before VMs: a key seen here belongs to a VM that was made before the VMs are listed.
    const keys = await json<{ ssh_keys?: Array<{ name?: string; api_key_source?: string; added_at?: string }> }>("ssh-key list").catch(() => ({ ssh_keys: [] }))
    const [all, attached] = await Promise.all([vms(), integrations()])
    const old = (v: VmInfo) => (age(v) ?? 0) > ABANDONED_AFTER_SECONDS * 1000
    const awake = all.filter((v) => v.status === "running").map((v) => v.vm_name)
    const images = new Set(all.filter((v) => v.tags?.includes(templateTag)).map((v) => v.comment ?? ""))
    /** A copy of one of this profile's images that never got its tags: `cp` copies the comment. */
    const untagged = (v: VmInfo) => !v.tags?.length && !!v.comment?.includes(" ready ") && images.has(v.comment)
    const egressRe = new RegExp(`^${prefix}-e-[0-9a-f]{12}$`)
    const work: Array<Promise<unknown>> = []
    for (const v of all) {
      if (v.vm_name === current || sidecarOf(current).test(v.vm_name)) continue
      if (v.tags?.includes(`${prefix}-sidecar`) || (untagged(v) && SIDECAR_VM_RE.test(v.vm_name))) {
        const next = v.tags?.length ? v.tags.some((t) => awake.includes(t)) : awake.some((sandbox) => sidecarOf(sandbox).test(v.vm_name))
        if (!next && old(v)) {
          work.push(
            remove(v.vm_name)
              .then(() => removeIntegration(v.vm_name))
              .then(() => say(`removed ${v.vm_name} at exe.dev: a sidecar's VM with no sandbox awake next to it`)),
          )
        }
        continue
      }
      if (v.status !== "running" || !(v.tags?.includes(prefix) || (untagged(v) && SANDBOX_VM_RE.test(v.vm_name) && old(v)))) continue
      work.push(
        (async () => {
          const [, up, ran, now] = /sbx-probe (\d+) ([01]) ([01])/.exec((await transport.vm(v.vm_name, PROBE, { timeoutSeconds: 5 })).stdout) ?? []
          if (up === undefined || now === "1" || Number(up) < ABANDONED_AFTER_SECONDS) return
          if (ran === "1") {
            await pause(v.vm_name)
            await removeCompanions(v.vm_name)
            say(`paused ${v.vm_name} at exe.dev: it was up with no sandbox running in it (an sbx that woke it was stopped midway)`)
          } else {
            await removeAll(v.vm_name)
            say(`removed ${v.vm_name} at exe.dev: a VM for a sandbox that was never finished (the sbx making it was stopped midway)`)
          }
        })(),
      )
    }
    const names = new Set(all.map((v) => v.vm_name))
    for (const found of attached) {
      if (
        found.type === "http-proxy" &&
        found.comment?.startsWith("sbxctl:") &&
        !found.attachments?.length &&
        (egressRe.test(found.name) ||
          (found.name.endsWith("-pause") && !names.has(found.name.slice(0, -6))) ||
          (SIDECAR_VM_RE.test(found.name) && !names.has(found.name)))
      ) {
        work.push(removeIntegration(found.name))
      }
    }
    for (const key of keys.ssh_keys ?? []) {
      const owner = /^(sbx-[a-z0-9-]+-[0-9a-f]{6})-pause$/.exec(key.name ?? "")?.[1]
      const settled = key.added_at ? Date.now() - Date.parse(key.added_at) > ABANDONED_AFTER_SECONDS * 1000 : false
      if (owner && key.api_key_source && settled && !names.has(owner)) work.push(quietly(lobby(`ssh-key remove ${q(key.name!)}`)))
    }
    await Promise.allSettled(work)
  }

  const EXE_PREPARED_TAG = Symbol("exe-prepared")
  interface ExePrepared {
    readonly tag: typeof EXE_PREPARED_TAG
    readonly name: string
    readonly sides: string[]
  }

  const prepare = async (request: PrepareRequest, announce: (message: string) => void): Promise<PreparedInstance> => {
    const { spec } = request
    if (request.region) throw new SbxError({ message: "exe.dev places a VM in the region of its account or pool: take `region` out of the profile's sandbox settings (ssh exe.dev set-region changes the account's)" })
    if (spec.ports?.length || spec.inboundCidrs?.length) throw new SbxError({ message: "the exe.dev provider has no public tunnels" })
    for (const side of spec.sidecars) checkSidecar(side)
    let sharedVms: Promise<VmInfo[]> | undefined
    const getVms = () => (sharedVms ??= vms())
    const parsedSnap = request.baseSnapshotId ? parseId(request.baseSnapshotId) : null
    const [allVms, ...sides] = await Promise.all([
      parsedSnap ? getVms() : Promise.resolve(null),
      ...spec.sidecars.map((side) => template(side.image, announce, getVms)),
    ])
    if (parsedSnap && allVms && !allVms.some((v) => v.vm_name === parsedSnap.vm)) {
      throw new SbxError({ message: `the sandbox's VM ${parsedSnap.vm} is gone at exe.dev` })
    }
    const token: ExePrepared = { tag: EXE_PREPARED_TAG, name: request.name, sides }
    return { token, release: Effect.void }
  }

  const create = async (request: CreateRequest, announce: (message: string) => void): Promise<ProviderInstance> => {
    const { spec } = request
    if (request.region) throw new SbxError({ message: "exe.dev places a VM in the region of its account or pool: take `region` out of the profile's sandbox settings (ssh exe.dev set-region changes the account's)" })
    if (spec.ports?.length || spec.inboundCidrs?.length) throw new SbxError({ message: "the exe.dev provider has no public tunnels" })
    for (const side of spec.sidecars) checkSidecar(side)
    const cpu = Math.max(1, Math.ceil(request.cpu))
    const gigabytes = Math.max(2, Math.ceil(request.memoryMiB / 1024))
    const boot = rand(4)
    const label = `sbx sandbox ${request.name.replace(/^sbx-/, "")}`
    let sharedVms: Promise<VmInfo[]> | undefined
    const getVms = () => (sharedVms ??= vms())
    let vm: string
    let fresh = false
    let labelled = false
    let key: ReturnType<typeof pauseKey> | undefined
    const listed = integrations()
    listed.catch(() => undefined)
    /** The image VM of each sidecar. */
    let sides: string[]
    let startTargetReady: () => void
    let targetFailed: (cause: unknown) => void
    const targetReady = new Promise<void>((resolve, reject) => {
      startTargetReady = resolve
      targetFailed = reject
    })
    targetReady.catch(() => undefined)
    let awaitTargetOp: Promise<void>

    if ("snapshot" in request.image) {
      const parsed = parseId(request.image.snapshot)
      if (!parsed) throw new SbxError({ message: `${request.image.snapshot} is not an exe.dev VM: this sandbox was made with another provider, and wakes with that one` })
      vm = parsed.vm
      const tok = request.prepared?.token as Partial<ExePrepared> | undefined
      const matchingPrepared =
        tok && tok.tag === EXE_PREPARED_TAG && tok.name === request.name && Array.isArray(tok.sides) && tok.sides.length === spec.sidecars.length
          ? tok.sides
          : null
      const [allVms, ...images] = await Promise.all([
        getVms(),
        ...(matchingPrepared ? [] : spec.sidecars.map((side) => template(side.image, announce, getVms))),
      ])
      const found = allVms.find((v) => v.vm_name === vm) ?? null
      if (!found) throw new SbxError({ message: `the sandbox's VM ${vm} is gone at exe.dev` })
      sides = matchingPrepared ? [...matchingPrepared] : images
      labelled = found.comment === label
      const sidecarRe = sidecarOf(vm)
      const staleCompanions = allVms.filter((v) => v.vm_name !== vm && (v.tags?.includes(vm) || (!v.tags?.length && sidecarRe.test(v.vm_name)))).map((v) => v.vm_name)
      const needsResize = found.allocated_cpus !== cpu || found.memory_capacity_bytes !== gigabytes * 1024 ** 3
      awaitTargetOp = (async () => {
        await Promise.all([
          transport.closeVm?.(vm),
          staleCompanions.length ? removeCompanions(vm, staleCompanions) : undefined,
          needsResize ? lobby(`resize ${q(vm)} --cpu=${cpu} --memory=${gigabytes}GB`) : undefined,
        ])
        // A cold boot, as every wake is: nothing of the last one keeps running, and the clock is right.
        await lobby(`restart ${q(vm)}`)
        startTargetReady!()
      })()
    } else {
      // The images first, and at once: nothing is made for the sandbox until they are all there.
      const imgSpec = request.image.spec
      const [source, ...images] = await Promise.all([
        template(imgSpec, announce, getVms),
        ...spec.sidecars.map((side) => template(side.image, announce, getVms)),
      ])
      sides = images
      vm = `${request.name}-${rand(3)}`
      // The key a sandbox pauses itself with takes exe.dev as long as the copy does, and is for a
      // tag, which needs no VM yet.
      key = pauseKey(vm)
      key.catch(() => undefined)
      const cpVm = (src: string) =>
        lobby(`cp ${q(src)} ${q(vm)} --copy-tags=false --cpu=${cpu} --memory=${gigabytes}GB ${options.disk ? `--disk=${q(options.disk)}` : ""} ${sandboxPlacement.join(" ")} --json`).catch((cause) => {
          if (/standalone/i.test(message(cause))) throw new SbxError({ message: `exe.dev would not make a standalone VM (${message(cause)}): allow them for the team (ssh exe.dev team settings standalone all-users), or run sandboxes in a pool (placement = "pool")` })
          throw cause
        })
      awaitTargetOp = (async () => {
        try {
          await cpVm(source!)
        } catch (cause) {
          if (!notFound(cause)) throw cause
          evictTemplate(imgSpec)
          sharedVms = undefined
          const freshSource = await template(imgSpec, announce, getVms)
          await cpVm(freshSource)
        }
        fresh = true
        startTargetReady!()
      })()
    }

    // What waits for the sandbox's VM must hear that there will be none, or it waits for good.
    awaitTargetOp.catch(targetFailed!)
    const tidying = tidy(vm).catch(() => undefined)
    const sidecars = spec.sidecars.map((side, i) =>
      startSidecar(
        vm,
        side,
        sides[i]!,
        () => {
          evictTemplate(side.image)
          sharedVms = undefined
          return template(side.image, announce, getVms)
        },
        () => targetReady,
      ),
    )
    let pausing: Promise<void> | undefined
    try {
      await awaitTargetOp
      const setupPromise = listed.then((existing) => {
        // Only wanted when the sandbox puts itself to sleep: it is made while the sandbox boots.
        pausing = pauseIntegration(vm, existing, key)
        pausing.catch(() => undefined)
        return Promise.all([egress(vm, spec.egress, existing), llm(vm, existing)]).then(([rules]) => rules)
      })
      // An integration answers from the moment `integrations add` (or `attach`) has. A VM that
      // asks for one before that is refused, and goes on being refused for a minute or so: so
      // everything the VM's agent may ask for is attached before the agent starts, and nothing
      // has to be waited out after it (measured 2026-12-24).
      const [routed] = await Promise.all([
        setupPromise,
        waitUp(vm),
        // Its tags at once: a VM that says whose it is can be found again, whatever becomes of this sbx.
        fresh ? tag(vm, prefix, vm) : undefined,
        labelled ? undefined : lobby(`comment ${q(vm)} ${q(label)}`),
        ...sidecars.map((s) => s.attached),
      ])
      const tunnels = spec.sidecars.map((side, i) => ({ name: side.name, listen: sidecarIp(i), ports: side.ports!, peer: `${sidecars[i]!.name}.int.exe.xyz` }))
      const agent = Object.keys(routed.routes).length > 0 || tunnels.length > 0
      const hosts = [
        ...(Object.keys(routed.routes).length ? [`${INTERCEPT_IP} ${Object.keys(routed.routes).join(" ")} # sbx-exe`] : []),
        ...tunnels.map((t) => `${t.listen} ${t.name} # sbx-exe`),
      ]
      // The guest bundle, when the engine has given it and the main command waits for it: in the
      // same trip, so that the sandbox boots as soon as it is there.
      const flag = /\/run\/sbx\/go-[A-Za-z0-9._-]+/.exec(request.command.join(" "))?.[0]
      const bundle = flag ? await request.getCompactBundle?.() : undefined
      const files: ReadonlyArray<readonly [string, string, string?]> = [
        ["/opt/sbx-exe/guest.py", guestPy, "700"],
        ["/opt/sbx-exe/launch.sh", launchSh, "700"],
        // The environment of the instance: what its main process and every command run in it see.
        [`${D}/env`, envFile({ ...spec.env, SBX_CONNECT_METADATA_HEADER: "X-Exedev-Token-Ctx" })],
        [`${D}/boot`, envFile({ ROLE: "sandbox", VM: vm, BOOT: boot, PAUSE_URL: pauseUrlOf(vm), COMPANIONS: sidecars.map((s) => s.name).join(" ") })],
        [
          `${D}/agent.json`,
          JSON.stringify({
            intercept: { listen: INTERCEPT_IP, routes: routed.routes },
            tunnels,
            ca: `${D}/ca`,
            ready: `${D}/agent.ready`,
              tunnelsReady: `${D}/tunnels.ready`,
          }),
        ],
      ]
      const prepare = [
        `rm -f ${D}/main.pid ${D}/instance ${D}/agent.ready ${D}/tunnels.ready`,
        "sed -i '/# sbx-exe$/d' /etc/hosts",
        ...hosts.map((line) => `echo ${sq(line)} >> /etc/hosts`),
        ...(agent
          ? [
              `(setsid nohup python3 /opt/sbx-exe/guest.py agent ${D}/agent.json >>/var/log/sbx-exe-agent.log 2>&1 &)`,
              `for _ in $(seq 1 300); do [ -e ${D}/agent.ready ] && break; sleep 0.02; done`,
              `[ -e ${D}/agent.ready ] || { echo "the agent did not start:"; tail -n 5 /var/log/sbx-exe-agent.log; exit 1; }`,
            ]
          : []),
      ]
      const launch = [
        // The upload's umask is for its files: what boots from here has the usual one.
        "umask 022",
        `(setsid nohup /opt/sbx-exe/launch.sh ${request.command.map(sq).join(" ")} </dev/null >/dev/null 2>&1 &)`,
        `_up=0; for _ in $(seq 1 500); do [ "$(cat ${D}/instance 2>/dev/null)" = ${sq(boot)} ] && { _up=1; break; }; sleep 0.02; done`,
        `[ "$_up" = 1 ] || { tail -n 5 /var/log/sbx-exe.log; exit 1; }`,
      ]
      const script = [
        uploadScript(new Map(files.map(([path, content, mode]) => [path, { content, mode: mode ?? "600" }]))).trimEnd(),
        ...prepare,
        ...(bundle && flag ? ["rm -rf /run/sbx/* 2>/dev/null || true", "mkdir -p /run/sbx", ...unpackCompact(bundle), `touch ${sq(flag)}`] : []),
        ...launch,
        ...(bundle ? [`echo ${STARTED}`, ...WATCH_BOOT] : []),
      ].join("\n") + "\n"
      const run = startMain(vm, script, Boolean(bundle))
      await run.started
      const rest = Promise.all([pausing, ...sidecars.map((s) => s.ready), within(tidying, TIDY_GRACE_MS)])
      rest.catch(() => undefined)
      return wrap(vm, boot, tunnels.map((t) => ({ name: t.name, peer: t.peer })), { rest, ...(run.streamBoot ? { streamBoot: run.streamBoot } : {}) })
    } catch (cause) {
      // Nothing half-made is left running: a new sandbox's VM goes, a woken one sleeps again. What
      // is still being made for it first ends, so that it is there to be taken away.
      await Promise.allSettled([key, pausing, ...sidecars.map((s) => s.ready)])
      await (fresh ? removeAll(vm) : pause(vm).then(() => removeCompanions(vm))).catch(() => undefined)
      throw cause
    }
  }

  const exitSnapshot = async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
    const parsed = parseId(id)
    if (!parsed?.boot) return { none: "it is not an exe.dev instance" }
    const { vm, boot } = parsed
    const deadline = Date.now() + waitSeconds * 1000
    for (;;) {
      const found = await vmInfo(vm)
      if (!found) return { none: "its VM is gone" }
      if (found.status === "running") {
        const state = await mainState(vm, boot)
        if (state === "replaced") throw new Error(`${vm} has been woken again since: it runs another instance now`)
        // Its main process ended and the VM could not have itself paused: do that now.
        if (state === "over") await pause(vm)
        if (state === "over" || (await vmInfo(vm))?.status !== "running") {
          await removeCompanions(vm)
          return { snapshot: snapshotId(vm) }
        }
      } else {
        // Paused: by itself, with its sidecars' VMs, which are of no use any more.
        await removeCompanions(vm)
        return { snapshot: snapshotId(vm) }
      }
      if (Date.now() >= deadline) throw new Error(`${vm} is still running`)
      await sleep(Math.min(3000, Math.max(200, deadline - Date.now())))
    }
  }

  const service: SandboxProviderShape = {
    name: "exe",
    description,
    app,
    capabilities: CAPABILITIES,
    // A VM runs until it is paused.
    lifetimeLimit: false,
    check: attempt("credentials", async () => void (await lobby("whoami --json"))),
    prepare: (request, { announceBuild }) => attempt("prepare", () => prepare(request, announceBuild)),
    create: (request, { announceBuild }) => attempt("create", () => create(request, announceBuild)),
    find: (id) =>
      attempt("find", async () => {
        const parsed = parseId(id)
        if (!parsed?.boot) return null
        const found = await vmInfo(parsed.vm)
        if (found?.status !== "running") return null
        return (await mainState(parsed.vm, parsed.boot)) === "alive" ? wrap(parsed.vm, parsed.boot) : null
      }),
    deleteSnapshot: (id) =>
      attempt("remove", async () => {
        const parsed = parseId(id)
        if (!parsed) throw new Error(`${id} is not an exe.dev VM`)
        await removeAll(parsed.vm)
      }),
    exitSnapshot: (id, { waitSeconds }) => attempt("exit snapshot", () => exitSnapshot(id, waitSeconds)),
    // The VM an instance leaves is the sandbox's one snapshot: there is never one to throw away.
    discardExitSnapshot: () => Effect.void,
    hasSecret: (name) => attempt(`secret ${name}`, () => vaultCall<boolean>({ op: "secret.has", name })),
    putSecret: (name, values) => attempt(`secret ${name}`, () => vaultCall<null>({ op: "secret.put", name, values }).then(() => undefined)),
    deleteSecret: (name) => attempt(`removing secret ${name}`, () => vaultCall<boolean>({ op: "secret.delete", name })),
    readSecret: (name) => attempt(`reading secret ${name}`, () => secretValues(name)),
    identity: (sidecar) =>
      attempt("identity", async () => {
        const [id, who] = await Promise.all([identityIntegration(sidecar), json<{ email?: string }>("whoami")])
        return { issuer: id.issuer, audience: "sts.amazonaws.com", subjects: [id.subject], account: `exe.dev account ${who.email ?? "(unknown)"}, identity integration ${id.name}` }
      }),
  }
  const secret = keySecret(options)
  const credentials = options.sshKey ? `key ${options.sshKey}` : secret ? describeSecret(secret) : undefined
  return { kind: "provider", name: "exe", description, ...(credentials ? { credentials } : {}), layer: Layer.succeed(SandboxProvider, service) }
}

/** exe.dev as a profile's sandbox provider: `provider: exe({ sshKey: "~/.ssh/exe_dev" })`. */
export const exe = (options: ExeOptions = {}): ProviderDefinition => {
  if (!options.sshKey && !keySecret(options)) throw new SbxError({ message: "exe: needs a key of your exe.dev account: sshKey (a private key file), or secret (a secret of a secret provider, with the key as ssh_key)" })
  return exeWith(options, makeTransport(options))
}
