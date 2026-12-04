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
 * - secrets and the registry of shared sandboxes: a small VM that nothing can reach but the
 *   holder of the profile's key (guest/vault.py).
 *
 * Not there: public tunnels (exe.dev publishes one port of a VM, not several).
 */
import { createHash, randomBytes } from "node:crypto"
import { Effect, Layer } from "effect"
import { uploadScript } from "../../core/guest.ts"
import { say, sleep as hostSleep, sq } from "../../core/host.ts"
import { orderedSteps } from "../../core/image.ts"
import type { Capability, EgressRule, ExecResult, ImageSpec, SidecarSpec } from "../../core/plugin.ts"
import { SandboxProvider, SbxError, type CreateRequest, type ExitSnapshot, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"
import { makeTransport, type ExeCredentials, type ExeTransport } from "./client.ts"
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

const CAPABILITIES: ReadonlySet<Capability> = new Set(["snapshots", "runtime.vm", "secrets", "registry", "egress.headerInjection", "sidecars", "sidecars.identity", "connectTokens"])

const APP_RE = /^[a-z0-9][a-z0-9-]{0,20}$/
const D = "/var/lib/sbx-exe"
/** What a Docker image usually sets, and what programs installed under /usr/local need. */
const IMAGE_ENV = { PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LANG: "C.UTF-8" }
/** The loopback addresses the agent listens on: one for intercepted domains, one per sidecar. */
const INTERCEPT_IP = "127.77.0.1"
const sidecarIp = (index: number) => `127.77.1.${index + 1}`
/** The port a sidecar VM's relay listens on, behind exe.dev's proxy. */
const RELAY_PORT = 8000

const rand = (bytes: number) => randomBytes(bytes).toString("hex")
const sha = (text: string, length: number) => createHash("sha256").update(text).digest("hex").slice(0, length)
/** One argument of a lobby command, which exe.dev splits the way a shell would. */
const q = (value: string) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value) ? value : sq(value))
const message = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)
const notFound = (cause: unknown) => /not found|no such|does not exist/i.test(message(cause))
const envFile = (env: Readonly<Record<string, string>>) => Object.entries(env).map(([k, v]) => `${k}=${sq(v)}\n`).join("")

interface VmInfo {
  readonly vm_name: string
  readonly status: string
  readonly tags?: ReadonlyArray<string>
  readonly comment?: string
  readonly allocated_cpus?: number
  readonly memory_capacity_bytes?: number
}

interface IntegrationInfo {
  readonly name: string
  readonly type: string
  readonly attachments?: ReadonlyArray<string> | null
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
  const lobby = (command: string, input?: string) => transport.lobby(command, input === undefined ? {} : { input })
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
  /** One after the other: two tags set at the same moment can lose one. */
  const tag = async (vm: string, ...tags: string[]) => {
    for (const t of tags) await lobby(`tag ${q(vm)} ${q(t)}`)
  }
  const pause = (vm: string) =>
    lobby(`pause ${q(vm)}`).then(
      () => undefined,
      (cause) => {
        if (!/paused|not running|not found/i.test(message(cause))) throw cause
      },
    )
  const remove = (vm: string) => quietly(lobby(`rm ${q(vm)}`))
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
  const pauseIntegration = async (vm: string) => {
    const name = `${vm}-pause`
    const found = await integration(name)
    if (!found) {
      await quietly(lobby(`ssh-key remove ${q(name)}`))
      const made = await json<{ token: string }>(`ssh-key generate-api-key --label=${q(name)} --tag=${q(vm)} --cmds=pause --exp=never`)
      await lobby(`integrations add http-proxy --name=${q(name)} --target=https://exe.dev/ --bearer=- --attach=vm:${q(vm)} --comment=${q("sbxctl: lets this sandbox pause itself")}`, made.token)
    } else if (!found.attachments?.includes(`vm:${vm}`)) {
      await lobby(`integrations attach ${q(name)} vm:${q(vm)}`)
    }
    return `https://${name}.int.exe.xyz/exec`
  }

  // ---------------------------------------------------------------- the vault

  let vaultFound: Promise<string> | undefined
  const vaultScript = `/opt/sbx-vault/vault-${sha(vaultPy, 10)}.py`
  const vault = () =>
    (vaultFound ??= (async () => {
      const mine = `${prefix}-vault`
      const existing = (all: ReadonlyArray<VmInfo>) => all.filter((v) => v.tags?.includes(mine)).sort((a, b) => a.vm_name.localeCompare(b.vm_name))[0]
      let found = existing(await vms())
      if (!found) {
        const name = `${mine}-${rand(3)}`
        say(`creating ${description}'s vault for secrets and shared sandboxes (${name})`)
        await lobby(`new --name=${q(name)} --image=python:3.12-slim-bookworm --cpu=1 --memory=2GB --no-email --egress=integrations --tag=${q(mine)} --comment=${q("sbxctl vault: secrets and shared sandboxes")} ${helperPlacement.join(" ")} --json`)
        // Two people may have made one at the same moment: everyone settles on the same one.
        found = existing(await vms())
        if (found && found.vm_name !== name) await remove(name)
        if (!found) throw new Error("the vault VM is not listed after creating it")
      }
      if (found.status === "paused") await lobby(`resume ${q(found.vm_name)}`)
      await waitUp(found.vm_name)
      return found.vm_name
    })().catch((cause) => {
      vaultFound = undefined
      throw cause
    }))
  const vaultCall = async <A>(request: Record<string, unknown>): Promise<A> => {
    const vm = await vault()
    const ask = () => transport.vm(vm, `python3 ${vaultScript}`, { stdin: JSON.stringify(request), timeoutSeconds: 60 })
    let out = await ask()
    if (out.code !== 0 && /No such file|can't open file/.test(out.stderr)) {
      await put(vm, [[vaultScript, vaultPy, "700"]], "")
      out = await ask()
    }
    if (out.code !== 0) throw new Error(`the vault (${vm}) failed: ${out.stderr.trim().split("\n").pop()?.slice(-300) ?? `exit ${out.code}`}`)
    return (JSON.parse(out.stdout) as { ok: A }).ok
  }
  const secretValues = async (name: string) => {
    const values = await vaultCall<Record<string, string> | null>({ op: "secret.get", name })
    if (!values) throw new SbxError({ message: `${description} has no secret named ${name}` })
    return values
  }

  // ---------------------------------------------------------------- images

  const templateTag = `${prefix}-image`
  const building = new Map<string, Promise<string>>()
  /** The paused VM that holds an image: found by what it was built from, or built now. */
  const template = (spec: ImageSpec, announce: (message: string) => void): Promise<string> => {
    const script = buildScript(spec)
    const hash = sha(`${spec.base}\n${script}`, 16)
    const known = building.get(hash)
    if (known) return known
    const made = (async () => {
      const all = (await vms()).filter((v) => v.tags?.includes(templateTag))
      const ready = all.filter((v) => v.comment?.startsWith(`sbx-image ${hash} ready`)).sort((a, b) => (b.comment ?? "").localeCompare(a.comment ?? ""))[0]
      if (ready) return ready.vm_name
      const name = `${prefix}-img-${rand(4)}`
      announce("building the image in a VM at exe.dev (a few minutes, once per image)")
      await lobby(`new --name=${q(name)} --image=${q(spec.base)} --cpu=2 --memory=4GB ${options.disk ? `--disk=${q(options.disk)}` : ""} --no-email --tag=${q(templateTag)} --comment=${q(`sbx-image ${hash} building`)} ${helperPlacement.join(" ")} --json`)
      try {
        await waitUp(name)
        const out = await transport.vm(name, "bash -s", { stdin: script, timeoutSeconds: 3600 })
        if (out.code !== 0 || !out.stdout.includes("sbx-build: done")) {
          const tail = out.stdout.trim().split("\n").slice(-12).join("\n")
          throw new SbxError({ message: `building the image failed:\n${tail || out.stderr.trim().slice(-600)}` })
        }
        await pause(name)
        await lobby(`comment ${q(name)} ${q(`sbx-image ${hash} ready ${new Date().toISOString()}`)}`)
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
      return name
    })()
    building.set(hash, made)
    made.catch(() => building.delete(hash))
    return made
  }

  // ---------------------------------------------------------------- what is next to a sandbox's VM

  /** The VMs of a sandbox's sidecars: tagged with the sandbox VM's name. */
  const companions = async (vm: string) => (await vms()).filter((v) => v.vm_name !== vm && v.tags?.includes(vm))
  const removeCompanions = async (vm: string) => {
    for (const companion of await companions(vm)) {
      await remove(companion.vm_name)
      await removeIntegration(companion.vm_name)
    }
  }
  /** Everything a sandbox has at exe.dev, removed. Fine to run twice. */
  const removeAll = async (vm: string) => {
    await removeCompanions(vm)
    await remove(vm)
    await removeIntegration(`${vm}-pause`)
    await quietly(lobby(`ssh-key remove ${q(`${vm}-pause`)}`))
    // Egress rules nothing uses any more: exe.dev dropped this VM from them when it went.
    for (const found of await integrations().catch(() => [] as IntegrationInfo[])) {
      if (found.name.startsWith(`${prefix}-e-`) && !found.attachments?.length) await removeIntegration(found.name)
    }
  }

  /** One integration per domain that adds the rules' headers, attached to this VM. Returns
   * domain -> the integration's host name, and whether anything was newly attached. */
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
    let attached = false
    for (const [domain, headers] of byDomain) {
      const name = `${prefix}-e-${sha(JSON.stringify([domain, headers]), 12)}`
      const found = existing.find((i) => i.name === name)
      if (!found) {
        // In the request's body: these header values are the secrets.
        await transport.lobbyPrivately(
          `integrations add http-proxy --name=${q(name)} --target=https://${q(domain)}/ ${headers.map(([k, v]) => `--header=${sq(`${k}:${v}`)}`).join(" ")} --attach=vm:${q(vm)} --comment=${q(`sbxctl: headers for ${domain}`)}`,
          "integrations add",
        )
        attached = true
      } else if (!found.attachments?.includes(`vm:${vm}`)) {
        await lobby(`integrations attach ${q(name)} vm:${q(vm)}`)
        attached = true
      }
      routes[domain] = `${name}.int.exe.xyz`
    }
    return { routes, attached }
  }

  /** The identity integration of a profile's sidecar named `sidecar`: made on first use. */
  const identityIntegration = async (sidecar: string) => {
    const name = `${prefix}-${sidecar}-id`
    const found = (await integration(name)) ?? (await json<IntegrationInfo>(`integrations add wif --name=${q(name)} --audience=sts.amazonaws.com --comment=${q(`sbxctl: identity of the ${sidecar} sidecars`)}`))
    if (!found.issuer || !found.subject) throw new Error(`the identity integration ${name} has no issuer and subject`)
    return { name, issuer: found.issuer, subject: found.subject }
  }

  /** A sidecar: a VM of its own next to the sandbox's, for this wake. */
  const startSidecar = async (vm: string, side: SidecarSpec, announce: (message: string) => void) => {
    if (!/^[a-z0-9][a-z0-9-]{0,11}$/.test(side.name)) throw new SbxError({ message: `exe.dev: a sidecar's name is lowercase letters, digits and dashes (max 12), not ${JSON.stringify(side.name)}` })
    if (!side.ports?.length) throw new SbxError({ message: `exe.dev: the ${side.name} sidecar names no ports; a sidecar here is a VM of its own, and the provider carries the sandbox's connections to the ports it names` })
    const source = await template(side.image, announce)
    const name = `${vm}-${side.name}-${rand(2)}`
    const gigabytes = Math.max(2, Math.ceil(side.memoryMiB / 1024))
    await lobby(`cp ${q(source)} ${q(name)} --copy-tags=false --cpu=1 --memory=${gigabytes}GB ${helperPlacement.join(" ")} --json`)
    await waitUp(name)
    const env: Record<string, string> = { ...side.env }
    for (const secret of side.secrets ?? []) Object.assign(env, await secretValues(secret))
    const starts = [`(setsid nohup python3 /opt/sbx-exe/guest.py relay ${D}/relay.json >>/var/log/sbx-exe-relay.log 2>&1 &)`]
    const work: Array<Promise<unknown>> = [
      tag(name, `${prefix}-sidecar`, vm),
      lobby(`integrations add http-proxy --name=${q(name)} --target=https://${q(name)}.exe.xyz:${RELAY_PORT}/ --peer --attach=vm:${q(vm)} --comment=${q(`sbxctl: ${vm} to its ${side.name} sidecar`)}`),
    ]
    if (side.identityToken) {
      const id = await identityIntegration(side.name)
      work.push(lobby(`integrations attach ${q(id.name)} vm:${q(name)}`))
      env.SBX_IDENTITY_TOKEN_FILE = `${D}/identity-token`
      starts.push(`(setsid nohup python3 /opt/sbx-exe/guest.py identity https://${id.name}.int.exe.xyz/token ${D}/identity-token >>/var/log/sbx-exe-identity.log 2>&1 &)`)
    }
    await Promise.all(work)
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
    return name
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
  const exec = (vm: string, what: string) => (command: string, opts?: { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void }) =>
    attempt(
      what,
      (): Promise<ExecResult> =>
        transport.vm(vm, inVm(command), {
          ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}),
          ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
          timeoutSeconds: opts?.timeoutSeconds ?? 120,
        }))

  /**
   * What became of one wake's main process: "alive"; "over" (it ended, and the VM is still that
   * wake's); "replaced" (the VM has been woken again since, or is being: it is another
   * instance's now). null: the VM didn't answer.
   */
  const mainState = async (vm: string, boot: string): Promise<"alive" | "over" | "replaced" | null> => {
    try {
      const out = await transport.vm(
        vm,
        `if [ "$(cat ${D}/instance 2>/dev/null)" != ${sq(boot)} ]; then echo replaced; elif kill -0 "$(cat ${D}/main.pid 2>/dev/null)" 2>/dev/null; then echo alive; else echo over; fi`,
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
      await sleep(1000)
    }
  }

  const sharedPorts = new Map<string, number>()
  const wrap = (vm: string, boot: string): ProviderInstance => ({
    id: instanceId(vm, boot),
    exec: exec(vm, "exec"),
    alive: attempt("status", async () => {
      const state = await mainState(vm, boot)
      if (state !== null) return state === "alive"
      const found = await vmInfo(vm)
      if (found?.status === "running") throw new Error(`${vm} is running but doesn't answer`)
      return false
    }),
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
        if (!numbered && sharedPorts.get(vm) !== port) {
          await lobby(`share port ${q(vm)} ${port}`)
          sharedPorts.set(vm, port)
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
        const found = (await companions(vm)).find((v) => v.vm_name.startsWith(`${vm}-${sidecar}-`) && v.status === "running")
        if (!found) throw new Error(`${vm} has no running ${sidecar} sidecar`)
        return transport.vm(found.vm_name, inVm(command), { ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}), timeoutSeconds: opts?.timeoutSeconds ?? 60 })
      }),
  })

  const create = async (request: CreateRequest, announce: (message: string) => void): Promise<ProviderInstance> => {
    const { spec } = request
    if (request.region) throw new SbxError({ message: "exe.dev places a VM in the region of its account or pool: take `region` out of the profile's sandbox settings (ssh exe.dev set-region changes the account's)" })
    if (spec.ports?.length || spec.inboundCidrs?.length) throw new SbxError({ message: "the exe.dev provider has no public tunnels" })
    const cpu = Math.max(1, Math.ceil(request.cpu))
    const gigabytes = Math.max(2, Math.ceil(request.memoryMiB / 1024))
    const boot = rand(4)
    let vm: string
    let fresh = false
    if ("snapshot" in request.image) {
      const parsed = parseId(request.image.snapshot)
      if (!parsed) throw new SbxError({ message: `${request.image.snapshot} is not an exe.dev VM: this sandbox was made with another provider, and wakes with that one` })
      vm = parsed.vm
      const found = await vmInfo(vm)
      if (!found) throw new SbxError({ message: `the sandbox's VM ${vm} is gone at exe.dev` })
      if (found.allocated_cpus !== cpu || found.memory_capacity_bytes !== gigabytes * 1024 ** 3) await lobby(`resize ${q(vm)} --cpu=${cpu} --memory=${gigabytes}GB`)
      // A cold boot, as every wake is: nothing of the last one keeps running, and the clock is right.
      await removeCompanions(vm)
      await lobby(`restart ${q(vm)}`)
      await waitUp(vm)
    } else {
      const source = await template(request.image.spec, announce)
      vm = `${request.name}-${rand(3)}`
      fresh = true
      await lobby(`cp ${q(source)} ${q(vm)} --copy-tags=false --cpu=${cpu} --memory=${gigabytes}GB ${options.disk ? `--disk=${q(options.disk)}` : ""} ${sandboxPlacement.join(" ")} --json`).catch((cause) => {
        if (/standalone/i.test(message(cause))) throw new SbxError({ message: `exe.dev would not make a standalone VM (${message(cause)}): allow them for the team (ssh exe.dev team settings standalone all-users), or run sandboxes in a pool (placement = "pool")` })
        throw cause
      })
      await waitUp(vm)
    }
    try {
      if (fresh) await tag(vm, prefix, vm)
      const existing = await integrations()
      const attachedAt = Date.now()
      const [pauseUrl, routed, sidecars] = await Promise.all([
        pauseIntegration(vm),
        egress(vm, spec.egress, existing),
        Promise.all(spec.sidecars.map((side) => startSidecar(vm, side, announce))),
        llm(vm, existing),
      ])
      const tunnels = spec.sidecars.map((side, i) => ({ name: side.name, listen: sidecarIp(i), ports: side.ports!, peer: `${sidecars[i]}.int.exe.xyz` }))
      const agent = Object.keys(routed.routes).length > 0 || tunnels.length > 0
      const hosts = [
        ...(Object.keys(routed.routes).length ? [`${INTERCEPT_IP} ${Object.keys(routed.routes).join(" ")} # sbx-exe`] : []),
        ...tunnels.map((t) => `${t.listen} ${t.name} # sbx-exe`),
      ]
      await put(
        vm,
        [
          ["/opt/sbx-exe/guest.py", guestPy, "700"],
          ["/opt/sbx-exe/launch.sh", launchSh, "700"],
          // The environment of the instance: what its main process and every command run in it see.
          [`${D}/env`, envFile({ ...spec.env, SBX_CONNECT_METADATA_HEADER: "X-Exedev-Token-Ctx" })],
          [`${D}/boot`, envFile({ ROLE: "sandbox", VM: vm, BOOT: boot, PAUSE_URL: pauseUrl, COMPANIONS: sidecars.join(" ") })],
          [`${D}/agent.json`, JSON.stringify({ intercept: { listen: INTERCEPT_IP, routes: routed.routes }, tunnels, ca: `${D}/ca`, ready: `${D}/agent.ready` })],
        ],
        [
          `rm -f ${D}/main.pid ${D}/instance ${D}/agent.ready`,
          "sed -i '/# sbx-exe$/d' /etc/hosts",
          ...hosts.map((line) => `echo ${sq(line)} >> /etc/hosts`),
          ...(agent
            ? [
                `(setsid nohup python3 /opt/sbx-exe/guest.py agent ${D}/agent.json >>/var/log/sbx-exe-agent.log 2>&1 &)`,
                `for _ in $(seq 1 150); do [ -e ${D}/agent.ready ] && break; sleep 0.1; done`,
                `[ -e ${D}/agent.ready ] || { echo "the agent did not start:"; tail -n 5 /var/log/sbx-exe-agent.log; exit 1; }`,
              ]
            : []),
        ].join("\n") + "\n",
      )
      // An integration answers a few seconds after it is attached, and a VM that asks before
      // that is told no for the next minute: let it settle before anything in the VM uses one.
      if (routed.attached || sidecars.length) await sleep(Math.max(0, 6000 - (Date.now() - attachedAt)))
      for (const tunnel of tunnels) {
        const check = `python3 -c ${sq(`import urllib.request,sys\ntry:\n    urllib.request.urlopen("https://${tunnel.peer}/healthz", timeout=10).read()\nexcept Exception as e:\n    sys.exit(str(e))`)}`
        let last = ""
        for (let i = 0; i < 40; i++) {
          const out = await transport.vm(vm, check, { timeoutSeconds: 30 })
          if (out.code === 0) break
          last = out.stderr.trim().split("\n").pop() ?? ""
          if (i === 39) throw new SbxError({ message: `the ${tunnel.name} sidecar of ${vm} did not come up: ${last}` })
          await sleep(3000)
        }
      }
      const started = await transport.vm(
        vm,
        `(setsid nohup /opt/sbx-exe/launch.sh ${request.command.map(sq).join(" ")} >/dev/null 2>&1 &); for _ in $(seq 1 100); do [ "$(cat ${D}/instance 2>/dev/null)" = ${sq(boot)} ] && exit 0; sleep 0.1; done; tail -n 5 /var/log/sbx-exe.log; exit 1`,
        { timeoutSeconds: 60 },
      )
      if (started.code !== 0) throw new Error(`the main process did not start in ${vm}: ${started.stdout.trim().slice(-300)}`)
      return wrap(vm, boot)
    } catch (cause) {
      // Nothing half-made is left running: a new sandbox's VM goes, a woken one sleeps again.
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
    kv: {
      list: (keyPrefix) => attempt("registry", () => vaultCall<ReadonlyArray<{ key: string; value: string }>>({ op: "kv.list", prefix: keyPrefix })),
      get: (key) => attempt("registry", () => vaultCall<string | null>({ op: "kv.get", key })),
      put: (key, value, opts) => attempt("registry", () => vaultCall<boolean>({ op: "kv.put", key, value, ifAbsent: opts?.ifAbsent ?? false })),
      delete: (key) => attempt("registry", () => vaultCall<null>({ op: "kv.delete", key }).then(() => undefined)),
    },
    hasSecret: (name) => attempt(`secret ${name}`, () => vaultCall<boolean>({ op: "secret.has", name })),
    putSecret: (name, values) => attempt(`secret ${name}`, () => vaultCall<null>({ op: "secret.put", name, values }).then(() => undefined)),
    readSecret: (name) => attempt(`reading secret ${name}`, () => secretValues(name)),
    identity: (sidecar) =>
      attempt("identity", async () => {
        const [id, who] = await Promise.all([identityIntegration(sidecar), json<{ email?: string }>("whoami")])
        return { issuer: id.issuer, audience: "sts.amazonaws.com", subjects: [id.subject], account: `exe.dev account ${who.email ?? "(unknown)"}, identity integration ${id.name}` }
      }),
  }
  return { kind: "provider", name: "exe", description, layer: Layer.succeed(SandboxProvider, service) }
}

/** exe.dev as a profile's sandbox provider: `provider: exe({ sshKey: "~/.ssh/exe_dev" })`. */
export const exe = (options: ExeOptions = {}): ProviderDefinition => {
  if (!options.sshKey && !options.awsSecret) throw new SbxError({ message: 'exe: needs a key of your exe.dev account: sshKey (a private key file), or awsSecret (a secret in AWS Secrets Manager holding {"ssh_key": ...})' })
  return exeWith(options, makeTransport(options))
}
