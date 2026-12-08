/**
 * Room on the cluster, held ahead of time (`sbx reserve`): for a batch of sandboxes that should
 * not each wait for a node and for their image.
 *
 * When the nodes that are up are full, a new sandbox waits twice: for a node to come, and then
 * for that node to pull and unpack the sandbox image. Together that is about two minutes. A
 * slot is a pod that asks for what one sandbox and the pods next to it ask for, runs the
 * profile's image, and does nothing. So a node is there for it, and has the image. Its priority
 * is below a sandbox's: a sandbox that finds no room is given a slot's place by the cluster,
 * which ends the slot. That takes seconds, and nothing in `sbx up` knows of it.
 *
 * Held room costs what its nodes cost. So there is none unless the profile says how much may be
 * held ([nitro] reserve), and every slot has an end: the cluster stops it then, whether or not
 * the machine that asked is still there.
 *
 * What it needs of the setup is one thing, the priority class (infra/nitro makes it).
 */
import { randomBytes } from "node:crypto"
import type { ImageSpec, PluginCommand } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import { me } from "../../core/shared.ts"
import type { Cluster } from "./cluster.ts"
import type { ImageBuilder } from "./images.ts"
import type { NitroConfig, NitroTransport } from "./types.ts"

type KubeObject = Record<string, any>

const ROLE = "sbxctl.dev/role"
const RESERVATION = "sbxctl.dev/reservation"
const PROFILE = "sbxctl.dev/profile"
const OWNER = "sbxctl.dev/owner"
const EXPIRES = "sbxctl.dev/expires"
/** What the pods next to a sandbox ask for (cluster.ts), for the two there usually are: an edge and the egress proxy. */
const BESIDE = { cpuMilli: 500, memoryMiB: 1024 }
/** For room without the profile's image (`--no-image`): the one the egress proxy runs, which the cluster pulls anyway. */
const SMALL_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-bookworm"
const TTL = { usual: 30 * 60, least: 60, most: 12 * 3600 }

const fail = (message: string) => new SbxError({ message })
const lastLine = (text: string) => text.trim().split("\n").pop() ?? ""
/** A label's value: letters, digits, and - _ . between them. */
const labelOf = (raw: string) => raw.replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, "").slice(0, 63) || "someone"

/** A pod's CPU and memory as the cluster gives them back, which is not always as they were asked for ("9216Mi" comes back as "9Gi"). */
const cpus = (quantity: string) => (quantity.endsWith("m") ? Number(quantity.slice(0, -1)) / 1000 : Number(quantity)) || 0
const mebibytes = (quantity: string) => {
  const found = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti)?$/.exec(quantity)
  if (!found) return 0
  return Math.round(Number(found[1]) * { "": 1 / 1048576, Ki: 1 / 1024, Mi: 1, Gi: 1024, Ti: 1048576 }[found[2] ?? ""]!)
}

/** "30m", "2h", "90s" as seconds. */
export const ttlSeconds = (given: string | undefined): number => {
  if (given === undefined) return TTL.usual
  const found = /^(\d+)(s|m|h)$/.exec(given.trim())
  if (!found) throw fail(`--ttl is how long the room is held, like 30m or 2h, not ${JSON.stringify(given)}`)
  const seconds = Number(found[1]) * { s: 1, m: 60, h: 3600 }[found[2] as "s" | "m" | "h"]
  if (seconds < TTL.least || seconds > TTL.most) throw fail(`--ttl is between 1m and 12h, not ${given}: room that is held costs what its nodes cost, so it always ends`)
  return seconds
}

/** One reservation: the slots made together, under one id. */
export interface Reservation {
  readonly id: string
  /** Who made it. */
  readonly by: string
  /** How many of its slots are still held: a sandbox that takes one ends it. */
  readonly slots: number
  /** How many of those are on a node that is up, with the image: a sandbox starts there in seconds. */
  readonly ready: number
  /** When the cluster ends what is left of it. */
  readonly expires: string
  /** What each slot holds, which is what one sandbox and the pods next to it ask for. */
  readonly cpu: number
  readonly memoryMiB: number
  readonly image: string
}

export const createReservations = (config: NitroConfig, cluster: Cluster, images: ImageBuilder, transport: NitroTransport) => {
  const mine = (profile: string) => `${ROLE}=reservation,${PROFILE}=${labelOf(profile)}`

  /** The profile's slots that still hold room. One that ended (its time came) holds none: it is removed here. */
  const slots = async (profile: string): Promise<KubeObject[]> => {
    const listed = await cluster.kubectl(["get", "pod", "-l", mine(profile), "-o", "json"])
    if (listed.code !== 0) throw fail(`looking at what is held on ${config.description}: ${lastLine(listed.stderr) || `kubectl exit ${listed.code}`}`)
    const all = ((JSON.parse(listed.stdout) as { items?: KubeObject[] }).items ?? []).filter((pod) => !pod.metadata?.deletionTimestamp)
    const over = all.filter((pod) => pod.status?.phase === "Succeeded" || pod.status?.phase === "Failed")
    if (over.length) await cluster.kubectl(["delete", "pod", ...over.map((pod) => String(pod.metadata.name)), "--ignore-not-found", "--wait=false"])
    return all.filter((pod) => !over.includes(pod))
  }

  const reservations = (pods: ReadonlyArray<KubeObject>): Reservation[] => {
    const byId = new Map<string, KubeObject[]>()
    for (const pod of pods) {
      const id = String(pod.metadata?.labels?.[RESERVATION] ?? "")
      byId.set(id, [...(byId.get(id) ?? []), pod])
    }
    return [...byId.entries()].map(([id, of]) => {
      const first = of[0]!
      const asked = first.spec?.containers?.[0]?.resources?.requests ?? {}
      return {
        id,
        by: String(first.metadata?.labels?.[OWNER] ?? ""),
        slots: of.length,
        ready: of.filter((pod) => pod.status?.phase === "Running").length,
        expires: String(first.metadata?.annotations?.[EXPIRES] ?? ""),
        cpu: cpus(String(asked.cpu ?? "0")),
        memoryMiB: mebibytes(String(asked.memory ?? "0")),
        image: String(first.spec?.containers?.[0]?.image ?? ""),
      }
    })
  }

  /** Hold room for `count` sandboxes of `cpu` and `memoryMiB`, until `seconds` from now at the latest. */
  const reserve = async (
    profile: string,
    request: { readonly count: number; readonly seconds: number; readonly cpu: number; readonly memoryMiB: number; readonly image?: ImageSpec },
    announce: (message: string) => void,
  ): Promise<Reservation> => {
    const held = (await slots(profile)).length
    if (held + request.count > config.reserve) {
      throw fail(
        `profile ${profile} may hold room for ${config.reserve} sandbox${config.reserve === 1 ? "" : "es"} in all ([nitro] reserve)${held ? `, and ${held} ${held === 1 ? "is" : "are"} held already (\`sbx reserve ls\`)` : ""}: ${request.count} more is too many`,
      )
    }
    const arch = config.platform.split("/")[1]!
    const image = request.image ? await images.ensure(request.image, `linux/${arch}`, announce) : SMALL_IMAGE
    const id = randomBytes(3).toString("hex")
    const expires = new Date(Date.now() + request.seconds * 1000).toISOString()
    const asked = { cpu: `${Math.round(request.cpu * 1000) + BESIDE.cpuMilli}m`, memory: `${request.memoryMiB + BESIDE.memoryMiB}Mi` }
    const pods = Array.from({ length: request.count }, (_, i): KubeObject => ({
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        // No sandbox's pod is called this: theirs start with "sbx-".
        name: `hold-${id}-${i + 1}`,
        namespace: config.namespace,
        labels: { "sbxctl.dev/app": config.app, [ROLE]: "reservation", [RESERVATION]: id, [PROFILE]: labelOf(profile), [OWNER]: labelOf(me()) },
        annotations: { "karpenter.sh/do-not-disrupt": "true", [EXPIRES]: expires },
      },
      spec: {
        // As a sandbox's pod, so that it is given the kind of node a sandbox is given.
        runtimeClassName: config.runtimeClass,
        nodeSelector: { "kubernetes.io/arch": arch },
        priorityClassName: config.reservePriorityClass,
        restartPolicy: "Never",
        automountServiceAccountToken: false,
        terminationGracePeriodSeconds: 1,
        activeDeadlineSeconds: request.seconds,
        containers: [{ name: "hold", image, command: ["sleep", "infinity"], resources: { requests: asked, limits: asked } }],
      },
    }))
    try {
      await cluster.apply(`holding room on ${config.description}`, pods)
    } catch (cause) {
      const said = cause instanceof Error ? cause.message : String(cause)
      if (/PriorityClass/i.test(said)) {
        throw fail(`${config.description} has no priority class ${config.reservePriorityClass}, which is what lets a sandbox take held room: its setup makes it (infra/nitro in sbxctl's repository). \`sbx doctor\` says the same`)
      }
      throw cause
    }
    return reservations(pods.map((pod) => ({ ...pod, status: { phase: "Pending" } })))[0]!
  }

  /** Wait until every slot of a reservation that is still held is on a node, with its image. */
  const wait = async (profile: string, id: string, say: (message: string) => void, timeoutMs = 900_000): Promise<Reservation | null> => {
    let said = -1
    for (const deadline = Date.now() + timeoutMs; ; await transport.sleep(3000)) {
      const now = reservations(await slots(profile)).find((r) => r.id === id) ?? null
      if (!now || now.ready === now.slots) return now
      if (now.ready !== said) say(`${now.ready} of ${now.slots} ready: the rest wait for a node, or for the image on it`)
      said = now.ready
      if (Date.now() >= deadline) throw fail(`${now.slots - now.ready} of reservation ${id}'s slots were not ready after ${Math.round(timeoutMs / 60_000)} minutes: kubectl -n ${config.namespace} describe pod -l ${RESERVATION}=${id}`)
    }
  }

  const list = async (profile: string): Promise<Reservation[]> => reservations(await slots(profile))

  /** Let room go: the reservations named, or every one this person made. Returns what was let go. */
  const release = async (profile: string, which: ReadonlyArray<string> | "mine"): Promise<Reservation[]> => {
    const held = await list(profile)
    const person = labelOf(me())
    const going = which === "mine" ? held.filter((r) => r.by === person) : which.map((id) => held.find((r) => r.id === id) ?? id)
    const unknown = going.filter((r): r is string => typeof r === "string")
    if (unknown.length) throw fail(`profile ${profile} holds no reservation ${unknown.join(", ")}${held.length ? ` (it holds ${held.map((r) => r.id).join(", ")})` : " (it holds none)"}`)
    const found = going as Reservation[]
    for (const r of found) {
      // Until they are gone: room that is still being given back looks taken to whatever is made
      // next, and the cluster would bring a node for it that nobody needs.
      const gone = await cluster.kubectl(["delete", "pod", "-l", `${mine(profile)},${RESERVATION}=${r.id}`, "--ignore-not-found", "--wait=true", "--timeout=120s"], { timeoutMs: 140_000 })
      if (gone.code !== 0) throw fail(`letting reservation ${r.id} go: ${lastLine(gone.stderr) || `kubectl exit ${gone.code}`}`)
    }
    return found
  }

  return { reserve, wait, list, release }
}

export type Reservations = ReturnType<typeof createReservations>

const until = (iso: string) => {
  const at = new Date(iso)
  return Number.isNaN(at.getTime()) ? iso : `${String(at.getHours()).padStart(2, "0")}:${String(at.getMinutes()).padStart(2, "0")}`
}

/** `sbx reserve`, `sbx reserve ls` and `sbx reserve rm`: what the provider adds to a profile that may hold room. */
export const reserveCommands = (config: NitroConfig, held: Reservations): PluginCommand[] => [
  {
    name: "reserve",
    summary:
      "hold room on the cluster for COUNT sandboxes ahead of time: nodes that are up and have the profile's image, so that new sandboxes start in seconds. A sandbox that is made takes a slot's place. Costs what the nodes cost until --ttl (30m; 12h at most) or `sbx reserve rm`. Prints the reservation's id",
    options: {
      count: { type: "string", description: "how many sandboxes' worth of room" },
      ttl: { type: "string", description: "how long it is held at the most: 30m, 2h (default 30m, at most 12h)" },
      wait: { type: "boolean", description: "wait until the nodes are up and have the image" },
      "no-image": { type: "boolean", description: "hold the nodes only, without the profile's image on them" },
      json: { type: "boolean", description: "print the reservation as JSON" },
    },
    run: async (ctx, { values, positionals }) => {
      const usage = "usage: sbx reserve --count N [--ttl 30m] [--wait] [--no-image] [--json]"
      if (positionals.length) throw new Error(`${usage} (\`sbx reserve ls\` lists what is held, \`sbx reserve rm ID\` lets it go)`)
      const count = Number(values.count)
      if (typeof values.count !== "string" || !Number.isInteger(count) || count < 1) throw new Error(`${usage}: --count is how many sandboxes to hold room for, 1 or more`)
      const seconds = ttlSeconds(values.ttl as string | undefined)
      const { cpu, memoryMiB } = ctx.settings
      let made = await held.reserve(ctx.profile.name, { count, seconds, cpu, memoryMiB, ...(values["no-image"] === true ? {} : { image: ctx.imageSpec() }) }, ctx.say)
      ctx.say(
        `holding room for ${count} sandbox${count === 1 ? "" : "es"} of profile ${ctx.profile.name} on ${config.description} until ${until(made.expires)} at the latest (reservation ${made.id}): ${made.cpu} vCPU and ${made.memoryMiB} MiB each`,
      )
      if (values.wait === true) {
        const t0 = Date.now()
        made = (await held.wait(ctx.profile.name, made.id, ctx.say)) ?? { ...made, slots: 0, ready: 0 }
        ctx.say(made.slots ? `all ${made.slots} ready after ${Math.round((Date.now() - t0) / 1000)}s: a new sandbox starts there in seconds` : `sandboxes took every slot while it waited`)
      } else ctx.say(`the nodes and the image are coming: \`sbx reserve ls ${ctx.profile.flags}\` says when they are there`)
      ctx.say(`it costs what its nodes cost until then: \`sbx reserve rm ${made.id} ${ctx.profile.flags}\` lets it go sooner`)
      console.log(values.json === true ? JSON.stringify({ profile: ctx.profile.name, ...made, ttlSeconds: seconds, max: config.reserve }, null, 2) : made.id)
    },
  },
  {
    name: "reserve ls",
    summary: "the room that is held for the profile: each reservation, who made it, how many of its slots are left and ready, and when it ends",
    options: { json: { type: "boolean", description: "print them as JSON" } },
    run: async (ctx, { values, positionals }) => {
      if (positionals.length) throw new Error("usage: sbx reserve ls [--json]")
      const all = await held.list(ctx.profile.name)
      const total = all.reduce((n, r) => n + r.slots, 0)
      if (values.json === true) return void console.log(JSON.stringify({ profile: ctx.profile.name, max: config.reserve, held: total, reservations: all }, null, 2))
      if (!all.length) return void console.log(`no room is held for profile ${ctx.profile.name} (it may hold ${config.reserve}: sbx reserve --count N)`)
      console.log(`${"ID".padEnd(8)} ${"BY".padEnd(12)} ${"SLOTS".padEnd(6)} ${"READY".padEnd(6)} ${"UNTIL".padEnd(6)} EACH`)
      for (const r of all) console.log(`${r.id.padEnd(8)} ${r.by.padEnd(12)} ${String(r.slots).padEnd(6)} ${String(r.ready).padEnd(6)} ${until(r.expires).padEnd(6)} ${r.cpu} vCPU, ${r.memoryMiB} MiB`)
      console.log(`\n${total} of ${config.reserve} held`)
    },
  },
  {
    name: "reserve rm",
    summary: "let held room go before its time: the reservations named, or with --all every one you made",
    positionals: "ID...",
    options: { all: { type: "boolean", description: "every reservation you made" }, json: { type: "boolean", description: "print what was let go as JSON" } },
    run: async (ctx, { values, positionals }) => {
      const all = values.all === true
      if (all === positionals.length > 0) throw new Error("usage: sbx reserve rm ID... [--json], or sbx reserve rm --all [--json]")
      const gone = await held.release(ctx.profile.name, all ? "mine" : positionals)
      const slots = gone.reduce((n, r) => n + r.slots, 0)
      ctx.say(gone.length ? `let go of ${gone.map((r) => r.id).join(", ")}: room for ${slots} sandbox${slots === 1 ? "" : "es"}. A node with nothing left on it goes ten minutes later` : "you hold no room")
      if (values.json === true) console.log(JSON.stringify({ profile: ctx.profile.name, removed: gone.map((r) => r.id), slots }, null, 2))
    },
  },
]
