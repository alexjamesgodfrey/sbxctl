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
import { SbxError, validateReserveKey } from "../../core/provider.ts"
import { served, servedAdmin } from "../../core/served.ts"
import { me } from "../../core/shared.ts"
import { restoreBlobKeys, type Cluster } from "./cluster.ts"
import { imageHash, type ImageBuilder } from "./images.ts"
import type { WatchEvent } from "./k8s.ts"
import { buildRequiredNodeAffinity, existingNodesHeadroom } from "./scheduler.ts"
import { parsePrebuiltId, RESERVATION_KEY, type NitroConfig, type NitroTransport } from "./types.ts"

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
/** Trap TERM/INT on the hold container so Kubernetes preemption ends it right away without waiting for SIGKILL. */
export const HOLD_COMMAND = [
  "sh",
  "-c",
  "trap 'kill $pid 2>/dev/null; exit 0' TERM INT; while :; do sleep 86400 & pid=$!; wait $pid; done",
] as const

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
  /** Set when slots are pre-booted warm standby microVMs (`sbx reserve --warm`). */
  readonly warm?: boolean
  /** Reservation key restricting these slots to sandboxes created with `--reserve-key KEY`. */
  readonly key?: string
}

export const createReservations = (config: NitroConfig, cluster: Cluster, images: ImageBuilder, transport: NitroTransport) => {
  const mine = (profile: string, role: "reservation" | "standby" = "reservation") => `${ROLE}=${role},${PROFILE}=${labelOf(profile)}`
  const isPodRunning = (pod: KubeObject) =>
    pod.status?.phase === "Running" &&
    (!(pod.status?.containerStatuses?.length) || (pod.status.containerStatuses as ReadonlyArray<KubeObject>).some((s) => Boolean(s.state?.running)))

  /** The profile's slots that still hold room. One that ended (its time came) holds none: it is removed here. */
  const slots = async (profile: string, key?: string): Promise<KubeObject[]> => {
    const suffix = key ? `,${RESERVATION_KEY}=${key}` : ""
    const [regular, warm] = await Promise.all([
      cluster.listPods(`${mine(profile, "reservation")}${suffix}`),
      cluster.listPods(`${mine(profile, "standby")}${suffix}`),
    ])
    const all = [...regular, ...warm].filter((pod) => !pod.metadata?.deletionTimestamp)
    const over = all.filter((pod) => pod.status?.phase === "Succeeded" || pod.status?.phase === "Failed")
    if (over.length) await cluster.deletePodsByNames(over.map((pod) => String(pod.metadata.name)))
    return all.filter((pod) => !over.includes(pod))
  }

  const prewarmById = new Map<string, ReadonlyArray<string>>()

  const reservations = (pods: ReadonlyArray<KubeObject>): Reservation[] => {
    const byId = new Map<string, KubeObject[]>()
    for (const pod of pods) {
      const id = String(pod.metadata?.labels?.[RESERVATION] ?? "")
      byId.set(id, [...(byId.get(id) ?? []), pod])
    }
    return [...byId.entries()].map(([id, of]) => {
      const first = of[0]!
      const isWarm = first.metadata?.labels?.[ROLE] === "standby"
      const resKey = first.metadata?.labels?.[RESERVATION_KEY]
      const asked = first.spec?.containers?.[0]?.resources?.requests ?? {}
      return {
        id,
        by: String(first.metadata?.labels?.[OWNER] ?? ""),
        slots: of.length,
        ready: of.filter(isPodRunning).length,
        expires: String(first.metadata?.annotations?.[EXPIRES] ?? ""),
        cpu: cpus(String(asked.cpu ?? "0")),
        memoryMiB: mebibytes(String(asked.memory ?? "0")),
        image: String(first.spec?.containers?.[0]?.image ?? ""),
        ...(isWarm ? { warm: true } : {}),
        ...(resKey ? { key: String(resKey) } : {}),
      }
    })
  }

  /**
   * Hold room for `request.count` sandboxes: `request.image` pre-pulled (or with `--warm`,
   * pre-booted idle standby sandboxes ready to claim), and if any of the profile's sidecars
   * use another image, `warmImages` pre-pulled.
   */
  const reserve = async (
    profile: string,
    request: {
      readonly count: number
      readonly seconds: number
      readonly cpu: number
      readonly memoryMiB: number
      readonly image?: ImageSpec
      readonly warmImages?: ReadonlyArray<ImageSpec>
      readonly hasEgress?: boolean
      readonly warm?: boolean
      readonly key?: string
      readonly noScale?: boolean
    },
    announce: (message: string) => void,
  ): Promise<Reservation> => {
    const key = request.key !== undefined ? validateReserveKey(request.key, "--key") : undefined
    if (request.warm && !request.image) {
      throw fail("--warm needs the profile's image and cannot be combined with --no-image")
    }
    if (request.warm && config.disk !== "ephemeral") {
      throw fail(`warm standby pods need [nitro] disk = "ephemeral", not ${JSON.stringify(config.disk)}`)
    }
    const held = (await slots(profile)).length
    if (request.noScale ? held >= config.reserve : held + request.count > config.reserve) {
      throw fail(
        `profile ${profile} may hold room for ${config.reserve} sandbox${config.reserve === 1 ? "" : "es"} in all ([nitro] reserve)${held ? `, and ${held} ${held === 1 ? "is" : "are"} held already (\`sbx reserve ls\`)` : ""}: ${request.count} more is too many`,
      )
    }
    const defaultArch = config.platform.split("/")[1]!
    const prebuiltParsed = request.image?.prebuilt ? parsePrebuiltId(request.image.prebuilt) : null
    const knownArch =
      !request.image
        ? defaultArch
        : !request.image.prebuilt
          ? defaultArch
          : prebuiltParsed?.kind === "image"
            ? prebuiltParsed.arch
            : null

    const ensureWarmImages = async (platform: string): Promise<string[]> => {
      const uniqueWarm = new Map<string, ImageSpec>()
      for (const warm of request.warmImages ?? []) {
        const hash = imageHash(warm, platform)
        if (!uniqueWarm.has(hash)) uniqueWarm.set(hash, warm)
      }
      return Promise.all([...uniqueWarm.values()].map((spec) => images.ensure(spec, platform, announce)))
    }

    let resolved: Awaited<ReturnType<Cluster["resolveImage"]>> | null = null
    let warmUris: string[] = []
    if (request.image && knownArch) {
      ;[resolved, warmUris] = await Promise.all([
        cluster.resolveImage(request.image, announce),
        ensureWarmImages(`linux/${knownArch}`),
      ])
    } else if (request.image) {
      resolved = await cluster.resolveImage(request.image, announce)
      warmUris = await ensureWarmImages(`linux/${resolved.arch}`)
    }
    const arch = resolved?.arch ?? defaultArch
    const image = resolved?.image ?? SMALL_IMAGE
    const initImages = request.image
      ? [...new Set([...warmUris, ...(request.hasEgress ? [SMALL_IMAGE] : [])])].filter((uri) => uri !== image)
      : []
    const expires = new Date(Date.now() + request.seconds * 1000).toISOString()
    const profileLabel = labelOf(profile)
    const ownerLabel = labelOf(me())

    let effectiveCount = request.count
    let eligibleNodes: string[] | undefined
    if (request.noScale) {
      const snap = await cluster.listClusterNodesAndPods()
      if (!snap) {
        throw fail(
          `--no-scale needs permission to read cluster nodes to measure spare headroom on ${config.description}: omit --no-scale or grant nodes read permission`,
        )
      }
      const slotCpuMilli = Math.round(request.cpu * 1000) + (request.warm ? 0 : BESIDE.cpuMilli)
      const slotMemoryMiB = request.memoryMiB + (request.warm ? 0 : BESIDE.memoryMiB)
      const headroom = existingNodesHeadroom(snap.nodes, snap.pods, {
        arch,
        cpuMilli: slotCpuMilli,
        memoryMiB: slotMemoryMiB,
      })
      effectiveCount = Math.min(request.count, headroom.totalSlots, Math.max(0, config.reserve - held))
      if (effectiveCount === 0) {
        return {
          id: "",
          by: ownerLabel,
          slots: 0,
          ready: 0,
          expires,
          cpu: slotCpuMilli / 1000,
          memoryMiB: slotMemoryMiB,
          image,
          ...(request.warm ? { warm: true } : {}),
          ...(key ? { key } : {}),
        }
      }
      eligibleNodes = headroom.nodes.filter((n) => n.slots > 0).map((n) => n.nodeName)
    }

    const id = randomBytes(3).toString("hex")
    const prewarmKeys = restoreBlobKeys(resolved?.restore)
    if (prewarmKeys.length) prewarmById.set(id, prewarmKeys)
    const prewarmP =
      prewarmKeys.length && cluster.prewarmSnapshotBlobs
        ? cluster.prewarmSnapshotBlobs(prewarmKeys, { pin: true }).catch(() => ({ warmed: 0, failed: prewarmKeys.length }))
        : null
    const requiredNodeAffinity = eligibleNodes?.length ? buildRequiredNodeAffinity(eligibleNodes) : undefined
    let pods: KubeObject[]
    if (request.warm) {
      const [, proxyInfo] = await Promise.all([
        cluster.ensureRuntimeConfigMap(),
        cluster.loadSharedProxyInfo().catch(() => null),
      ])
      pods = Array.from({ length: effectiveCount }, (_, i) =>
        cluster.standbyPodSpec({
          reservationId: id,
          slotIndex: i + 1,
          profileLabel,
          ownerLabel,
          ttlSeconds: request.seconds,
          expires,
          cpu: request.cpu,
          memoryMiB: request.memoryMiB,
          image,
          arch,
          ...(key ? { reservationKey: key } : {}),
          ...(initImages.length ? { initImages } : {}),
          ...(eligibleNodes?.length ? { requiredNodes: eligibleNodes } : {}),
          agentMasterKey: proxyInfo?.agentMasterKey ?? null,
        }),
      )
    } else {
      const asked = { cpu: `${Math.round(request.cpu * 1000) + BESIDE.cpuMilli}m`, memory: `${request.memoryMiB + BESIDE.memoryMiB}Mi` }
      const initContainers = initImages.map((img, idx) => ({
        name: `warm-${idx + 1}`,
        image: img,
        command: ["true"],
        resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
      }))
      pods = Array.from({ length: effectiveCount }, (_, i): KubeObject => ({
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          // No sandbox's pod is called this: theirs start with "sbx-".
          name: `hold-${id}-${i + 1}`,
          namespace: config.namespace,
          labels: {
            "sbxctl.dev/app": config.app,
            [ROLE]: "reservation",
            [RESERVATION]: id,
            ...(key ? { [RESERVATION_KEY]: key } : {}),
            [PROFILE]: profileLabel,
            [OWNER]: ownerLabel,
            "sbxctl.dev/arch": arch,
            "sbxctl.dev/cpu": String(request.cpu),
            "sbxctl.dev/mem": String(request.memoryMiB),
          },
          annotations: { "karpenter.sh/do-not-disrupt": "true", [EXPIRES]: expires },
        },
        spec: {
          // As a sandbox's pod, so that it is given the kind of node a sandbox is given.
          runtimeClassName: config.runtimeClass,
          nodeSelector: { "kubernetes.io/arch": arch },
          ...(requiredNodeAffinity ? { affinity: requiredNodeAffinity } : {}),
          // Unkeyed slots yield to any sandbox (`sbx-reserve`); keyed slots run at normal priority so unkeyed sandboxes cannot preempt them.
          ...(key ? {} : { priorityClassName: config.reservePriorityClass }),
          restartPolicy: "Never",
          automountServiceAccountToken: false,
          enableServiceLinks: false,
          terminationGracePeriodSeconds: 1,
          activeDeadlineSeconds: request.seconds,
          ...(initContainers.length ? { initContainers } : {}),
          containers: [{ name: "hold", image, command: [...HOLD_COMMAND], resources: { requests: asked, limits: asked } }],
        },
      }))
    }
    try {
      await Promise.all([
        cluster.apply(`holding room on ${config.description}`, pods),
        ...(prewarmP ? [prewarmP] : []),
      ])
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
  const wait = async (profile: string, id: string, say: (message: string) => void, timeoutMs = 900_000, warm = false): Promise<Reservation | null> => {
    let said = -1
    if (cluster.watchPods) {
      const selector = `${mine(profile, warm ? "standby" : "reservation")},${RESERVATION}=${id}`
      const pods = new Map<string, KubeObject>()
      let result: Reservation | null = null
      let done = false
      const track = (pod: KubeObject) => {
        const name = String(pod.metadata?.name ?? "")
        if (!name) return
        if (pod.metadata?.deletionTimestamp || pod.status?.phase === "Succeeded" || pod.status?.phase === "Failed") {
          pods.delete(name)
        } else {
          pods.set(name, pod)
        }
      }
      const evaluate = (): boolean | undefined => {
        const now = reservations([...pods.values()]).find((r) => r.id === id) ?? null
        result = now
        if (!now || now.ready === now.slots) {
          done = true
          return true
        }
        if (now.ready !== said) say(`${now.ready} of ${now.slots} ready: the rest wait for a node, or for the image on it`)
        said = now.ready
        return undefined
      }
      await cluster.watchPods(
        selector,
        (ev: WatchEvent) => {
          if (ev.type === "INITIAL") {
            pods.clear()
            for (const item of ev.items) track(item)
          } else if (ev.type === "DELETED") {
            pods.delete(String(ev.object.metadata?.name ?? ""))
          } else {
            track(ev.object)
          }
          return evaluate()
        },
        timeoutMs,
      )
      if (done) {
        const prewarmKeys = prewarmById.get(id)
        if (prewarmKeys?.length && cluster.prewarmSnapshotBlobs) {
          prewarmById.delete(id)
          const nodeNames = [...new Set([...pods.values()].map((p) => String(p.spec?.nodeName ?? "")).filter(Boolean))]
          if (nodeNames.length) {
            await cluster.prewarmSnapshotBlobs(prewarmKeys, { pin: true, nodes: nodeNames }).catch(() => undefined)
          }
        }
        return result
      }
      const remaining = (result as Reservation | null)?.slots ?? 0
      const ready = (result as Reservation | null)?.ready ?? 0
      throw fail(`${remaining - ready} of reservation ${id}'s slots were not ready after ${Math.round(timeoutMs / 60_000)} minutes: kubectl -n ${config.namespace} describe pod -l ${RESERVATION}=${id}`)
    }
    for (const deadline = Date.now() + timeoutMs; ; await transport.sleep(3000)) {
      const slotPods = await slots(profile)
      const now = reservations(slotPods).find((r) => r.id === id) ?? null
      if (!now || now.ready === now.slots) {
        const prewarmKeys = prewarmById.get(id)
        if (now && prewarmKeys?.length && cluster.prewarmSnapshotBlobs) {
          prewarmById.delete(id)
          const nodeNames = [
            ...new Set(
              slotPods
                .filter((p) => p.metadata?.labels?.[RESERVATION] === id && !p.metadata?.deletionTimestamp)
                .map((p) => String(p.spec?.nodeName ?? ""))
                .filter(Boolean),
            ),
          ]
          if (nodeNames.length) {
            await cluster.prewarmSnapshotBlobs(prewarmKeys, { pin: true, nodes: nodeNames }).catch(() => undefined)
          }
        }
        return now
      }
      if (now.ready !== said) say(`${now.ready} of ${now.slots} ready: the rest wait for a node, or for the image on it`)
      said = now.ready
      if (Date.now() >= deadline) throw fail(`${now.slots - now.ready} of reservation ${id}'s slots were not ready after ${Math.round(timeoutMs / 60_000)} minutes: kubectl -n ${config.namespace} describe pod -l ${RESERVATION}=${id}`)
    }
  }

  const list = async (profile: string, opts?: { readonly key?: string }): Promise<Reservation[]> => {
    const key = opts?.key !== undefined ? validateReserveKey(opts.key, "--key") : undefined
    return reservations(await slots(profile, key))
  }

  /** Let room go: the reservations named, by key, or every one this person made. Returns what was let go. */
  const release = async (profile: string, which: ReadonlyArray<string> | "mine" | { readonly key: string }): Promise<Reservation[]> => {
    const held = await list(profile)
    const person = labelOf(me())
    const checkOwner = served() && !servedAdmin()
    let found: Reservation[]
    if (which === "mine") {
      found = held.filter((r) => r.by === person)
    } else if (!Array.isArray(which) && "key" in which) {
      const key = validateReserveKey(which.key, "--key")
      found = held.filter((r) => r.key === key)
      if (!found.length) {
        const heldKeys = [...new Set(held.map((r) => r.key).filter(Boolean))]
        throw fail(
          `profile ${profile} holds no reservation with key "${key}"${heldKeys.length ? ` (it holds keys ${heldKeys.join(", ")})` : held.length ? " (only unkeyed reservations are held)" : " (it holds none)"}`,
        )
      }
      if (checkOwner) {
        const own = found.filter((r) => r.by === person)
        if (!own.length) {
          const other = found[0]!
          throw fail(`reservation ${other.id} (key ${key}) was made by ${other.by}, not you (an admin may release it)`)
        }
        found = own
      }
    } else {
      const matched = which.map((id) => held.find((r) => r.id === id) ?? id)
      const unknown = matched.filter((r): r is string => typeof r === "string")
      if (unknown.length) throw fail(`profile ${profile} holds no reservation ${unknown.join(", ")}${held.length ? ` (it holds ${held.map((r) => r.id).join(", ")})` : " (it holds none)"}`)
      found = matched as Reservation[]
      if (checkOwner) {
        const other = found.find((r) => r.by !== person)
        if (other) throw fail(`reservation ${other.id} was made by ${other.by}, not you (an admin may release it)`)
      }
    }
    await Promise.all(
      found.map((r) => {
        prewarmById.delete(r.id)
        // Until they are gone: room that is still being given back looks taken to whatever is made
        // next, and the cluster would bring a node for it that nobody needs.
        return cluster.deletePodsBySelector(
          `letting reservation ${r.id} go`,
          `${mine(profile, r.warm ? "standby" : "reservation")},${RESERVATION}=${r.id}`,
          120,
        )
      }),
    )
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
      "hold room on the cluster for COUNT sandboxes ahead of time: nodes that are up and have the profile's image, so that new sandboxes start in seconds. A sandbox that is made takes a slot's place (with --key, only sandboxes created with --reserve-key KEY). Costs what the nodes cost until --ttl (30m; 12h at most) or `sbx reserve rm`. Prints the reservation's id",
    remote: true,
    options: {
      count: { type: "string", description: "how many sandboxes' worth of room" },
      ttl: { type: "string", description: "how long it is held at the most: 30m, 2h (default 30m, at most 12h)" },
      wait: { type: "boolean", description: "wait until the nodes are up and have the image" },
      warm: { type: "boolean", description: "pre-boot warm standby sandboxes (ephemeral disk, ready to claim)" },
      "no-scale": { type: "boolean", description: "only fill spare headroom on existing Ready nodes without scaling out new nodes" },
      key: { type: "string", description: "hold these slots exclusively for sandboxes created with --reserve-key KEY" },
      "no-image": { type: "boolean", description: "hold the nodes only, without the profile's image on them" },
      json: { type: "boolean", description: "print the reservation as JSON" },
    },
    run: async (ctx, { values, positionals }) => {
      const usage = "usage: sbx reserve --count N [--ttl 30m] [--wait] [--warm] [--no-scale] [--key KEY] [--no-image] [--json]"
      if (positionals.length) throw new Error(`${usage} (\`sbx reserve ls\` lists what is held, \`sbx reserve rm ID\` lets it go)`)
      const count = Number(values.count)
      if (typeof values.count !== "string" || !Number.isInteger(count) || count < 1) throw new Error(`${usage}: --count is how many sandboxes to hold room for, 1 or more`)
      const key = typeof values.key === "string" ? validateReserveKey(values.key, "--key") : undefined
      const seconds = ttlSeconds(values.ttl as string | undefined)
      const { cpu, memoryMiB } = ctx.settings
      const noImage = values["no-image"] === true
      const warm = values.warm === true
      const noScale = values["no-scale"] === true
      if (warm && noImage) throw new Error(`${usage}: --warm cannot be combined with --no-image`)
      const startImage = noImage ? undefined : await (ctx.startSpec ? ctx.startSpec() : ctx.imageSpec())
      const companions = noImage ? undefined : await ctx.companionSpecs?.().catch(() => undefined)
      let made = await held.reserve(
        ctx.profile.name,
        {
          count,
          seconds,
          cpu,
          memoryMiB,
          ...(warm ? { warm: true } : {}),
          ...(key ? { key } : {}),
          ...(noScale ? { noScale: true } : {}),
          ...(startImage ? { image: startImage, ...(companions ? { warmImages: companions.sidecarImages, hasEgress: companions.hasEgress } : {}) } : {}),
        },
        ctx.say,
      )
      if (made.slots === 0) {
        ctx.say(`no spare headroom on existing nodes of ${config.description} (--no-scale): 0 slots held`)
        if (values.json === true) {
          console.log(
            JSON.stringify(
              { profile: ctx.profile.name, ...made, ttlSeconds: seconds, max: config.reserve, requested: count, capped: true },
              null,
              2,
            ),
          )
        }
        return
      }
      const cappedNote = noScale && made.slots < count ? `, capped from ${count} by --no-scale` : ""
      ctx.say(
        `holding ${warm ? "warm standby " : "room for "}${made.slots} sandbox${made.slots === 1 ? "" : "es"} of profile ${ctx.profile.name} on ${config.description}${cappedNote} until ${until(made.expires)} at the latest (reservation ${made.id}${made.key ? `, key ${made.key}` : ""}): ${made.cpu} vCPU and ${made.memoryMiB} MiB each`,
      )
      if (made.key) ctx.say(`only sandboxes created with \`--reserve-key ${made.key}\` will use these slots`)
      if (values.wait === true) {
        const t0 = Date.now()
        made = (await held.wait(ctx.profile.name, made.id, ctx.say, 900_000, warm)) ?? { ...made, slots: 0, ready: 0 }
        ctx.say(made.slots ? `all ${made.slots} ready after ${Math.round((Date.now() - t0) / 1000)}s: a new sandbox starts there in seconds` : `sandboxes took every slot while it waited`)
      } else ctx.say(`the nodes and the image are coming: \`sbx reserve ls ${ctx.profile.flags}\` says when they are there`)
      ctx.say(`it costs what its nodes cost until then: \`sbx reserve rm ${made.id} ${ctx.profile.flags}\` lets it go sooner`)
      console.log(
        values.json === true
          ? JSON.stringify(
              {
                profile: ctx.profile.name,
                ...made,
                ttlSeconds: seconds,
                max: config.reserve,
                ...(noScale ? { requested: count, capped: made.slots < count } : {}),
              },
              null,
              2,
            )
          : made.id,
      )
    },
  },
  {
    name: "reserve ls",
    summary: "the room that is held for the profile: each reservation, who made it, how many of its slots are left and ready, and when it ends",
    remote: true,
    options: {
      key: { type: "string", description: "only reservations with this key" },
      json: { type: "boolean", description: "print them as JSON" },
    },
    run: async (ctx, { values, positionals }) => {
      if (positionals.length) throw new Error("usage: sbx reserve ls [--key KEY] [--json]")
      const key = typeof values.key === "string" ? validateReserveKey(values.key, "--key") : undefined
      const all = await held.list(ctx.profile.name, key ? { key } : undefined)
      const total = all.reduce((n, r) => n + r.slots, 0)
      if (values.json === true) return void console.log(JSON.stringify({ profile: ctx.profile.name, max: config.reserve, held: total, reservations: all }, null, 2))
      if (!all.length) {
        return void console.log(
          key
            ? `no room is held for profile ${ctx.profile.name} with key ${key} (it may hold ${config.reserve}: sbx reserve --count N --key ${key})`
            : `no room is held for profile ${ctx.profile.name} (it may hold ${config.reserve}: sbx reserve --count N)`,
        )
      }
      const hasKeys = all.some((r) => Boolean(r.key))
      const keyCol = hasKeys ? Math.max(5, ...all.map((r) => (r.key ?? "-").length)) + 1 : 0
      console.log(`${"ID".padEnd(8)} ${"BY".padEnd(12)} ${"SLOTS".padEnd(6)} ${"READY".padEnd(6)} ${"UNTIL".padEnd(6)} ${hasKeys ? `${"KEY".padEnd(keyCol)}` : ""}EACH`)
      for (const r of all) {
        console.log(`${r.id.padEnd(8)} ${r.by.padEnd(12)} ${String(r.slots).padEnd(6)} ${String(r.ready).padEnd(6)} ${until(r.expires).padEnd(6)} ${hasKeys ? `${(r.key ?? "-").padEnd(keyCol)}` : ""}${r.cpu} vCPU, ${r.memoryMiB} MiB${r.warm ? " (warm)" : ""}`)
      }
      console.log(`\n${total} of ${config.reserve} held`)
    },
  },
  {
    name: "reserve rm",
    summary: "let held room go before its time: the reservations named, those with --key, or with --all every one you made",
    remote: true,
    positionals: "ID...",
    options: {
      all: { type: "boolean", description: "every reservation you made" },
      key: { type: "string", description: "every reservation with this key" },
      json: { type: "boolean", description: "print what was let go as JSON" },
    },
    run: async (ctx, { values, positionals }) => {
      const all = values.all === true
      const byKey = typeof values.key === "string"
      const modes = Number(all) + Number(byKey) + Number(positionals.length > 0)
      if (modes !== 1) throw new Error("usage: sbx reserve rm ID... [--json], sbx reserve rm --key KEY [--json], or sbx reserve rm --all [--json]")
      const key = byKey ? validateReserveKey(values.key as string, "--key") : undefined
      const gone = await held.release(ctx.profile.name, all ? "mine" : key ? { key } : positionals)
      const slots = gone.reduce((n, r) => n + r.slots, 0)
      ctx.say(gone.length ? `let go of ${gone.map((r) => r.id).join(", ")}: room for ${slots} sandbox${slots === 1 ? "" : "es"}. A node with nothing left on it goes ten minutes later` : "you hold no room")
      if (values.json === true) console.log(JSON.stringify({ profile: ctx.profile.name, removed: gone.map((r) => r.id), slots, ...(key ? { key } : {}) }, null, 2))
    },
  },
]
