/**
 * Linked environments: T3 Code on a person's machine is linked to each sandbox's T3 server, so
 * that the agents in T3 Code there can work in the sandbox: list and start its threads, send to
 * them, delegate a task to it (`delegate_task` with its environment), move a thread to it. Needs
 * S3 Code (T3 Code's fork with linked environments) on the machine and in the sandbox, and [t3].
 *
 * A link is made in two halves (link.ts): a **ticket**, minted in the sandbox by whatever can
 * reach into it (`sbx t3-link ticket`, also an operation of the control plane, so S3 Code and
 * agents can ask for one), and the **linking**, done by the T3 server that keeps the link. On a
 * person's machine that is `ready`, on every `sbx up` that introduces the sandbox to its apps;
 * through a control plane S3 Code asks for the ticket and links itself. Links between two
 * sandboxes are the same two halves with the other sandbox as the linker (`sandboxLinker`).
 *
 * The addresses come first from S3 Connect ([s3]: the registry's `clientAddresses`), so a link
 * works wherever the person is; then a tailnet's, where the network publishes the sandbox; then
 * this machine's ssh forward, which only works while it runs. T3 keeps them all and uses one that
 * answers. A link lasts 30 days from its last use, and `sbx up` makes it again when it stopped
 * answering. `sbx rm` takes it away on the machine that removes the sandbox.
 */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { run, STATE_DIR } from "../../core/host.ts"
import type { CommandContext, Finding, Instance, ProfileContext, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { ACCESS, type Access, isAccess, link, type Link, type Linker, linksOf, localLinker, TICKET_SCRIPT, type Ticket, unlink } from "./link.ts"

export interface T3LinkOptions {
  /** What this machine's agents may do in a linked sandbox. Default "full-access". */
  readonly access?: Access
}

/** Stand-ins for this machine (tests). */
export interface T3LinkOverrides {
  readonly linker?: Linker & { readonly present: () => boolean }
  /** This machine's record of what it linked. Default: under the state directory. */
  readonly recordPath?: string
  /** Does `url` answer as T3 environment `id`, from here? */
  readonly answersAs?: (url: string, id: string) => Promise<boolean>
  readonly now?: () => number
}

/** What this machine linked, by profile and sandbox, so a link outlives nothing it was made for. */
type Record_ = Record<string, { readonly environmentId: string; readonly profile: string; readonly sandbox: string; readonly linkedAt: string; readonly global: boolean; readonly access?: string }>

const key = (profile: string, sandbox: string) => `${profile}/${sandbox}`
const LOOPBACK = /^https?:\/\/(127\.\d+\.\d+\.\d+|localhost|\[::1\])(:\d+)?(\/|$)/

/** Renewed once it has less than this left. */
const RENEW_MS = 7 * 24 * 3600 * 1000

const curlAnswersAs = async (url: string, id: string) => {
  const r = await run("curl", ["-fsS", "--max-time", "8", `${url.replace(/\/+$/, "")}/.well-known/t3/environment`], { timeoutMs: 15_000 })
  try {
    return r.code === 0 && (JSON.parse(r.stdout) as { environmentId?: string }).environmentId === id
  } catch {
    return false
  }
}

/** The output of `sbx t3-link ticket --json`: what an MCP client is told. */
const TICKET_OUTPUT = {
  type: "object",
  properties: {
    sandbox: { type: "string" },
    profile: { type: "string" },
    environmentId: { type: "string", description: "the sandbox's T3 environment (also its S3 Connect environment)" },
    label: { type: "string", description: "what T3 calls it" },
    urls: { type: "array", items: { type: "string" }, description: "where any machine reaches its T3 server, in the order to try (S3 Connect first)" },
    pairingCode: { type: "string", description: "one-time pairing code: one use, five minutes" },
    expiresAt: { type: "string" },
    access: { type: "string", enum: [...ACCESS], description: "the access to link with unless the linker chooses another (t3_link.access)" },
  },
  required: ["sandbox", "profile", "environmentId", "urls", "pairingCode", "expiresAt", "access"],
}

const LINKS_OUTPUT = {
  type: "object",
  properties: {
    links: {
      type: "array",
      items: {
        type: "object",
        properties: {
          sandbox: { type: "string" },
          profile: { type: "string" },
          environmentId: { type: "string" },
          status: { type: "string", description: "reachable, unreachable, expired, missing (T3 has no such link any more) or gone (the sandbox is removed)" },
          access: { type: ["string", "null"] },
          urls: { type: "array", items: { type: "string" } },
          expiresAt: { type: ["string", "null"] },
        },
      },
    },
  },
}

export const t3Link = (options: T3LinkOptions = {}, overrides: T3LinkOverrides = {}): SandboxPlugin => {
  const access: Access = options.access ?? "full-access"
  if (!isAccess(access)) throw new Error(`t3_link: access is one of ${ACCESS.join(", ")}, not ${JSON.stringify(options.access)}`)
  const recordPath = overrides.recordPath ?? join(STATE_DIR, "t3-link", "links.json")
  const answersAs = overrides.answersAs ?? curlAnswersAs
  const now = overrides.now ?? Date.now
  /** Sandboxes removed by this command, unlinked together in `finish`. */
  const removed: Array<{ profile: string; sandbox: string }> = []
  let saidNoApp = false

  const readRecord = (): Record_ => {
    try {
      const parsed = JSON.parse(readFileSync(recordPath, "utf8")) as unknown
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record_) : {}
    } catch {
      return {}
    }
  }
  const writeRecord = (record: Record_) => {
    mkdirSync(dirname(recordPath), { recursive: true })
    const tmp = `${recordPath}.${process.pid}.tmp`
    writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`)
    renameSync(tmp, recordPath)
  }

  /** This machine's T3 Code, with this machine's ssh forward as an address of its own. */
  const here = (ctx: ProfileContext) =>
    overrides.linker ??
    localLinker({
      ownUrls: async (sandbox) => {
        const url = await ctx.registry.network?.clientUrl?.(sandbox, "t3")
        return url ? [url] : []
      },
    })

  /** Mint a ticket in a running sandbox: where the sandbox is reached from (the control plane, or this machine). */
  const mint = async (ctx: SandboxContext | CommandContext, sandbox: string, instance: Instance): Promise<Ticket> => {
    const r = await instance.exec(`bash -c ${shq(TICKET_SCRIPT)} ticket ${shq(`sbx t3-link`)}`, { timeoutSeconds: 90 })
    if (r.code !== 0) throw new Error(`could not mint a T3 link ticket in ${sandbox}: ${(r.stderr || r.stdout).trim().slice(-300)}`)
    const made = JSON.parse(r.stdout.trim().split("\n").pop()!) as { environmentId: string; label: string; pairingCode: string; expiresAt: string }
    // S3 Connect's address first, then a network that publishes the sandbox itself (a tailnet):
    // ssh's address is only this machine's forward, which the linker here adds itself.
    const urls: string[] = []
    for (const address of ctx.registry.clientAddresses ?? []) {
      if (address.name !== "t3") continue
      const url = await address.url(sandbox, instance).catch(() => undefined)
      if (url) urls.push(url)
    }
    const network = ctx.registry.network
    if (network && !network.clientUrl) urls.push(await network.url(sandbox, instance))
    return { sandbox, profile: ctx.profile.name, ...made, urls: [...new Set(urls)], access }
  }

  /** Link this machine's T3 Code to a sandbox, and note it. */
  const linkHere = async (ctx: SandboxContext | CommandContext, linker: Linker, sandbox: string, instance: Instance, chosen: Access = access): Promise<Link> => {
    const ticket = await mint(ctx, sandbox, instance)
    const record = readRecord()
    const before = record[key(ctx.profile.name, sandbox)]
    // The sandbox has another T3 server than the one linked before (a new one each wake on some
    // providers): the old link goes.
    if (before && before.environmentId !== ticket.environmentId) await unlink(linker, before.environmentId).catch(() => {})
    const made = await link(linker, ticket, chosen)
    writeRecord({
      ...readRecord(),
      [key(ctx.profile.name, sandbox)]: { environmentId: ticket.environmentId, profile: ctx.profile.name, sandbox, linkedAt: new Date(now()).toISOString(), global: ticket.urls.length > 0, access: made.access },
    })
    return made
  }

  /** Is the link this machine made still good: there, not near its end, and answering where it should? */
  const stillGood = async (linker: Linker, profile: string, sandbox: string): Promise<boolean> => {
    const noted = readRecord()[key(profile, sandbox)]
    if (!noted) return false
    const found = (await linksOf(linker))?.find((l) => l.environmentId === noted.environmentId)
    // Linked at another access than this machine now asks for: made again at the new one.
    if (!found || found.access !== access || Date.parse(found.expiresAt) - now() < RENEW_MS) return false
    // Where it has an address for everyone (S3 Connect, a tailnet), that one has to answer: the
    // forward here always does right after `sbx up`, and would hide one that moved.
    const wanted = noted.global ? found.urls.filter((u) => !LOOPBACK.test(u)) : found.urls
    for (const url of wanted) if (await answersAs(url, noted.environmentId)) return true
    return false
  }

  const unlinkHere = async (linker: Linker, profile: string, sandbox: string): Promise<string | null> => {
    const record = readRecord()
    const noted = record[key(profile, sandbox)]
    if (!noted) return null
    await unlink(linker, noted.environmentId)
    const { [key(profile, sandbox)]: _gone, ...rest } = readRecord()
    writeRecord(rest)
    return noted.environmentId
  }

  /** The linker here, or why there is none. */
  const usable = async (ctx: ProfileContext): Promise<(Linker & { present: () => boolean }) | string> => {
    const linker = here(ctx)
    if (!linker.present()) return "no T3 Code app on this machine"
    if ((await linksOf(linker)) === null) return "T3 Code on this machine has no linked environments (S3 Code has)"
    return linker
  }

  return {
    id: "t3-link",
    kind: "client",
    register: (ctx) => {
      if (!ctx.registry.clientPorts.some((port) => port.name === "t3")) throw new Error("t3_link: needs the T3 server in sandboxes: [t3] enabled = true")
    },
    doctor: async (ctx): Promise<Finding[]> => {
      const linker = await usable(ctx)
      if (typeof linker === "string") return [{ level: "info", label: `T3 links: ${linker}, so sandboxes are not linked here` }]
      return [{ level: "ok", label: `T3 links: T3 Code on this machine is linked to each sandbox at \`sbx up\` (${access})` }]
    },
    // Only where the sandbox is introduced to this machine's apps: S3 Code, which wakes sandboxes
    // with --no-open (and through a control plane runs nothing here), links them itself.
    ready: async (ctx, instance, { open }) => {
      if (!open) return
      const linker = await usable(ctx)
      if (typeof linker === "string") {
        if (!saidNoApp) ctx.say(`t3-link: ${linker}; ${ctx.sandbox.name} is not linked`)
        saidNoApp = true
        return
      }
      const { name } = ctx.sandbox
      if (await stillGood(linker, ctx.profile.name, name)) return
      try {
        const made = await linkHere(ctx, linker, name, instance)
        ctx.say(`linked T3 Code here to ${name} (${made.access}): its agents can work there (environment ${made.environmentId})`)
      } catch (cause) {
        ctx.say(`T3 Code here is not linked to ${name}: ${cause instanceof Error ? cause.message : String(cause)}. \`sbx t3-link add ${name}\` tries again`)
      }
    },
    info: (ctx) => {
      const noted = readRecord()[key(ctx.profile.name, ctx.sandbox.name)]
      return noted ? [`T3 link: T3 Code here is linked to it (environment ${noted.environmentId})`] : []
    },
    removed: (ctx) => {
      if (readRecord()[key(ctx.profile.name, ctx.sandbox.name)]) removed.push({ profile: ctx.profile.name, sandbox: ctx.sandbox.name })
    },
    // Each link goes at once; the sandbox can't answer any more, so only this machine forgets it.
    finish: async (ctx) => {
      if (!removed.length) return
      const gone = removed.splice(0)
      const linker = here(ctx)
      if (!linker.present()) return
      const results = await Promise.allSettled(gone.map((g) => unlinkHere(linker, g.profile, g.sandbox)))
      const failed = results.flatMap((r, i) => (r.status === "rejected" ? [`${gone[i]!.sandbox}: ${r.reason instanceof Error ? r.reason.message : String(r.reason)}`] : []))
      const done = gone.filter((_, i) => results[i]!.status === "fulfilled").map((g) => g.sandbox)
      if (done.length) ctx.say(`T3 Code here is no longer linked to ${done.join(", ")}`)
      if (failed.length) ctx.say(`could not unlink in T3 Code here: ${failed.join("; ")} (Settings → Environments → Linked environments → Forget)`)
    },
    commands: [
      {
        name: "t3-link ticket",
        summary:
          "a one-time ticket to link a T3 server to awake sandbox NAME's: its T3 environment id, its addresses (S3 Connect's first) and a pairing code for one use within five minutes, for `t3 environment link URL --url URL... --pairing-code CODE --access ACCESS` on the T3 server that keeps the link",
        positionals: "NAME",
        positionalsAbout: { NAME: "the sandbox to link to; it must be awake" },
        remote: true,
        options: { json: { type: "boolean", description: "print the ticket as JSON" } },
        output: TICKET_OUTPUT,
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name || positionals.length > 1) throw new Error("usage: sbx t3-link ticket NAME [--json]")
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep or not in ${ctx.profile.name}: \`sbx up ${name} --no-open\` first`)
          const ticket = await mint(ctx, name, opened.instance)
          if (values.json) return void console.log(JSON.stringify(ticket, null, 2))
          console.log(`environment ${ticket.environmentId} (${ticket.label})\naddresses   ${ticket.urls.join(" ") || "(none any machine reaches: add this machine's own)"}\npairing     ${ticket.pairingCode} (until ${ticket.expiresAt})\naccess      ${ticket.access}`)
        },
      },
      {
        name: "t3-link add",
        summary: "link T3 Code on this machine to awake sandbox NAME, so its agents can work there (what `sbx up` does by itself); --access for what they may do there, else t3_link.access, which the next `sbx up` goes back to",
        positionals: "NAME",
        options: {
          access: { type: "string", description: `${ACCESS.join(", ")}` },
          json: { type: "boolean", description: "print the link as JSON" },
        },
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name || positionals.length > 1) throw new Error("usage: sbx t3-link add NAME [--access ACCESS] [--json]")
          const chosen = values.access === undefined ? access : values.access
          if (!isAccess(chosen)) throw new Error(`--access is one of ${ACCESS.join(", ")}, not ${JSON.stringify(values.access)}`)
          const linker = await usable(ctx)
          if (typeof linker === "string") throw new Error(`${linker}: nothing to link here`)
          const opened = await ctx.open(name)
          if (!opened) throw new Error(`${name} is asleep or not in ${ctx.profile.name}: \`sbx up ${name}\` links it too`)
          const made = await linkHere(ctx, linker, name, opened.instance, chosen)
          if (values.json) return void console.log(JSON.stringify({ sandbox: name, profile: ctx.profile.name, ...made }, null, 2))
          ctx.say(`linked T3 Code here to ${name} (${made.access}), environment ${made.environmentId}, at ${made.urls.join(", ")}`)
        },
      },
      {
        name: "t3-link rm",
        summary: "unlink T3 Code on this machine from sandbox NAME, also one that was removed elsewhere (`sbx t3-link ls` shows those as gone)",
        positionals: "NAME",
        options: { json: { type: "boolean", description: "print what was unlinked as JSON" } },
        run: async (ctx, { values, positionals }) => {
          const name = positionals[0]
          if (!name || positionals.length > 1) throw new Error("usage: sbx t3-link rm NAME [--json]")
          const linker = here(ctx)
          if (!linker.present()) throw new Error("no T3 Code app on this machine")
          const id = await unlinkHere(linker, ctx.profile.name, name)
          if (values.json) return void console.log(JSON.stringify({ sandbox: name, profile: ctx.profile.name, environmentId: id, unlinked: id !== null }))
          if (!id) throw new Error(`T3 Code here has no link to ${name} that sbx made (\`sbx t3-link ls\`)`)
          ctx.say(`T3 Code here is no longer linked to ${name}`)
        },
      },
      {
        name: "t3-link ls",
        summary: "the links T3 Code on this machine has to the profile's sandboxes, and whether each answers; a sandbox removed elsewhere is \"gone\" (`sbx t3-link rm NAME`)",
        options: { json: { type: "boolean", description: "print the links as JSON" } },
        output: LINKS_OUTPUT,
        run: async (ctx, { values }) => {
          const linker = here(ctx)
          const all = linker.present() ? ((await linksOf(linker)) ?? []) : []
          const mine = Object.values(readRecord()).filter((n) => n.profile === ctx.profile.name)
          const links = await Promise.all(
            mine.map(async (n) => {
              const found = all.find((l) => l.environmentId === n.environmentId)
              const exists = ctx.sandboxState ? (await ctx.sandboxState(n.sandbox)) !== null : true
              return {
                sandbox: n.sandbox,
                profile: n.profile,
                environmentId: n.environmentId,
                status: !exists ? "gone" : (found?.status ?? "missing"),
                access: found?.access ?? null,
                urls: found?.urls ?? [],
                expiresAt: found?.expiresAt ?? null,
              }
            }),
          )
          if (values.json) return void console.log(JSON.stringify({ links }, null, 2))
          if (!links.length) return void ctx.say(`T3 Code here has no links to ${ctx.profile.name}'s sandboxes`)
          for (const l of links) console.log(`${l.sandbox.padEnd(28)} ${l.status.padEnd(12)} ${(l.access ?? "-").padEnd(18)} ${l.urls.join(" ")}`)
        },
      },
    ],
  }
}

const shq = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`
