/**
 * Sandboxes as hosts in Rex.app on the broker host (the Mac running Rex).
 *
 * Rex.app's sidebar lists the hosts in its own host list, which it keeps in its preferences
 * (`RexSync.servers` in the com.superlogical.rex domain: JSON, stored as data) and mirrors into
 * the Rex home. `rex hosts add` only writes the home list, which this Rex version does not import
 * into the app, and registering the same host both ways makes the app's mirror fail with a label
 * conflict. So sbx writes the app's list directly, using the record shape the app itself writes
 * for hosts added with "Add Remote Host…", and leaves the mirroring to the app.
 *
 * The app reads the list at launch, keeps it in memory and saves it on quit, so a running app
 * neither sees a change nor keeps it: it is quit first and relaunched in the background
 * afterwards. Its terminals live in Rex's servers, not the app, and keep running.
 *
 * This relies on Rex.app's private preferences and may need updating when Rex changes them. Every
 * failure only says so: Rex is a convenience, not part of a sandbox's lifecycle.
 */
import { randomUUID } from "node:crypto"
import { existsSync } from "node:fs"
import { run, sleep } from "../../core/host.ts"

export const REX_DOMAIN = "com.superlogical.rex"
export const REX_KEY = "RexSync.servers"
export const REX_APP = "Rex"

// ---------------------------------------------------------------- the list

/** A host as Rex.app records it. Fields sbx doesn't know are kept as they are. */
export interface HostRecord {
  name: string
  /** Where the app connects. */
  preferredURL: string
  locators: string[]
  id: string
  icon: string
  acceptsAnonymousClients: boolean
  lastHostID?: string
  lastInstanceID?: string
  [field: string]: unknown
}

export interface HostList {
  formatVersion: number
  records: HostRecord[]
  [field: string]: unknown
}

export interface NewHost {
  readonly name: string
  /** https://<tailnet name>:<port> */
  readonly endpoint: string
  readonly icon?: string
  /** The server's own ids, which the app records for a host it has connected to. */
  readonly hostId?: string
  readonly instanceId?: string
}

const sameName = (record: HostRecord, name: string) => String(record.name ?? "").toLowerCase() === name.toLowerCase()

/** Add the host, or point an existing host of that name at the endpoint. True if `list` changed. */
export const upsertHost = (list: HostList, host: NewHost): boolean => {
  const existing = list.records.find((r) => sameName(r, host.name))
  if (!existing) {
    list.records.push({
      acceptsAnonymousClients: false,
      icon: host.icon || "globe",
      id: randomUUID().toUpperCase(),
      ...(host.hostId ? { lastHostID: host.hostId } : {}),
      ...(host.instanceId ? { lastInstanceID: host.instanceId } : {}),
      locators: [host.endpoint],
      name: host.name,
      preferredURL: host.endpoint,
    })
    return true
  }
  const locators = Array.isArray(existing.locators) ? existing.locators : []
  if (existing.preferredURL === host.endpoint && locators.includes(host.endpoint)) return false
  existing.preferredURL = host.endpoint
  existing.locators = [host.endpoint, ...locators.filter((l) => l !== host.endpoint)]
  return true
}

/** Remove the hosts with these names. True if `list` changed. */
export const dropHosts = (list: HostList, names: ReadonlyArray<string>): boolean => {
  const before = list.records.length
  list.records = list.records.filter((r) => !names.some((n) => sameName(r, n)))
  return list.records.length !== before
}

// ---------------------------------------------------------------- where the list is kept

export interface ListStore {
  /** Throws when the preferences are missing or not in the format sbx knows. */
  readonly read: () => Promise<HostList>
  readonly write: (list: HostList) => Promise<void>
}

const unescapeXml = (text: string) =>
  text.replace(/&(#x[0-9a-fA-F]+|#\d+|lt|gt|amp|quot|apos);/g, (_, e: string) =>
    e === "lt" ? "<" : e === "gt" ? ">" : e === "amp" ? "&" : e === "quot" ? '"' : e === "apos" ? "'"
    : String.fromCodePoint(e[1] === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1))),
  )

/**
 * The text of a key of the root dictionary of an XML property list, when its value is data or a
 * string; undefined when the key is missing. (`defaults read` shortens data, hence the export.)
 */
export const plistText = (xml: string, key: string): string | undefined => {
  const token = /<(dict|array)\b[^>]*\/>|<(\/?)(dict|array)\b[^>]*>|<key>([\s\S]*?)<\/key>\s*(?:<(data|string)>([\s\S]*?)<\/\5>)?/g
  let depth = 0
  for (let m = token.exec(xml); m; m = token.exec(xml)) {
    if (m[1]) continue // an empty container
    if (m[3]) depth += m[2] ? -1 : 1
    else if (depth === 1 && unescapeXml(m[4]!) === key) {
      if (m[5] === "data") return Buffer.from(m[6]!.replace(/\s+/g, ""), "base64").toString("utf8")
      if (m[5] === "string") return unescapeXml(m[6]!)
      throw new Error(`${key} is not data or a string`)
    }
  }
  return undefined
}

/** The list in a macOS preferences domain, read and written with `defaults`. */
export const defaultsStore = (domain: string = REX_DOMAIN, key: string = REX_KEY): ListStore => ({
  read: async () => {
    const exported = await run("defaults", ["export", domain, "-"], { timeoutMs: 30_000 })
    // A domain that doesn't exist exports as an empty dictionary, with exit code 0.
    if (exported.code !== 0 || !exported.stdout.includes("<key>")) throw new Error("Rex.app preferences not found (is Rex.app installed and opened once?)")
    const raw = plistText(exported.stdout, key)
    if (raw === undefined) return { formatVersion: 1, records: [] }
    let list: HostList
    try {
      list = JSON.parse(raw)
    } catch {
      throw new Error(`unrecognised ${key} format (Rex.app changed it); not touching it`)
    }
    if (list?.formatVersion !== 1 || !Array.isArray(list.records)) throw new Error(`unrecognised ${key} format (Rex.app changed it); not touching it`)
    return list
  },
  write: async (list) => {
    const written = await run("defaults", ["write", domain, key, "-data", Buffer.from(JSON.stringify(list)).toString("hex")], { timeoutMs: 30_000 })
    if (written.code !== 0) throw new Error(`defaults write failed: ${written.stderr.trim().slice(0, 200)}`)
  },
})

// ---------------------------------------------------------------- the app and the server CLI

export interface AppControl {
  readonly running: () => Promise<boolean>
  /** Ask the app to quit and wait for it. False if it is still running afterwards. */
  readonly quit: () => Promise<boolean>
  /** Launch it in the background. */
  readonly launch: () => Promise<void>
}

export const rexApp = (name: string = REX_APP): AppControl => {
  const running = async () => (await run("pgrep", ["-x", name])).code === 0
  return {
    running,
    quit: async () => {
      await run("osascript", ["-e", `tell application "${name}" to quit`], { timeoutMs: 60_000 })
      const deadline = Date.now() + 30_000
      while ((await running()) && Date.now() < deadline) await sleep(500)
      return !(await running())
    },
    launch: async () => {
      await run("open", ["-g", "-a", name])
    },
  }
}

/** What sbx asks a sandbox's Rex server, through the rex CLI on this host. */
export interface RexCli {
  /** Is Rex.app one of the clients connected to the server at `endpoint`? */
  readonly appConnected: (endpoint: string) => Promise<boolean>
  /** The host and instance ids the app records for a server, read from the server itself. */
  readonly serverIds: (endpoint: string) => Promise<{ hostId?: string; instanceId?: string }>
  /** Drop a host from the Rex home (the app mirrors its list there). */
  readonly forgetHost: (name: string) => Promise<void>
}

/** The rex CLI at `path`, or null when it isn't installed. */
export const rexCli = (path: string): RexCli | null => {
  if (!existsSync(path)) return null
  const rex = (...args: string[]) => run(path, args, { timeoutMs: 30_000 })
  const text = (value: unknown) => (typeof value === "string" && value ? value : undefined)
  return {
    appConnected: async (endpoint) => {
      const { stdout } = await rex("-S", endpoint, "client", "ls", "--json")
      try {
        const reply = JSON.parse(stdout || "[]")
        const clients: Array<{ kind?: string; info?: { kind?: string } }> = Array.isArray(reply) ? reply : (reply?.clients ?? [])
        return clients.some((c) => c?.info?.kind === "app" || c?.kind === "app")
      } catch {
        return stdout.includes(" app ")
      }
    },
    serverIds: async (endpoint) => {
      try {
        const who = JSON.parse((await rex("-S", endpoint, "whoami", "--json")).stdout)
        const hostId = text(who.host_id) ?? text(who.host)
        const instanceId = text(who.instance_id) ?? text(who.instance)
        return { ...(hostId ? { hostId } : {}), ...(instanceId ? { instanceId } : {}) }
      } catch {
        return {}
      }
    },
    forgetHost: async (name) => {
      await rex("hosts", "remove", name)
    },
  }
}

// ---------------------------------------------------------------- together

export interface AppHostsOptions {
  /** Where the list is kept. Default: Rex.app's preferences. */
  readonly store?: ListStore
  /** Default: Rex.app. */
  readonly app?: AppControl
  /** The rex CLI, or null when it isn't installed (then nothing is asked of the servers). */
  readonly cli?: RexCli | null
  readonly icon?: string
  /** Quit and relaunch a running Rex.app so it loads the changed list. Default true. */
  readonly relaunch?: boolean
  /** How long to wait for the relaunched app to connect to a host. Default 60. */
  readonly waitSeconds?: number
  readonly platform?: string
  readonly pause?: (ms: number) => Promise<void>
}

export interface AppHosts {
  /** Make Rex.app list `name` at `endpoint`, and wait for it to connect. Never throws. */
  readonly ensure: (name: string, endpoint: string, say: (message: string) => void) => Promise<void>
  /** Remove several hosts with a single Rex.app relaunch. Never throws. */
  readonly remove: (names: ReadonlyArray<string>, say: (message: string) => void) => Promise<void>
}

const NOT_A_MAC = "Rex.app runs on macOS only"
const reason = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

export const appHosts = (options: AppHostsOptions = {}): AppHosts => {
  const store = options.store ?? defaultsStore()
  const app = options.app ?? rexApp()
  const cli = options.cli ?? null
  const relaunch = options.relaunch ?? true
  const waitSeconds = options.waitSeconds ?? 60
  const pause = options.pause ?? sleep
  const mac = (options.platform ?? process.platform) === "darwin"

  /**
   * Apply `change(list) -> changed` to the app's list:
   * - "changed" / "unchanged": the list is as wanted, and so is what a running app has loaded
   * - "pending": written, but the running app wasn't relaunched and doesn't know
   * - "stuck": the app wouldn't quit, so nothing was written
   */
  const edit = async (change: (list: HostList) => boolean, say: (message: string) => void): Promise<"changed" | "unchanged" | "pending" | "stuck"> => {
    const running = await app.running()
    if (running && !relaunch) {
      const list = await store.read()
      if (!change(list)) return "unchanged"
      await store.write(list)
      say("Rex.app is running; relaunch it to see the host change ([rex] app_relaunch is off)")
      return "pending"
    }
    if (running) {
      await store.read() // a list sbx can't edit is no reason to quit the app
      if (!(await app.quit())) {
        say("Rex.app didn't quit; host list unchanged")
        return "stuck"
      }
    }
    try {
      // Only now: the app saved its own copy when it quit.
      const list = await store.read()
      if (!change(list)) return "unchanged"
      await store.write(list)
      return "changed"
    } finally {
      if (running) await app.launch()
    }
  }

  return {
    ensure: async (name, endpoint, say) => {
      const byHand = `add ${endpoint} with Rex → Add Remote Host…`
      if (!mac) return say(`can't update Rex.app's hosts (${NOT_A_MAC}); ${byHand}`)
      let outcome: Awaited<ReturnType<typeof edit>>
      try {
        const [connected, ids] = cli ? await Promise.all([cli.appConnected(endpoint), cli.serverIds(endpoint)]) : [false, {}]
        if (connected) return // already in Rex.app and connected
        outcome = await edit((list) => upsertHost(list, { name, endpoint, ...(options.icon ? { icon: options.icon } : {}), ...ids }), say)
        if (outcome === "changed") say(`Rex host ${name} added to Rex.app (${endpoint})`)
      } catch (cause) {
        return say(`can't update Rex.app's hosts (${reason(cause)}); ${byHand}`)
      }
      // "pending": the app can't connect to a host it hasn't loaded, so there is nothing to wait for.
      if (!cli || !waitSeconds || outcome === "pending" || !(await app.running())) return
      const deadline = Date.now() + waitSeconds * 1000
      while (Date.now() < deadline) {
        if (await cli.appConnected(endpoint)) return say(`Rex.app is connected to ${name}`)
        await pause(500)
      }
      say(`Rex.app hasn't connected to ${name} within ${Math.round(waitSeconds)}s`)
    },

    remove: async (names, say) => {
      const wanted = [...new Set(names.map((n) => n.toLowerCase()))].sort()
      if (!wanted.length) return
      const byHand = `remove ${wanted.join(", ")} in Rex yourself`
      if (!mac) return say(`can't update Rex.app's hosts (${NOT_A_MAC}); ${byHand}`)
      try {
        if ((await edit((list) => dropHosts(list, wanted), say)) === "changed") say(`Rex hosts removed from Rex.app: ${wanted.join(", ")}`)
      } catch (cause) {
        say(`can't update Rex.app's hosts (${reason(cause)}); ${byHand}`)
      }
      // The app mirrors its list into the Rex home; drop the home copies too, if any were made.
      if (cli) for (const name of wanted) await cli.forgetHost(name).catch(() => {})
    },
  }
}
