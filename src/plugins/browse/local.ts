/**
 * browse on a person's own machine: where its command is, the relays it runs and the browsers
 * paired with them.
 *
 * A relay is browse's server on loopback: the browser's extension connects to it, and it keeps a
 * token that every client must send. A machine has one by default (the one `browse install` set
 * up, and the one this machine's own agents use). A **context** is another relay that sbx keeps,
 * with a directory, port and token of its own: pair it with a browser profile kept for agents,
 * and what sandboxes do never meets your own tabs.
 */
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { homedir } from "node:os"
import { delimiter, dirname, join } from "node:path"
import { sleep, STATE_DIR } from "../../core/host.ts"

const readJson = <A>(path: string, fallback: A): A => {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as A
  } catch {
    return fallback
  }
}

const writeJson = (path: string, value: unknown) => {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 })
  renameSync(tmp, path)
}

export const CONTEXT_RE = /^[a-z][a-z0-9-]{0,31}$/
/** Where contexts' relays get their ports from. */
const CONTEXT_PORT_BASE = 19990

export const browseDir = () => join(STATE_DIR, "browse")
const contextsPath = () => join(browseDir(), "contexts.json")
const lendsPath = () => join(browseDir(), "lend.json")

/** One relay: where it keeps its files, its port, and the environment its commands run with. */
export interface Relay {
  /** "" for the machine's own relay, else the context's name. */
  readonly context: string
  readonly home: string
  readonly port: number
  readonly env: Readonly<Record<string, string>>
}

const home = () => process.env.HOME || homedir()

/** The browse command on this machine, or undefined when it isn't installed. */
export const browseCommand = (): string | undefined => {
  const candidates = [
    ...(process.env.OPENCODE_BROWSER_HOME ? [join(process.env.OPENCODE_BROWSER_HOME, "bin", "browse")] : []),
    ...(process.env.PATH ?? "").split(delimiter).filter(Boolean).map((dir) => join(dir, "browse")),
    join(home(), ".local", "bin", "browse"),
    join(home(), ".local", "share", "browse", "bin", "browse"),
  ]
  return candidates.find((path) => existsSync(path))
}

interface Contexts {
  [name: string]: { readonly port: number }
}
export const contexts = (): Contexts => readJson<Contexts>(contextsPath(), {})

const free = (port: number) =>
  new Promise<boolean>((resolve) => {
    const server = createServer()
    server.once("error", () => resolve(false))
    server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)))
  })

const contextRelay = (name: string, port: number): Relay => {
  const dir = join(browseDir(), "contexts", name)
  return {
    context: name,
    home: dir,
    port,
    env: {
      OPENCODE_BROWSER_HOME: dir,
      OPENCODE_BROWSER_PORT: String(port),
      OPENCODE_BROWSER_AUTO_UPDATE: "off",
      // The files its tools may read and write stay in its own directory.
      OPENCODE_BROWSER_FILE_ROOTS: join(dir, "files"),
    },
  }
}

/** The relay a context names; the machine's own for "". Throws for a context that doesn't exist. */
export const relayOf = (context: string): Relay => {
  if (!context) {
    return {
      context: "",
      home: process.env.OPENCODE_BROWSER_HOME ?? join(process.env.XDG_DATA_HOME ?? join(home(), ".local", "share"), "browse"),
      port: Number(process.env.OPENCODE_BROWSER_PORT) || 19988,
      env: {},
    }
  }
  const found = contexts()[context]
  if (!found) throw new Error(`there is no browse context called "${context}" on this machine (sbx browse context add ${context})`)
  return contextRelay(context, found.port)
}

export const addContext = async (name: string): Promise<Relay> => {
  if (!CONTEXT_RE.test(name)) throw new Error(`a context's name is lowercase letters, digits and dashes, not ${JSON.stringify(name)}`)
  const all = contexts()
  if (all[name]) return contextRelay(name, all[name].port)
  const taken = new Set(Object.values(all).map((c) => c.port))
  let port = 0
  for (let p = CONTEXT_PORT_BASE; p < CONTEXT_PORT_BASE + 200; p++) {
    if (!taken.has(p) && (await free(p))) {
      port = p
      break
    }
  }
  if (!port) throw new Error(`no free port near ${CONTEXT_PORT_BASE} for the context's relay`)
  const relay = contextRelay(name, port)
  mkdirSync(join(relay.home, "files"), { recursive: true, mode: 0o700 })
  writeJson(contextsPath(), { ...all, [name]: { port } })
  return relay
}

export const removeContext = async (name: string) => {
  const all = contexts()
  const found = all[name]
  if (!found) throw new Error(`there is no browse context called "${name}"`)
  const relay = contextRelay(name, found.port)
  const pid = (await version(relay))?.pid
  if (pid) {
    try {
      process.kill(pid, "SIGTERM")
    } catch {
      // already gone
    }
  }
  rmSync(relay.home, { recursive: true, force: true })
  const { [name]: _gone, ...rest } = all
  writeJson(contextsPath(), rest)
}

/** The relay's token, or undefined when the relay never ran. Never printed. */
export const relayToken = (relay: Relay): string | undefined => {
  try {
    return readFileSync(join(relay.home, "relay-token"), "utf8").trim() || undefined
  } catch {
    return undefined
  }
}

const base = (relay: Relay) => `http://127.0.0.1:${relay.port}`

interface Version {
  readonly version?: string
  readonly pid?: number
}
const version = async (relay: Relay): Promise<Version | undefined> => {
  try {
    const r = await fetch(`${base(relay)}/version`, { signal: AbortSignal.timeout(1500) })
    return r.ok ? ((await r.json()) as Version) : undefined
  } catch {
    return undefined
  }
}

export const running = async (relay: Relay) => (await version(relay)) !== undefined

/**
 * Have the relay running. browse starts one itself when a tool is called, so that is what this
 * does: the relay it gets is the same one this machine's own agents would have started.
 */
export const ensureRelay = async (relay: Relay): Promise<boolean> => {
  if (await running(relay)) return true
  const command = browseCommand()
  if (!command) return false
  spawnSync(command, ["tabs"], { env: { ...process.env, ...relay.env }, stdio: "ignore", timeout: 20_000 })
  for (let i = 0; i < 40; i++) {
    if (await running(relay)) return true
    await sleep(100)
  }
  return false
}

export interface Browser {
  readonly id: string
  readonly name: string
  readonly default?: boolean
  readonly connected?: boolean
}

/** The browsers connected to a relay right now; undefined when it can't be asked. */
export const browsers = async (relay: Relay): Promise<ReadonlyArray<Browser> | undefined> => {
  const token = relayToken(relay)
  if (!token) return undefined
  try {
    const r = await fetch(`${base(relay)}/extension/status`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(3000) })
    if (!r.ok) return undefined
    const status = (await r.json()) as { browsers?: Browser[] }
    return (status.browsers ?? []).filter((b) => b.connected !== false)
  } catch {
    return undefined
  }
}

/**
 * The browsers a relay was paired with, by name, connected or not: [] when there are none, or
 * when its record of them can't be read (it is browse's own file).
 */
export const paired = (relay: Relay): ReadonlyArray<string> => {
  const known = readJson<Record<string, { name?: unknown }>>(join(relay.home, "browsers.json"), {})
  if (!known || typeof known !== "object") return []
  return Object.values(known).flatMap((b) => (b && typeof b.name === "string" && b.name ? [b.name] : []))
}

/** Run browse in the foreground with a relay's environment (its output is the person's to read). */
export const runBrowse = (relay: Relay, args: ReadonlyArray<string>): Promise<number> =>
  new Promise((resolve, reject) => {
    const command = browseCommand()
    if (!command) return reject(new Error("browse isn't installed on this machine (sbx browse setup)"))
    const child = spawn(command, [...args], { env: { ...process.env, ...relay.env }, stdio: "inherit" })
    child.once("exit", (code) => resolve(code ?? 1))
    child.once("error", reject)
  })

// ---------------------------------------------------------------- which sandboxes it is lent to

export type LendRule = "own" | "all" | "off"

const lendKey = (profile: string, sandbox: string) => `${profile}/${sandbox}`

/** What the person said about one sandbox (`sbx browse attach|detach`); undefined: nothing. */
export const lendChoice = (profile: string, sandbox: string): boolean | undefined => readJson<Record<string, boolean>>(lendsPath(), {})[lendKey(profile, sandbox)]

export const setLendChoice = (profile: string, sandbox: string, choice: boolean | undefined) => {
  const all = { ...readJson<Record<string, boolean>>(lendsPath(), {}) }
  if (choice === undefined) delete all[lendKey(profile, sandbox)]
  else all[lendKey(profile, sandbox)] = choice
  writeJson(lendsPath(), all)
}

/** Does this machine lend its browser to a sandbox? The person's word for it first, then the rule. */
export const lends = (rule: LendRule, profile: string, sandbox: string, mine: boolean): boolean => {
  if (rule === "off") return false
  return lendChoice(profile, sandbox) ?? (rule === "all" || mine)
}
