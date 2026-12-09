/**
 * The Codex desktop app on a person's machine, kept told about sandboxes: each sandbox is a remote
 * connection in the app, with its repos as project folders. The app runs Codex inside the sandbox
 * over ssh, as that person, so the profile needs the ssh network and the Codex harness.
 *
 * Nothing of it is in a sandbox. All it does is on the machine of whoever turned it on: the
 * sandbox's entry in the app's setup file (see appconfig.ts), and a nudge to a running app to read
 * the file again. The app is never started, quit or brought to the front.
 *
 * The app connects to its saved hosts again by itself, when it starts and after a connection
 * drops. So it gets the sandbox's no-wake name (the network's `noWakeHost`): by the usual name,
 * opening the app would wake every sandbox it knows, and none would stay asleep. A sandbox that
 * sleeps drops out of the app, and `sbx up` brings it back.
 */
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { run, STATE_DIR } from "../../core/host.ts"
import type { Finding, ProfileContext, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { configPath as sshConfigPath, hostsPath, readJson } from "../ssh/fast.ts"
import { APP_ID, APPLY_URL, configPath, dropConnections, readConfig, readRecord, setConnection, writeConfig, writeRecord, type Project } from "./appconfig.ts"

/** None so far: it is on or off, each person's own choice for their machine. */
export interface CodexAppOptions {}

/** Stand-ins for what the plugin does on this machine (tests). */
export interface CodexAppOverrides {
  /** The app's setup file. Default: `$CODEX_HOME/codex-app/config.json`, looked up when it is needed. */
  readonly configPath?: string
  /** This machine's record of the aliases sbx put in that file. Default: under the state directory. */
  readonly recordPath?: string
  readonly platform?: string
  /** Is the app running? */
  readonly running?: () => Promise<boolean>
  /** Open a URL in the app, in the background. False when that failed. */
  readonly openUrl?: (url: string) => Promise<boolean>
  /** Does this machine's ssh know the alias as a sandbox? */
  readonly resolves?: (alias: string) => Promise<boolean>
}

// Asking whether an app runs doesn't start it, and needs no permission.
const appRunning = async () => (await run("osascript", ["-e", `application id "${APP_ID}" is running`], { timeoutMs: 10_000 })).stdout.trim() === "true"
/** In the background (-g), and in this app whatever else claims the URL's scheme (-b). */
const openInApp = async (url: string) => (await run("open", ["-g", "-b", APP_ID, url], { timeoutMs: 30_000 })).code === 0
/** A sandbox's host is reached through a ProxyCommand; a name ssh doesn't know has none. When ssh
 * can't say (it isn't there, its config doesn't parse), no name is taken for unknown. */
const sshResolves = async (alias: string) => {
  const asked = await run("ssh", ["-G", "--", alias], { timeoutMs: 10_000 })
  return asked.code !== 0 || /^proxycommand /im.test(asked.stdout)
}

/** Fast check against sbx's own ssh hosts.json when ~/.ssh/config includes sbx's generated config,
 * avoiding N `ssh -G` subprocesses on every `sbx up`. Falls back to `ssh -G` for anything absent. */
const makeFastResolver = (): ((alias: string) => Promise<boolean>) => {
  const home = process.env.HOME || homedir()
  const yours = join(home, ".ssh", "config")
  const includeLine = `Include ${sshConfigPath()}`
  let included = false
  if (existsSync(yours)) {
    try {
      included = readFileSync(yours, "utf8").split("\n").some((l) => l.trim() === includeLine)
    } catch {
      included = false
    }
  }
  const hosts = included ? readJson<Record<string, { proxy?: string }>>(hostsPath(), {}) : null
  return async (alias: string) => {
    if (hosts && Object.hasOwn(hosts, alias) && Boolean(hosts[alias]?.proxy)) return true
    return sshResolves(alias)
  }
}

const SETTINGS = "Settings → Connections"
const hasCodex = (ctx: ProfileContext) => ctx.registry.agents.some((agent) => agent.id === "codex")

/** The sandbox's repos as the app's project folders; without a repo, where it works. */
const projects = (ctx: SandboxContext): Project[] => {
  const { name, repos, workdir } = ctx.sandbox
  const folders = repos.length ? repos.map((repo) => `/work/${repo}`) : [workdir]
  return folders.map((remotePath) => ({ remotePath, label: `${remotePath.split("/").pop()} (${name})` }))
}

export const codexApp = (_options: CodexAppOptions = {}, overrides: CodexAppOverrides = {}): SandboxPlugin => {
  const file = () => overrides.configPath ?? configPath()
  const recordPath = overrides.recordPath ?? join(STATE_DIR, "codex-app", "aliases.json")
  const mac = (overrides.platform ?? process.platform) === "darwin"
  const running = overrides.running ?? appRunning
  const openUrl = overrides.openUrl ?? openInApp
  const resolves = overrides.resolves
  const stateByReg = new WeakMap<object, { saidNoCodex: boolean; removed: string[] }>()
  const regState = (reg: object) => {
    let s = stateByReg.get(reg)
    if (!s) {
      s = { saidNoCodex: false, removed: [] }
      stateByReg.set(reg, s)
    }
    return s
  }

  return {
    id: "codex-app",
    kind: "client",
    needs: ["ssh"],
    doctor: (ctx): Finding[] => {
      if (!hasCodex(ctx)) {
        return [{ level: "fix", label: "Codex app: the profile's sandboxes have no Codex for it to run", fix: "[codex] enabled = true, or [codex_app] enabled = false" }]
      }
      const path = file()
      const read = readConfig(path)
      if ("problem" in read) return [{ level: "fix", label: `Codex app: ${path} ${read.problem}`, fix: "correct the file or remove it; until then sbx leaves it untouched and adds no sandbox to the app" }]
      return mac
        ? [{ level: "ok", label: `Codex app: sandboxes are added to ${path}, and a running app is told` }]
        : [{ level: "info", label: `Codex app: sandboxes are added to ${path}; only on macOS is a running app told, elsewhere it reads the file when it starts` }]
    },
    // On every `sbx up`, not only when pairing: the sandbox's repos may have changed, and the
    // app, which doesn't wake a sandbox, is to connect to one that was just woken.
    ready: async (ctx, _instance, { open }) => {
      const ssh = ctx.registry.network?.ssh
      if (!ssh) return
      const { name } = ctx.sandbox
      if (!hasCodex(ctx)) {
        const state = regState(ctx.registry)
        if (!state.saidNoCodex) ctx.say("Codex app: the profile's sandboxes have no Codex for it to run ([codex] enabled = true); nothing is added to it")
        state.saidNoCodex = true
        return
      }
      const path = file()
      // Asked to leave this machine's apps alone (--no-open, a wake nobody is at): say where it would be instead.
      if (!open) return ctx.say(`Codex app: ${path} left as it is (\`sbx pair ${name}\` adds ${name} to the app)`)
      const read = readConfig(path)
      if ("problem" in read) return ctx.say(`Codex app: ${path} ${read.problem}; left untouched, so ${name} is not added`)
      const { config } = read
      // The name that never wakes it, which the network makes now; its usual one where it has no such.
      const alias = ssh.noWakeHost?.(name) ?? ssh.host(name)
      const record = readRecord(recordPath)
      // The app shows an error when its file names a host that ssh doesn't know. So what sbx put
      // there and ssh no longer knows goes first: a sandbox removed while this plugin was off, say.
      const asked = [...new Set([alias, ...record])]
      const checkAlias = resolves ?? makeFastResolver()
      const answers = await Promise.all(asked.map(checkAlias))
      const unknown = asked.filter((_, i) => !answers[i])
      const stale = record.filter((a) => unknown.includes(a))
      const sshKnows = !unknown.includes(alias)
      // A connection of this name that sbx didn't put there is the person's own.
      const inFile = config.remoteConnections.some((c) => c.sshAlias === alias)
      const theirs = inFile && !record.includes(alias) && ctx.local.get().alias !== alias
      const add = sshKnows && !theirs
      let changed = dropConnections(config, stale)
      if (add) changed = setConnection(config, { sshAlias: alias, projects: projects(ctx) }) || changed
      if (changed) writeConfig(path, config)
      if (stale.length || (add && !record.includes(alias))) writeRecord(recordPath, [...record.filter((a) => !stale.includes(a)), ...(add ? [alias] : [])])
      if (add) ctx.local.set({ alias })

      const others = stale.filter((a) => a !== alias)
      if (others.length) ctx.say(`Codex app: ${others.join(", ")} taken out of ${path}: ssh here no longer knows ${others.length > 1 ? "them" : "it"}. The app keeps a saved connection until you remove it in ${SETTINGS}`)
      if (theirs) ctx.say(`Codex app: ${alias} is in ${path} already, and sbx didn't put it there; left as it is`)
      else if (!sshKnows) ctx.say(`Codex app: ssh on this machine doesn't know ${alias}, so it is not added (is the Include of sbx's hosts still in ~/.ssh/config?)`)
      if (!sshKnows) return
      // The app reads the file by itself only when it starts. One that runs is told, which also
      // makes it connect; one that doesn't is left closed.
      const told = mac && (await running()) ? await openUrl(APPLY_URL) : undefined
      if (told === false) ctx.say(`Codex app: couldn't tell the running app to read ${path} again; it does when it next starts`)
      if (add && !inFile) ctx.say(`${alias} added to the Codex app (${path}); ${told ? "it asks once before it uses a new project folder" : "it connects when it next starts"}`)
    },
    info: (ctx) => {
      const { alias } = ctx.local.get()
      return typeof alias === "string" ? [`Codex app: ${alias} (a connection that never wakes it; \`sbx up ${ctx.sandbox.name}\` does)`] : []
    },
    // Only what this machine added: the network has taken the alias itself away by now.
    removed: (ctx) => {
      const { alias } = ctx.local.get()
      const { removed } = regState(ctx.registry)
      if (typeof alias === "string" && !removed.includes(alias)) removed.push(alias)
    },
    // One change of the file for all the sandboxes a command removed. The app isn't told: it has
    // no way to forget a connection, so that is said instead.
    finish: (ctx) => {
      const { removed } = regState(ctx.registry)
      if (!removed.length) return
      const gone = removed.splice(0)
      const path = file()
      const read = readConfig(path)
      // Kept in the record then, for the next `sbx up` to take out of a file that can be read again.
      if ("problem" in read) return ctx.say(`Codex app: ${path} ${read.problem}; left untouched, so it may still name ${gone.join(", ")}`)
      if (dropConnections(read.config, gone)) writeConfig(path, read.config)
      const record = readRecord(recordPath)
      if (record.some((a) => gone.includes(a))) writeRecord(recordPath, record.filter((a) => !gone.includes(a)))
      ctx.say(`Codex app: ${gone.join(", ")} taken out of ${path}. The app keeps a saved connection until you remove it in ${SETTINGS}`)
    },
  }
}
