/**
 * The Codex desktop app's setup file on a person's machine: the remote connections it should have.
 *
 * The app (ChatGPT.app, bundle id com.openai.codex) reads `$CODEX_HOME/codex-app/config.json` when
 * it starts and when `codex://codex-app/apply-config` is opened:
 *
 *   { "version": 1,
 *     "remoteConnections": [{ "sshAlias": "sbx-api.nowake", "projects": [{ "remotePath": "/work/app", "label": "app (api)" }] }] }
 *
 * For each connection it saves the ssh alias, connects to it (`codex app-server` over
 * `ssh <alias>`, as the person) and asks once per new project folder. It only ever adds: an alias
 * taken out of the file stays a saved connection until the person removes it in the app's
 * Settings → Connections.
 *
 * The file may be the person's own. So sbx changes only the connections it put there itself, which
 * it keeps a record of on this machine, keeps everything else as it is, and leaves a file it
 * doesn't understand untouched.
 *
 * This is what version 26.1123 of the app does, read from its bundle; it may need updating when
 * the app changes.
 */
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { expandHome } from "../../core/host.ts"

export const APP_ID = "com.openai.codex"
/** Opened in the app, it reads the file again, saves what is new in it and connects. */
export const APPLY_URL = "codex://codex-app/apply-config"

export interface Project {
  readonly remotePath: string
  readonly label?: string
}

/** A connection as the file has it. One of the person's own may hold more than sbx knows of. */
export interface Connection {
  sshAlias: string
  projects: ReadonlyArray<Project>
  [field: string]: unknown
}

/** The file. Keys sbx doesn't know (the app's timeouts, whatever comes later) are kept as they are. */
export interface AppConfig {
  version: 1
  remoteConnections: Connection[]
  [field: string]: unknown
}

/** Where the app looks for the file. Asked each time: CODEX_HOME is the person's to set. */
export const configPath = () => join(process.env.CODEX_HOME ? expandHome(process.env.CODEX_HOME) : join(homedir(), ".codex"), "codex-app", "config.json")

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * The file, or why sbx leaves it alone (`problem` reads on after the file's name). A file that
 * isn't there, or is empty, is a new one.
 */
export const readConfig = (path: string): { readonly config: AppConfig } | { readonly problem: string } => {
  let text = ""
  try {
    text = readFileSync(path, "utf8")
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code !== "ENOENT") return { problem: `can't be read (${(cause as Error).message})` }
  }
  if (!text.trim()) return { config: { version: 1, remoteConnections: [] } }
  let file: unknown
  try {
    file = JSON.parse(text)
  } catch {
    return { problem: "is not valid JSON" }
  }
  if (!isObject(file)) return { problem: "is not a JSON object" }
  if (file.version !== 1) return { problem: `has version ${JSON.stringify(file.version)}, and sbx knows version 1` }
  file.remoteConnections ??= []
  const list = file.remoteConnections
  if (!Array.isArray(list) || !list.every((c) => isObject(c) && typeof c.sshAlias === "string")) return { problem: "has remoteConnections that sbx doesn't recognise" }
  return { config: file as AppConfig }
}

/** Replace a file in one step: whoever reads it sees the old one or the new one, never half of it. */
const replace = (path: string, text: string) => {
  // Through a link (a dotfiles checkout, say), so that the link stays one.
  const target = existsSync(path) ? realpathSync(path) : path
  mkdirSync(dirname(target), { recursive: true })
  const tmp = `${target}.sbx-${process.pid}`
  writeFileSync(tmp, text, { mode: existsSync(target) ? statSync(target).mode & 0o777 : 0o600 })
  renameSync(tmp, target)
}

export const writeConfig = (path: string, config: AppConfig) => replace(path, `${JSON.stringify(config, null, 2)}\n`)

/** Make the file have `connection`, where one of that alias is now or else at the end. True if it changed. */
export const setConnection = (config: AppConfig, connection: Connection): boolean => {
  const at = config.remoteConnections.findIndex((c) => c.sshAlias === connection.sshAlias)
  if (at < 0) config.remoteConnections.push(connection)
  else if (JSON.stringify(config.remoteConnections[at]) === JSON.stringify(connection)) return false
  else config.remoteConnections[at] = connection
  return true
}

/** Take the connections with these aliases out. True if it changed. */
export const dropConnections = (config: AppConfig, aliases: ReadonlyArray<string>): boolean => {
  const before = config.remoteConnections.length
  config.remoteConnections = config.remoteConnections.filter((c) => !aliases.includes(c.sshAlias))
  return config.remoteConnections.length !== before
}

/** This machine's record of the aliases sbx put in the file: the only ones that are its to change. */
export const readRecord = (path: string): string[] => {
  try {
    const list: unknown = JSON.parse(readFileSync(path, "utf8"))
    return Array.isArray(list) ? list.filter((alias): alias is string => typeof alias === "string") : []
  } catch {
    return []
  }
}

export const writeRecord = (path: string, aliases: ReadonlyArray<string>) => replace(path, `${JSON.stringify([...new Set(aliases)].sort(), null, 2)}\n`)
