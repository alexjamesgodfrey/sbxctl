/** Small tools for the broker host: paths, running local commands, shell quoting. */
import { spawn, spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join, resolve } from "node:path"
import { currentEnv, currentRequestContext, envOf } from "./context.ts"

const gitGlobalMemo = new Map<string, string>()

const readGitUserFromFile = (cfgPath: string, key: "name" | "email"): string | undefined => {
  let raw: string
  try {
    raw = readFileSync(cfgPath, "utf8")
  } catch {
    return undefined
  }
  if (/^\s*\[\s*include(?:if)?[\s\]]/im.test(raw)) return undefined
  let inUser = false
  let found: string | undefined
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#") || line.startsWith(";")) continue
    const sec = /^\[\s*([^\]]+)\]\s*(?:[#;].*)?$/.exec(line)
    if (sec) {
      inUser = sec[1]!.trim().toLowerCase() === "user"
      continue
    }
    if (!inUser) continue
    const kv = new RegExp(`^${key}\\s*=\\s*(.*)$`, "i").exec(line)
    if (!kv) continue
    let val = kv[1]!.trim()
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1).replace(/\\(.)/g, "$1")
    } else {
      val = val.replace(/\s+[#;].*$/, "").trim()
    }
    found = val
  }
  return found
}

/** Memoized lookup of global git config (`user.name`, `user.email`), keyed by HOME + GIT_CONFIG_GLOBAL + key. */
export const gitGlobal = (key: "name" | "email"): string => {
  const home = envOf("HOME") || ""
  const globalCfg = envOf("GIT_CONFIG_GLOBAL") || ""
  const cacheKey = `${home}\0${globalCfg}\0${key}`
  const hit = gitGlobalMemo.get(cacheKey)
  if (hit !== undefined) return hit
  const cfgPath = globalCfg || join(home || homedir(), ".gitconfig")
  const fast = readGitUserFromFile(cfgPath, key)
  if (fast !== undefined) {
    gitGlobalMemo.set(cacheKey, fast)
    return fast
  }
  const req = currentRequestContext()
  const out = spawnSync("git", ["config", "--global", `user.${key}`], { encoding: "utf8", ...(req ? { env: currentEnv() } : {}) }).stdout?.trim() ?? ""
  gitGlobalMemo.set(cacheKey, out)
  return out
}

export const expandHome = (path: string) => (path === "~" ? homedir() : path.startsWith("~/") ? join(homedir(), path.slice(2)) : resolve(path))

export const CONFIG_DIR = expandHome(process.env.SBX_CONFIG_DIR ?? "~/.config/sbx")
export const STATE_DIR = expandHome(process.env.SBX_STATE_DIR ?? "~/.local/state/sbx")

/** Quote one argument for a POSIX shell. */
export const sq = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`

export interface RunResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  /** true: it was stopped because it ran longer than `timeoutMs`. */
  readonly timedOut?: boolean
}

/** Run a local command. Never throws on a non-zero exit; `code` is -1 if it couldn't start, or
 * was stopped for running too long (`timedOut`). `onlyStream`: what `onStdout` was given is not kept
 * for the result too. */
export const run = (
  command: string,
  args: ReadonlyArray<string> = [],
  options: { input?: string | Uint8Array; timeoutMs?: number; env?: Record<string, string>; cwd?: string; onStdout?: (text: string) => void; onlyStream?: boolean } = {},
) =>
  new Promise<RunResult>((done) => {
    let stdout = ""
    let stderr = ""
    const child = spawn(command, [...args], { env: { ...currentEnv(), ...options.env }, stdio: ["pipe", "pipe", "pipe"], ...(options.cwd ? { cwd: options.cwd } : {}) })
    let timedOut = false
    const timer = options.timeoutMs
      ? setTimeout(() => {
          timedOut = true
          child.kill("SIGKILL")
        }, options.timeoutMs)
      : undefined
    child.stdout.on("data", (d) => {
      const text = String(d)
      if (!(options.onlyStream && options.onStdout)) stdout += text
      options.onStdout?.(text)
    })
    child.stderr.on("data", (d) => (stderr += d))
    child.on("error", (e) => {
      clearTimeout(timer)
      done({ code: -1, stdout, stderr: stderr + String(e) })
    })
    child.on("close", (code) => {
      clearTimeout(timer)
      done({ code: code ?? -1, stdout, stderr, ...(timedOut ? { timedOut } : {}) })
    })
    child.stdin.on("error", () => {})
    child.stdin.end(options.input ?? "")
  })

/** Progress lines go to stderr, like `sbx: waking api`; results go to stdout. */
export const say = (message: string) => process.stderr.write(`sbx: ${message}\n`)

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

const DURATION_RE = /^(\d+(?:\.\d+)?)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)?$/i

/** Parse a duration like `90s`, `30m`, `2h`, `1d`, or plain positive seconds into integer seconds. */
export const parseDurationSeconds = (raw: string | number): number => {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0) throw new Error(`duration must be positive seconds, not ${JSON.stringify(raw)}`)
    return Math.ceil(raw)
  }
  const m = DURATION_RE.exec(raw.trim())
  if (!m) throw new Error(`invalid duration ${JSON.stringify(raw)}: expected e.g. 90s, 30m, 2h, 1d, or seconds`)
  const val = Number(m[1])
  if (!Number.isFinite(val) || val <= 0) throw new Error(`duration must be positive, not ${JSON.stringify(raw)}`)
  const unit = (m[2] ?? "s").toLowerCase()[0]!
  const mult = unit === "d" ? 86_400 : unit === "h" ? 3600 : unit === "m" ? 60 : 1
  return Math.ceil(val * mult)
}

/**
 * A repo as a config or a command may name it: "owner/name", or a git URL. Nothing that git
 * would read as an option: the value reaches `git` on this machine and inside sandboxes.
 */
export const isRepo = (spec: unknown): spec is string =>
  typeof spec === "string" && (/^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9._-]+$/.test(spec) || /^(?:[A-Za-z][A-Za-z0-9+.-]*:\/\/|git@)[^\s]+$/.test(spec))

/** "owner/name" becomes a GitHub URL; full URLs pass through. */
export const repoUrl = (spec: string) => (spec.includes("://") || spec.startsWith("git@") ? spec : `https://github.com/${spec.replace(/^\/+|\/+$/g, "")}`)

/** A repo's directory name under /work: the last part of its URL, without `.git`. */
export const repoDirname = (repo: string | null | undefined) => {
  if (!repo) return "work"
  const base = splitRepoSpec(repo).repo.replace(/\/+$/, "").split("/").pop()!.split(":").pop()!
  return base.endsWith(".git") ? base.slice(0, -4) : base
}

/** A branch as `--branch` and `REPO#BRANCH` take it: nothing git would read as an option. */
export const isBranch = (branch: unknown): branch is string => typeof branch === "string" && /^[^-\s#][^\s#]*$/.test(branch)

/** A repo next to the main one, as given: a repo, then `#BRANCH` for the branch it is cloned on. */
export const splitRepoSpec = (spec: string): { readonly repo: string; readonly branch?: string } => {
  const at = spec.lastIndexOf("#")
  return at < 0 ? { repo: spec } : { repo: spec.slice(0, at), branch: spec.slice(at + 1) }
}

/** `owner/name`, a git URL, either with `#BRANCH`. */
export const isRepoSpec = (spec: unknown): spec is string => {
  if (typeof spec !== "string") return false
  const { repo, branch } = splitRepoSpec(spec)
  return isRepo(repo) && (branch === undefined || isBranch(branch))
}

/** A repo spec with its repo as a URL: `https://github.com/acme/api#fix`. */
export const repoSpecUrl = (spec: string): string => {
  const { repo, branch } = splitRepoSpec(spec)
  return branch === undefined ? repoUrl(repo) : `${repoUrl(repo)}#${branch}`
}

/** Repo specs as URLs, each once, in the order given. */
export const uniqueRepos = (specs: ReadonlyArray<string>): string[] => [...new Set(specs.map(repoSpecUrl))]

/** The repos a sandbox was given after its main one (`sbx up NAME --repo A --repo B`, `sbx repos
 * NAME --add`), as URLs with their `#BRANCH`: what its core notes keep as `repos`. */
export const reposOf = (sandbox: { readonly plugins: Readonly<Record<string, Readonly<Record<string, unknown>> | undefined>> }): string[] => {
  const kept = sandbox.plugins.core?.repos
  return Array.isArray(kept) ? kept.filter((r): r is string => isRepoSpec(r)) : []
}

/** The repos cloned next to a sandbox's main one, as URLs with their `#BRANCH`: its own, then the
 * profile's. One whose directory under /work is already taken (the main repo's, an earlier
 * one's) is left out. */
export const extraRepos = (
  sandbox: { readonly repo: string | null; readonly workdir: string; readonly plugins: Readonly<Record<string, Readonly<Record<string, unknown>> | undefined>> },
  profileRepos: ReadonlyArray<string>,
): string[] => {
  const taken = new Set(sandbox.repo ? [repoDirname(sandbox.workdir)] : [])
  const out: string[] = []
  for (const spec of [...reposOf(sandbox), ...profileRepos.map(repoSpecUrl)]) {
    if (taken.has(repoDirname(spec))) continue
    taken.add(repoDirname(spec))
    out.push(spec)
  }
  return out
}

/**
 * Why these repos cannot be a sandbox's own, next to its main repo and the ones it has: two in one
 * directory under /work. Null when they can. One it already has, the same, is not a clash.
 */
export const repoClash = (main: string | null, has: ReadonlyArray<string>, given: ReadonlyArray<string>): string | null => {
  const taken = new Map<string, string>()
  if (main) taken.set(repoDirname(main), main)
  for (const spec of has) taken.set(repoDirname(spec), spec)
  for (const spec of given.map(repoSpecUrl)) {
    const there = taken.get(repoDirname(spec))
    if (there !== undefined && there !== spec) return `${spec} would be in /work/${repoDirname(spec)}, where ${there} is`
    taken.set(repoDirname(spec), spec)
  }
  return null
}

/** A length of time for people: "12s", "4m", "3h 05m". */
export const duration = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)}m` : `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`
}
