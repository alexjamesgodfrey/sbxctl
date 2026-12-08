/** Small tools for the broker host: paths, running local commands, shell quoting. */
import { spawn, spawnSync } from "node:child_process"
import { homedir } from "node:os"
import { join, resolve } from "node:path"
import { currentServedContext } from "./served.ts"

const gitGlobalMemo = new Map<string, string>()

/** Memoized lookup of global git config (`user.name`, `user.email`), keyed by HOME + GIT_CONFIG_GLOBAL + key. */
export const gitGlobal = (key: "name" | "email"): string => {
  const cacheKey = `${process.env.HOME ?? ""}\0${process.env.GIT_CONFIG_GLOBAL ?? ""}\0${key}`
  const hit = gitGlobalMemo.get(cacheKey)
  if (hit !== undefined) return hit
  const out = spawnSync("git", ["config", "--global", `user.${key}`], { encoding: "utf8" }).stdout?.trim() ?? ""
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
 * was stopped for running too long (`timedOut`). */
export const run = (
  command: string,
  args: ReadonlyArray<string> = [],
  options: { input?: string; timeoutMs?: number; env?: Record<string, string>; cwd?: string; onStdout?: (text: string) => void } = {},
) =>
  new Promise<RunResult>((done) => {
    let stdout = ""
    let stderr = ""
    const child = spawn(command, [...args], { env: { ...process.env, ...options.env }, stdio: ["pipe", "pipe", "pipe"], ...(options.cwd ? { cwd: options.cwd } : {}) })
    let timedOut = false
    const timer = options.timeoutMs
      ? setTimeout(() => {
          timedOut = true
          child.kill("SIGKILL")
        }, options.timeoutMs)
      : undefined
    child.stdout.on("data", (d) => {
      stdout += d
      options.onStdout?.(String(d))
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
export const say = (message: string) => {
  const line = `sbx: ${message}\n`
  const sink = currentServedContext()?.stderr
  if (sink) sink(line)
  else process.stderr.write(line)
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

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
  const base = repo.replace(/\/+$/, "").split("/").pop()!.split(":").pop()!
  return base.endsWith(".git") ? base.slice(0, -4) : base
}

/** A length of time for people: "12s", "4m", "3h 05m". */
export const duration = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)}m` : `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`
}
