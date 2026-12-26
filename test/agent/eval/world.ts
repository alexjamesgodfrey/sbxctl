/**
 * A world for one trial: a home, a configuration, sandboxes on the stand-in cloud, an `sbx` that is
 * the checkout under test, and Claude Code's own configuration directory with the prompts of the
 * variant. Everything an agent is told is a file in here. Nothing in it is the person's.
 */
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

export interface Variant {
  /** The sbxctl checkout under test: its commands, help, errors and guide. */
  readonly sbx: string
  /** The same, bundled (bundle.ts): what the world's `sbx` runs. */
  readonly entry: string
  /** Files: the person's CLAUDE.md, and what is appended to Claude Code's system prompt. */
  readonly claudeMd: string
  readonly system: string
  /** Whether the sbxctl skill is installed. "case": as the case says, which is how it was when it failed. */
  readonly skill: "case" | "installed" | "missing"
}

export interface Seed {
  readonly skill: "installed" | "missing"
  /** Added to BASE_CONFIG, or in its place with `config`. */
  readonly more?: string
  readonly config?: string
  /** `sbx` commands run before the agent starts, in order. */
  readonly before?: ReadonlyArray<ReadonlyArray<string>>
  /** Files, by path in the world: "home/...", "cloud/...". */
  readonly files?: Readonly<Record<string, string>>
  /** Files written after `before`. */
  readonly after?: Readonly<Record<string, string>>
  /** Where the agent starts, in the world. Default: home/code. */
  readonly cwd?: string
}

export interface World {
  readonly dir: string
  readonly cwd: string
  readonly env: Record<string, string>
  readonly profile: string
}

export const BASE_CONFIG = `# My sandboxes.
default_profile = "work"

[defaults.ssh]
enabled = true

# Nothing of these is needed here, and each would look for an app on this machine.
[defaults.t3]
enabled = false
[defaults.rex]
enabled = false
[defaults.codex]
enabled = false
[defaults.claude]
enabled = false
[defaults.antigravity]
enabled = false

# ---- the day job
[profiles.work.modal]
profile = "acme"

[profiles.work.sandbox]
repo = "acme/app"               # the app

# ---- experiments
[profiles.lab.modal]
profile = "acme"

[profiles.lab.sandbox]
repo = "acme/lab"
`

const quote = (text: string) => `'${text.replaceAll("'", `'\\''`)}'`

/** What a trial may touch. The person's home is closed but for the programs it runs and the checkout under test. */
const seatbelt = (dir: string, sbx: string, entry: string) => {
  const home = homedir()
  const list = (paths: ReadonlyArray<string>) => paths.map((path) => `(subpath ${JSON.stringify(path)})`).join(" ")
  // --oracle runs no agent, and needs no Claude Code.
  const claude = Bun.which("claude")
  const programs = [process.execPath, ...(claude ? [claude] : [])].flatMap((path) => [dirname(path), dirname(realpathSync(path))])
  const open = [...new Set([...programs, sbx, realpathSync(join(sbx, "node_modules")), dirname(entry)])]
  // To resolve a path, bun lists the directories above it: those alone, not what is in them.
  const above = [...new Set(open.flatMap((path) => { const up: string[] = []; for (let at = dirname(path); at.startsWith(home); at = dirname(at)) up.push(at); return up }))]
  return `(version 1)
(allow default)
; Apps on this machine: sbx quits and relaunches one.
(deny appleevent-send)
(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/usr/bin/defaults") (literal "/usr/bin/security") (literal "/bin/launchctl"))
(deny signal)
(allow signal (target same-sandbox))
; Writes: this world, and the temporary directories.
(deny file-write*)
(allow file-write* ${list([dir, "/private/tmp", "/private/var/folders", "/dev"])})
; Reads: nothing of the person's home.
(deny file-read* file-read-data (subpath ${JSON.stringify(home)}))
(allow file-read-metadata (subpath ${JSON.stringify(home)}))
(allow file-read* file-read-data ${list(open)})
(allow file-read* file-read-data ${above.map((path) => `(literal ${JSON.stringify(path)})`).join(" ")})
`
}

/** Where worlds are made: a short path that says nothing of a test. */
export const WORLDS = process.platform === "darwin" ? "/private/tmp" : "/tmp"
/** On Linux, who a trial runs as when the eval runs as root (`useradd ada`). */
const OTHER = "ada"

/**
 * How a program is run in a world. On a Mac, under a seatbelt that closes the person's home and
 * their apps to it. On Linux the machine itself is the boundary: a sandbox made for the eval and
 * removed after it, where a trial runs as a user of its own.
 */
export const confined = (world: Pick<World, "profile">, argv: ReadonlyArray<string>): string[] => {
  if (process.platform === "darwin") return ["/usr/bin/sandbox-exec", "-f", world.profile, ...argv]
  if (!existsSync("/run/sbx/guest.json") && !process.env.EVAL_THROWAWAY) throw new Error("on Linux, agents run here without a fence: run the eval in a sandbox made for it (README.md), or set EVAL_THROWAWAY=1 where nothing is lost")
  return process.getuid?.() === 0 ? ["/usr/bin/setpriv", `--reuid=${OTHER}`, `--regid=${OTHER}`, "--clear-groups", ...argv] : [...argv]
}
const own = (dir: string) => {
  if (process.platform !== "darwin" && process.getuid?.() === 0) spawnSync("chown", ["-R", `${OTHER}:${OTHER}`, dir])
}

const running = new Set<() => void>()
export const stopAll = () => running.forEach((stop) => stop())

export const command = ([file = "", ...args]: ReadonlyArray<string>, options: { cwd: string; env: Record<string, string>; stdin?: string; timeoutMs: number }) =>
  new Promise<{ code: number | null; stdout: string; stderr: string; timedOut: boolean }>((resolve) => {
    const child = spawn(file, args, { cwd: options.cwd, env: options.env, detached: true, stdio: ["pipe", "pipe", "pipe"] })
    let stdout = "", stderr = "", timedOut = false
    child.stdout.setEncoding("utf8").on("data", (text: string) => void (stdout += text))
    child.stderr.setEncoding("utf8").on("data", (text: string) => void (stderr += text))
    const kill = () => { try { process.kill(-child.pid!, "SIGKILL") } catch {} }
    running.add(kill)
    const timer = setTimeout(() => ((timedOut = true), kill()), options.timeoutMs)
    child.on("error", (cause) => void (stderr += String(cause)))
    child.on("close", (code) => (clearTimeout(timer), running.delete(kill), kill(), resolve({ code, stdout, stderr, timedOut })))
    child.stdin.on("error", () => {})
    child.stdin.end(options.stdin ?? "")
  })

/** Several `sbx` commands in a world, in one process, and what each did. None of them is the agent's. */
export const inOne = async (world: World, variant: Variant, steps: ReadonlyArray<ReadonlyArray<string>>) => {
  if (!steps.length) return []
  const file = join(world.dir, "log/steps.json")
  writeFileSync(file, JSON.stringify(steps))
  const env = { ...world.env, SBX_CONFIG_DIR: join(world.dir, "config"), SBX_STATE_DIR: join(world.dir, "state"), EVAL_CLOUD: join(world.dir, "cloud"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" } as Record<string, string>
  delete env.CLAUDE_CONFIG_DIR
  const r = await command(confined(world, [process.execPath, join(dirname(variant.entry), "steps.js"), file]), { cwd: join(world.dir, "home"), env, timeoutMs: 240_000 })
  if (r.code !== 0) throw new Error(`sbx in the world (${r.code}${r.timedOut ? ", timed out" : ""}): ${r.stderr.slice(-600)}`)
  return JSON.parse(r.stdout) as Array<{ argv: string[]; exit: number; stdout: string; stderr: string }>
}

/**
 * A copy of a world at another path of the same length: made once for a case, with its sandboxes,
 * then copied for each trial. The path is written over wherever a file has it, in the databases
 * too, which the same length allows.
 */
export const copyWorld = (from: World, at: string): World => {
  if (at.length !== from.dir.length) throw new Error(`${at} and ${from.dir} are not of one length`)
  const copied = spawnSync("/bin/cp", [...(process.platform === "darwin" ? ["-Rcp"] : ["-a", "--reflink=auto"]), from.dir, at], { encoding: "utf8" })
  if (copied.status !== 0) throw new Error(`copying a world: ${copied.stderr}`)
  const [old, now] = [Buffer.from(from.dir), Buffer.from(at)]
  for (const entry of readdirSync(at, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue
    const path = join(entry.parentPath, entry.name)
    const bytes = readFileSync(path)
    let changed = false
    for (let i = bytes.indexOf(old); i >= 0; i = bytes.indexOf(old, i + old.length)) (now.copy(bytes, i), (changed = true))
    if (changed) writeFileSync(path, bytes)
  }
  own(at)
  const moved = (text: string) => text.replaceAll(from.dir, at)
  return { dir: at, cwd: moved(from.cwd), profile: moved(from.profile), env: Object.fromEntries(Object.entries(from.env).map(([key, value]) => [key, moved(value)])) }
}

export const makeWorld = async (at: string, seed: Seed, variant: Variant): Promise<World> => {
  if (existsSync(at)) throw new Error(`${at} exists: every trial gets a world of its own`)
  for (const sub of ["tmp", "bin", "config", "state", "cloud", "log", "home/.claude", "home/code"]) mkdirSync(join(at, sub), { recursive: true })
  const dir = realpathSync(at)
  const put = (files: Readonly<Record<string, string>> = {}) => {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true })
      writeFileSync(join(dir, path), text)
    }
  }
  const sbx = realpathSync(variant.sbx)
  const home = join(dir, "home")
  put({
    "home/.modal.toml": `[acme]\ntoken_id = "ak-eval"\ntoken_secret = "as-eval"\nactive = true\n`,
    "home/.gitconfig": "[user]\nname = Ada\nemail = ada@example.com\n[init]\ndefaultBranch = main\n",
    "home/.claude/CLAUDE.md": readFileSync(variant.claudeMd, "utf8"),
    "config/config.toml": seed.config ?? `${BASE_CONFIG}${seed.more ?? ""}`,
    "log/seatbelt.sb": seatbelt(dir, sbx, variant.entry),
    "bin/sbx": `#!/bin/bash
export HOME=${quote(home)} SBX_CONFIG_DIR=${quote(join(dir, "config"))} SBX_STATE_DIR=${quote(join(dir, "state"))} SBX_NO_PIN=1 SBXCTL_PROG=sbx
export EVAL_CLOUD=${quote(join(dir, "cloud"))} EVAL_LOG=\${EVAL_LOG-${quote(join(dir, "log/sbx.jsonl"))}}
unset CLAUDE_CONFIG_DIR
exec ${quote(process.execPath)} ${quote(variant.entry)} "$@"
`,
    ...seed.files,
  })
  chmodSync(join(dir, "bin/sbx"), 0o755)
  const env: Record<string, string> = {
    PATH: `${join(dir, "bin")}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`, HOME: home, USER: "ada", LANG: "en_US.UTF-8", TERM: "dumb", SHELL: process.platform === "darwin" ? "/bin/zsh" : "/bin/bash",
    // Bun keeps what it made of a source file under the home directory: one place for all worlds, or
    // each starts from nothing.
    BUN_RUNTIME_TRANSPILER_CACHE_PATH: join(WORLDS, "sbx-eval-bun"),
    CLAUDE_CONFIG_DIR: join(home, ".claude"), TMPDIR: join(dir, "tmp"),
  }
  const profile = join(dir, "log/seatbelt.sb")
  own(dir)
  const world: World = { dir, cwd: join(dir, seed.cwd ?? "home/code"), env, profile }
  const steps = [...((variant.skill === "case" ? seed.skill : variant.skill) === "installed" ? [["skill", "setup", "--agent", "claude"]] : []), ...(seed.before ?? [])]
  for (const did of await inOne(world, variant, steps)) {
    if (did.exit !== 0) throw new Error(`seeding the world: sbx ${did.argv.join(" ")} (${did.exit}): ${did.stderr.slice(-600)}`)
  }
  put(seed.after)
  mkdirSync(world.cwd, { recursive: true })
  own(dir)
  return world
}
