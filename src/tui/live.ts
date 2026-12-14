/**
 * The TUI's dependencies, for real: the local state, the configuration, and this same CLI run as
 * a subprocess for everything that acts on a sandbox.
 */
import { selfCommand } from "../core/self.ts"
import { loadRoot } from "../core/config.ts"
import { Store, type Sandbox } from "../core/state.ts"
import type { LiveDetails } from "../core/inspect.ts"
import { profilesOf, type Profiles } from "../core/report.ts"

let store: Store | undefined

export const loadSandboxes = async (): Promise<Sandbox[]> => (store ??= new Store()).all()

export { profilesOf }

export const loadProfiles = async (): Promise<Profiles> => profilesOf(await loadRoot(undefined, { preload: "all" }))

/** Plain text, and the CLI calling itself `sbx`, as the commands shown here do. */
const CLI_ENV = { ...process.env, FORCE_COLOR: "0", NO_COLOR: "1", SBXCTL_PROG: "sbx" }

/** `sbx ls` records the sandboxes that went to sleep by themselves; what it prints is not needed. */
export const check = async (): Promise<void> => {
  await Bun.spawn([...selfCommand(), "ls"], { env: CLI_ENV, stdin: "ignore", stdout: "ignore", stderr: "ignore" }).exited
}

let current: ReturnType<typeof Bun.spawn> | undefined

/** On quitting while an action runs. */
export const stopRunning = () => current?.kill("SIGINT")

/**
 * Run a command and hand over what it prints, line by line. The CLI says its progress on stderr
 * and its results on stdout; read as two pipes they arrive out of order, so the command writes
 * both into one.
 */
export const stream = async (command: string[], onLine: (line: string) => void): Promise<number> => {
  const child = Bun.spawn(["/bin/sh", "-c", 'exec "$@" 2>&1', "sh", ...command], {
    env: CLI_ENV,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "ignore",
  })
  current = child
  try {
    const decoder = new TextDecoder()
    let rest = ""
    for await (const chunk of child.stdout) {
      const lines = (rest + decoder.decode(chunk, { stream: true })).split(/\r?\n/)
      rest = lines.pop() ?? ""
      // A line redrawn in place (a progress bar) is its last state.
      for (const text of lines) onLine(text.split("\r").pop() ?? "")
    }
    if (rest) onLine(rest)
    return await child.exited
  } finally {
    current = undefined
  }
}

export const run = (command: string[], onLine: (line: string) => void) => stream([...selfCommand(), ...command], onLine)

/** Longer than the CLI gives the sandbox to answer (core/inspect.ts), so its own reason is what shows. */
const INSPECT_MS = 100_000

/** `sbx inspect NAME --json`: the same read a person or an agent gets from the CLI. */
export const inspect = async (name: string): Promise<LiveDetails> => {
  const child = Bun.spawn([...selfCommand(), "inspect", name, "--json"], { env: CLI_ENV, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: INSPECT_MS })
  const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
  if (child.signalCode) throw new Error(`${name} did not answer in time`)
  // The CLI's last line says why, after its own name.
  if (code !== 0) throw new Error(stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "") || `reading ${name} exited ${code}`)
  const { boot, setup, threads, containers } = JSON.parse(stdout) as LiveDetails
  return { boot, setup, threads, containers }
}

export { selfCommand }
