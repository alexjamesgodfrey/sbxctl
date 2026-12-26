/**
 * Whether a release may carry bytecode, found out by running it. build.ts makes the file for the
 * machine it is on twice, with and without; both are given the same commands here, and the one
 * with bytecode has to do just what the other does, to use its bytecode, and on a Mac to be signed.
 * Anything else, a command that hangs or the one without failing too, is a reason to build without.
 */
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TIMEOUT_MS = 30_000

/** Together they load everything: the command table, the guide, the engine, every built-in plugin and provider. */
const COMMANDS = [["--version"], ["help"], ["commands", "--json"], ["skill", "show", "config"], ["ls", "--local", "--json"], ["profile", "show", "work", "--json"], ["_complete", "--", "sbx", "up", "-p", ""], ["ls", "--no-such-option"]]
/** What the TUI says once it has read the configuration and drawn it. */
const DRAWN = "No sandboxes yet"

/** A home, a configuration and a state of its own, for one file to run in. */
const worldIn = (dir: string) => {
  for (const sub of ["home", "config", "state", "cwd"]) mkdirSync(join(dir, sub), { recursive: true })
  writeFileSync(join(dir, "config", "config.toml"), 'default_profile = "work"\n[profiles.work]\nprovider = "modal"\n[profiles.work.modal]\nprofile = "acme"\n[profiles.work.ssh]\nenabled = true\n')
  return {
    cwd: join(dir, "cwd"),
    env: { PATH: process.env.PATH ?? "", HOME: join(dir, "home"), SBX_CONFIG_DIR: join(dir, "config"), SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBX_COMPLETION_NO_REFRESH: "1", TERM: "xterm-256color" },
  }
}
type World = ReturnType<typeof worldIn>

/** One command: how it ended and what it printed, without where it ran. */
const ran = (file: string, args: string[], dir: string, { cwd, env }: World, more: Record<string, string> = {}) => {
  const r = spawnSync(file, args, { cwd, env: { ...env, ...more }, encoding: "utf8", timeout: TIMEOUT_MS, killSignal: "SIGKILL", maxBuffer: 1 << 26, stdio: ["ignore", "pipe", "pipe"] })
  const text = (printed: string | null) => (printed ?? "").replaceAll(dir, "")
  return { ended: r.error ? String((r.error as NodeJS.ErrnoException).code ?? r.error.message) : r.signal ?? `exit ${r.status}`, stdout: text(r.stdout), stderr: text(r.stderr) }
}

/** The TUI in a terminal: that it draws its first screen, and ends when `q` is pressed. */
const tui = async (file: string, { cwd, env }: World): Promise<string | undefined> => {
  let screen = ""
  let pressed = false
  const child = Bun.spawn([file, "tui"], {
    cwd,
    env,
    terminal: {
      cols: 120,
      rows: 40,
      data(terminal, data) {
        screen += Buffer.from(data).toString()
        if (pressed || !screen.includes(DRAWN)) return
        pressed = true
        terminal.write("q")
      },
    },
  })
  const timer = setTimeout(() => child.kill("SIGKILL"), TIMEOUT_MS)
  const code = await child.exited
  clearTimeout(timer)
  if (!pressed) return `never drew its first screen (${child.signalCode ?? `exit ${code}`})`
  return code === 0 ? undefined : `ended with ${child.signalCode ?? `exit ${code}`}`
}

/** Why the file with bytecode is not to be released; undefined when it is as good as the one without. */
export const whyNotBytecode = async (plain: string, bytecode: string, signature: ReadonlyArray<string> | undefined): Promise<string | undefined> => {
  const scratch = mkdtempSync(join(tmpdir(), "sbx-build-"))
  try {
    const [a, b] = [join(scratch, "plain"), join(scratch, "bytecode")]
    const [inA, inB] = [worldIn(a), worldIn(b)]
    if (signature) {
      const r = spawnSync(signature[0]!, [...signature.slice(1), bytecode], { encoding: "utf8", timeout: TIMEOUT_MS })
      if (r.status !== 0) return `its signature does not hold: ${(r.stderr || r.error?.message || `exit ${r.status}`).trim()}`
    }
    for (const args of COMMANDS) {
      const [without, withIt] = [ran(plain, args, a, inA), ran(bytecode, args, b, inB)]
      const command = `\`sbx ${args.join(" ")}\``
      const expected = args.includes("--no-such-option") ? "exit 2" : "exit 0"
      if (without.ended !== expected) return `${command} fails without bytecode too, so it shows nothing (${without.ended}): ${without.stderr.trim().slice(0, 300)}`
      if (withIt.ended !== without.ended) return `${command} ends with ${withIt.ended}, and without bytecode with ${without.ended}: ${withIt.stderr.trim().slice(0, 300)}`
      if (withIt.stdout !== without.stdout || withIt.stderr !== without.stderr) return `${command} prints something else than without bytecode`
    }
    // The engine says so for each source it is given; it reads the source instead, silently, when the bytecode is not for it.
    const said = ran(bytecode, ["help"], b, inB, { BUN_JSC_verboseDiskCache: "1" })
    if (!/Cache hit for sourceCode/.test(said.stdout + said.stderr)) return "its bytecode is not used"
    for (const [which, file, world] of [["without bytecode, so it shows nothing", plain, inA], ["with bytecode", bytecode, inB]] as const) {
      const problem = await tui(file, world)
      if (problem) return `\`sbx tui\` ${problem}, ${which}`
    }
    return undefined
  } catch (cause) {
    return `it could not be tried: ${cause instanceof Error ? cause.message : String(cause)}`
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
