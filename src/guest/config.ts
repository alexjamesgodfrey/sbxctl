/**
 * What the sandbox's own `sbx` knows about where it is: written by the machine that booted the
 * sandbox (plugins/guest), read here. Nothing in it is a secret; the sandbox's sign-in to its
 * control plane is a file of its own (/run/sbx/token, readable by root and the `sbx` group).
 *
 *   /run/sbx/guest.json         who this sandbox is, and where its control plane is
 *   /run/sbx/guest.d/<part>.json what a plugin asks of it (sessions, telemetry), one file each
 *   /run/sbx/token              the per-boot token (control/sandbox-token.ts)
 *
 * Every path can be moved with an environment variable, so tests run this on any machine.
 *
 * This file, like everything under src/guest, runs inside the sandbox with Bun and imports only
 * Bun, node: modules and other files of src/guest: it is shipped as source (plugins/guest).
 */
import { existsSync, readFileSync, readdirSync } from "node:fs"
import { join } from "node:path"

export const paths = () => ({
  config: process.env.SBX_GUEST_CONFIG ?? "/run/sbx/guest.json",
  parts: process.env.SBX_GUEST_PARTS ?? "/run/sbx/guest.d",
  token: process.env.SBX_GUEST_TOKEN_FILE ?? "/run/sbx/token",
  /** What this sandbox's `sbx` keeps between runs (it is in the snapshot). */
  state: process.env.SBX_GUEST_STATE ?? "/var/lib/sbx/guest",
  /** Where the daemon writes its pid. */
  pid: process.env.SBX_GUEST_PID ?? "/run/sbx/daemon.pid",
  log: process.env.SBX_GUEST_LOG ?? "/var/log/sbx-daemon.log",
})

export interface GuestConfig {
  readonly v: 1
  /** sbxctl's version and commit, of the sbx that booted this sandbox. */
  readonly version: string
  readonly commit: string
  readonly profile: string
  readonly sandbox: string
  readonly owner: string
  readonly bootId: string
  readonly repo: string | null
  readonly branch: string | null
  readonly workdir: string
  /** The control plane's base URL, or "" when the profile has none this sandbox can reach. */
  readonly api: string
  /** Whether the profile allows this sandbox to resize itself via `sbx resize`. */
  readonly selfResize?: boolean
}

export class GuestError extends Error {
  /** `status`: what the control plane answered, when it answered and refused. */
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message)
  }
}

export const readConfig = (): GuestConfig => {
  const file = paths().config
  let raw: string
  try {
    raw = readFileSync(file, "utf8")
  } catch {
    throw new GuestError(`${file} is missing: this is the sandbox's own sbx, and it runs only in a sandbox sbxctl booted`)
  }
  const parsed = JSON.parse(raw) as GuestConfig
  if (parsed?.v !== 1) throw new GuestError(`${file} is not one this sbx reads (v ${JSON.stringify(parsed?.v)})`)
  return parsed
}

/** What one plugin asked of the sandbox's sbx, or null when it asked nothing (or is off). */
export const readPart = <A>(name: string): A | null => {
  const file = join(paths().parts, `${name}.json`)
  if (!existsSync(file)) return null
  try {
    return JSON.parse(readFileSync(file, "utf8")) as A
  } catch {
    return null
  }
}

export const partNames = (): string[] => {
  try {
    return readdirSync(paths().parts)
      .filter((name) => name.endsWith(".json"))
      .map((name) => name.slice(0, -5))
      .sort()
  } catch {
    return []
  }
}

/** The sandbox's token, or null with why. */
export const readToken = (): { token: string } | { why: string } => {
  const file = paths().token
  try {
    const token = readFileSync(file, "utf8").trim()
    return token ? { token } : { why: `${file} is empty` }
  } catch (cause) {
    const code = (cause as NodeJS.ErrnoException).code
    if (code === "EACCES") return { why: `${file} is for root and the sbx group: run this as one of them` }
    return { why: `${file} is missing: the profile has no control plane this sandbox can reach` }
  }
}
