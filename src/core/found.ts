/**
 * What there is on this machine for a provider to use: Modal's and the aws CLI's profiles, and ssh
 * keys. A new profile is offered them (new-profile.ts), and so is Tab (completion/sources.ts),
 * which is why this imports no more than it needs.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { parse } from "smol-toml"

export const home = () => process.env.HOME || homedir()

/** The profiles in ~/.modal.toml, the active one first. */
export const modalProfiles = (): string[] => {
  const file = join(home(), ".modal.toml")
  if (!existsSync(file)) return []
  try {
    const all = parse(readFileSync(file, "utf8")) as Record<string, { active?: boolean }>
    return Object.keys(all).sort((a, b) => Number(all[b]?.active === true) - Number(all[a]?.active === true))
  } catch {
    return []
  }
}

/** The profiles of the `aws` CLI on this machine: $AWS_PROFILE first, then default, then the rest. */
export const awsProfiles = (): string[] => {
  const names = new Set<string>()
  const read = (file: string, re: RegExp) => {
    if (!existsSync(file)) return
    for (const m of readFileSync(file, "utf8").matchAll(re)) names.add(m[1]!.trim())
  }
  read(process.env.AWS_CONFIG_FILE || join(home(), ".aws", "config"), /^\s*\[(?:profile\s+)?([^\]]+)\]/gm)
  read(process.env.AWS_SHARED_CREDENTIALS_FILE || join(home(), ".aws", "credentials"), /^\s*\[([^\]]+)\]/gm)
  const first = [process.env.AWS_PROFILE, "default"]
  const rank = (n: string) => {
    const i = first.indexOf(n)
    return i < 0 ? first.length : i
  }
  return [...names].filter((n) => n !== "sso-session" && !n.startsWith("sso-session ")).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b))
}

/** The private ssh keys in ~/.ssh (those with a .pub beside them), as ~/.ssh/NAME; exe_dev_sbx first. */
export const sshKeys = (): string[] => {
  const dir = join(home(), ".ssh")
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter((f) => !f.endsWith(".pub") && existsSync(join(dir, `${f}.pub`)))
    .sort((a, b) => Number(b === "exe_dev_sbx") - Number(a === "exe_dev_sbx") || a.localeCompare(b))
    .map((f) => `~/.ssh/${f}`)
}
