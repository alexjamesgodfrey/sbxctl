/**
 * A new profile of the person's own, from a few answers: which provider its sandboxes run on, and
 * what that provider needs. `sbx profile add` writes it; `sbx config setup` and the TUI ask these
 * questions and run that command, so the providers and what each asks are described once, here.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { parse, stringify } from "smol-toml"
import { CONFIG_DIR } from "./host.ts"
import { DEFAULTS } from "./toml.ts"

const home = () => process.env.HOME || homedir()

/** One thing a provider needs: an option of `sbx profile add`, and its key in the provider's section. */
export interface Field {
  /** `--FLAG` of `sbx profile add`. */
  readonly flag: string
  /** Its key in the profile's [PROVIDER] section. */
  readonly key: string
  /** The question, as a short label. */
  readonly label: string
  /** What an answer is. */
  readonly hint: string
  /** What there is on this machine to choose from (the first is the one taken when none is given). */
  readonly found: () => string[]
  /** Taken when it is not given and nothing is found; undefined: then it must be given. "" leaves it out. */
  readonly fallback?: string
  /** What the person still has to do for this answer to work, if anything (it is not refused: they may do it after). */
  readonly missing?: (value: string) => string | undefined
  /** What the person has said once for every profile, if they have: a new profile then says nothing of its own for this, unless it is given. */
  readonly yours?: () => string | undefined
}

export interface NewProvider {
  /** As `--provider` takes it, and the name of its section. */
  readonly id: "modal" | "exe" | "nitro"
  readonly label: string
  readonly about: string
  readonly fields: ReadonlyArray<Field>
}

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

/** The AWS profile the person named once for every profile (`aws_profile` at the top of their config.toml, `sbx config aws-profile`), if any. */
export const yourAwsProfile = (): string | undefined => {
  try {
    const named = (parse(readFileSync(join(CONFIG_DIR, "config.toml"), "utf8")) as Record<string, unknown>).aws_profile
    return typeof named === "string" && named ? named : undefined
  } catch {
    return undefined
  }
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

/** In the order they are offered: when none is chosen, the first. */
export const NEW_PROVIDERS: ReadonlyArray<NewProvider> = [
  {
    id: "modal",
    label: "Modal",
    about: "a Modal account, signed in with `modal token new`",
    fields: [
      {
        flag: "modal-profile",
        key: "profile",
        label: "Modal profile",
        hint: "a profile in ~/.modal.toml (`modal token new --profile NAME` makes one)",
        found: modalProfiles,
        missing: (value) => (modalProfiles().includes(value) ? undefined : `there is no Modal profile ${value} in ~/.modal.toml yet: \`modal token new --profile ${value}\` makes it`),
      },
      { flag: "environment", key: "environment", label: "Modal environment", hint: "the Modal environment its sandboxes live in", found: () => [], fallback: "main" },
    ],
  },
  {
    id: "exe",
    label: "exe.dev",
    about: "an exe.dev account, reached with an ssh key registered with it",
    fields: [
      {
        flag: "ssh-key",
        key: "ssh_key",
        label: "ssh key",
        hint: 'the private key whose .pub is added to the exe.dev account (a new one: ssh-keygen -t ed25519 -N "" -f ~/.ssh/exe_dev_sbx)',
        found: sshKeys,
        missing: (value) => {
          const file = value === "~" || value.startsWith("~/") ? join(home(), value.slice(1)) : value
          return existsSync(file) ? undefined : `there is no key ${value} on this machine yet: \`ssh-keygen -t ed25519 -N "" -f ${value}\` makes one, and its .pub goes into the exe.dev account`
        },
      },
    ],
  },
  {
    id: "nitro",
    label: "AWS Nitro",
    about: "AWS Nitro Sandboxes on an EKS cluster set up for them (infra/nitro)",
    fields: [
      { flag: "region", key: "region", label: "AWS region", hint: "the region of the cluster", found: () => [], fallback: "us-west-2" },
      { flag: "aws-profile", key: "aws_profile", label: "AWS profile", hint: "a profile of the aws CLI that reaches the account, for this profile only; empty for the one you named for every profile (`sbx config aws-profile`), else the CLI's default sign-in", found: awsProfiles, fallback: "", yours: yourAwsProfile,
        missing: (value) => (awsProfiles().includes(value) ? undefined : `the aws CLI on this machine has no profile called ${value} yet: \`aws configure sso --profile ${value}\` makes one`),
      },
    ],
  },
]

export const newProvider = (id: string): NewProvider | undefined => NEW_PROVIDERS.find((p) => p.id === id)

/** A plugin a new profile has on or off: as `--plugins` names it, and the setting that turns it on. */
export interface NewPlugin {
  readonly id: string
  readonly about: string
  readonly section: string
  readonly key: string
  /** On in a new profile when `--plugins` is not given. */
  readonly on: boolean
}

/**
 * What a new profile can have, and what it has unless told otherwise: the agents in a terminal
 * and sleep, not the apps on this machine (T3, Rex). ssh, its network, is always on.
 */
export const NEW_PLUGINS: ReadonlyArray<NewPlugin> = [
  { id: "codex", about: "OpenAI's Codex CLI", section: "codex", key: "enabled", on: true },
  { id: "claude", about: "Claude Code", section: "claude", key: "enabled", on: true },
  { id: "antigravity", about: "Google Antigravity: you sign in to it yourself, in the sandbox", section: "antigravity", key: "enabled", on: false },
  { id: "opencode", about: "OpenCode, with the model providers you give it ([opencode.providers])", section: "opencode", key: "enabled", on: false },
  { id: "lazyvim", about: "Neovim with LazyVim, and lazygit", section: "editor", key: "lazyvim", on: true },
  { id: "t3", about: "a T3 server in the sandbox, paired with T3 Code on this machine", section: "t3", key: "enabled", on: false },
  { id: "rex", about: "a Rex server in the sandbox, added to Rex on this machine", section: "rex", key: "enabled", on: false },
  { id: "sleep", about: "it sleeps once nothing uses it, so it is not billed while idle", section: "sleep", key: "enabled", on: true },
]

/** `--plugins` as typed (comma-separated; empty for none), checked. */
export const pluginsGiven = (text: string): string[] => {
  const ids = text.split(/[\s,]+/).filter((id) => id && id !== "ssh")
  const unknown = ids.find((id) => !NEW_PLUGINS.some((plugin) => plugin.id === id))
  if (unknown) throw new Error(`there is no plugin ${JSON.stringify(unknown)} to choose here: --plugins takes ${NEW_PLUGINS.map((p) => p.id).join(", ")} (ssh, its network, is always on)`)
  return NEW_PLUGINS.filter((plugin) => ids.includes(plugin.id)).map((plugin) => plugin.id)
}

export interface NewProfile {
  readonly name: string
  readonly provider: NewProvider
  /** The provider's section, as written. */
  readonly section: Record<string, string>
  /** What it has on: ssh, then those of NEW_PLUGINS. */
  readonly plugins: ReadonlyArray<string>
  readonly repo?: string
  /** What the person still has to do before its sandboxes can be made. */
  readonly notes: ReadonlyArray<string>
  /** The configuration of just this profile, for `withImported`. */
  readonly toml: string
}

/**
 * The profile from the answers given (by flag; a missing one is what this machine has, else the
 * field's fallback). Its network is plain ssh through the provider, which needs nothing more.
 * `plugins`: those of NEW_PLUGINS it has on (when not given, those `on`); a setting is written
 * where it differs from sbx's defaults (the person's own [defaults] are kept out of it when it is
 * added to their file, by `withImported`). Throws, saying what to give, when an answer is missing
 * or wrong.
 */
export const newProfile = (
  name: string,
  providerId: string | undefined,
  given: Record<string, string | undefined>,
  repo?: string,
  plugins: ReadonlyArray<string> = NEW_PLUGINS.filter((plugin) => plugin.on).map((plugin) => plugin.id),
): NewProfile => {
  const provider = providerId === undefined ? NEW_PROVIDERS[0]! : newProvider(providerId)
  if (!provider) throw new Error(`there is no provider ${JSON.stringify(providerId)} to make a profile on: --provider is ${NEW_PROVIDERS.map((p) => p.id).join(", ")}`)
  const section: Record<string, string> = {}
  const notes: string[] = []
  for (const field of provider.fields) {
    // Said once for every profile already: this one says nothing of its own, unless told to.
    const value = given[field.flag] ?? (field.yours?.() ? "" : undefined) ?? field.found()[0] ?? field.fallback
    if (value === undefined) throw new Error(`${provider.label} needs --${field.flag}: ${field.hint}`)
    if (value !== "") section[field.key] = value
    const note = value === "" ? undefined : field.missing?.(value)
    if (note) notes.push(note)
  }
  const other = Object.keys(given).filter((flag) => given[flag] !== undefined && !provider.fields.some((f) => f.flag === flag))
  if (other.length) throw new Error(`--${other[0]} is not for ${provider.label}: it takes ${provider.fields.map((f) => `--${f.flag}`).join(", ")}`)
  const switches: Record<string, Record<string, boolean>> = {}
  for (const plugin of NEW_PLUGINS) {
    const on = plugins.includes(plugin.id)
    if (on !== DEFAULTS[plugin.section]?.[plugin.key]) (switches[plugin.section] ??= {})[plugin.key] = on
  }
  const toml = stringify({ profiles: { [name]: { [provider.id]: section, ssh: { enabled: true }, ...switches, ...(repo ? { sandbox: { repo } } : {}) } } })
  const has = ["ssh", ...NEW_PLUGINS.filter((plugin) => plugins.includes(plugin.id)).map((plugin) => plugin.id)]
  return { name, provider, section, plugins: has, ...(repo ? { repo } : {}), notes, toml }
}

/** Every `--FLAG` a provider's field takes. */
export const NEW_PROFILE_FLAGS = [...new Set(NEW_PROVIDERS.flatMap((p) => p.fields.map((f) => f.flag)))]
