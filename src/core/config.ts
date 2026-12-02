/**
 * Configuration. A profile is one work context: a sandbox provider, a list of plugins and a few
 * sizing settings. Profiles come from one of:
 *
 *   ~/.config/sbx/sbxctl.config.ts   config as code: `export default defineConfig({...})`
 *   ~/.config/sbx/config.toml        the built-in plugins, declared as data (see toml.ts)
 */
import { existsSync } from "node:fs"
import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { CONFIG_DIR } from "./host.ts"
import type { CoreSettings, WorkspacePlugin } from "./plugin.ts"
import { SbxError, type ProviderDefinition } from "./provider.ts"

export interface ProfileConfig {
  readonly name: string
  /** The profile's own files on the broker host: setup scripts, certificates. */
  readonly dir: string
  readonly provider: ProviderDefinition
  readonly plugins: ReadonlyArray<WorkspacePlugin>
  readonly settings: CoreSettings
}

export interface Root {
  readonly path: string
  readonly defaultProfile: string
  readonly names: ReadonlyArray<string>
  /** One profile, resolved. Throws an SbxError saying what is missing. */
  readonly profile: (name: string) => ProfileConfig
}

export const PROFILE_RE = /^[a-z][a-z0-9-]{0,19}$/
const PANE_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,23}$/

/** A profile as written in `sbxctl.config.ts`. Everything but the provider has a default. */
export interface ProfileInput {
  readonly provider?: ProviderDefinition
  /** Falsy entries are skipped, so `condition && plugin()` works. */
  readonly plugins?: ReadonlyArray<WorkspacePlugin | false | null | undefined>
  readonly cpu?: number
  readonly memoryMiB?: number
  /** The provider's maximum sandbox lifetime; the reaper sleeps a workspace shortly before it. */
  readonly timeoutHours?: number
  readonly idleMinutes?: number
  readonly keepSnapshots?: number
  readonly region?: string
  readonly runtime?: "gvisor" | "vm"
  /** Commit author inside workspaces. Default: this host's `git config --global`. */
  readonly git?: { readonly name?: string; readonly email?: string }
  readonly welcome?: { readonly enabled?: boolean; readonly prompt?: string }
  /** Main repo for `sbx up NAME` without --repo: "owner/name" or a git URL. */
  readonly repo?: string
  /** Repos cloned next to it into /work. */
  readonly repos?: ReadonlyArray<string>
  /** Per repo (its directory name under /work): terminals started on every boot. */
  readonly repoPanes?: Readonly<Record<string, ReadonlyArray<{ readonly label: string; readonly command: string }>>>
}

export interface ConfigInput {
  readonly defaultProfile?: string
  /** Shared by every profile; a profile's own values win, and its plugins are added after these. */
  readonly defaults?: ProfileInput
  readonly profiles: Readonly<Record<string, ProfileInput>>
}

export const defineConfig = (config: ConfigInput): ConfigInput => config

const gitGlobal = (key: string) => spawnSync("git", ["config", "--global", `user.${key}`], { encoding: "utf8" }).stdout?.trim() ?? ""

export const profileDir = (name: string) => join(CONFIG_DIR, "profiles", name)

/** Fill in defaults and check what can be checked without talking to anything. */
export const resolveProfile = (name: string, input: ProfileInput, defaults: ProfileInput = {}): ProfileConfig => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `profile ${name}: ${message}` })
  }
  if (!PROFILE_RE.test(name)) refuse("profile names are lowercase letters, digits and dashes (max 20)")
  const provider = input.provider ?? defaults.provider ?? refuse("needs a sandbox provider, e.g. provider: modal({ profile: \"...\" })")
  const repoPanes = { ...defaults.repoPanes, ...input.repoPanes }
  for (const [repo, panes] of Object.entries(repoPanes)) {
    if (!Array.isArray(panes)) refuse(`panes of repo ${repo} must be a list of { label, command }, got ${JSON.stringify(panes)}`)
    for (const pane of panes) {
      if (!PANE_LABEL_RE.test(String(pane?.label ?? "")) || !String(pane?.command ?? "").trim()) {
        refuse(`panes of repo ${repo} need a label (letters, digits, - and _) and a command, got ${JSON.stringify(pane)}`)
      }
    }
  }
  const pick = <K extends keyof ProfileInput>(key: K) => input[key] ?? defaults[key]
  const git = { ...defaults.git, ...input.git }
  const welcome = { ...defaults.welcome, ...input.welcome }
  return {
    name,
    dir: profileDir(name),
    provider,
    plugins: [...(defaults.plugins ?? []), ...(input.plugins ?? [])].filter((p): p is WorkspacePlugin => !!p),
    settings: {
      cpu: pick("cpu") ?? 4,
      memoryMiB: pick("memoryMiB") ?? 8192,
      timeoutHours: pick("timeoutHours") ?? 24,
      idleMinutes: pick("idleMinutes") ?? 30,
      keepSnapshots: pick("keepSnapshots") ?? 2,
      ...(pick("region") ? { region: pick("region")! } : {}),
      ...(pick("runtime") ? { runtime: pick("runtime")! } : {}),
      git: { name: git.name && git.name !== "auto" ? git.name : gitGlobal("name"), email: git.email && git.email !== "auto" ? git.email : gitGlobal("email") },
      welcome: { enabled: welcome.enabled ?? true, prompt: welcome.prompt ?? "hello world" },
      ...(pick("repo") ? { repo: pick("repo")! } : {}),
      repos: pick("repos") ?? [],
      repoPanes: Object.fromEntries(Object.entries(repoPanes).map(([repo, panes]) => [repo, panes.map((p) => ({ label: p.label, command: p.command.trim() }))])),
    },
  }
}

export const rootFromInput = (path: string, input: ConfigInput): Root => {
  const names = Object.keys(input.profiles)
  return {
    path,
    defaultProfile: input.defaultProfile ?? names[0] ?? "",
    names,
    profile: (name) => {
      const profile = input.profiles[name]
      if (!profile) throw new SbxError({ message: `unknown profile "${name}" (configured: ${names.join(", ") || "none"}; see \`sbx profile ls\`)` })
      return resolveProfile(name, profile, input.defaults)
    },
  }
}

/** Load the configuration: `sbxctl.config.ts` if there is one, else `config.toml`. */
export const loadRoot = async (): Promise<Root> => {
  const code = join(CONFIG_DIR, "sbxctl.config.ts")
  if (existsSync(code)) {
    // `import ... from "sbxctl"` in the config (and in plugin packages it imports) resolves to this
    // running sbxctl, so a config needs no package.json and everything shares one copy.
    Bun.plugin({
      name: "sbxctl-self",
      setup(build) {
        build.module("sbxctl", async () => ({ exports: await import("../index.ts"), loader: "object" }))
      },
    })
    const module = (await import(code)) as { default?: ConfigInput }
    if (!module.default?.profiles) throw new SbxError({ message: `${code}: export default defineConfig({ profiles: {...} })` })
    return rootFromInput(code, module.default)
  }
  const toml = join(CONFIG_DIR, "config.toml")
  if (!existsSync(toml)) throw new SbxError({ message: `no configuration: create ${toml} or ${code} (see the README)` })
  const { tomlRoot } = await import("./toml.ts")
  return tomlRoot(toml)
}
