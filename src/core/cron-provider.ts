/**
 * Cron providers: what runs `sbx wake --due` every minute for a profile, so that its sandboxes
 * wake when their schedules say (wake.ts) with nobody's machine on.
 *
 * It is the fifth kind of extension, next to the sandbox provider, the plugins, the secret
 * provider and the state provider, and as small as the last two: set it up, say whether it runs,
 * take it away. Everything it does when it runs is the one `sbx` command it is handed; which
 * sandboxes are due, and waking them, is sbx's own (engine.ts, `wakeDue`).
 *
 * It runs somewhere else than the machine that set it up, so it is handed what that sbx needs
 * to read the profile there (`CronJob`): the profile's configuration as files, and never a
 * credential. What it signs in with is its own to say (`[cron] role_arn`, `[cron] secret`).
 *
 * Built in: a Modal function on a schedule (cron/modal.ts). Any machine's own cron is one too,
 * with no provider at all: a line that runs `sbx wake --due`.
 */
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs"
import { dirname, join, relative } from "node:path"
import pkg from "../../package.json" with { type: "json" }
import { COMPILED } from "./build.ts"
import type { ProfileConfig, Root } from "./config.ts"
import { SbxError } from "./provider.ts"

export interface CronJob {
  readonly profile: string
  /** What follows `sbx` on the command line it runs every minute. */
  readonly args: ReadonlyArray<string>
  /** The configuration it reads the profile from, by path under a root of the provider's choosing. */
  readonly files: ReadonlyArray<{ readonly path: string; readonly content: string }>
  /** The environment sbx needs to find those files, with `$ROOT` for that root. */
  readonly env: Readonly<Record<string, string>>
  /** Which sbxctl runs: this checkout's sources, or a release by its version. */
  readonly sbxctl: { readonly source: string; readonly bun: string } | { readonly version: string }
}

export interface CronStatus {
  /** It is set up and on its schedule. */
  readonly deployed: boolean
  /** For people, in a line. */
  readonly said: string
}

export interface CronProvider {
  readonly kind: "cron"
  /** "modal". */
  readonly name: string
  /** For people, without connecting: "Modal app sbx-cron-work (acme/dev)". */
  readonly description: string
  /** Make it, or bring one that is there up to date: afterwards `job` runs every minute. */
  readonly setup: (job: CronJob, say: (line: string) => void) => Promise<{ readonly said: string }>
  readonly status: () => Promise<CronStatus>
  /** Take it away. Schedules stay with their sandboxes; nothing acts on them any more. */
  readonly remove: () => Promise<{ readonly removed: boolean; readonly said: string }>
  /** For one that signs in to AWS as a role: who it is there, which the role has to trust. */
  readonly identity?: () => Promise<{ readonly role: string; readonly issuer: string; readonly audience: string; readonly subject: string } | undefined>
}

/** The person a cron is, among the people who use a profile: who woke a sandbox, in `sbx ls`. */
export const CRON_USER = "cron"

const refuse = (message: string): never => {
  throw new SbxError({ message })
}

/** Every file under a directory, by its path in it. A link is refused: its target is not the directory's. */
const filesUnder = (dir: string): Array<{ path: string; content: string }> => {
  const found: Array<{ path: string; content: string }> = []
  const walk = (at: string) => {
    for (const name of readdirSync(at).sort()) {
      const path = join(at, name)
      const stat = lstatSync(path)
      if (stat.isSymbolicLink()) refuse(`${path} is a link: the cron is given the repo's config as files of its own`)
      if (stat.isDirectory()) walk(path)
      else if (stat.isFile()) found.push({ path: relative(dir, path), content: readFileSync(path, "utf8") })
    }
  }
  walk(dir)
  return found
}

/**
 * What a cron needs to run `sbx wake --due` for a profile somewhere else: the profile as that
 * sbx reads it. A repo's profile is its `.sbxctl/` directory; one of your own is your
 * `config.toml`, without your other profiles. Either way it wakes as a person called "cron",
 * with no desktop apps, and signs in as wherever it runs lets it: the AWS profile names of your
 * own machine are left out.
 *
 * Refuses a profile the cron could not wake a sandbox of, saying what stands in the way.
 */
export const cronJob = async (root: Root, profile: ProfileConfig): Promise<CronJob> => {
  const { withoutProfile, withSetting, withAwsProfile, earlierNames } = await import("./toml.ts")
  const { loadUser } = await import("./config.ts")
  if (!profile.state) {
    refuse(
      `profile ${profile.name} keeps its sandboxes on this machine only, where a cron running elsewhere cannot see them. ` +
        `Share it first ([profiles.${profile.name}.state] provider = "aws" or "cloudflare", then \`sbx state setup\`); or run \`sbx wake --due\` from this machine's own cron`,
    )
  }
  if (/\.ts$/.test(profile.source)) refuse(`profile ${profile.name} is defined in code (${profile.source}), which the cron is not given: it is set up from a config.toml`)
  if (/~\/\.modal\.toml/.test(profile.provider.credentials ?? "")) {
    refuse(
      `profile ${profile.name} signs in to Modal with ${profile.provider.credentials}, a file on this machine that the cron does not have. ` +
        `Keep the token in the profile's secret provider instead ([modal] secret), as a profile a team shares does`,
    )
  }
  const files: Array<{ path: string; content: string }> = []
  const env: Record<string, string> = { SBX_CONFIG_DIR: "$ROOT/config", SBX_USER: CRON_USER, SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" }
  let config = ""
  if (profile.repo) {
    const dir = join(profile.repo, ".sbxctl")
    if (!existsSync(dir)) refuse(`profile ${profile.name} comes from ${profile.repo}, which has no .sbxctl/ here`)
    for (const file of filesUnder(dir)) files.push({ path: join("repo", ".sbxctl", file.path), content: file.content })
    env.SBX_REPO = "$ROOT/repo"
    env.SBX_TRUST = "1"
  }
  // Your own config: for a profile of yours, and for the one a repo's profile builds on.
  if (!profile.repo || profile.base !== profile.name) {
    const user = await loadUser()
    if (!user?.path.endsWith(".toml")) refuse(`profile ${profile.name} builds on your configuration, which is code${user ? ` (${user.path})` : ""}: the cron is set up from a config.toml`)
    config = readFileSync(user!.path, "utf8")
    for (const other of user!.names) if (other !== profile.base) config = withoutProfile(config, other)
    // Your AWS sign-ins are this machine's: where the cron runs it has its own.
    config = withAwsProfile(config, undefined)
    for (const key of ["secrets.profile", "state.profile", "knowledge.aws_profile", "nitro.aws_profile"]) {
      for (const name of [key, ...earlierNames(key)]) config = withSetting(config, profile.base, name, undefined)
    }
  }
  // No desktop apps where it runs.
  for (const key of ["t3.app", "rex.app"]) config = withSetting(config, profile.name, key, "false")
  files.push({ path: join("config", "config.toml"), content: config })
  return {
    profile: profile.name,
    args: ["-p", profile.name, "wake", "--due", "--json"],
    files,
    env,
    sbxctl: COMPILED ? { version: `v${pkg.version}` } : { source: dirname(dirname(import.meta.dir)), bun: Bun.version },
  }
}
