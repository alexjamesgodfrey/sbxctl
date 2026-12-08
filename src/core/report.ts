/**
 * The sandboxes and the profiles as something to read: what `sbx ls --json` and `sbx profile ls
 * --json` print, and what the TUI lists. One definition, so that what a person sees in the TUI
 * and what an agent reads from the CLI are the same thing.
 */
import { providersOf, type Root } from "./config.ts"
import type { Sandbox } from "./state.ts"
import { tagsOf, type Tags } from "./tags.ts"
import { nextWake, scheduleOf } from "./wake.ts"

export interface ResolvedProfile {
  name: string
  /** For people: where its sandboxes run, e.g. "Modal acme/dev". With several providers: where
   * a new one is made unless another is asked for. */
  provider: string
  /** Every provider a sandbox of it can be made on, that one first; `name` is what `--provider` takes. */
  providers: Array<{ name: string; description: string }>
  plugins: string[]
  /** The repo `up` uses without --repo. */
  defaultRepo: string | null
  /** The repo whose config defines it, when it isn't one of yours. */
  fromRepo?: string
  /** For a shared profile: where its sandboxes are kept for everyone (its state provider). */
  state?: string
  /** The on/off settings that are yours to change here, as they are now ("section.key"). */
  switches?: Array<{ key: string; value: boolean }>
}

/** A profile either resolves, or the configuration says why it does not. */
export type ProfileInfo = ResolvedProfile | { name: string; error: string }

export interface Profiles {
  defaultProfile: string
  profiles: ProfileInfo[]
}

/** The on/off settings of a profile that are yours to change. */
const switchesOf = (root: Root, name: string) => {
  try {
    return root.describe!(name).sections.flatMap((section) =>
      section.entries.flatMap((entry) => (entry.changeable && typeof entry.value === "boolean" ? [{ key: section.name ? `${section.name}.${entry.key}` : entry.key, value: entry.value }] : [])),
    )
  } catch {
    return []
  }
}

/** Each profile resolved on its own, so one that is broken shows its error beside the others. */
export const profilesOf = (root: Root): Profiles => ({
  defaultProfile: root.defaultProfile,
  profiles: root.names.map((name) => {
    try {
      const profile = root.profile(name)
      return {
        name, provider: profile.provider.description, providers: providersOf(profile).map((one) => ({ name: one.name, description: one.description })), plugins: profile.plugins.map((plugin) => plugin.id), defaultRepo: profile.settings.repo ?? null,
        ...(profile.repo ? { fromRepo: profile.repo } : {}),
        ...(profile.state ? { state: profile.state.description } : {}),
        ...(root.describe ? { switches: switchesOf(root, name) } : {}),
      }
    } catch (error) {
      return { name, error: error instanceof Error ? error.message : String(error) }
    }
  }),
})

/** A sandbox as `--json` prints it: what a person is shown, with times as ISO 8601. */
export interface SandboxReport {
  name: string
  profile: string
  /** new: made, never booted. awake: running, and billed. asleep: stopped, with a snapshot to
   * wake from. crashed: its instance stopped without leaving a snapshot. */
  status: Sandbox["status"]
  /** preview: made by `sbx preview` for one branch. */
  kind: Sandbox["kind"]
  repo: string | null
  branch: string | null
  /** Where its repo is, inside it. */
  workdir: string
  /** Who made it. */
  owner: string
  /** The sandbox provider it was made on and stays on: a `name` of its profile's `providers`.
   * null for one made before sbx noted it, which is on its profile's own. */
  provider: string | null
  createdAt: string
  wokeAt: string | null
  sleptAt: string | null
  /** When it wakes by itself (`sbx wake`): a cron line in a time zone, a single time, or both;
   * `next` is the next of them. null: it only wakes when someone wakes it. */
  wake: WakeReport | null
  /** What people and agents noted on it (`sbx tag`), as `{ key: value }`: any keys, sbxctl gives them no meaning. */
  tags: Tags
  /** Its environment in its maker's S3 Connect account ([s3]), once linked; else null. */
  s3EnvironmentId: string | null
}

export interface WakeReport {
  cron: string | null
  tz: string | null
  at: string | null
  next: string | null
  /** The last time a scheduled wake was acted on, and what went wrong then, if anything. */
  last: string | null
  error: string | null
  by: string
}

const iso = (seconds: number | null | undefined) => (seconds ? new Date(seconds * 1000).toISOString() : null)

export const wakeReport = (sandbox: Sandbox, now: number = Date.now() / 1000): WakeReport | null => {
  const schedule = scheduleOf(sandbox.plugins.core?.wake)
  if (!schedule) return null
  let next: number | null = null
  try {
    next = nextWake(schedule, now)
  } catch {
    // A line this sbx cannot read (written by a later one): shown as it is, with no next time.
  }
  return { cron: schedule.cron ?? null, tz: schedule.cron ? (schedule.tz ?? "UTC") : null, at: iso(schedule.at), next: iso(next), last: iso(schedule.last), error: schedule.error ?? null, by: schedule.by }
}

export const sandboxReport = (sandbox: Sandbox): SandboxReport => ({
  name: sandbox.name,
  profile: sandbox.profile,
  status: sandbox.status,
  kind: sandbox.kind,
  repo: sandbox.repo,
  branch: sandbox.branch,
  workdir: sandbox.workdir,
  owner: sandbox.owner,
  provider: typeof sandbox.plugins.core?.provider === "string" ? sandbox.plugins.core.provider : null,
  createdAt: iso(sandbox.createdAt)!,
  wokeAt: iso(sandbox.wokeAt),
  sleptAt: iso(sandbox.sleptAt),
  wake: wakeReport(sandbox),
  tags: tagsOf(sandbox.plugins.core?.tags),
  s3EnvironmentId: typeof sandbox.plugins.s3?.environmentId === "string" ? sandbox.plugins.s3.environmentId : null,
})
