/**
 * The sandboxes and the profiles as something to read: what `sbx ls --json` and `sbx profile ls
 * --json` print, and what the TUI lists. One definition, so that what a person sees in the TUI
 * and what an agent reads from the CLI are the same thing.
 */
import { gatewayUrls } from "../control/gateway.ts"
import { providersOf, type ProfileConfig, type Root } from "./config.ts"
import { extraRepos } from "./host.ts"
import { publishedPorts, type ProfileSchedule } from "./plugin.ts"
import { parseGpu, reportedResourcesOf, type SandboxResources } from "./resources.ts"
import type { Sandbox } from "./state.ts"
import { tagsOf, type Tags } from "./tags.ts"
import { nextCron, nextWake, scheduleOf } from "./wake.ts"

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
export const profilesOf = (root: Root, names: ReadonlyArray<string> = root.names): Profiles => ({
  defaultProfile: root.defaultProfile,
  profiles: names.map((name) => {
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
  /** The repos cloned next to its main one, each in /work/<name>: its own (`sbx up --repo A
   * --repo B`), then its profile's `repos`. As URLs. */
  repos: string[]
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
  /** Effective CPU and memory allocated to this sandbox, when known; omitted when unknown. */
  resources?: SandboxResources
  /** True when created as an ephemeral / short-lived sandbox (hidden from default `ls`). */
  ephemeral?: boolean
  /** ISO 8601 expiry time for sandboxes created with `--ttl`, when set. */
  expiresAt?: string | null
  /** Published port URLs served by the profile's gateway ([gateway]), when configured; omitted when none. */
  gateway?: Array<{ name: string; url: string }>
  /** How its start command ended the last time it ran ([start]): `exit` 0 is success, 124 with
   * `timedOut` that it ran into its time limit; `unattended`: the wake was a schedule's. null:
   * the profile has no start command, or no run of it has ended and been looked at yet. */
  lastRun: { run: string; exit: number; startedAt: string; endedAt: string; timedOut: boolean; unattended: boolean; stored: string | null } | null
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

/** A profile's own schedule ([schedule]), which makes a sandbox for each run: what it is, and when it is next due. */
export const scheduleReport = (plan: ProfileSchedule | undefined, now: number = Date.now() / 1000) => {
  if (!plan) return null
  return { cron: plan.cron, tz: plan.tz, owner: plan.owner || null, next: iso(nextCron(plan.cron, plan.tz, now)) }
}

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

/** What the start plugin noted of a sandbox's last run (plugins/start), as `--json` prints it. */
const lastRunReport = (sandbox: Sandbox): SandboxReport["lastRun"] => {
  const last = sandbox.plugins.start?.last as { run?: unknown; exit?: unknown; startedAt?: unknown; endedAt?: unknown; timedOut?: unknown; unattended?: unknown; stored?: unknown } | undefined
  if (!last || typeof last.run !== "string" || typeof last.exit !== "number" || typeof last.startedAt !== "number" || typeof last.endedAt !== "number") return null
  return { run: last.run, exit: last.exit, startedAt: iso(last.startedAt)!, endedAt: iso(last.endedAt)!, timedOut: last.timedOut === true, unattended: last.unattended === true, stored: typeof last.stored === "string" ? last.stored : null }
}

export const sandboxReport = (sandbox: Sandbox, profile?: Pick<ProfileConfig, "gateway" | "settings">): SandboxReport => {
  const gateway = profile?.gateway ? gatewayUrls(profile.gateway, sandbox.name, publishedPorts(profile.settings, sandbox.kind)) : []
  const defaultGpu = profile?.settings.gpu ? parseGpu(profile.settings.gpu) : null
  const resources = reportedResourcesOf(
    sandbox,
    profile
      ? {
          cpu: profile.settings.cpu,
          memoryMiB: profile.settings.memoryMiB,
          ...(defaultGpu ? { gpu: defaultGpu.gpu, gpuCount: defaultGpu.gpuCount } : {}),
        }
      : undefined,
  )
  const ephemeral = sandbox.plugins.core?.ephemeral === true
  const rawExpires = sandbox.plugins.core?.expires_at
  const expiresAt = typeof rawExpires === "number" && Number.isFinite(rawExpires) && rawExpires > 0 ? iso(rawExpires) : null
  return {
    name: sandbox.name,
    profile: sandbox.profile,
    status: sandbox.status,
    kind: sandbox.kind,
    repo: sandbox.repo,
    repos: extraRepos(sandbox, profile?.settings.repos ?? []),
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
    ...(resources ? { resources } : {}),
    ...(ephemeral ? { ephemeral: true } : {}),
    ...(expiresAt !== null ? { expiresAt } : {}),
    ...(gateway.length ? { gateway } : {}),
    lastRun: lastRunReport(sandbox),
  }
}

/** Resolve each sandbox's profile once so list/command reports carry gateway URLs without repeated lookups. */
export const sandboxReportOf = (root: Root): ((sandbox: Sandbox) => SandboxReport) => {
  const profiles = new Map<string, ProfileConfig | null>()
  return (sandbox) => {
    let profile = profiles.get(sandbox.profile)
    if (profile === undefined) {
      try {
        profile = root.profile(sandbox.profile)
      } catch {
        profile = null
      }
      profiles.set(sandbox.profile, profile)
    }
    return sandboxReport(sandbox, profile ?? undefined)
  }
}
