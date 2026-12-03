/**
 * When a workspace sleeps. Plugins report what is in use (their activity probes: the agents'
 * sessions, T3's threads, terminals); this plugin holds the rule that turns that into "sleep
 * now", and carries it out twice over:
 *
 * - inside the sandbox, a watchdog applies the rule every minute and puts the sandbox to sleep
 *   itself, so that no other machine has to be on. That needs a provider that snapshots a
 *   sandbox as it exits (capability `snapshots.onExit`).
 * - on the broker host, `sbx reap` asks the sandbox the same question. It acts when the sandbox
 *   can't sleep by itself, and as a fallback when the watchdog didn't.
 *
 * `sbx activity NAME` shows what a workspace counts as use at the moment.
 */
import { duration } from "../../core/host.ts"
import type { Activity, Finding, GuestStep, ProfileContext, WorkspacePlugin } from "../../core/plugin.ts"
import post from "./guest/post.sh" with { type: "text" }
import verdict from "./guest/verdict.sh" with { type: "text" }
import watchdog from "./guest/watchdog.sh" with { type: "text" }

export interface SleepOptions {
  /** Minutes without use before a workspace sleeps. Default: the profile's `idleMinutes`. */
  readonly idleMinutes?: number
  /**
   * Sources that don't count as use, by the names `sbx activity NAME` shows: "pane:dev" for a dev
   * server that logs all day, "t3", "claude". A trailing `*` matches any ending: "tty:*".
   */
  readonly ignore?: ReadonlyArray<string>
  /**
   * Stay awake while the 5-minute load average is at least this, for builds and jobs that
   * nothing else notices. 0, the default, doesn't look at load. (gVisor reports no load.)
   */
  readonly load?: number
  /** Conditions of your own: the workspace stays awake while `command` exits 0. */
  readonly keepAwake?: ReadonlyArray<{ readonly name: string; readonly command: string }>
  /**
   * Let the sandbox put itself to sleep. Default true; it only happens on a provider that
   * snapshots a sandbox when it exits. Otherwise, or with false, `sbx reap` on the broker host
   * does the sleeping.
   */
  readonly self?: boolean
  /** Seconds between checks inside the sandbox. Default 60. */
  readonly checkSeconds?: number
}

const SOURCE_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]*\*?$/
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,30}$/
/** How long before the provider's lifetime limit a sandbox sleeps itself. The broker's own
 * limit is 30 minutes before, so the sandbox goes first. */
const lifetimeSeconds = (timeoutHours: number) => Math.round(timeoutHours * 3600 - Math.min(40 * 60, timeoutHours * 900))

export const sleep = (options: SleepOptions = {}): WorkspacePlugin => {
  const ignore = options.ignore ?? []
  const keepAwake = options.keepAwake ?? []
  const check = options.checkSeconds ?? 60
  const load = options.load ?? 0
  for (const source of ignore) if (!SOURCE_RE.test(source)) throw new Error(`sleep: can't ignore "${source}": a source is a name such as "pane:dev", "t3" or "tty:*"`)
  for (const { name, command } of keepAwake) {
    if (!NAME_RE.test(name) || !command?.trim()) throw new Error(`sleep: keepAwake needs a name (lowercase letters, digits, - and _) and a command, got ${JSON.stringify({ name, command })}`)
  }
  if (!(check >= 5)) throw new Error(`sleep: checkSeconds is at least 5, not ${check}`)

  // A preview may have a shorter fuse than the workspaces people work in.
  const idleSeconds = (ctx: ProfileContext, kind: "dev" | "preview" = "dev") =>
    Math.round(((kind === "preview" ? ctx.settings.preview.idleMinutes : undefined) ?? options.idleMinutes ?? ctx.settings.idleMinutes) * 60)
  const bySelf = (ctx: ProfileContext) => (options.self ?? true) && ctx.provider.capabilities.has("snapshots.onExit")
  const minutes = (seconds: number) => `${Math.floor(seconds / 60)}m`
  const rule = (ctx: ProfileContext, kind: "dev" | "preview" = "dev") => `after ${minutes(idleSeconds(ctx, kind))} without use${ignore.length ? ` (not counting ${ignore.join(", ")})` : ""}`

  return {
    id: "sleep",
    kind: "feature",
    doctor: (ctx): Finding[] => [
      {
        level: "info",
        label: bySelf(ctx)
          ? `sleep: ${rule(ctx)}; sandboxes put themselves to sleep`
          : `sleep: ${rule(ctx)}, by \`sbx reap\` on this host${options.self === false ? "" : ` (${ctx.provider.name} doesn't snapshot a sandbox when it exits)`}`,
      },
    ],
    guest: (ctx) => {
      const idle = idleSeconds(ctx, ctx.workspace.kind)
      const probes: GuestStep[] = keepAwake.map(({ name, command }) => ({
        kind: "activity",
        name,
        script: `# keepAwake "${name}": in use while this exits 0.\nif (\n${command.trim()}\n) >/dev/null 2>&1; then echo busy; fi\n`,
      }))
      if (load > 0) {
        probes.push({ kind: "activity", name: "load", script: `# In use while the machine is working: the 5-minute load average.\nawk '$2 + 0 >= ${load} { print "busy" }' /proc/loadavg\n` })
      }
      return {
        env: {
          SBX_SLEEP_IDLE_SECONDS: String(idle),
          SBX_SLEEP_IGNORE: ignore.join(" "),
          SBX_SLEEP_LIFETIME_SECONDS: String(lifetimeSeconds(ctx.settings.timeoutHours)),
          SBX_SLEEP_CHECK_SECONDS: String(check),
          SBX_SLEEP_SELF: bySelf(ctx) ? "1" : "0",
        },
        files: [
          { path: "/run/sbx/sleep/verdict.sh", content: verdict, mode: "700" },
          { path: "/run/sbx/sleep/watchdog.sh", content: watchdog, mode: "700" },
        ],
        steps: [{ kind: "post", order: 90, name: "sleep", script: post }, ...probes],
      }
    },
    info: (ctx) => [bySelf(ctx) ? `sleeps by itself ${rule(ctx, ctx.workspace.kind)}` : `sleeps ${rule(ctx, ctx.workspace.kind)}, when \`sbx reap\` runs on this host`],
    // The broker's side of the rule. A sandbox that sleeps by itself is given time to do so
    // first, so that the two don't stop it at the same moment.
    activity: async (ctx, sandbox): Promise<Activity> => {
      // The rule's answer, then the settings this boot runs with and the watchdog's last sign of life.
      const r = await sandbox.exec(
        '/run/sbx/sleep/verdict.sh && . /var/lib/sbx/sbx.env && echo "$SBX_SLEEP_SELF $SBX_SLEEP_IDLE_SECONDS $SBX_SLEEP_CHECK_SECONDS $(( $(date +%s) - $(cat /run/sbx/sleep/heartbeat 2>/dev/null || echo 0) ))"',
        { timeoutSeconds: 180 },
      )
      const [first = "", settings = ""] = r.stdout.trim().split("\n")
      const [state, value, source] = first.split(" ")
      const seconds = Number(value)
      if (r.code !== 0 || !state || !Number.isFinite(seconds)) return null
      const [self = 0, idle = 0, every = 60, silent = Infinity] = settings.split(" ").map(Number)
      const onDuty = self === 1 && silent <= 3 * every
      const patience = onDuty ? 2 * every + 120 : 0
      switch (state) {
        case "busy":
          return { verdict: "busy", note: `in use (${source})` }
        case "idle":
          return { verdict: "busy", note: `last used ${duration(seconds * 1000)} ago (${source}); sleeps after ${minutes(idle || idleSeconds(ctx))} without use` }
        case "sleep":
          return seconds >= idle + patience
            ? { verdict: "idle", note: `idle ${duration(seconds * 1000)}` }
            : { verdict: "busy", note: `unused for ${duration(seconds * 1000)} (${source}); it is putting itself to sleep` }
        case "lifetime":
          return onDuty ? { verdict: "busy", note: "at its lifetime limit; it is putting itself to sleep" } : { verdict: "idle", note: "lifetime limit" }
        default:
          return null
      }
    },
  }
}
