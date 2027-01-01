/**
 * When a sandbox sleeps. Plugins report what is in use (their activity probes: the agents'
 * sessions, T3's threads, terminals); this plugin holds the rule that turns that into "sleep
 * now". Inside the sandbox a watchdog applies it every minute and puts the sandbox to sleep
 * itself: the provider snapshots the instance as it exits, so no other machine has to be on.
 *
 * `sbx activity NAME` shows what a sandbox counts as use at the moment.
 */
import type { Finding, GuestStep, ProfileContext, SandboxPlugin } from "../../core/plugin.ts"
import post from "./guest/post.sh" with { type: "text" }
import verdict from "./guest/verdict.sh" with { type: "text" }
import watchdog from "./guest/watchdog.sh" with { type: "text" }

export interface SleepOptions {
  /** Minutes without use before a sandbox sleeps. Default: the profile's `idleMinutes`. */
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
  /** Conditions of your own: the sandbox stays awake while `command` exits 0. */
  readonly keepAwake?: ReadonlyArray<{ readonly name: string; readonly command: string }>
  /** Seconds between checks inside the sandbox. Default 60. */
  readonly checkSeconds?: number
}

const SOURCE_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]*\*?$/
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,30}$/
/** How long before the provider's lifetime limit a sandbox sleeps itself. */
const lifetimeSeconds = (timeoutHours: number) => Math.round(timeoutHours * 3600 - Math.min(40 * 60, timeoutHours * 900))

export const sleep = (options: SleepOptions = {}): SandboxPlugin => {
  const ignore = options.ignore ?? []
  const keepAwake = options.keepAwake ?? []
  const check = options.checkSeconds ?? 60
  const load = options.load ?? 0
  for (const source of ignore) if (!SOURCE_RE.test(source)) throw new Error(`sleep: can't ignore "${source}": a source is a name such as "pane:dev", "t3" or "tty:*"`)
  for (const { name, command } of keepAwake) {
    if (!NAME_RE.test(name) || !command?.trim()) throw new Error(`sleep: keepAwake needs a name (lowercase letters, digits, - and _) and a command, got ${JSON.stringify({ name, command })}`)
  }
  if (!(check >= 5)) throw new Error(`sleep: checkSeconds is at least 5, not ${check}`)

  // A preview may have a shorter fuse than the sandboxes people work in; per-sandbox overrides win.
  const idleSeconds = (ctx: ProfileContext, kind: "dev" | "preview" = "dev", overrideMinutes?: number) =>
    Math.round((overrideMinutes ?? (kind === "preview" ? ctx.settings.preview.idleMinutes : undefined) ?? options.idleMinutes ?? ctx.settings.idleMinutes) * 60)
  const minutes = (seconds: number) => `${Math.floor(seconds / 60)}m`
  const rule = (ctx: ProfileContext, kind: "dev" | "preview" = "dev", overrideMinutes?: number) => {
    const idle = idleSeconds(ctx, kind, overrideMinutes)
    return idle <= 0 ? "never (idle sleep disabled)" : `after ${minutes(idle)} without use${ignore.length ? ` (not counting ${ignore.join(", ")})` : ""}`
  }

  return {
    id: "sleep",
    kind: "core",
    doctor: (ctx): Finding[] => [{ level: "info", label: `sleep: ${rule(ctx)}; sandboxes put themselves to sleep` }],
    guest: (ctx) => {
      const idle = idleSeconds(ctx, ctx.sandbox.kind, ctx.sandbox.idleMinutes)
      const effectiveTimeoutHours = ctx.sandbox.timeoutSeconds !== undefined ? ctx.sandbox.timeoutSeconds / 3600 : ctx.settings.timeoutHours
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
          // 0: no limit to sleep ahead of, on a provider that lets an instance run until it is stopped.
          SBX_SLEEP_LIFETIME_SECONDS: String(ctx.provider.lifetimeLimit === false ? 0 : lifetimeSeconds(effectiveTimeoutHours)),
          SBX_SLEEP_CHECK_SECONDS: String(check),
        },
        files: [
          { path: "/run/sbx/sleep/verdict.sh", content: verdict, mode: "700" },
          { path: "/run/sbx/sleep/watchdog.sh", content: watchdog, mode: "700" },
        ],
        steps: [{ kind: "post", order: 90, name: "sleep", script: post }, ...probes],
      }
    },
    info: (ctx) => [`sleeps by itself ${rule(ctx, ctx.sandbox.kind, ctx.sandbox.idleMinutes)}`],
  }
}
