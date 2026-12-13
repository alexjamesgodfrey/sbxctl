/**
 * What renaming a profile (`sbx profile rename FROM TO`) changes besides its name.
 *
 * A profile is renamed only while it has no sandboxes: a sandbox keeps the name of the profile it
 * was made with (in the state, and in names built from it, such as its tailnet device). What the
 * profile set up elsewhere under a name made from its own stays where it is, and the renamed
 * profile is pinned to it (`renamePins`): its tailnet tag and its cron's Modal app.
 */
import { existsSync, mkdirSync, renameSync } from "node:fs"
import { dirname, join } from "node:path"
import type { ProfileSettings } from "./config.ts"
import { STATE_DIR } from "./host.ts"
import { fitName } from "./names.ts"

/** A setting the renamed profile is given, so that what was made under the old name stays its own. */
export interface Pin {
  readonly setting: string
  readonly value: string
  readonly why: string
}

/** The settings whose default is made from the profile's name and that it uses: each as it is now. */
export const renamePins = (settings: ProfileSettings | undefined, from: string): Pin[] => {
  const value = (section: string, key: string) => settings?.sections.find((s) => s.name === section)?.entries.find((e) => e.key === key)?.value
  const pins: Pin[] = []
  if (value("tailscale", "enabled") === true && !value("tailscale", "tag")) {
    pins.push({ setting: "tailscale.tag", value: `tag:${from}-sandbox`, why: "the tag its tailnet's policy grants" })
  }
  if (typeof value("cron", "provider") === "string" && value("cron", "provider") && !value("cron", "app")) {
    pins.push({ setting: "cron.app", value: fitName(`sbx-cron-${from}`, 63), why: "the Modal app its cron is deployed as" })
  }
  return pins
}

/** This machine's own files kept under the profile's name, moved to the new one: those it moved. */
export const moveProfileFiles = (from: string, to: string, profileDir: (name: string) => string): string[] => {
  const moved: string[] = []
  const pairs: Array<[string, string]> = [
    [profileDir(from), profileDir(to)],
    [join(STATE_DIR, "github", `${from}.json`), join(STATE_DIR, "github", `${to}.json`)],
    [join(STATE_DIR, "schedules", `${from}.json`), join(STATE_DIR, "schedules", `${to}.json`)],
  ]
  for (const [old, now] of pairs) {
    if (!existsSync(old) || existsSync(now)) continue
    mkdirSync(dirname(now), { recursive: true })
    renameSync(old, now)
    moved.push(now)
  }
  return moved
}
