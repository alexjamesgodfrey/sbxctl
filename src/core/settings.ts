/**
 * What each setting of a `config.toml` profile is for, in a line: the words next to the defaults
 * in core/toml.ts (`DEFAULTS`). `sbx profile settings NAME --json` gives them as `about`, the
 * guide for coding agents lists them (`sbx skill show config`), and `sbx config check` uses the
 * same list to tell a setting sbx knows from a typo.
 *
 * Static data lives in `core/settings-data.ts` (zero heavy imports) and is re-exported here so
 * every caller keeps importing from `core/settings.ts`. A setting added to DEFAULTS without a line
 * there fails the tests (test/agent-native.test.ts), so the list cannot fall behind.
 */
import { ABOUT, BEYOND_DEFAULTS, BOOLEAN_SETTINGS, ENUM_SETTINGS, FILE_KEYS, PROFILE_KEYS, SETTABLE } from "./settings-data.ts"
import { DEFAULTS, todaysName } from "./toml.ts"

export { ABOUT, BEYOND_DEFAULTS, BOOLEAN_SETTINGS, ENUM_SETTINGS, FILE_KEYS, PROFILE_KEYS, SETTABLE }

/**
 * Whether a key found in a profile's sections is a setting, as `sbx profile settings` lists them.
 * One written by a name it had before still is (core/toml.ts, MOVED).
 */
export const isSetting = (section: string, key: string): boolean => {
  if (section === "") return key in PROFILE_KEYS
  const canonical = todaysName(`${section}.${key}`)
  const dot = canonical.indexOf(".")
  const sec = dot < 0 ? "" : canonical.slice(0, dot)
  const k = dot < 0 ? canonical : canonical.slice(dot + 1)
  // Tables keyed by a name of your choosing: their own keys are looked at where they are read.
  return ((sec === "repo" || sec === "plugins" || sec === "tags") && k !== "") || (sec === "preview" && k === "repo") || canonical in ABOUT
}

/** Every "section.key" that DEFAULTS has: what ABOUT has to cover. */
export const defaultKeys = (): string[] =>
  Object.entries(DEFAULTS).flatMap(([section, keys]) =>
    Object.keys(keys)
      // Tables keyed by a repo's name: described as `<repo>.panes` instead.
      .filter((key) => !((section === "repo" || section === "preview") && key === "repo"))
      .map((key) => `${section}.${key}`),
  )

/** A setting's default as TOML would write it. */
const literal = (value: unknown): string =>
  Array.isArray(value) ? `[${value.map(literal).join(", ")}]` : typeof value === "object" && value !== null ? "{}" : JSON.stringify(value)

/** The settings as a table for the guide: each with its default and what it is for. */
export const settingsReference = (): string => {
  const sections = [...new Set(Object.keys(ABOUT).map((key) => key.slice(0, key.indexOf("."))))]
  return sections
    .map((section) => {
      const rows = Object.entries(ABOUT)
        .filter(([key]) => key.startsWith(`${section}.`))
        .map(([key, about]) => {
          const name = key.slice(section.length + 1)
          const value = DEFAULTS[section]?.[name]
          return `| \`${name}\` | ${value === undefined ? "" : `\`${literal(value)}\``} | ${about.replaceAll("|", "\\|")} |`
        })
      return `### [${section}]\n\n| key | default | what it is |\n| --- | --- | --- |\n${rows.join("\n")}`
    })
    .join("\n\n")
}
