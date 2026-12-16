/**
 * Tags: what people and agents note on a sandbox, as `key=value` (`sbx tag api team=search`).
 * sbxctl gives them no meaning and has no list of keys: any key, any value.
 *
 * They are kept with the sandbox's own notes, next to its wake schedule, so a shared profile's
 * state provider carries them to everyone, and an sbx from before there were tags leaves them
 * as they are.
 */

export type Tags = Readonly<Record<string, string>>

export const MAX_TAGS = 50
const MAX_KEY = 64
export const MAX_VALUE = 256
export const RESERVED_SYSTEM_TAGS: ReadonlySet<string> = new Set(["sbx.parent", "sbx.root", "sbx.depth"])

/** Tags as they were kept (a JSON object of the sandbox's notes), by key; what is not a text is left out. */
export const tagsOf = (kept: unknown): Tags => {
  if (!kept || typeof kept !== "object" || Array.isArray(kept)) return {}
  const entries = Object.entries(kept as Record<string, unknown>).filter((entry): entry is [string, string] => typeof entry[1] === "string")
  return Object.fromEntries(entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

/** A key as it may be: some text without spaces or `=`. Throws, saying what is wrong. */
export const tagKey = (key: string): string => {
  if (!key) throw new Error(`a tag needs a key: KEY=VALUE`)
  if (/[\s=]/.test(key) || /\p{Cc}/u.test(key)) throw new Error(`a tag's key has no spaces and no "=": ${JSON.stringify(key)}`)
  if (key.length > MAX_KEY) throw new Error(`a tag's key is ${MAX_KEY} characters at most: ${JSON.stringify(key)}`)
  return key
}

/** Problem with a tag key configured in `[tags]`, or undefined when valid. */
export const configTagKeyProblem = (key: string): string | undefined => {
  try {
    tagKey(key)
  } catch (cause) {
    return cause instanceof Error ? cause.message : String(cause)
  }
  if (RESERVED_SYSTEM_TAGS.has(key)) return `tag ${JSON.stringify(key)} is reserved by sbx and cannot be set in config`
  return undefined
}

/** Whether a key may appear in `[tags]`. */
export const isConfigTagKey = (key: string): boolean => configTagKeyProblem(key) === undefined

/** Problem with a tag value configured in `[tags]`, or undefined when valid. */
export const configTagValueProblem = (key: string, value: unknown): string | undefined => {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return `tag ${JSON.stringify(key)} value must be a string, not a table (quote dotted tag keys in TOML, e.g. "${key}.sub" = "value")`
  }
  if (typeof value !== "string") return `tag ${JSON.stringify(key)} value must be a string, not ${JSON.stringify(value)}`
  if (/\p{Cc}/u.test(value)) return `the value of tag ${key} is one line of text`
  if (value.length > MAX_VALUE) return `the value of tag ${key} is ${MAX_VALUE} characters at most`
  return undefined
}

/** Validate a `[tags]` table (from `config.toml` or `sbxctl.config.ts`); `""` clears an inherited default and is omitted. */
export const validateConfigTags = (raw: unknown, label = "[tags]"): Tags => {
  if (raw === undefined) return {}
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`${label} must be a table of tag name = "value" pairs, not ${JSON.stringify(raw)}`)
  }
  const entries: Array<[string, string]> = []
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const keyErr = configTagKeyProblem(k)
    if (keyErr) throw new Error(`${label} ${keyErr}`)
    const valErr = configTagValueProblem(k, v)
    if (valErr) throw new Error(`${label} ${valErr}`)
    if ((v as string) === "") continue
    entries.push([k, v as string])
  }
  if (entries.length > MAX_TAGS) throw new Error(`${label} has ${entries.length} tags; a sandbox has ${MAX_TAGS} at most`)
  return Object.fromEntries(entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

/** `KEY=VALUE` as typed: the value is everything after the first `=`, and may be empty. Throws, saying what is wrong. */
export const parseTag = (text: string): readonly [string, string] => {
  const at = text.indexOf("=")
  if (at < 0) throw new Error(`a tag is KEY=VALUE: ${JSON.stringify(text)} has no "=" (to take a tag away: --rm ${text})`)
  const key = tagKey(text.slice(0, at))
  const value = text.slice(at + 1)
  if (/\p{Cc}/u.test(value)) throw new Error(`the value of tag ${key} is one line of text`)
  if (value.length > MAX_VALUE) throw new Error(`the value of tag ${key} is ${MAX_VALUE} characters at most`)
  return [key, value]
}

/** Tags as people read them: `team=search env=dev`. */
export const tagsLine = (tags: Tags): string =>
  Object.entries(tags)
    .map(([key, value]) => `${key}=${value}`)
    .join(" ")
