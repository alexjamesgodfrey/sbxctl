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
const MAX_VALUE = 256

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
