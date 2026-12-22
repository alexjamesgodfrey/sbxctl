/**
 * What a profile may be called, in one place, and how a name built from it is kept inside the
 * limit of wherever it goes (a DNS label, an IAM role, a Modal app, a Kubernetes label).
 *
 * A profile's name is lowercase letters, digits and dashes, starting with a letter, up to 63 of
 * them: one DNS label. Nothing is built on that number. A name made from a profile's name that has
 * a limit of its own (a tailnet device's name, "<profile>-<sandbox>", is one DNS label) is fitted
 * where it is made, with `fitName`.
 */
import { createHash } from "node:crypto"

export const PROFILE_NAME_MAX = 63
/** As a regular expression's source, for a route that has a profile's name in its path. */
export const PROFILE_NAME_PATTERN = `[a-z][a-z0-9-]{0,${PROFILE_NAME_MAX - 1}}`
export const PROFILE_RE = new RegExp(`^${PROFILE_NAME_PATTERN}$`)
/** How a refusal says it. */
export const PROFILE_NAME_RULE = `lowercase letters, digits and dashes, starting with a letter, ${PROFILE_NAME_MAX} at most`

/**
 * `name` as it is when it fits in `max` characters; otherwise its start and a short hash of all of
 * it, so that two long names that start alike still come out different, and the same name always
 * comes out the same.
 */
export const fitName = (name: string, max: number): string => {
  if (name.length <= max) return name
  const hash = createHash("sha256").update(name).digest("hex").slice(0, 8)
  return `${name.slice(0, max - hash.length - 1).replace(/[-_.]+$/, "")}-${hash}`
}

/** A person's account in sandboxes (a Linux user name), made of their name (core/shared.ts, `account`). */
export const accountOf = (who: string): string => {
  let name = who.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[^a-z_]+/, "").slice(0, 32)
  if (!name || name === "root") name = `u-${name || "person"}`
  return name
}
