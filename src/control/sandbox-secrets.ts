/**
 * A sandbox's secrets, fetched by its edge from the control plane (`POST /v1/sandbox/secrets`),
 * when the profile keeps them in one store (`[sandbox_secrets] store`, secrets/store.ts).
 *
 * The edge asks with its own token (SBX_EDGE_TOKEN, use "edge", which the sandbox never has),
 * signed at boot with the names of the secrets the sandbox's spec gives its edge and whose each
 * is: the maker's own or the team's (core/engine.ts, `fetchedByEdge`). On every request the
 * control plane checks that the token is good and for a sandbox that is still there, signed for
 * its current boot (see `bootRefusal`),
 * that each secret asked for is one the token names, that one named the maker's is the maker's
 * (never another person's: a sandbox acts as its maker only, and anyone let in to it is not given
 * their own) and that the sandbox was not made for a delegator, and that the maker may still use
 * the profile. Only then is the store read. The answer is the values, which the edge keeps in
 * memory only; nothing of them is logged here or there.
 */
import { secretOwner } from "../core/plugin.ts"
import { account } from "../core/shared.ts"
import type { SandboxSecretStore } from "../secrets/store.ts"
import { EDGE_USE, type SandboxTokenClaims } from "./sandbox-token.ts"

/** How often an edge asks again, so that a secret that was changed (a rotated token) is used. */
export const REFRESH_SECONDS = 300

export interface SecretFetchInput {
  /** The edge token's claims (checked as a token already), or null when it was not good. */
  readonly claims: SandboxTokenClaims | null
  /** The profile the token names, as this control plane has it, or null when it has none. */
  readonly profile: {
    readonly name: string
    readonly store?: SandboxSecretStore
    /** Whether a person may still use the profile (its auth's `knows`); left out: anyone may. */
    readonly knows?: (person: string) => boolean
    /** The delegators the profile still trusts, by name. */
    readonly delegators: ReadonlyArray<string>
  } | null
  /** The sandbox's record, or null when the profile has no sandbox of that name. */
  readonly sandbox: {
    readonly owner?: string
    readonly status: string
    readonly delegator?: string | null
    /** When it last went to sleep (seconds), as its record says; null or left out: never. */
    readonly sleptAt?: number | null
    /** When it was made (seconds). */
    readonly createdAt?: number | null
    /** The boot whose edge token is answered (core/engine.ts, EDGE_BOOT_NOTE): set as a wake
     * begins, cleared when the sandbox stops; left out on a record from before it was kept. */
    readonly edgeBoot?: string | null
  } | null
  /** The names asked for; left out: every one the token names. */
  readonly names?: ReadonlyArray<string>
}

export interface SecretFetchAnswer {
  readonly status: number
  readonly body: {
    readonly error?: string
    readonly secrets?: Readonly<Record<string, Readonly<Record<string, string>>>>
    /** Names the token gives but the store has nothing under. */
    readonly missing?: ReadonlyArray<string>
    /** Names asked for that this edge is not given, and why. */
    readonly refused?: Readonly<Record<string, string>>
    readonly refreshSeconds?: number
  }
}

const NOT_YOURS = "a sandbox acts as its maker only: its edge is given the maker's secrets and the team's, never another person's (everyone in a sandbox has sudo); use a sandbox of your own"

/** How much earlier than the sandbox's last sleep a token may say it was signed and still be its
 * current boot's: the clocks of the machine that slept it and the one that signed it. */
export const SLEEP_SLACK_SECONDS = 5

/**
 * Why an edge token is not its sandbox's current boot's, or null when it is.
 *
 * Each wake records the boot its edge's token is for before the provider makes the instance, and
 * every way a sandbox stops (asleep, crashed, a wake that failed or was reaped) clears it. So the
 * token answered is that boot's and no other: an older boot's, a removed sandbox's of the same
 * name, or one of a wake that was given up on is refused. By status, and only these (any other,
 * "crashed" or one this does not know, is refused):
 *
 * - "awake" or "new": its current boot's token.
 * - "asleep": a wake in flight (there is no "waking": the record says asleep until the provider's
 *   instance is made, and the edge starts with it and asks meanwhile): that wake's token.
 *
 * A record from before the boot was kept has none: then a token signed since the sandbox was made
 * and since it last went to sleep, and while asleep only when the record says when that was.
 */
export const bootRefusal = (claims: Pick<SandboxTokenClaims, "sandbox" | "iat" | "bootId">, sandbox: NonNullable<SecretFetchInput["sandbox"]>): string | null => {
  const waking = sandbox.status === "asleep"
  if (!waking && sandbox.status !== "awake" && sandbox.status !== "new") return `${claims.sandbox} is ${sandbox.status}: only an awake or waking sandbox's edge is given its secrets`
  const notThisBoot = `this edge token is not of ${claims.sandbox}'s current boot (an earlier one's, or a sandbox of that name since removed): each boot's edge has its own, given when the sandbox wakes`
  if (typeof sandbox.edgeBoot === "string" && sandbox.edgeBoot) return claims.bootId === sandbox.edgeBoot ? null : notThisBoot
  if (waking && sandbox.edgeBoot === null) return `${claims.sandbox} is asleep, with no wake in flight: only an awake or waking sandbox's edge is given its secrets`
  // A record from before each boot was kept.
  const at = (n: number | null | undefined) => (typeof n === "number" && Number.isFinite(n) && n > 0 ? n : null)
  const since = (when: number) => claims.iat + SLEEP_SLACK_SECONDS >= when
  const made = at(sandbox.createdAt)
  if (made !== null && !since(made)) return notThisBoot
  const slept = at(sandbox.sleptAt)
  if (waking && slept === null) return `${claims.sandbox} is asleep, and its record says not since when: only an awake or waking sandbox's edge is given its secrets`
  return slept !== null && !since(slept) ? notThisBoot : null
}

/** Who made a sandbox, as its edge token names them: their account name; "" for no one. */
const accountOf = (owner: string | undefined) => (owner?.trim() ? account(owner) : "")

/** What the control plane answers an edge that asks for its sandbox's secrets. */
export const answerSecretFetch = async (input: SecretFetchInput): Promise<SecretFetchAnswer> => {
  const refuse = (status: number, error: string): SecretFetchAnswer => ({ status, body: { error } })
  const { claims, profile, sandbox } = input
  if (!claims) return refuse(401, "the edge's token is not good here (it ran out, or another control plane signed it): the edge gets a new one when the sandbox wakes")
  if (claims.use !== EDGE_USE) return refuse(403, "only a sandbox's edge sidecar fetches its secrets (with SBX_EDGE_TOKEN); the sandbox's own token cannot")
  if (!profile) return refuse(404, `this control plane has no profile called ${claims.profile}`)
  if (!profile.store) return refuse(404, `profile ${claims.profile} keeps no sandbox secrets in one store ([sandbox_secrets] store): its providers give them to the edge`)
  const given = claims.secrets
  if (!given) return refuse(403, `the edge token of ${claims.sandbox} names no secrets to fetch: it was made before the profile had the one store, and gets them when the sandbox wakes`)
  if (!sandbox) return refuse(403, `${claims.sandbox} is no longer a sandbox of profile ${claims.profile}`)
  // Awake, new, or waking (asleep in its record until the wake is done): a token of its current boot.
  const old = bootRefusal(claims, sandbox)
  if (old) return refuse(403, old)
  const maker = accountOf(sandbox.owner)
  if (claims.owner !== maker) return refuse(403, `this edge token is ${claims.owner || "no one"}'s, and ${claims.sandbox} was made by ${maker || "no one"}: ${NOT_YOURS}`)
  // A sandbox no one made (on a control plane without sign-in) is no person's: the team's only.
  const nobodys = !maker
  if (sandbox.delegator) {
    if (!profile.delegators.includes(sandbox.delegator)) return refuse(403, `${sandbox.delegator} is no longer a delegator of profile ${claims.profile}, so ${claims.sandbox} is given nothing more`)
  } else if (!nobodys && profile.knows && !profile.knows(maker)) {
    // An edge token outlives a place on the team: whoever made the sandbox must still be on it.
    return refuse(403, `${maker} may no longer use profile ${claims.profile}, so ${claims.sandbox} is given no secrets`)
  }
  const asked = input.names ?? Object.keys(given)
  const refused = new Map<string, string>()
  const allowed: string[] = []
  for (const name of new Set(asked)) {
    const whose = Object.hasOwn(given, name) ? given[name] : undefined
    if (whose === undefined) {
      refused.set(name, `${claims.sandbox}'s spec gives its edge no secret called ${name}`)
      continue
    }
    const actual = secretOwner(name, maker)
    // One made for a delegator, or by no one, acts as no person: no one's own secret.
    if (whose === "maker" && (sandbox.delegator || nobodys)) {
      refused.set(name, sandbox.delegator ? `${claims.sandbox} was made for ${sandbox.delegator} and acts as no person: no one's own secret is given to it` : `${claims.sandbox} was made by no one: no person's own secret is given to it`)
      continue
    }
    // Signed by this control plane from the spec, and checked again: a name of a person's is the
    // maker's (`p.<maker>.NAME`, or a plugin's name for them, which ends with their name).
    const notTheirs = typeof actual === "object" || (whose === "team" && actual === "maker") || (whose === "maker" && actual === "team" && !name.endsWith(`-${maker}`))
    if (notTheirs) {
      refused.set(name, `${name} is not ${whose === "team" ? "the team's" : `${maker}'s`}: ${NOT_YOURS}`)
      continue
    }
    allowed.push(name)
  }
  const secrets: Record<string, Readonly<Record<string, string>>> = {}
  const missing: string[] = []
  for (const name of allowed) {
    const found = await profile.store.read(name)
    if (found) secrets[name] = found
    else missing.push(name)
  }
  return {
    status: 200,
    body: { secrets, ...(missing.length ? { missing } : {}), ...(refused.size ? { refused: Object.fromEntries(refused) } : {}), refreshSeconds: REFRESH_SECONDS },
  }
}
