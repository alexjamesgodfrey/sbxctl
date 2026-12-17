/**
 * Sandboxes made for a delegator: a service a profile trusts to submit work on someone's behalf
 * (`[auth.delegators.NAME]`, a caller token signed with its key). Such a sandbox is not a
 * person's, and the identity tokens its edge asks for say so (sandbox-identity.ts): whose behalf
 * it acts on, as the delegator said and signed, and through which delegator.
 *
 * The control plane is the only one that says it. It writes the delegation into the request's
 * context under the keys below, after throwing away any a caller put there itself; a new sandbox
 * keeps it with its notes (`core.delegation`), and a child spawned from it gets its parent's.
 */
import type { Identity } from "./auth.ts"

const DELEGATOR = "sbx.delegator"
const ON_BEHALF_OF = "sbx.on_behalf_of"
const ACCESS = "sbx.access"

/** What a delegated caller's subject may be, to be part of an identity token's subject. */
export const ON_BEHALF_OF_RE = /^[A-Za-z0-9._:@-]{1,200}$/
const DELEGATOR_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/

export interface Delegation {
  /** The delegator's name in the profile (`[auth.delegators.NAME]`). */
  readonly delegator: string
  /** The `sub` of the delegator's caller token: whom the sandbox acts for, as it said. */
  readonly onBehalfOf: string
  /** "read" when the work asked for less than the delegation allows. */
  readonly access?: "read"
}

const RESERVED = new Set([DELEGATOR, ON_BEHALF_OF, ACCESS])

/** A delegation that can go in a token, or undefined. */
export const delegationFrom = (raw: unknown): Delegation | undefined => {
  if (!raw || typeof raw !== "object") return undefined
  const { delegator, onBehalfOf, access } = raw as Record<string, unknown>
  if (typeof delegator !== "string" || !DELEGATOR_RE.test(delegator)) return undefined
  if (typeof onBehalfOf !== "string" || !ON_BEHALF_OF_RE.test(onBehalfOf)) return undefined
  return { delegator, onBehalfOf, ...(access === "read" ? { access: "read" as const } : {}) }
}

/** The delegation a request's context carries (put there by the control plane only). */
export const delegationOfContext = (ctx: Readonly<Record<string, string>> | undefined): Delegation | undefined =>
  ctx ? delegationFrom({ delegator: ctx[DELEGATOR], onBehalfOf: ctx[ON_BEHALF_OF], access: ctx[ACCESS] }) : undefined

/** A delegation as context keys, for a child spawned from a delegated sandbox. */
export const delegationContext = (d: Delegation | undefined): Record<string, string> =>
  d ? { [DELEGATOR]: d.delegator, [ON_BEHALF_OF]: d.onBehalfOf, ...(d.access ? { [ACCESS]: d.access } : {}) } : {}

/** Why a delegator's caller can't be served, or null: its delegation must be one a token can
 * carry, or the sandboxes it makes would have no identity of their own (and must never have a
 * person's). */
export const delegationRefusal = (identity: Identity | null | undefined): string | null => {
  if (!identity?.delegatedBy) return null
  if (!DELEGATOR_RE.test(identity.delegatedBy)) return `the delegator's name ${JSON.stringify(identity.delegatedBy)} is not one a sandbox identity can carry (lowercase letters, digits, ., _ and -)`
  if (!ON_BEHALF_OF_RE.test(identity.subject)) return `the delegated token's sub ${JSON.stringify(identity.subject)} is not one a sandbox identity can carry (up to 200 of letters, digits, . _ : @ -)`
  return null
}

/** Thrown for a delegator's caller whose delegation can't be carried (delegationRefusal). */
export class DelegationRefused extends Error {}

/** Whether `stored` (a sandbox's `core.delegation`) is the delegation of `d`: same delegator, same
 * behalf. */
export const sameDelegation = (d: Delegation, stored: unknown): boolean => {
  const s = delegationFrom(stored)
  return s !== undefined && s.delegator === d.delegator && s.onBehalfOf === d.onBehalfOf
}

/** The delegation a delegator's caller acts in (no access narrowing), or undefined for anyone else. */
export const delegationOfIdentity = (identity: Identity | null | undefined): Delegation | undefined =>
  identity?.delegatedBy && !delegationRefusal(identity) ? { delegator: identity.delegatedBy, onBehalfOf: identity.subject } : undefined

/** What a delegated caller is told about a sandbox not made for its delegation. */
export const notForDelegation = (name: string, d: Delegation) =>
  `${name} was not made for this delegation (${d.delegator} for ${d.onBehalfOf}): a delegated caller acts only on the sandboxes made for it`

/**
 * The context a command runs with for `identity`: what the caller gave, without the keys only the
 * control plane may set, and, for a delegator's caller, the delegation. Its `access` (or a
 * service's own `<service>_access`) of "read" narrows the delegation to reading. A delegator's
 * caller whose delegation can't be carried is refused (DelegationRefused), never served as a person.
 */
export const stampContext = (
  ctx: Readonly<Record<string, string>> | undefined,
  identity: Identity | null | undefined,
): Readonly<Record<string, string>> | undefined => {
  const kept: Record<string, string> = {}
  for (const [k, v] of Object.entries(ctx ?? {})) if (!RESERVED.has(k)) kept[k] = v
  const why = delegationRefusal(identity)
  if (why) throw new DelegationRefused(why)
  if (identity?.delegatedBy) {
    const read = Object.entries(kept).some(([k, v]) => (k === "access" || /^[a-z0-9]+_access$/.test(k)) && v === "read")
    Object.assign(kept, delegationContext({ delegator: identity.delegatedBy, onBehalfOf: identity.subject, ...(read ? { access: "read" as const } : {}) }))
  }
  return Object.keys(kept).length ? kept : undefined
}
