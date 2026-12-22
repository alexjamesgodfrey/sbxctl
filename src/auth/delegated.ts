import { createPublicKey, verify, type KeyObject } from "node:crypto"
import { personOf, type DelegatorConfig, type Identity } from "../core/auth.ts"
import { DelegationRefused } from "../core/delegation.ts"
import { accountOf } from "../core/names.ts"

export interface DelegatedVerification {
  readonly identity: Identity
  readonly requestContext?: Readonly<Record<string, string>>
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex")
const PERSON_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/
const MAX_TTL_SECONDS = 300
const CLOCK_SKEW_SECONDS = 30
const MAX_CONTEXT_KEYS = 32
const MAX_CONTEXT_BYTES = 16 * 1024

export const parseEd25519PublicKey = (raw: string): KeyObject => {
  const trimmed = raw.trim()
  if (trimmed.startsWith("-----BEGIN ")) {
    const key = createPublicKey(trimmed)
    if (key.asymmetricKeyType !== "ed25519") {
      throw new Error(`expected an ed25519 public key, got ${key.asymmetricKeyType ?? "unknown"}`)
    }
    return key
  }
  const bytes = Buffer.from(trimmed, "base64url")
  if (bytes.length !== 32 || bytes.toString("base64url") !== trimmed) {
    throw new Error("Ed25519 public key must be PEM SPKI or 32-byte unpadded base64url")
  }
  return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, bytes]), format: "der", type: "spki" })
}

export const sanitizeRequestContext = (raw: unknown, label = "context"): Readonly<Record<string, string>> | undefined => {
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`${label} must be a flat JSON object mapping strings to strings`)
  }
  const entries = Object.entries(raw as Record<string, unknown>)
  if (entries.length > MAX_CONTEXT_KEYS) {
    throw new Error(`${label} supports at most ${MAX_CONTEXT_KEYS} entries`)
  }
  const out: Record<string, string> = {}
  let bytes = 2
  for (const [k, v] of entries) {
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(k) || typeof v !== "string") {
      throw new Error(`${label} keys must be simple identifiers and values must be strings`)
    }
    bytes += Buffer.byteLength(k) + Buffer.byteLength(v) + 6
    if (bytes > MAX_CONTEXT_BYTES) throw new Error(`${label} exceeds ${MAX_CONTEXT_BYTES} bytes`)
    out[k] = v
  }
  return Object.keys(out).length ? out : undefined
}

const decodeSegment = (segment: string, label: string): Record<string, unknown> => {
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"))
  } catch {
    throw new Error(`malformed ${label} in delegated token`)
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} in delegated token must be a JSON object`)
  }
  return parsed as Record<string, unknown>
}

export const verifyDelegatedToken = (
  token: string,
  delegators: Readonly<Record<string, DelegatorConfig>> | undefined,
  options: {
    readonly profile: string
    readonly audiences: ReadonlyArray<string>
    readonly now?: () => number
    /** A name that is or was one of the people's (AuthProvider.nameOf): a delegator names its own
     * callers, never them. */
    readonly nameOf?: (person: string) => string | undefined
  },
): DelegatedVerification | null => {
  const parts = token.split(".")
  if (parts.length !== 3) return null
  let header: Record<string, unknown>
  try {
    header = decodeSegment(parts[0]!, "header")
  } catch {
    return null
  }
  if (header.alg !== "EdDSA") return null
  const explicitDelegatedTyp = header.typ === "sbx-delegator+jwt"
  if (!delegators || Object.keys(delegators).length === 0) {
    if (explicitDelegatedTyp) throw new Error(`profile ${options.profile} does not accept delegated caller tokens`)
    return null
  }
  const claims = decodeSegment(parts[1]!, "claims")
  const iss = typeof claims.iss === "string" ? claims.iss.trim() : ""
  if (!iss) {
    if (explicitDelegatedTyp) throw new Error("delegated token is missing iss")
    return null
  }

  const match = Object.entries(delegators).find(([name, cfg]) => (cfg.issuer?.trim() || name) === iss)
  if (!match) {
    if (explicitDelegatedTyp) throw new Error(`delegated token issuer ${JSON.stringify(iss)} is not trusted by profile ${options.profile}`)
    return null
  }
  const [delegatorName, delegator] = match

  const key = parseEd25519PublicKey(delegator.publicKey)
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8")
  const signature = Buffer.from(parts[2]!, "base64url")
  if (!verify(null, signingInput, key, signature)) {
    throw new Error(`delegated token signature from ${delegatorName} did not verify`)
  }

  const nowSec = Math.floor((options.now ? options.now() : Date.now()) / 1000)
  const exp = claims.exp
  if (typeof exp !== "number" || !Number.isFinite(exp)) throw new Error("delegated token is missing exp")
  if (nowSec - CLOCK_SKEW_SECONDS > exp) throw new Error("delegated token is expired")
  const iat = claims.iat
  if (iat !== undefined) {
    if (typeof iat !== "number" || !Number.isFinite(iat) || iat > nowSec + CLOCK_SKEW_SECONDS) {
      throw new Error("delegated token iat is invalid")
    }
    if (exp - iat > MAX_TTL_SECONDS) throw new Error(`delegated token lifetime exceeds ${MAX_TTL_SECONDS}s`)
  } else if (exp - nowSec > MAX_TTL_SECONDS + CLOCK_SKEW_SECONDS) {
    throw new Error(`delegated token lifetime exceeds ${MAX_TTL_SECONDS}s`)
  }
  const nbf = claims.nbf
  if (nbf !== undefined && (typeof nbf !== "number" || nbf > nowSec + CLOCK_SKEW_SECONDS)) {
    throw new Error("delegated token is not yet valid")
  }

  const aud = claims.aud
  const audList = typeof aud === "string" ? [aud] : Array.isArray(aud) ? aud.filter((a): a is string => typeof a === "string") : []
  const accepted = new Set(options.audiences.map((a) => a.replace(/\/+$/, "")))
  if (!audList.some((a) => accepted.has(a.replace(/\/+$/, "")))) {
    throw new Error("delegated token audience does not match this control plane")
  }

  const tokenProfile = typeof claims.profile === "string" ? claims.profile : ""
  if (tokenProfile !== options.profile) {
    throw new Error(`delegated token is for profile ${JSON.stringify(tokenProfile)}, not ${JSON.stringify(options.profile)}`)
  }
  if (delegator.profiles?.length && !delegator.profiles.includes(options.profile)) {
    throw new Error(`delegator ${delegatorName} is not permitted on profile ${options.profile}`)
  }

  const subject = typeof claims.sub === "string" ? claims.sub.trim() : ""
  if (!subject) throw new Error("delegated token is missing sub")
  const email = typeof claims.email === "string" && claims.email.trim() ? claims.email.trim() : undefined
  let person = typeof claims.person === "string" ? claims.person.trim() : ""
  if (!person && email) person = personOf(email)
  if (!PERSON_RE.test(person) || person === "root" || person === "cron") {
    throw new Error(`delegated token has invalid person ${JSON.stringify(person)}`)
  }
  // Everything of theirs goes by the account their name makes (cut to 32 characters, a dot as a
  // dash). One whose start is taken away is another name (`1ada` makes ada's), and is refused.
  const theirs = accountOf(person)
  if (!/^[a-z_]/.test(person)) {
    throw new DelegationRefused(`delegator ${delegatorName} names its caller ${person}, whose account in sandboxes would be ${theirs}: a caller's name starts with a letter`)
  }
  // A delegator acts for its own callers, never as one of the profile's people: their name would
  // be theirs in sandboxes (whose credentials are loaded by it).
  if (options.nameOf?.(theirs) !== undefined) {
    throw new DelegationRefused(`delegator ${delegatorName} names its caller ${person}, which is or was a person's name on this control plane${theirs === person ? "" : ` (${theirs}, as its account)`}: a delegator names its own people (person), never the team's`)
  }

  const requestContext = sanitizeRequestContext(claims.context, "token context")
  return {
    identity: {
      subject,
      ...(email ? { email } : {}),
      person,
      admin: false,
      delegatedBy: delegatorName,
    },
    ...(requestContext ? { requestContext } : {}),
  }
}
