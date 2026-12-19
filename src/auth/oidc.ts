/**
 * The OpenID Connect auth provider: people sign in at an issuer a team already has (its own
 * sign-in, Google, Okta), and the control plane takes the issuer's word for who they are.
 *
 * What a client sends is the issuer's ID token for `clientId`: a signed statement, made out to
 * this client, of who signed in. That is what Kubernetes takes from its users too. It is checked
 * here without asking the issuer about each request: its signature against the issuer's published
 * keys, that it is the issuer's, made out to `clientId`, and not expired. An access token is taken
 * in its place only when `audience` names what it must be for, and it is.
 *
 * Some issuers leave the email out of the ID token and give it only at their userinfo endpoint.
 * For those the client also sends the access token of the same sign-in, and the issuer is asked
 * once for each sign-in: the answer counts only when it is about the person the ID token names.
 * The ID token is still what says the sign-in was to this client; an access token alone, which
 * could have been made for any other client of the issuer, is never enough.
 *
 * Who may use the profile is the profile's to say, not the issuer's: `allow` (emails) and
 * `allowDomain`. An issuer signs in anyone it knows.
 */
import { personOf, type AuthProvider, type Identity, type SignIn } from "../core/auth.ts"

export interface OidcOptions {
  /** The issuer, as its tokens name it: "https://auth.example.com". Its configuration is read
   * from <issuer>/.well-known/openid-configuration. */
  readonly issuer: string
  /** The public client people sign in to, with a device code. Their ID tokens are made out to it. */
  readonly clientId: string
  readonly scopes?: ReadonlyArray<string>
  /** Also take an access token that is for this audience (its `aud`). */
  readonly audience?: string
  /** Who may use the profile, by the email the issuer verified. */
  readonly allow?: ReadonlyArray<string>
  /** And everyone with an email at this domain: "example.com". */
  readonly allowDomain?: string
  /** Who of them may change what is the team's. */
  readonly admins?: ReadonlyArray<string>
  /** A person's name in sbx, by email, where what stands before the `@` is not it. */
  readonly people?: Readonly<Record<string, string>>
  /** Emails taken off the team (`sbx team rm`): refused, even at allowDomain, and nothing of theirs
   * that outlives a sign-in (an edge token, by their name) is honoured. */
  readonly removed?: ReadonlyArray<string>
  /** Names people had before they were merged into another (`sbx team merge`): nobody's now, so no
   * email takes one by what stands before its `@`, and nothing of theirs by name is honoured. */
  readonly formerly?: ReadonlyArray<string>
  /** Claims a token must carry, by name: the value itself, or a list that has it. */
  readonly require?: Readonly<Record<string, string>>
  /**
   * Other issuers whose tokens are taken too, for the same people (`allow`, `admins` and `people`
   * are by email, whoever vouches for it): an app that signs its people in elsewhere and sends
   * its own tokens. `sbx login` signs in at the first issuer only.
   */
  readonly also?: ReadonlyArray<OidcIssuer>
  /** Stand-in for the network (tests). */
  readonly fetch?: (url: string, init?: RequestInit) => Promise<Response>
  /** Stand-in for the clock (tests): epoch seconds. */
  readonly now?: () => number
}

/** One more issuer for a profile's people: its tokens are made out to `clientId`, or for `audience`. */
export interface OidcIssuer {
  readonly issuer: string
  readonly clientId?: string
  readonly audience?: string
  readonly require?: Readonly<Record<string, string>>
  /**
   * For an issuer that signs in programs, not people (a CI system's workflows): whatever shows a
   * token of it that carries every `require` claim is this one name in sbx, with no email and
   * never an admin. Such an issuer signs for anyone's programs, so `require` is what says whose
   * these are (for GitHub Actions: `repository`, and `ref` or `job_workflow_ref`), and has to
   * name at least one claim. The name may not be one a person of the profile has.
   */
  readonly person?: string
}

export const DEFAULT_SCOPES = ["openid", "email", "profile", "offline_access"]

export interface Discovery {
  readonly issuer: string
  readonly jwks_uri: string
  readonly authorization_endpoint?: string
  readonly userinfo_endpoint?: string
  readonly token_endpoint?: string
  readonly device_authorization_endpoint?: string
}

/** A key as an issuer publishes it. */
interface Jwk {
  readonly kty?: string
  readonly kid?: string
  readonly alg?: string
  readonly crv?: string
  readonly use?: string
  readonly [field: string]: unknown
}
type ImportParams = Parameters<typeof crypto.subtle.importKey>[2]
type VerifyParams = Parameters<typeof crypto.subtle.verify>[0]

const b64url = (text: string): Uint8Array<ArrayBuffer> => {
  const bytes = Buffer.from(text.replace(/-/g, "+").replace(/_/g, "/"), "base64")
  const out = new Uint8Array(new ArrayBuffer(bytes.length))
  out.set(bytes)
  return out
}

/** How WebCrypto checks a signature made with `alg`, or null for one this does not take. */
const algorithm = (alg: string, jwk: Jwk): { readonly key: ImportParams; readonly verify: VerifyParams } | null => {
  const hash = `SHA-${alg.slice(2)}`
  if (/^RS(256|384|512)$/.test(alg)) return { key: { name: "RSASSA-PKCS1-v1_5", hash }, verify: { name: "RSASSA-PKCS1-v1_5" } }
  if (/^PS(256|384|512)$/.test(alg)) return { key: { name: "RSA-PSS", hash }, verify: { name: "RSA-PSS", saltLength: Number(alg.slice(2)) / 8 } }
  if (/^ES(256|384|512)$/.test(alg)) return { key: { name: "ECDSA", namedCurve: jwk.crv ?? `P-${alg === "ES512" ? "521" : alg.slice(2)}` }, verify: { name: "ECDSA", hash } }
  if (alg === "EdDSA" && jwk.crv === "Ed25519") return { key: { name: "Ed25519" }, verify: { name: "Ed25519" } }
  return null
}

/** The issuer's configuration document. */
export const discover = async (issuer: string, get: (url: string, init?: RequestInit) => Promise<Response> = fetch): Promise<Discovery> => {
  const base = issuer.replace(/\/+$/, "")
  let response: Response
  try {
    response = await get(`${base}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(15_000) })
  } catch (cause) {
    throw new Error(`could not reach the issuer ${base}: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (!response.ok) throw new Error(`${base} has no OpenID Connect configuration (HTTP ${response.status} from /.well-known/openid-configuration)`)
  const found = (await response.json()) as Discovery
  if (typeof found.jwks_uri !== "string" || typeof found.issuer !== "string") throw new Error(`${base}/.well-known/openid-configuration names no issuer or no keys`)
  // What a token of it says, to the letter: one that names another issuer is not this one's.
  if (found.issuer.replace(/\/+$/, "") !== base) throw new Error(`${base} says it is ${found.issuer}: [auth] issuer has to be that, exactly`)
  return found
}

const issuerUrl = (given: unknown): string => {
  const issuer = String(given ?? "").replace(/\/+$/, "")
  if (!/^https:\/\/[^\s/]+/.test(issuer) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(issuer)) throw new Error(`issuer is the https address of an OpenID Connect issuer, not ${JSON.stringify(given)}`)
  return issuer
}

/** What a token was read to say, before anything about it is believed: whose it claims to be. */
const claimedIssuer = (token: string): string => {
  try {
    const claims = JSON.parse(new TextDecoder().decode(b64url(token.split(".")[1] ?? ""))) as { iss?: unknown }
    return String(claims.iss ?? "").replace(/\/+$/, "")
  } catch {
    return ""
  }
}

type UserInfo = { readonly email?: string; readonly email_verified?: unknown; readonly sub?: string }
/**
 * What an issuer's userinfo endpoint said for an access token, for every verifier in this process:
 * a control plane has one for each profile it serves, all asking about the same sign-in, and an
 * issuer that is asked many times at once may refuse some. Asked once, a token is known for ten
 * minutes; an answer that did not come is asked for again.
 */
const userinfos = new Map<string, { readonly answer: Promise<UserInfo | null>; readonly until: number }>()
const userinfo = (endpoint: string, token: string, ask: () => Promise<UserInfo | null>): Promise<UserInfo | null> => {
  const key = `${endpoint}\n${token}`
  const at = Date.now()
  const kept = userinfos.get(key)
  if (kept && kept.until > at) return kept.answer
  if (userinfos.size > 10_000) userinfos.clear()
  const answer = ask().then((info) => {
    if (!info) userinfos.delete(key)
    return info
  })
  userinfos.set(key, { answer, until: at + 600_000 })
  return answer
}

export const oidc = (options: OidcOptions): AuthProvider => {
  const issuer = issuerUrl(options.issuer)
  if (!options.clientId) throw new Error("client_id is the public client people sign in to at the issuer")
  for (const other of options.also ?? []) {
    issuerUrl(other.issuer)
    if (!other.clientId && !other.audience) throw new Error(`${other.issuer}: also needs client_id or audience, what its tokens are made out to`)
    if (other.person !== undefined) {
      if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(other.person) || other.person === "root" || other.person === "cron") throw new Error(`${other.issuer}: person is a name in sandboxes (lowercase letters, digits, dashes and underscores), not ${JSON.stringify(other.person)}`)
      if (!Object.keys(other.require ?? {}).length) throw new Error(`${other.issuer}: with person, require says which of the issuer's programs these are: [auth.also.require] repository = "owner/name", say. Without it anyone's would be taken`)
    }
  }
  const lower = (list: ReadonlyArray<string> | undefined) => (list ?? []).map((one) => String(one).trim().toLowerCase()).filter(Boolean)
  const allow = lower(options.allow)
  const admins = lower(options.admins)
  const domain = (options.allowDomain ?? "").trim().toLowerCase().replace(/^@/, "")
  if (!allow.length && !domain && !admins.length) throw new Error('says nobody may use the profile: allow = ["person@example.com"], or allow_domain = "example.com"')
  const people = Object.fromEntries(Object.entries(options.people ?? {}).map(([email, name]) => [email.trim().toLowerCase(), String(name)]))
  for (const [email, name] of Object.entries(people)) {
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(name) || name === "root" || name === "cron") throw new Error(`[auth.people] ${email}: a name in sandboxes is lowercase letters, digits, dashes and underscores, not ${JSON.stringify(name)}`)
  }
  // A program is never one of the profile's people: it would be given what is theirs.
  const nameOf = (email: string): string | undefined => {
    if (email in people) return people[email]
    try {
      return personOf(email)
    } catch {
      // An email that gives no name is refused when it signs in, not here.
      return undefined
    }
  }
  /**
   * Whose a name is: the emails the profile names that have it. A name given ([auth.people], the
   * team's `--name`) may be shared on purpose (one person, two addresses); a name derived from an
   * email never takes one another email has, so whom a sandbox, a role or a token acts for is
   * never decided by how two addresses happen to spell.
   */
  const removed = lower(options.removed).filter((email) => !admins.includes(email) && !allow.includes(email))
  /** Whether a sign-in with this email would be taken (before its name is looked at). */
  const mayUse = (email: string) => !removed.includes(email) && (admins.includes(email) || allow.includes(email) || Boolean(domain && email.endsWith(`@${domain}`)))
  // Only emails that may still sign in hold a name: a leftover [auth.people] line, or someone taken
  // off, holds none and blocks no one else's.
  const holders = new Map<string, Set<string>>()
  for (const email of new Set([...Object.keys(people), ...allow, ...admins])) {
    const name = nameOf(email)
    if (name !== undefined && mayUse(email)) holders.set(name, (holders.get(name) ?? new Set()).add(email))
  }
  /** Names of those who may not use the profile any more (taken off, a line left behind, or merged into another's). */
  const formerly = new Set((options.formerly ?? []).map(String).filter((name) => !holders.has(name)))
  const gone = new Set([...[...removed, ...Object.keys(people)].filter((email) => !mayUse(email)).map(nameOf).filter((name): name is string => name !== undefined), ...formerly])
  /** Why `email` may not have its derived `name`, or undefined when it may. */
  const nameTaken = (email: string, name: string): string | undefined => {
    if (email in people) return undefined
    const other = [...(holders.get(name) ?? [])].find((one) => one !== email)
    return other === undefined ? undefined : other
  }
  for (const other of options.also ?? []) {
    if (other.person !== undefined && [...Object.values(people), ...[...allow, ...admins].map(nameOf)].includes(other.person)) {
      throw new Error(`${other.issuer}: person "${other.person}" is the name of one of the profile's people; a program's name is its own`)
    }
  }
  const get = options.fetch ?? fetch
  const now = options.now ?? (() => Date.now() / 1000)
  const scopes = options.scopes?.length ? [...options.scopes] : DEFAULT_SCOPES

  /** Each issuer whose tokens are taken: the profile's own first. */
  const issuers = [
    { issuer, clientId: options.clientId, audience: options.audience, require: options.require, person: undefined as string | undefined },
    ...(options.also ?? []).map((other) => ({ issuer: issuerUrl(other.issuer), clientId: other.clientId, audience: other.audience, require: other.require, person: other.person })),
  ].map((spec) => ({ ...checker(spec), person: spec.person }))

  /** Who someone with this (verified) email is among the profile's people; throws when they are none of them. */
  const admitted = (email: string, subject: string): Identity => {
    const admin = admins.includes(email)
    if (removed.includes(email)) throw new Error(`${email} was taken off this control plane's team: an admin lets you in again, \`sbx team add ${email}\``)
    if (!admin && !allow.includes(email) && !(domain && email.endsWith(`@${domain}`))) throw new Error(`${email} may not use this profile: whoever runs its control plane adds you to [auth] allow`)
    // Someone let in by their domain whose name is a program's would be taken for it.
    if ((options.also ?? []).some((other) => other.person !== undefined && other.person === (people[email] ?? personOf(email)))) {
      throw new Error(`${email} would be called ${people[email] ?? personOf(email)} in sandboxes, which is a program's name in this profile: whoever runs its control plane names you, [auth.people] "${email}" = "<name>"`)
    }
    const person = people[email] ?? personOf(email)
    // A name merged into another's is nobody's: one made from an email does not take it up again.
    if (!(email in people) && formerly.has(person)) {
      throw new Error(`${email} would be called ${person} in sandboxes, which is the name of someone who was merged into another person: an admin gives you a name of your own, \`sbx team add ${email} --name NAME\``)
    }
    // A name made from this email that another email has (given or made the same way) is theirs.
    const holder = nameTaken(email, person)
    if (holder !== undefined) {
      throw new Error(`${email} would be called ${person} in sandboxes, which is already ${holder}'s name: an admin gives you a name of your own, \`sbx team add ${email} --name NAME\` (or [auth.people] "${email}" = "<name>")`)
    }
    return { subject, email, person, admin }
  }

  /**
   * Whether `person` may still use the profile, by name: one of its programs, or one of its emails
   * would still sign in as them (allowed, an admin, or at its domain, and not a name another
   * holds). Where a whole domain may sign in, a name no email it lists holds may be anyone's
   * there, unless it is the name of someone taken off or of a line left behind.
   */
  const knows = (person: string): boolean => {
    if ((options.also ?? []).some((other) => other.person === person)) return true
    const emails = [...(holders.get(person) ?? [])]
    if (emails.length) return emails.some((email) => email in people || nameTaken(email, person) === undefined)
    return Boolean(domain) && !gone.has(person)
  }

  /** A sign-in the control plane made itself from one of this issuer's: the person, by email, as the profile has them now. */
  const admit = (who: { readonly email?: string; readonly subject: string; readonly person?: string }): Identity => {
    const email = (who.email ?? "").trim().toLowerCase()
    if (!email) {
      // A program of an `also` issuer has no email: it is its name, as long as the profile has it.
      const program = (options.also ?? []).find((other) => other.person !== undefined && other.person === who.person)
      if (program) return { subject: who.subject, person: program.person!, admin: false }
      throw new Error("this sign-in names no email, which is how this profile knows its people")
    }
    return admitted(email, who.subject)
  }

  /** Who each token was found to be, until it ends: the issuer is not asked about every request. */
  const known = new Map<string, { readonly identity: Identity; readonly until: number }>()
  const verify = async (token: string, more: { readonly accessToken?: string } = {}): Promise<Identity> => {
    const before = known.get(token)
    if (before && before.until > now()) return before.identity
    known.delete(token)
    // The issuer the token names is the one that has to have signed it.
    const claimed = claimedIssuer(token)
    const by = issuers.find((one) => one.issuer === claimed) ?? issuers[0]!
    const { email, verified, claims } = await by.identify(token, more.accessToken)
    if (by.person !== undefined) {
      // A program's token: its issuer signed it, it is for this profile, and it carries what
      // `require` asks. That is all there is to who it is.
      const program: Identity = { subject: `${by.issuer}#${String(claims.sub ?? by.person)}`, person: by.person, admin: false }
      if (known.size > 10_000) known.clear()
      known.set(token, { identity: program, until: Math.min(Number(claims.exp), now() + 600) })
      return program
    }
    if (!email) throw new Error("your sign-in names no email, which is how this profile knows its people (sign in again with the scope email: `sbx login`)")
    if (verified === false || verified === "false") throw new Error(`${email} is not verified at ${by.issuer}`)
    const identity = admitted(email, `${by.issuer === issuer ? "" : `${by.issuer}#`}${String(claims.sub ?? email)}`)
    // Not for long, so that someone taken off the issuer is not let in for hours.
    if (known.size > 10_000) known.clear()
    known.set(token, { identity, until: Math.min(Number(claims.exp), now() + 600) })
    return identity
  }

  const signIn = (): SignIn => ({
    kind: "oidc",
    issuer,
    clientId: options.clientId,
    scopes,
    ...(options.audience ? { audience: options.audience } : {}),
  })

  // Only the gateway supplies this client ID, after its own PKCE and nonce checks.
  const browsers = new Map<string, AuthProvider>()
  const verifyBrowser: AuthProvider["verifyBrowser"] = (clientId, token, more) => {
    let browser = browsers.get(clientId)
    if (!browser) {
      browser = oidc({ ...options, clientId, audience: undefined })
      browsers.set(clientId, browser)
    }
    return browser.verify(token, more)
  }
  /** Every address the profile names by itself that is `person`'s. */
  const emailsOf = (person: string): string[] =>
    [...new Set([...allow, ...admins, ...Object.keys(people)])].filter((email) => /^[^@\s*?]+@[^@\s*?]+$/.test(email) && nameOf(email) === person && mayUse(email) && nameTaken(email, person) === undefined).sort()
  return { kind: "auth", name: "oidc", verifyBrowser, admit, emailsOf, knows, description: `OpenID Connect at ${[issuer, ...issuers.slice(1).map((one) => one.issuer)].join(" and ")}`, signIn, verify }

  /** One issuer: its keys, and what a token of it says, once its signature is checked. */
  function checker(spec: { readonly issuer: string; readonly clientId?: string | undefined; readonly audience?: string | undefined; readonly require?: Readonly<Record<string, string>> | undefined }) {
  const issuer = spec.issuer
  let discovery: Promise<Discovery> | undefined
  const configuration = () => {
    discovery ??= discover(issuer, get)
    // A failure isn't kept: an issuer that was down is asked again by the next request.
    discovery.catch(() => (discovery = undefined))
    return discovery
  }
  let keys: { readonly at: number; readonly found: ReadonlyArray<Jwk> } | undefined
  const jwks = async (fresh: boolean): Promise<ReadonlyArray<Jwk>> => {
    // Asked anew for a key it has not seen (the issuer changed keys), but not more than once a minute.
    if (keys && (!fresh || now() - keys.at < 60)) return keys.found
    const { jwks_uri } = await configuration()
    const response = await get(jwks_uri, { signal: AbortSignal.timeout(15_000) })
    if (!response.ok) throw new Error(`could not read the issuer's keys (HTTP ${response.status} from ${jwks_uri})`)
    const found = ((await response.json()) as { keys?: Jwk[] }).keys ?? []
    keys = { at: now(), found }
    return found
  }

  /** A token's claims, once its signature is the issuer's. */
  const signedClaims = async (token: string): Promise<Record<string, unknown>> => {
    const parts = token.split(".")
    if (parts.length !== 3) throw new Error("that is not a signed token of the issuer (sign in again: `sbx login`)")
    let header: { alg?: string; kid?: string }
    let claims: Record<string, unknown>
    try {
      header = JSON.parse(new TextDecoder().decode(b64url(parts[0]!))) as { alg?: string; kid?: string }
      claims = JSON.parse(new TextDecoder().decode(b64url(parts[1]!))) as Record<string, unknown>
    } catch {
      throw new Error("that token can't be read (sign in again: `sbx login`)")
    }
    const alg = String(header.alg ?? "")
    const matching = (list: ReadonlyArray<Jwk>) => list.filter((key) => (header.kid === undefined || key.kid === header.kid) && (key.alg === undefined || key.alg === alg) && (key.use === undefined || key.use === "sig"))
    let candidates = matching(await jwks(false))
    if (!candidates.length) candidates = matching(await jwks(true))
    const signed = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    const signature = b64url(parts[2]!)
    for (const jwk of candidates) {
      const how = algorithm(alg, jwk)
      if (!how) continue
      try {
        const key = await (crypto.subtle.importKey as (format: "jwk", key: Jwk, algorithm: ImportParams, extractable: boolean, usages: string[]) => Promise<Parameters<typeof crypto.subtle.verify>[1]>)("jwk", jwk, how.key, false, ["verify"])
        if (await crypto.subtle.verify(how.verify, key, signature, signed)) return claims
      } catch {
        // A key that can't be used for this token: the next one.
      }
    }
    throw new Error(`that token is not signed by ${issuer} (sign in again: \`sbx login\`)`)
  }

  const identify = async (token: string, accessToken: string | undefined): Promise<{ readonly email: string; readonly verified: unknown; readonly claims: Record<string, unknown> }> => {
    const claims = await signedClaims(token)
    if (String(claims.iss ?? "").replace(/\/+$/, "") !== issuer) throw new Error(`that token is from ${String(claims.iss)}, and this profile takes ${issuer}'s`)
    if (typeof claims.exp !== "number" || claims.exp <= now() - 30) throw new Error("your sign-in has expired: `sbx login`")
    if (typeof claims.nbf === "number" && claims.nbf > now() + 60) throw new Error("that token is not valid yet (is this machine's clock right?)")
    const audiences = (Array.isArray(claims.aud) ? claims.aud : [claims.aud]).map(String)
    const forClient = spec.clientId !== undefined && spec.clientId !== "" && audiences.includes(spec.clientId)
    const forAudience = spec.audience !== undefined && spec.audience !== "" && audiences.includes(spec.audience)
    if (!forClient && !forAudience) throw new Error(`that token is for ${audiences.join(", ") || "nothing"}, not for this profile's client (${spec.clientId || spec.audience}): \`sbx login\` gets the right one`)
    for (const [name, wanted] of Object.entries(spec.require ?? {})) {
      const value = claims[name]
      if (!(Array.isArray(value) ? value.map(String).includes(wanted) : value !== undefined && String(value) === wanted)) throw new Error(`your sign-in lacks ${name} = ${wanted}, which this profile asks for`)
    }
    let email = typeof claims.email === "string" ? claims.email : ""
    let verified = claims.email_verified
    // A token that names the person and not their email: the issuer says it, asked with an access
    // token (the one sent along, or this token itself when it is one). Its answer counts only
    // when it is about the same person.
    if (!email) {
      const asking = forClient ? accessToken : token
      const { userinfo_endpoint } = await configuration()
      if (asking && userinfo_endpoint) {
        const info = await userinfo(userinfo_endpoint, asking, () =>
          get(userinfo_endpoint, { headers: { Authorization: `Bearer ${asking}` }, signal: AbortSignal.timeout(15_000) })
            .then(async (response) => (response.ok ? ((await response.json().catch(() => ({}))) as UserInfo) : null))
            .catch(() => null),
        )
        if (info && info.sub !== undefined && info.sub === claims.sub) {
          email = info.email ?? ""
          verified = info.email_verified
        }
      }
    }
    return { email: email.trim().toLowerCase(), verified, claims }
  }

  return { issuer, identify }
  }
}
