/**
 * The OpenID Connect auth provider (src/auth/oidc.ts): whose token it takes, and whose not.
 * The issuer is a stand-in in this process: keys made here, and a `fetch` that answers as an
 * issuer would. Nothing leaves the process.
 */
import { describe, expect, test } from "bun:test"
import { personOf } from "../src/core/auth.ts"
import { oidc, type OidcOptions } from "../src/auth/oidc.ts"
import { NotOpen } from "../src/core/auth.ts"
import { MayJoin, Unclaimed } from "../src/core/people.ts"
import { peopleOf } from "./people.ts"

const ISSUER = "https://auth.example.com"
const b64 = (data: string | Uint8Array) => Buffer.from(data as Uint8Array).toString("base64url")

interface Key {
  readonly alg: string
  readonly kid: string
  readonly jwk: Record<string, unknown>
  readonly sign: (text: string) => Promise<Uint8Array>
}

const subtle = crypto.subtle as unknown as {
  generateKey: (algorithm: unknown, extractable: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
  exportKey: (format: "jwk", key: unknown) => Promise<Record<string, unknown>>
  sign: (algorithm: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
}

const makeKey = async (alg: "EdDSA" | "RS256" | "ES256", kid: string): Promise<Key> => {
  const [generate, how] =
    alg === "EdDSA" ? [{ name: "Ed25519" }, { name: "Ed25519" }]
    : alg === "RS256" ? [{ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, { name: "RSASSA-PKCS1-v1_5" }]
    : [{ name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", hash: "SHA-256" }]
  const pair = await subtle.generateKey(generate, true, ["sign", "verify"])
  return { alg, kid, jwk: { ...(await subtle.exportKey("jwk", pair.publicKey)), kid, alg, use: "sig" }, sign: async (text) => new Uint8Array(await subtle.sign(how, pair.privateKey, new TextEncoder().encode(text))) }
}

const token = async (key: Key, claims: Record<string, unknown>) => {
  const head = `${b64(JSON.stringify({ alg: key.alg, kid: key.kid, typ: "JWT" }))}.${b64(JSON.stringify(claims))}`
  return `${head}.${b64(await key.sign(head))}`
}

/** An issuer in this process: its keys, what userinfo says for each access token, and what was asked of it. */
const issuer = (keys: Key[], userinfo: Record<string, Record<string, unknown>> = {}) => {
  const asked: string[] = []
  const fetch = async (url: string, init?: RequestInit): Promise<Response> => {
    asked.push(url.replace(ISSUER, ""))
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } })
    if (url === `${ISSUER}/.well-known/openid-configuration`) return json({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks`, userinfo_endpoint: `${ISSUER}/userinfo`, token_endpoint: `${ISSUER}/token` })
    if (url === `${ISSUER}/jwks`) return json({ keys: keys.map((key) => key.jwk) })
    if (url === `${ISSUER}/userinfo`) {
      const access = String((init?.headers as Record<string, string> | undefined)?.Authorization ?? "").replace(/^Bearer /, "")
      return userinfo[access] ? json(userinfo[access]) : json({ error: "invalid_token" }, 401)
    }
    return json({ error: "not found" }, 404)
  }
  return { fetch, asked, keys }
}

const NOW = 1_800_000_000
const claims = (more: Record<string, unknown> = {}) => ({ iss: ISSUER, aud: "sbx", sub: "user-1", email: "Ada@Example.com", email_verified: true, iat: NOW - 10, exp: NOW + 3600, ...more })
const provider = (from: ReturnType<typeof issuer>, more: Partial<OidcOptions> = {}) =>
  oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: {} }), fetch: from.fetch, now: () => NOW, ...more })
const refused = async (work: Promise<unknown>) => {
  try {
    await work
  } catch (cause) {
    return (cause as Error).message
  }
  throw new Error("expected it to be refused")
}

describe("the OpenID Connect auth provider", () => {
  test("takes the issuer's ID token for its client, whatever the issuer signs with", async () => {
    for (const alg of ["EdDSA", "RS256", "ES256"] as const) {
      const key = await makeKey(alg, `k-${alg}`)
      const from = issuer([key])
      const who = await provider(from).verify(await token(key, claims()))
      expect(who, alg).toEqual({ subject: "user-1", email: "ada@example.com", person: "ada", admin: false })
    }
  })

  test("tells a client how to sign in", async () => {
    const from = issuer([await makeKey("EdDSA", "k")])
    expect(provider(from).signIn()).toEqual({ kind: "oidc", issuer: ISSUER, clientId: "sbx", scopes: ["openid", "email", "profile", "offline_access"] })
    expect(provider(from, { scopes: ["openid", "email"], audience: "https://sbx.example.com" }).signIn()).toMatchObject({ scopes: ["openid", "email"], audience: "https://sbx.example.com" })
    expect(provider(from).description).toBe(`OpenID Connect at ${ISSUER}`)
  })

  test("refuses a token that is not the issuer's, not for this client, or over", async () => {
    const key = await makeKey("EdDSA", "k")
    const other = await makeKey("EdDSA", "k")
    const from = issuer([key])
    const auth = provider(from)
    expect(await refused(auth.verify("not-a-token"))).toContain("not a signed token of the issuer")
    // Signed by someone else, under the same key id.
    expect(await refused(auth.verify(await token(other, claims())))).toBe(`that token is not signed by ${ISSUER} (sign in again: \`sbx login\`)`)
    // Changed after it was signed.
    const good = await token(key, claims())
    const [head, , signature] = good.split(".")
    expect(await refused(auth.verify(`${head}.${b64(JSON.stringify(claims({ email: "eve@example.com" })))}.${signature}`))).toContain("not signed by")
    expect(await refused(auth.verify(await token(key, claims({ iss: "https://evil.example.com" }))))).toBe(`that token is from https://evil.example.com, and this profile takes ${ISSUER}'s`)
    // Made out to another client of the same issuer: what a third party holds of this person.
    expect(await refused(auth.verify(await token(key, claims({ aud: "some-other-app" }))))).toBe("that token is for some-other-app, not for this profile's client (sbx): `sbx login` gets the right one")
    expect(await refused(auth.verify(await token(key, claims({ exp: NOW - 60 }))))).toBe("your sign-in has expired: `sbx login`")
    expect(await refused(auth.verify(await token(key, claims({ exp: undefined }))))).toBe("your sign-in has expired: `sbx login`")
    expect(await refused(auth.verify(await token(key, claims({ nbf: NOW + 3600 }))))).toContain("not valid yet")
    // "none" as its algorithm, with no signature.
    const unsigned = `${b64(JSON.stringify({ alg: "none" }))}.${b64(JSON.stringify(claims()))}.`
    expect(await refused(auth.verify(unsigned))).toContain("not signed by")
  })

  test("an email is a person's or nobody's: their name and whether they are an admin are the record's", async () => {
    const key = await makeKey("EdDSA", "k")
    const from = issuer([key])
    const people = peopleOf({ ada: { admin: true, emails: ["ada@example.com", "ada.l@home.example"] }, robert: { emails: ["bo@example.com"] }, eve: { removed: { by: "ada", at: "2026-01-02T03:04:05.000Z" } } }, { removedEmails: { "old@example.com": { person: "ada", by: "ada", at: "2026-01-02T03:04:05.000Z" } } })
    const auth = provider(from, { people })
    const as = async (email: string) => auth.verify(await token(key, claims({ sub: email, email })))
    // Whatever the case, and by each of their emails: the same person, an admin by both.
    expect(await as("Ada@Example.com")).toEqual({ subject: "Ada@Example.com", email: "ada@example.com", person: "ada", admin: true })
    expect(await as("ada.l@home.example")).toMatchObject({ person: "ada", admin: true })
    expect(await as("bo@example.com")).toMatchObject({ person: "robert", admin: false })
    // Known to the issuer, and not here: no name is made up for them.
    expect(await refused(as("zed@example.com"))).toStartWith("zed@example.com may not use this control plane: an admin adds you to its team")
    expect(await refused(as("ada@evil.example"))).toContain("may not use this control plane")
    // Taken off, as a person or one email of theirs.
    expect(await refused(as("eve@example.com"))).toContain("it was taken off its team")
    expect(await refused(as("old@example.com"))).toContain("it was taken off its team")
    // Only an email the issuer says is verified: missing, or anything but true, is no one's word for it.
    for (const said of [false, "false", "no", 0, null, undefined]) expect(await refused(auth.verify(await token(key, claims({ sub: `said ${String(said)}`, email_verified: said })))), String(said)).toContain("is not verified at")
    // A letter that folds to another (a Kelvin sign to k) is not that letter: no one else's address.
    const folded = oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ kay: {} }, { domain: "k.example.com" }), fetch: from.fetch, now: () => NOW })
    for (const email of ["\u212Aay@example.com", "x@\u212A.example.com"]) expect(await refused(folded.verify(await token(key, claims({ sub: email, email })))), email).toContain("ASCII")
    // Nor is a name every object has someone who is there.
    for (const name of ["constructor", "__proto__", "toString"]) expect([auth.knows!(name), auth.nameOf!(name), auth.emailsOf!(name)], name).toEqual([false, undefined, []])
    // The same where a sign-in made here is taken again (MCP clients' tokens): admit.
    expect(auth.admit!({ email: "bo@example.com", subject: "s" })).toMatchObject({ person: "robert", admin: false })
    expect(() => auth.admit!({ email: "eve@example.com", subject: "s" })).toThrow("taken off")
    expect(auth.emailsOf!("ada")).toEqual(["ada.l@home.example", "ada@example.com"])
    expect(auth.emailsOf!("eve")).toEqual([])
    expect(() => oidc({ issuer: "auth.example.com", clientId: "sbx" })).toThrow("issuer is the https address")
    expect(() => oidc({ issuer: "http://auth.example.com", clientId: "sbx" })).toThrow("issuer is the https address")
    expect(() => oidc({ issuer: ISSUER, clientId: "" })).toThrow("client_id")
  })

  test("the team's domain lets someone new join, and no one else: not one taken off, nor a domain that merely ends the same", async () => {
    const key = await makeKey("EdDSA", "k")
    const auth = provider(issuer([key]), { people: peopleOf({ ada: { admin: true }, eve: { emails: ["eve@corp.example"], removed: { by: "ada", at: "" } } }, { domain: "corp.example", removedEmails: { "old@corp.example": { person: "ada", by: "ada", at: "" } } }) })
    const as = (email: string) => () => auth.admit!({ email, subject: "s" })
    expect(as("new@corp.example")).toThrow(MayJoin)
    for (const email of ["eve@corp.example", "old@corp.example"]) expect(as(email), email).toThrow("taken off")
    for (const email of ["x@evilcorp.example", "x@sub.corp.example", "x@corp.example.evil.example"]) expect(as(email), email).toThrow("an admin adds you")
  })

  test("with no people at all, nobody is let in: only the setup code's sign-in is read, of a verified email", async () => {
    const key = await makeKey("EdDSA", "k")
    const auth = provider(issuer([key]), { people: undefined })
    await expect(auth.verify(await token(key, claims()))).rejects.toThrow(Unclaimed)
    expect(await auth.signsIn!(await token(key, claims()))).toEqual({ email: "ada@example.com", subject: "user-1" })
    // Not said to be verified, or said not to be: not enough to be the first admin.
    expect(await refused(auth.signsIn!(await token(key, claims({ email_verified: undefined }))))).toContain("says nothing of it")
    expect(await refused(auth.signsIn!(await token(key, claims({ email_verified: false }))))).toContain("is not verified")
    expect(await refused(auth.signsIn!(await token(key, claims({ aud: "other-app" }))))).toContain("not for this profile's client")
  })

  test("a profile open to some is refused to the others, admins too, who are told whom it is open to", async () => {
    const auth = oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }), access: ["bo"] })
    const as = (person: string) => auth.admit!({ email: `${person}@example.com`, subject: "s" })
    expect(as("bo")).toMatchObject({ person: "bo", admin: false })
    for (const [person, admin] of [["ada", true], ["cy", false]] as const) {
      try {
        as(person)
        throw new Error("let in")
      } catch (cause) {
        expect(cause).toBeInstanceOf(NotOpen)
        expect(cause).toMatchObject({ admin, open: ["bo"] })
      }
    }
    expect([auth.knows!("bo"), auth.knows!("ada"), auth.knows!("cy")]).toEqual([true, false, false])
  })

  test("knows by name who may still use the profile, and why nothing is done for someone", () => {
    const auth = oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ bo: {}, ada: { formerly: ["ada-l"] }, eve: { removed: { by: "ada", at: "" } } }), access: ["bo"] })
    expect(auth.knows!("bo")).toBe(true)
    for (const gone of ["eve", "ada-l", "zed"]) expect(auth.knows!(gone), gone).toBe(false)
    expect(auth.barred!("bo")).toBeUndefined()
    expect(auth.barred!("eve")).toContain("no longer on the control plane's team")
    expect(auth.barred!("ada-l")).toContain("no longer on the control plane's team")
    expect(auth.barred!("ada")).toBe("the profile is not open to ada")
    // Never one of the people: a service's own caller, whom its delegation speaks for.
    expect(auth.barred!("zed")).toBeUndefined()
    expect([auth.nameOf!("ada"), auth.nameOf!("eve"), auth.nameOf!("ada-l"), auth.nameOf!("zed")]).toEqual(["ada", "eve", "ada-l", undefined])
  })

  test("a name comes from an email only where one is given to someone new", () => {
    expect(personOf("Ada.Lovelace@example.com")).toBe("ada-lovelace")
    expect(() => personOf("42@example.com")).toThrow("gives no name to use in sandboxes")
    expect(() => personOf("root@example.com")).toThrow("gives no name to use in sandboxes")
  })

  test("claims the profile asks for must be there: the value, or a list with it", async () => {
    const key = await makeKey("EdDSA", "k")
    const from = issuer([key])
    const auth = provider(from, { require: { team: "search", "https://example.com/groups": "eng" } })
    expect(await refused(auth.verify(await token(key, claims())))).toBe("your sign-in lacks team = search, which this profile asks for")
    expect(await refused(auth.verify(await token(key, claims({ sub: "u2", team: "search", "https://example.com/groups": ["ops"] }))))).toContain("lacks https://example.com/groups = eng")
    expect(await auth.verify(await token(key, claims({ sub: "u3", team: "search", "https://example.com/groups": ["ops", "eng"] })))).toMatchObject({ person: "ada" })
  })

  test("an issuer that keeps the email out of the ID token is asked for it, with the access token of the same sign-in", async () => {
    const key = await makeKey("EdDSA", "k")
    const bare = claims({ email: undefined, email_verified: undefined })
    const from = issuer([key], { "access-ada": { sub: "user-1", email: "ada@example.com", email_verified: true }, "access-eve": { sub: "user-9", email: "ada@example.com", email_verified: true } })
    const auth = provider(from)
    const id = await token(key, bare)
    // The ID token alone names nobody the profile knows.
    expect(await refused(auth.verify(id))).toContain("names no email")
    // An access token of someone else does not lend its email to this ID token.
    expect(await refused(auth.verify(id, { accessToken: "access-eve" }))).toContain("names no email")
    expect(await refused(auth.verify(id, { accessToken: "made-up" }))).toContain("names no email")
    expect(await auth.verify(id, { accessToken: "access-ada" })).toEqual({ subject: "user-1", email: "ada@example.com", person: "ada", admin: false })
    // Once found, the issuer is not asked about that sign-in again for a while.
    const before = from.asked.length
    await auth.verify(id, { accessToken: "access-ada" })
    await auth.verify(id)
    expect(from.asked.length).toBe(before)
    // An access token alone, made for some other client, is never enough: it is no signed token.
    expect(await refused(auth.verify("access-ada"))).toContain("not a signed token of the issuer")
  })

  test("an access token is taken only for the audience the profile names", async () => {
    const key = await makeKey("EdDSA", "k")
    const access = await token(key, claims({ aud: "https://sbx.example.com", email: undefined }))
    const from = issuer([key], { [access]: { sub: "user-1", email: "ada@example.com", email_verified: true } })
    expect(await refused(provider(from).verify(access))).toContain("not for this profile's client")
    expect(await provider(from, { audience: "https://sbx.example.com" }).verify(access)).toMatchObject({ email: "ada@example.com" })
  })

  test("keys are read once, and again when the issuer has a new one", async () => {
    const first = await makeKey("EdDSA", "k1")
    const second = await makeKey("EdDSA", "k2")
    const keys = [first]
    const from = issuer(keys)
    let now = NOW
    const auth = oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: {} }), fetch: from.fetch, now: () => now })
    await auth.verify(await token(first, claims()))
    await auth.verify(await token(first, claims({ sub: "again" })))
    expect(from.asked).toEqual(["/.well-known/openid-configuration", "/jwks"])
    // The issuer changes keys: a token under the new one makes it look again, a minute or more later.
    keys.push(second)
    now += 120
    expect(await auth.verify(await token(second, claims({ sub: "new-key", exp: now + 100 })))).toMatchObject({ person: "ada" })
    expect(from.asked.filter((path) => path === "/jwks")).toHaveLength(2)
  })

  test("says what is wrong with an issuer that is not one", async () => {
    const key = await makeKey("EdDSA", "k")
    const down = oidc({ issuer: ISSUER, clientId: "sbx", fetch: async () => new Response("no", { status: 404 }), now: () => NOW })
    expect(await refused(down.verify(await token(key, claims())))).toBe(`${ISSUER} has no OpenID Connect configuration (HTTP 404 from /.well-known/openid-configuration)`)
    const lying = oidc({
      issuer: ISSUER, clientId: "sbx", now: () => NOW,
      fetch: async () => new Response(JSON.stringify({ issuer: "https://other.example.com", jwks_uri: `${ISSUER}/jwks` })),
    })
    expect(await refused(lying.verify(await token(key, claims())))).toBe(`${ISSUER} says it is https://other.example.com: [auth] issuer has to be that, exactly`)
  })
})

describe("more than one issuer (also)", () => {
  const OTHER = "https://clerk.example.com"
  const both = async () => {
    const own = issuer([await makeKey("EdDSA", "own")])
    const otherKey = await makeKey("RS256", "other")
    const fetch = async (url: string, init?: RequestInit): Promise<Response> => {
      const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { "content-type": "application/json" } })
      if (url === `${OTHER}/.well-known/openid-configuration`) return json({ issuer: OTHER, jwks_uri: `${OTHER}/jwks` })
      if (url === `${OTHER}/jwks`) return json({ keys: [otherKey.jwk] })
      return own.fetch(url, init)
    }
    const auth = oidc({
      issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: { emails: ["ada@example.com", "ada@personal.example"] } }),
      also: [{ issuer: OTHER, audience: "sbx-app" }], fetch, now: () => NOW,
    })
    return { auth, own, otherKey }
  }

  test("takes the other issuer's token for its audience, as the same person by email", async () => {
    const { auth, own, otherKey } = await both()
    const mine = await auth.verify(await token(own.keys[0]!, claims()))
    const app = await auth.verify(await token(otherKey, claims({ iss: OTHER, aud: "sbx-app", sub: "user_9", email: "ada@personal.example" })))
    expect(mine.person).toBe("ada")
    expect(app.person).toBe("ada")
    expect(app.subject).toBe(`${OTHER}#user_9`)
  })

  test("refuses a token of the other issuer for another audience, or signed by the wrong one", async () => {
    const { auth, own, otherKey } = await both()
    await expect(auth.verify(await token(otherKey, claims({ iss: OTHER, aud: "t3-code-relay", email: "ada@personal.example" })))).rejects.toThrow(/not for this profile's client/)
    // Says it is the other issuer's, and is signed with the first one's key.
    await expect(auth.verify(await token(own.keys[0]!, claims({ iss: OTHER, aud: "sbx-app" })))).rejects.toThrow(/not signed by/)
    await expect(auth.verify(await token(otherKey, claims({ iss: OTHER, aud: "sbx-app", email: "eve@example.com" })))).rejects.toThrow(/may not use/)
  })

  test("signs in at the first issuer only", async () => {
    const { auth } = await both()
    expect(auth.signIn().issuer).toBe(ISSUER)
    expect(auth.description).toContain(OTHER)
  })
})

describe("an issuer of programs (also, with person)", () => {
  const ACTIONS = "https://token.actions.githubusercontent.com"
  const REQUIRE = { repository: "acme/app", ref: "refs/heads/main" }
  const setup = async (more: Partial<OidcOptions> = {}) => {
    const own = issuer([await makeKey("EdDSA", "own")])
    const actionsKey = await makeKey("RS256", "actions")
    const fetch = async (url: string, init?: RequestInit): Promise<Response> => {
      const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { "content-type": "application/json" } })
      if (url === `${ACTIONS}/.well-known/openid-configuration`) return json({ issuer: ACTIONS, jwks_uri: `${ACTIONS}/.well-known/jwks` })
      if (url === `${ACTIONS}/.well-known/jwks`) return json({ keys: [actionsKey.jwk] })
      return own.fetch(url, init)
    }
    const auth = oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: {} }), also: [{ issuer: ACTIONS, audience: "https://sbx.example.com", require: REQUIRE, person: "ci" }], fetch, now: () => NOW, ...more })
    return { auth, own, actionsKey }
  }
  const workflow = (more: Record<string, unknown> = {}) => ({
    iss: ACTIONS, aud: "https://sbx.example.com", sub: "repo:acme/app:ref:refs/heads/main", repository: "acme/app", ref: "refs/heads/main", iat: NOW - 10, exp: NOW + 300, ...more,
  })

  test("a token with every required claim is that one name, with no email, and never an admin", async () => {
    const { auth, actionsKey } = await setup()
    expect(await auth.verify(await token(actionsKey, workflow()))).toEqual({ subject: `${ACTIONS}#repo:acme/app:ref:refs/heads/main`, person: "ci", admin: false })
  })

  test("another repository's workflow, another branch's, another audience's and a token signed elsewhere are refused", async () => {
    const { auth, own, actionsKey } = await setup()
    await expect(auth.verify(await token(actionsKey, workflow({ repository: "eve/app" })))).rejects.toThrow("lacks repository = acme/app")
    await expect(auth.verify(await token(actionsKey, workflow({ ref: "refs/pull/7/merge" })))).rejects.toThrow("lacks ref = refs/heads/main")
    await expect(auth.verify(await token(actionsKey, workflow({ aud: "https://github.com/acme" })))).rejects.toThrow(/not for this profile's client/)
    await expect(auth.verify(await token(own.keys[0]!, workflow()))).rejects.toThrow(/not signed by/)
    await expect(auth.verify(await token(actionsKey, workflow({ exp: NOW - 60 })))).rejects.toThrow("expired")
  })

  test("people still sign in by email, at the profile's own issuer", async () => {
    const { auth, own } = await setup()
    expect((await auth.verify(await token(own.keys[0]!, claims()))).person).toBe("ada")
    // The first issuer names no program, whatever its token leaves out.
    await expect(auth.verify(await token(own.keys[0]!, claims({ email: undefined })))).rejects.toThrow("names no email")
  })

  test("is refused without required claims, with a name that is no account, or with a person's name", async () => {
    const also = (one: Record<string, unknown>) => () => oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: {}, robert: { emails: ["bo@example.com"] }, eve: { removed: { by: "ada", at: "" } } }), also: [{ issuer: ACTIONS, audience: "sbx", ...one }] as never })
    expect(also({ person: "ci" })).toThrow("with person, require says which of the issuer's programs these are")
    expect(also({ person: "ci", require: {} })).toThrow("with person, require says which")
    expect(also({ person: "CI Bot", require: REQUIRE })).toThrow("person is a name in sandboxes")
    expect(also({ person: "root", require: REQUIRE })).toThrow("person is a name in sandboxes")
    expect(also({ person: "ada", require: REQUIRE })).toThrow('person "ada" is the name of one of the control plane\'s people')
    expect(also({ person: "eve", require: REQUIRE })).toThrow('person "eve" is the name of one of')
    expect(also({ person: "robert", require: REQUIRE })).toThrow('person "robert" is the name of one of the control plane\'s people')
    expect(also({ person: "ci", require: REQUIRE })).not.toThrow()
  })
})
