/**
 * `sbx team merge NAME --into NAME` (control/person-merge.ts): two people who are one, made one.
 * A control plane whose people and settings are in its database (a
 * SQLite file), with the in-memory fake provider for its sandboxes and secrets.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { Cause, Effect, Exit } from "effect"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { PEOPLE_KEY } from "../src/core/people.ts"
import { fileState } from "../src/state/file.ts"
import { fakeProvider } from "./fake-provider.ts"
import { peopleOf } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-team-merge-")))
const CONFIG = join(TMP, "config")
mkdirSync(CONFIG, { recursive: true })
const ENV_BEFORE = Object.fromEntries(["SBX_CONFIG_DIR", "SBX_STATE_DIR", "SBX_NO_PIN", "SBX_REPO", "HOME"].map((key) => [key, process.env[key]]))
afterAll(() => {
  for (const [key, value] of Object.entries(ENV_BEFORE)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  rmSync(TMP, { recursive: true, force: true })
})
Object.assign(process.env, { SBX_CONFIG_DIR: CONFIG, SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home") })
delete process.env.SBX_SERVED
delete process.env.SBX_STORED_PROFILES

const { tomlRoot, catalogStateOf } = await import("../src/core/toml.ts")
const { readCatalog, readMerges, mergeKey, DEFAULTS_KEY } = await import("../src/core/stored-profiles.ts")
const { runWithServedContext } = await import("../src/core/served.ts")
const { mergeServed, personRefs } = await import("../src/control/person-merge.ts")
const { teamServed, joinByDomain } = await import("../src/control/people.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { settingsKey } = await import("../src/core/person-settings.ts")
const { readTeamLog } = await import("../src/core/team-settings.ts")
const { oidc } = await import("../src/auth/oidc.ts")

const path = join(CONFIG, "config.toml")
writeFileSync(
  path,
  `default_profile = "api"
[defaults.state]
provider = "file"
path = "${join(TMP, "kept.db")}"
[defaults.auth]
provider = "oidc"
issuer = "https://issuer.example"
client_id = "sbx"
`,
)
const state = catalogStateOf(tomlRoot(path).toml!, path)!
const at = "2026-12-01T00:00:00.000Z"
await state.put(DEFAULTS_KEY, JSON.stringify({ sections: { provider: "modal", modal: { profile: "team", workspace: "acme", environment: "dev" }, ssh: { enabled: true }, endpoint: { submitters: ["bo-l", "ada"] }, s3: { accounts: { "bo-l": "bo@s3.example" } } }, since: at }))
await state.put("profile/api", JSON.stringify({ sections: { sandbox: { repo: "acme/api" }, access: { people: ["bo-l", "ada", "cy"] } }, by: "bo-l", at }))
const people = peopleOf(
  { ada: { admin: true }, bo: {}, "bo-l": { emails: ["bo.l@other.example"] }, cy: {}, "cy-x": { emails: ["cy.x@example.com"] }, eve: { admin: true }, gone: { removed: { by: "ada", at } } },
  { removedEmails: { "bo-old@other.example": { person: "bo-l", by: "ada", at } } },
)
await state.put(PEOPLE_KEY, JSON.stringify(people))
const rootNow = async () => tomlRoot(path, await readCatalog(state))

const fake = fakeProvider({
  secrets: {
    "p.bo-l.linear": { LINEAR_KEY: "l1" },
    "sbx-github-bo-l": { SBX_GH_TOKEN_BO_L: "t1", SBX_GH_LOGIN_BO_L: "bol" },
    "p.bo.mine": { KEY: "bo's" },
  },
})
const store = new Store(":memory:")

/** Run an Effect as cli-main does: an SbxError is its message. */
const execute = async <A>(effect: Effect.Effect<A, unknown>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect)
  if (Exit.isSuccess(exit)) return exit.value
  throw Cause.squash(exit.cause)
}
const runners = (root: Awaited<ReturnType<typeof rootNow>>) => ({
  store,
  runEngine: <A>(name: string, use: (engine: any) => Effect.Effect<A, any>) =>
    execute(
      Effect.gen(function* () {
        const engine = yield* makeEngine({ ...root.profile(name), provider: fake.definition, providers: [fake.definition] } as never, store)
        return yield* use(engine).pipe(Effect.ensuring(Effect.ignore(engine.finish)))
      }).pipe(Effect.provide(fake.layer)) as Effect.Effect<A, unknown>,
    ),
  runProvider: <A>(_name: string, use: (provider: any) => Effect.Effect<A, any>) =>
    execute(
      Effect.gen(function* () {
        const { SandboxProvider } = yield* Effect.promise(() => import("../src/core/provider.ts"))
        return yield* use(yield* SandboxProvider)
      }).pipe(Effect.provide(fake.layer)) as Effect.Effect<A, unknown>,
    ),
  providerOf: () => undefined,
})

/** A sandbox of the profile as everyone sees it, made by `owner`. */
const sandbox = (name: string, owner: string, status: "asleep" | "awake") =>
  state.put(
    `sandbox/${name}`,
    JSON.stringify({ v: 1, by: owner, at: 1, sandbox: { name, profile: "api", repo: null, branch: null, workdir: "/work", status, instanceId: null, snapshotId: status === "asleep" ? "snap-1" : null, snapshotHistory: [], createdAt: 1, wokeAt: null, sleptAt: null, plugins: { core: { provider: fake.definition.name } }, kind: "dev", owner, rev: 1 } }),
  )

/** Run as `user`, with what it prints. */
const as = async <A>(user: string, admin: boolean, fn: () => Promise<A>) => {
  const out: string[] = []
  const log = console.log
  console.log = (...args: unknown[]) => void out.push(`${args.join(" ")}\n`)
  try {
    const result = await runWithServedContext({ served: true, user, admin, stdout: (chunk) => void out.push(chunk), stderr: () => {} }, fn)
    return { result, out: out.join(""), json: () => JSON.parse(out.join("")) }
  } finally {
    console.log = log
  }
}
const merge = async (person: string, into: string, options: { dryRun?: boolean; user?: string; admin?: boolean } = {}) => {
  const root = await rootNow()
  return as(options.user ?? "ada", options.admin ?? true, () => mergeServed(root, { person, into, dryRun: options.dryRun ?? false, json: true }, runners(root)))
}

describe("sbx team merge", () => {
  test("refuses what is not one person into another: no admin, nobody of that name, rights that differ", async () => {
    await expect(merge("bo.l@other.example", "bo", { user: "bo", admin: false })).rejects.toThrow("only an admin")
    await expect(merge("bo-l", "zed")).rejects.toThrow('"zed" is nobody on the team')
    await expect(merge("bo-l", "zed@example.com")).rejects.toThrow('"zed@example.com" is nobody on the team')
    await expect(merge("bo-l", "gone")).rejects.toThrow('"gone" is nobody on the team')
    await expect(merge("nobody@else.example", "bo")).rejects.toThrow("nobody@else.example is nobody on the team")
    await expect(merge("zed", "bo")).rejects.toThrow("zed is nobody on the team")
    await expect(merge("gone", "bo")).rejects.toThrow("gone was taken off the team")
    // What one may do is one thing: a merge never makes an admin, nor takes one back.
    await expect(merge("eve", "bo")).rejects.toThrow("eve is an admin and bo is not")
    await expect(merge("bo", "eve")).rejects.toThrow("eve is an admin and bo is not")
    expect(await merge("bo@example.com", "bo").then((r) => r.json())).toMatchObject({ from: "bo", into: "bo", done: true })
  })

  test("refuses while one of theirs is awake; a dry run says so, and what it would do, and changes nothing", async () => {
    await sandbox("web", "bo-l", "awake")
    await sandbox("old", "bo-l", "asleep")
    await sandbox("bos", "bo", "asleep")
    await state.put(settingsKey("api", "bo-l"), JSON.stringify({ git: { email: "bo@home.example" }, opencode: { providers: { x: { secret: "p.bo-l.linear" } } } }))
    await state.put(settingsKey("api", "bo"), JSON.stringify({ git: { email: "bo@example.com" } }))
    await expect(merge("bo.l@other.example", "bo")).rejects.toThrow("bo-l has sandboxes awake: web (api)")
    const teamBefore = await state.get(PEOPLE_KEY)
    const dry = (await merge("bo.l@other.example", "bo", { dryRun: true })).json()
    expect(dry).toMatchObject({ from: "bo-l", into: "bo", emails: ["bo.l@other.example"], dryRun: true, named: false, awake: ["web (api)"], done: false })
    expect(dry.changed).toEqual(expect.arrayContaining(["team endpoint.submitters", "team s3.accounts", "profile api (made by)", "profile api access.people"]))
    expect(dry.profiles[0]).toMatchObject({ profile: "api", sandboxes: { given: ["old"], awake: ["web"] }, settings: { moved: ["opencode.providers"], keptTheirs: ["git.email"] } })
    expect(await state.get(PEOPLE_KEY)).toBe(teamBefore)
    expect(fake.secrets.has("p.bo-l.linear")).toBe(true)
    expect(await readMerges(state)).toEqual([])
  })

  test("merges: both emails sign in as one, and what was theirs is that person's", async () => {
    await sandbox("web", "bo-l", "asleep")
    store.delete("web")
    // Into a person named by one of their emails.
    const done = (await merge("bo.l@other.example", "bo@example.com")).json()
    expect(done).toMatchObject({ from: "bo-l", into: "bo", named: true, emails: ["bo.l@other.example"], done: true })

    // Both emails are bo's, and the old name is nobody's, kept as bo's before.
    const now = (await readCatalog(state)).people!
    expect(now.people.bo).toMatchObject({ emails: ["bo@example.com", "bo.l@other.example"], formerly: ["bo-l"], admin: false })
    expect(now.people["bo-l"]).toBeUndefined()
    // An email taken off them stays taken off, as bo's.
    expect(now.removedEmails["bo-old@other.example"]).toMatchObject({ person: "bo" })

    // Their sandboxes are bo's, and rename the old account on their next boot; bo's own are as they were.
    for (const name of ["web", "old"]) {
      expect(store.get(name)).toMatchObject({ owner: "bo" })
      expect(store.get(name)!.plugins.core?.ownerWas).toEqual(["bo-l"])
      expect(JSON.parse((await state.get(`sandbox/${name}`))!).sandbox.owner).toBe("bo")
    }
    expect(store.get("bos")!.plugins.core?.ownerWas).toBeUndefined()

    // Their own settings joined bo's (bo's kept), naming bo's secret; their secrets are bo's.
    expect(await state.get(settingsKey("api", "bo-l"))).toBeNull()
    expect(JSON.parse((await state.get(settingsKey("api", "bo")))!)).toEqual({ git: { email: "bo@example.com" }, opencode: { providers: { x: { secret: "p.bo.linear" } } } })
    expect(fake.secrets.get("p.bo.linear")).toEqual({ LINEAR_KEY: "l1" })
    expect(fake.secrets.get("sbx-github-bo")).toEqual({ SBX_GH_TOKEN_BO: "t1", SBX_GH_LOGIN_BO: "bol" })
    expect(fake.secrets.has("p.bo-l.linear")).toBe(false)
    expect(fake.secrets.has("sbx-github-bo-l")).toBe(false)
    expect(fake.secrets.get("p.bo.mine")).toEqual({ KEY: "bo's" })

    // What the control plane keeps for everyone names bo.
    const catalog = await readCatalog(state)
    expect(catalog.defaults?.sections).toMatchObject({ endpoint: { submitters: ["bo", "ada"] }, s3: { accounts: { bo: "bo@s3.example" } } })
    expect((catalog.defaults?.sections as any).s3.accounts["bo-l"]).toBeUndefined()
    expect(catalog.profiles.api?.by).toBe("bo")
    expect(catalog.profiles.api?.sections).toMatchObject({ access: { people: ["bo", "ada", "cy"] } })

    // Written down, and done.
    expect((await readTeamLog(state, "defaults")).map((one) => one.setting)).toEqual(expect.arrayContaining(["(team) merge bo-l into bo", "endpoint.submitters", "s3.accounts"]))
    expect((await readMerges(state))[0]).toMatchObject({ from: "bo-l", into: "bo", named: true, done: expect.any(String) })

    // Again: nothing to merge.
    expect((await merge("bo.l@other.example", "bo")).json()).toMatchObject({ from: "bo", into: "bo", done: true })
  })

  test("one that stopped half way is taken up again where it stopped", async () => {
    await sandbox("late", "cy-x", "asleep")
    const root = await rootNow()
    let fails = true
    const stopping = { ...runners(root), profileSteps: async (profile: string) => ({ profile, sandboxes: { given: [], awake: fails ? ["late"] : [], busy: [], failed: [] }, settings: null, teamSettings: [], secrets: null, sessions: null, board: null, errors: [], done: !fails }) }
    const first = await as("ada", true, () => mergeServed(root, { person: "cy-x", into: "cy", dryRun: false, json: true }, stopping))
    expect(first.json()).toMatchObject({ from: "cy-x", into: "cy", named: true, done: false })
    expect((await readCatalog(state)).people!.people.cy).toMatchObject({ emails: ["cy@example.com", "cy.x@example.com"], formerly: ["cy-x"] })
    expect(JSON.parse((await state.get(mergeKey("cy-x")))!)).toMatchObject({ named: true })
    expect(JSON.parse((await state.get(mergeKey("cy-x")))!).done).toBeUndefined()
    fails = false
    const later = await rootNow()
    const again = await as("ada", true, () => mergeServed(later, { person: "cy-x", into: "cy", dryRun: false, json: true }, { ...stopping }))
    expect(again.json()).toMatchObject({ from: "cy-x", into: "cy", emails: ["cy.x@example.com"], done: true })
  })

  test("one that stopped between the people and its own note is taken up too", async () => {
    // The people were written, and the process ended before the merge noted that they were.
    await state.put(mergeKey("dee"), JSON.stringify({ from: "dee", into: "cy", emails: ["dee@example.com"], by: "ada", at }))
    const all = (await readCatalog(state)).people!
    await state.put(PEOPLE_KEY, JSON.stringify({ ...all, people: { ...all.people, cy: { ...all.people.cy!, emails: [...all.people.cy!.emails, "dee@example.com"], formerly: ["cy-x", "dee"] } } }))
    const root = await rootNow()
    const steps = { ...runners(root), profileSteps: async (profile: string) => ({ profile, sandboxes: { given: [], awake: [], busy: [], failed: [] }, settings: null, teamSettings: [], secrets: null, sessions: null, board: null, errors: [], done: true }) }
    const done = await as("ada", true, () => mergeServed(root, { person: "dee", into: "cy", dryRun: false, json: true }, steps))
    expect(done.json()).toMatchObject({ from: "dee", into: "cy", named: true, done: true })
  })

  test("team ls shows the names someone had; an email or a name that is someone's points at what makes the two one", async () => {
    const root = await rootNow()
    const listed = await as("ada", true, () => teamServed(root, { action: "ls", json: true }))
    expect(listed.json().people.find((one: { name: string }) => one.name === "bo")).toMatchObject({ emails: ["bo@example.com", "bo.l@other.example"], formerly: ["bo-l"] })
    await expect(as("ada", true, () => teamServed(root, { action: "add", email: "bo2@example.com", name: "cy", json: true }))).rejects.toThrow("sbx team email add cy bo2@example.com")
    await expect(as("ada", true, () => teamServed(root, { action: "add", email: "bo2@example.com", name: "bo-l", json: true }))).rejects.toThrow("bo-l was merged into bo")
    await expect(as("ada", true, () => teamServed(root, { action: "email add", name: "cy", email: "bo@example.com", json: true }))).rejects.toThrow("sbx team merge bo --into cy")
  })
})

describe("signing in after a merge", () => {
  test("both emails are one person; nobody takes the old name up again, even at the domain", async () => {
    const auth = oidc({ issuer: "https://issuer.example", clientId: "sbx", people: peopleOf({ bo: { emails: ["bo@example.com", "bo.l@corp.example"], formerly: ["bo-l"] } }, { domain: "corp.example" }) })
    expect(auth.admit!({ email: "bo.l@corp.example", subject: "1" })).toMatchObject({ person: "bo" })
    expect(auth.admit!({ email: "bo@example.com", subject: "2" })).toMatchObject({ person: "bo" })
    const other = fileState({ path: join(TMP, "join.db") })
    await other.put(PEOPLE_KEY, JSON.stringify(peopleOf({ bo: { admin: true, formerly: ["bo-l"] } }, { domain: "corp.example" })))
    await expect(joinByDomain(other, "bo-l@corp.example", [])).rejects.toThrow("bo-l was merged into bo")
    expect(auth.knows!("bo")).toBe(true)
    expect(auth.knows!("bo-l")).toBe(false)
    expect(auth.emailsOf!("bo")).toEqual(["bo.l@corp.example", "bo@example.com"])
  })

  test("the settings that name a person, renamed", () => {
    expect(personRefs({ endpoint: { submitters: ["a", "b"] }, schedule: { owner: "a" }, s3: { accounts: { a: "a@x", b: "b@x" } } }, "a", "b")).toEqual([
      { setting: "endpoint.submitters", before: ["a", "b"], after: ["b"] },
      { setting: "schedule.owner", before: "a", after: "b" },
      { setting: "s3.accounts", before: { a: "a@x", b: "b@x" }, after: { b: "b@x" } },
    ])
  })
})
