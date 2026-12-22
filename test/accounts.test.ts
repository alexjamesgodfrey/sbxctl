/**
 * The people of a control plane (src/core/people.ts, src/control/people.ts), on one run for real:
 * its first admin by the setup code, who signs in as whom, what an admin changes and what is never
 * allowed, and a profile that is open to some (`access.people`). A SQLite file is where it keeps
 * things, the issuer is a stand-in, and the real `sbx` runs each request.
 */
import { createHash, createHmac } from "node:crypto"
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { testIssuer } from "./issuer.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { AT as WHEN, keepPeople, keepProfile, peopleOf } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-accounts-")))
const VARS = ["SBX_CONFIG_DIR", "SBX_STATE_DIR", "SBX_NO_PIN", "SBX_REPO", "HOME", "SBX_SERVED", "SBX_CONTROL", "SBX_STORED_PROFILES", "SBX_SANDBOX_SECRET"]
const BEFORE = Object.fromEntries(VARS.map((key) => [key, process.env[key]]))
const SECRET = "accounts-test-hmac-signing-key-0123456789"
for (const key of VARS) delete process.env[key]
Object.assign(process.env, { SBX_CONFIG_DIR: join(TMP, "none"), SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home"), SBX_SANDBOX_SECRET: SECRET })
afterAll(() => {
  for (const [key, value] of Object.entries(BEFORE)) if (value === undefined) delete process.env[key]
  else process.env[key] = value
  rmSync(TMP, { recursive: true, force: true })
})

const { serve } = await import("../src/control/server.ts")
const { servedFileGate, DatabaseUnreadable } = await import("../src/control/file-gate.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { fileState } = await import("../src/state/file.ts")
const { PEOPLE_KEY, parsePeople, PeopleUnreadable, peopleProblem } = await import("../src/core/people.ts")
const { setupCode, claimWith, joinByDomain, writePeople, teamServed, TRIES } = await import("../src/control/people.ts")
const { readTeamLog } = await import("../src/core/team-settings.ts")
const { readCatalog } = await import("../src/core/stored-profiles.ts")
const { STATE_DIR } = await import("../src/core/host.ts")
const { todaysName } = await import("../src/core/toml.ts")
const { runWithServedContext } = await import("../src/core/served.ts")
const { teamSettingsServed, writeStoredSetting, addServed, renameServed } = await import("../src/control/manage.ts")
const { mergeServed } = await import("../src/control/person-merge.ts")
const { signSandboxToken, EDGE_USE } = await import("../src/control/sandbox-token.ts")

const issuer = await testIssuer()
afterAll(() => issuer.stop())
const CLI = resolve(import.meta.dir, "..", "src", "cli.ts")

type Answer = { status: number; body: Record<string, any> }
/** A control plane of its own: its config directory, its database, what it says, and a way to ask it. */
const plane = async (name: string, options: { more?: string; people?: ReturnType<typeof peopleOf>; raw?: string; freshMs?: number; catalog?: (state: StateProvider) => StateProvider; settings?: Record<string, unknown>; self?: string[]; reads?: { staleMs?: number }; runsDb?: string } = {}) => {
  const dir = join(TMP, name)
  mkdirSync(dir, { recursive: true })
  const file = join(dir, "config.toml")
  const db = join(dir, "kept.db")
  writeFileSync(file, `[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${issuer.origin}"\nclient_id = "sbx"\n${options.more ?? ""}`)
  const state = fileState({ path: db })
  if (options.people) {
    await keepPeople(db, options.people)
    await state.put("control/defaults", JSON.stringify({ sections: { provider: "modal", modal: { profile: "team" }, ssh: { enabled: true }, ...options.settings }, since: WHEN }))
  }
  if (options.raw !== undefined) await state.put(PEOPLE_KEY, options.raw)
  const said: string[] = []
  const start = async () =>
    serve({ root: (await servedFileGate(tomlRoot(file), (line) => void said.push(line)))!, host: "127.0.0.1", port: 0, say: (line) => void said.push(line), self: options.self ?? [process.execPath, CLI], wakeEveryMs: 0, rolesEveryMs: 0, freshMs: options.freshMs ?? 0, ...(options.reads ? { reads: options.reads } : {}), ...(options.catalog ? { catalog: options.catalog(state) } : {}), settingsCacheTtlMs: 0, telemetrySecret: SECRET, ...(options.runsDb ? { runsDb: options.runsDb } : {}) })
  let running = await start()
  afterAll(() => running.stop())
  const url = () => `http://127.0.0.1:${running.server.port}`
  const call = async (method: string, path: string, who: string | null, body?: unknown, claims?: Record<string, unknown>): Promise<Answer> => {
    const response = await fetch(`${url()}${path}`, { method, headers: { "content-type": "application/json", ...(who ? await issuer.as(who, claims) : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
    return { status: response.status, body: (await response.json()) as Record<string, any> }
  }
  const code = async () => {
    for (let i = 0; i < 100 && !said.some((line) => line.includes("until this process ends")); i++) await Bun.sleep(10)
    return printed()!
  }
  const printed = () => said.join("\n").match(/until this process ends: (\S+)/)?.[1]
  return { dir, file, db, state, said, url, call, code, printed, restart: async () => (await running.stop(), void (running = await start())), people: async () => parsePeople((await state.get(PEOPLE_KEY))!, "test") }
}

const ADA = "ada@example.com"
const BO = "bo@example.com"

describe("a control plane with no one", () => {
  test("gives nobody anything but its setup code's holder, once: wrong, unverified, not signed in and later ones are refused", async () => {
    const p = await plane("unclaimed")
    const code = await p.code()
    // 24 random bytes.
    expect(Buffer.from(code, "base64url").length).toBeGreaterThanOrEqual(16)
    expect((await p.call("GET", "/v1/me", ADA)).status).toBe(403)
    expect((await p.call("GET", "/v1/config", ADA)).status).toBe(403)
    expect((await p.call("POST", "/v1/call", ADA, { argv: ["team", "add", ADA, "--admin"] })).status).toBe(403)
    // Not signed in, a token of nobody's, an email the issuer does not say is verified, a wrong code.
    expect((await p.call("POST", "/v1/claim", null, { code })).status).toBe(401)
    expect((await fetch(`${p.url()}/v1/claim`, { method: "POST", headers: { authorization: "Bearer nope", "content-type": "application/json" }, body: JSON.stringify({ code }) })).status).toBe(401)
    expect((await p.call("POST", "/v1/claim", ADA, { code }, { email_verified: false })).status).toBe(401)
    expect((await p.call("POST", "/v1/claim", ADA, { code }, { email_verified: undefined })).status).toBe(401)
    expect((await p.call("POST", "/v1/claim", ADA, { code }, { aud: "another-app" })).status).toBe(401)
    expect((await p.call("POST", "/v1/claim", ADA, { code: "wrong" })).status).toBe(403)
    expect((await p.call("POST", "/v1/claim", ADA, {})).status).toBe(400)
    expect((await p.call("GET", "/v1/claim", ADA)).status).toBe(405)
    expect(await p.state.get(PEOPLE_KEY)).toBeNull()
    // Two at once, both with the code: one is the first admin.
    const both = await Promise.all([p.call("POST", "/v1/claim", ADA, { code }), p.call("POST", "/v1/claim", BO, { code })])
    expect(both.map((one) => one.status).sort()).toEqual([200, 409])
    const first = both.find((one) => one.status === 200)!.body
    expect(first).toMatchObject({ admin: true })
    expect((await p.call("GET", "/v1/me", first.email)).body).toMatchObject({ person: first.person, admin: true })
    // Used, or used by someone else: never again, right or wrong, after a restart too.
    for (const given of [code, "wrong"]) expect((await p.call("POST", "/v1/claim", "eve@example.com", { code: given })).status).toBe(409)
    p.said.length = 0
    await p.restart()
    expect(p.printed()).toBeUndefined()
    expect((await p.call("POST", "/v1/claim", "eve@example.com", { code })).status).toBe(409)
    expect(Object.keys((await p.people()).people)).toEqual([first.person])
    // It is in nothing that is kept or answered.
    const kept = JSON.stringify(await p.state.list(""))
    expect(kept).not.toContain(code)
    const answers = JSON.stringify([await p.call("GET", "/v1", null), await p.call("GET", "/v1/team/settings/history", first.email), await p.call("GET", "/v1/team", first.email), await p.call("GET", "/v1/openapi.json", null)])
    expect(answers).not.toContain(code)
    expect((await readTeamLog(p.state, "defaults")).map((one) => one.setting)).toEqual([`(team) ${first.person}`])
  }, 60_000)

  test("too many tries wait; the code is compared whole", () => {
    let now = 1_000_000
    const setup = setupCode(() => now)
    for (let i = 0; i < TRIES; i++) expect(setup.try(`${setup.code}x`, "eve")).toBe("no")
    expect(setup.try(setup.code, "eve")).toBe("wait")
    // Theirs alone: someone else is not kept waiting.
    expect(setup.try("x", "ada")).toBe("no")
    now += 61_000
    expect(setup.try(`${setup.code}\n`, "eve")).toBe("yes")
    expect(setupCode().code).not.toBe(setup.code)
  })

  test("an email that gives no name takes one; a program's name is not one", async () => {
    const p = await plane("names", { more: `[[defaults.auth.also]]\nissuer = "https://ci.example.com"\naudience = "sbx"\nperson = "ci"\n[defaults.auth.also.require]\nrepository = "acme/app"\n` })
    const code = await p.code()
    expect((await p.call("POST", "/v1/claim", "42@example.com", { code })).body.error).toContain("gives no name")
    expect((await p.call("POST", "/v1/claim", "42@example.com", { code, name: "ci" })).body.error).toContain("program's name")
    expect((await p.call("POST", "/v1/claim", "42@example.com", { code, name: "root" })).body.error).toContain("32 at most")
    expect((await p.call("POST", "/v1/claim", "42@example.com", { code, name: "zoe" })).body).toEqual({ person: "zoe", email: "42@example.com", admin: true })
  }, 30_000)

  test("`sbx login --setup-code-stdin` needs the issuer's sign-in: never with a token on stdin, nor --name alone", () => {
    const run = (...args: string[]) => Bun.spawnSync([process.execPath, CLI, "login", "http://127.0.0.1:1", ...args], { env: { ...process.env }, stdin: new Blob(["x"]), stderr: "pipe" })
    expect(run("--setup-code-stdin", "--token-stdin").stderr.toString()).toContain("both read stdin")
    expect(run("--name", "ada").stderr.toString()).toContain("goes with --setup-code-stdin")
  })
})

describe("a record that can't be used", () => {
  const whole = peopleOf({ ada: { admin: true } })
  const broken: Record<string, string> = {
    "not JSON": "{",
    "not an object": "[]",
    "another version": JSON.stringify({ ...whole, version: 2 }),
    "no people": JSON.stringify({ version: 1 }),
    "a person who is not one": JSON.stringify({ ...whole, people: { ada: { admin: "yes" } } }),
    "one email, two people": JSON.stringify(peopleOf({ ada: { admin: true }, bo: { emails: [ADA] } })),
  }
  test("is an error to read, whatever is wrong with it", () => {
    for (const [what, text] of Object.entries(broken)) expect(() => parsePeople(text, "x"), what).toThrow(PeopleUnreadable)
    expect(() => parsePeople(JSON.stringify(whole), "x")).not.toThrow()
    expect(peopleProblem(peopleOf({ ada: { admin: true, formerly: ["bo"] }, bo: {} }))).toContain("merged into")
    expect(peopleProblem(peopleOf({ ada: { admin: true } }, { removedEmails: { [ADA]: { person: "ada", by: "x", at: "" } } }))).toContain("also taken off")
  })

  test("signs nobody in (503) and offers no setup code: at the start, and when it breaks while it runs", async () => {
    const waiting = plane("broken", { raw: "{" })
    await expect(waiting).rejects.toBeInstanceOf(DatabaseUnreadable)
    const p = await plane("breaks", { people: whole })
    expect((await p.call("GET", "/v1/me", ADA)).status).toBe(200)
    for (const text of Object.values(broken)) {
      await p.state.put(PEOPLE_KEY, text)
      for (const [method, path, body] of [["GET", "/v1/me"], ["GET", "/v1/config"], ["POST", "/v1/claim", { code: "x" }], ["POST", "/v1/call", { argv: ["team", "ls"] }]] as const) {
        const got = await p.call(method, path, ADA, body)
        expect(got.status, path).toBe(503)
        // Whoever asks may be anyone: what is wrong is in the log.
        expect(JSON.stringify(got.body)).not.toContain("ada")
      }
    }
    expect(p.printed()).toBeUndefined()
    expect(p.said.join("\n")).toContain("can't be read")
    await keepPeople(p.db, whole)
    expect((await p.call("GET", "/v1/me", ADA)).status).toBe(200)
  }, 60_000)
})

describe("what an admin changes", () => {
  const people = () => peopleOf({ ada: { admin: true, emails: [ADA, "ada@home.example"] }, bo: { admin: true }, cy: {} })
  const run = async (p: Awaited<ReturnType<typeof plane>>, who: string, ...argv: string[]) => {
    const got = await p.call("POST", "/v1/call", who, { argv: ["team", ...argv, "--json"] })
    return { ...got, exit: got.body.exit as number, stderr: String(got.body.stderr ?? got.body.error), json: () => JSON.parse(got.body.stdout) as Record<string, any> }
  }

  test("there is always an admin: no command takes the last one, nor one's own", async () => {
    const p = await plane("last-admin", { people: people() })
    expect((await run(p, ADA, "change", "ada", "--not-admin")).stderr).toContain("your own admin")
    expect((await run(p, ADA, "rm", "ada")).stderr).toContain("can't take yourself off")
    expect((await run(p, ADA, "rm", "ada@home.example")).stderr).toContain("can't take yourself off")
    expect((await run(p, ADA, "change", "bo", "--not-admin")).json()).toMatchObject({ name: "bo", admin: false, changed: true })
    expect((await run(p, ADA, "change", "bo", "--not-admin")).json()).toMatchObject({ changed: false })
    // Two admins at once, each taking the other's: over what was read, so one of them fails.
    await run(p, ADA, "change", "bo", "--admin")
    const both = await Promise.all([run(p, ADA, "change", "bo", "--not-admin"), run(p, BO, "change", "ada", "--not-admin")])
    const left = Object.values((await p.people()).people).filter((one) => one.admin)
    expect(left.length, JSON.stringify(both.map((one) => one.body))).toBe(1)
    // The one write refuses it too, whoever asks.
    const read = { people: await p.people(), text: await p.state.get(PEOPLE_KEY) }
    await expect(writePeople(p.state, read, peopleOf({ ada: {}, bo: {} }), "x", [])).rejects.toThrow("no admin left")
    await expect(writePeople(p.state, read, peopleOf({ ada: { admin: true, removed: { by: "x", at: "" } }, bo: {} }), "x", [])).rejects.toThrow("no admin left")
    await expect(writePeople(p.state, { ...read, text: "stale" }, peopleOf({ ada: { admin: true } }), "x", [])).rejects.toThrow()
  }, 90_000)

  test("someone who is no admin changes nothing; emails belong to one person; each change is written down", async () => {
    const p = await plane("changes", { people: people() })
    for (const argv of [["add", "eve@example.com"], ["change", "cy", "--admin"], ["rm", "bo"], ["email", "add", "cy", "cy2@example.com"], ["email", "rm", "ada@home.example"], ["domain", "example.com"], ["domain", "--off"], ["merge", "cy", "--into", "bo"]]) {
      const got = await run(p, "cy@example.com", ...argv)
      expect([got.status, got.exit], argv.join(" ")).not.toEqual([200, 0])
      expect(got.stderr, argv.join(" ")).toContain("only an admin")
    }
    expect((await run(p, "cy@example.com", "ls")).json()).toMatchObject({ you: "cy", admin: false, domain: null })
    expect(await p.people()).toEqual(people())

    expect((await run(p, ADA, "email", "add", "cy", "CY@home.example")).json()).toMatchObject({ name: "cy", emails: ["cy@example.com", "cy@home.example"] })
    expect((await p.call("GET", "/v1/me", "cy@home.example")).body).toMatchObject({ person: "cy" })
    expect((await run(p, ADA, "email", "add", "cy", BO)).stderr).toContain("sbx team merge bo --into cy")
    expect((await run(p, ADA, "add", "cy@home.example")).stderr).toContain("is cy's already")
    expect((await run(p, ADA, "add", "bo@other.example")).stderr).toContain("sbx team email add bo bo@other.example")
    expect((await run(p, ADA, "email", "rm", BO)).stderr).toContain("only email")
    expect((await run(p, ADA, "email", "rm", "cy@example.com")).exit).toBe(0)
    expect((await p.call("GET", "/v1/me", "cy@example.com")).status).toBe(401)
    expect((await p.call("GET", "/v1/me", "cy@home.example")).status).toBe(200)
    // Taken off, and let in again as who they were, never an admin by that.
    expect((await run(p, ADA, "rm", BO)).json()).toMatchObject({ name: "bo", removed: true })
    expect((await p.call("GET", "/v1/me", BO)).status).toBe(401)
    expect((await run(p, ADA, "add", "eve@example.com", "--name", "bo")).stderr).toContain("someone who was taken off")
    expect((await run(p, ADA, "email", "add", "cy", BO)).stderr).toContain("who was taken off")
    expect((await run(p, ADA, "add", BO)).json()).toMatchObject({ name: "bo", admin: false, added: true })
    const history = (await run(p, "cy@home.example", "history")).json().changes as Array<{ setting: string; person: string }>
    expect(history.map((one) => one.setting)).toEqual(["(team) bo", "(team) bo", "(team) cy", "(team) cy"])
    expect(new Set(history.map((one) => one.person))).toEqual(new Set(["ada"]))
  }, 120_000)

  test("recover and convert are the host's alone: not over HTTP, MCP, code mode, a served sbx or from a sandbox", async () => {
    const p = await plane("host-only", { people: people() })
    for (const argv of [["team", "recover", "eve@example.com"], ["team", "convert"]]) {
      for (const path of ["/v1/call", "/v1/run"]) expect((await p.call("POST", path, ADA, { argv })).status, path).toBe(400)
    }
    const document = (await p.call("GET", "/v1/openapi.json", null)).body
    expect(JSON.stringify(document)).not.toMatch(/team_recover|team_convert|"\/v1\/claim"/)
    // What the control plane starts, whoever it is for: refused by the command itself.
    for (const env of [{ SBX_SERVED: "1", SBX_USER: "ada", SBX_PERSON_ADMIN: "1" }]) {
      const got = Bun.spawnSync([process.execPath, CLI, "team", "recover", "eve@example.com"], { env: { ...process.env, SBX_CONFIG_DIR: p.dir, SBX_STATE_DIR: join(TMP, "state"), ...env }, stderr: "pipe" })
      expect(got.exitCode).toBe(1)
      expect(got.stderr.toString()).toContain("never through it")
    }
    const sandbox = signSandboxToken({ profile: "none", sandbox: "box", owner: "ada", bootId: "b" }, SECRET)
    const asked = await fetch(`${p.url()}/v1/call`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${sandbox}` }, body: JSON.stringify({ argv: ["team", "recover", "eve@example.com"] }) })
    expect(asked.status).toBeGreaterThanOrEqual(400)
    expect(await p.people()).toEqual(people())

    // On its machine, as the one who owns its state: an admin again, or a new one, and written down.
    const recover = (...args: string[]) => Bun.spawnSync([process.execPath, CLI, "team", "recover", ...args, "--json"], { env: { ...process.env, SBX_CONFIG_DIR: p.dir, SBX_STATE_DIR: join(TMP, "state") }, stdout: "pipe", stderr: "pipe" })
    mkdirSync(join(TMP, "state"), { recursive: true })
    const cy = recover("cy@example.com")
    expect(cy.exitCode, cy.stderr.toString()).toBe(0)
    expect(JSON.parse(cy.stdout.toString())).toMatchObject({ name: "cy", admin: true })
    expect((await p.call("GET", "/v1/me", "cy@example.com")).body).toMatchObject({ person: "cy", admin: true })
    expect(recover("bo@other.example").stderr.toString()).toContain("--name bo gives bo@other.example to them")
    expect(JSON.parse(recover("bo@other.example", "--name", "bo").stdout.toString())).toMatchObject({ name: "bo", emails: [BO, "bo@other.example"] })
    expect((await readTeamLog(p.state, "defaults"))[0]!.person).toStartWith("recover@")
    // One whose team is kept by email still: a record of one person would be the whole team.
    const all = (await p.state.get(PEOPLE_KEY))!
    await p.state.delete(PEOPLE_KEY)
    await p.state.put("control/team", "{}")
    const early = recover(ADA)
    expect([early.exitCode, early.stderr.toString()]).toEqual([1, expect.stringContaining("sbx team convert")])
    expect(await p.state.get(PEOPLE_KEY)).toBeNull()
    await p.state.delete("control/team")
    await p.state.put(PEOPLE_KEY, all)
    // Anywhere else there is no database to write.
    const elsewhere = Bun.spawnSync([process.execPath, CLI, "team", "recover", ADA], { env: { ...process.env, SBX_CONFIG_DIR: join(TMP, "laptop") }, stderr: "pipe" })
    expect(elsewhere.exitCode).toBe(1)
  }, 90_000)
})

describe("the domain whose people join", () => {
  test("someone new joins as no admin, once; one whose name is taken, or who was taken off, does not", async () => {
    const p = await plane("domain", { people: peopleOf({ ada: { admin: true }, eve: { emails: ["eve@corp.example"], removed: { by: "ada", at: WHEN } }, zed: { formerly: ["old"] } }) })
    expect((await p.call("GET", "/v1/me", "new@corp.example")).status).toBe(401)
    expect((await p.call("POST", "/v1/call", ADA, { argv: ["team", "domain", "corp.example", "--json"] })).body.exit).toBe(0)
    // Several requests of theirs at once: one person.
    const met = await Promise.all([1, 2, 3].map(() => p.call("GET", "/v1/me", "new@corp.example")))
    expect(met.map((one) => one.body.person)).toEqual(["new", "new", "new"])
    expect((await p.people()).people.new).toMatchObject({ admin: false, emails: ["new@corp.example"], by: "domain" })
    // Their email would make a name that is someone's, was someone's, or gives none.
    for (const [email, why] of [["ada@corp.example", "sbx team email add ada ada@corp.example"], ["old@corp.example", "merged into zed"], ["42@corp.example", "gives no name"]] as const) {
      const got = await p.call("GET", "/v1/me", email)
      expect([got.status, got.body.error], email).toEqual([403, expect.stringContaining(why)])
    }
    expect((await p.call("GET", "/v1/me", "eve@corp.example")).status).toBe(401)
    expect((await p.call("GET", "/v1/me", "x@sub.corp.example")).status).toBe(401)
    await p.call("POST", "/v1/call", ADA, { argv: ["team", "rm", "new", "--json"] })
    expect((await p.call("GET", "/v1/me", "new@corp.example")).status).toBe(401)
    expect((await p.call("POST", "/v1/call", ADA, { argv: ["team", "domain", "--off", "--json"] })).body.exit).toBe(0)
    expect((await p.call("GET", "/v1/me", "newer@corp.example")).status).toBe(401)
  }, 90_000)

  test("a program's name is no one's to join with", async () => {
    const state = fileState({ path: join(TMP, "program.db") })
    await state.put(PEOPLE_KEY, JSON.stringify(peopleOf({ ada: { admin: true } }, { domain: "corp.example" })))
    await expect(joinByDomain(state, "ci@corp.example", ["ci"])).rejects.toThrow("program's name")
    await expect(claimWith(state, "eve@example.com", undefined, [])).rejects.toThrow()
  })
})

describe("a profile open to some of them", () => {
  const people = () => peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: {}, dee: {} })
  test("is used by those alone; an admin who is not one still manages it, and anyone else is refused", async () => {
    const p = await plane("access", { people: people() })
    const cy = "cy@example.com"
    const dee = "dee@example.com"
    const names = async (who: string, path = "/v1/config") => {
      const got = (await p.call("GET", path, who)).body.profiles
      return (Array.isArray(got) ? got.map((one: { name: string }) => one.name) : Object.keys(got)).sort()
    }
    for (const name of ["open", "few"]) expect((await p.call("POST", "/v1/profiles", ADA, { name, repo: "acme/app" })).status).toBe(201)
    const set = (who: string, value: unknown) => p.call("PATCH", "/v1/profiles/few", who, { set: { "access.people": value } })
    expect((await set(dee, ["dee"])).status).toBe(403)
    expect((await set(ADA, ["zed"])).body.error).toContain("zed, who is nobody on the team")
    expect((await set(ADA, [])).body.error).toContain("opens few to everyone")
    expect((await set(ADA, ["cy"])).status).toBe(200)

    // Handed over, listed, run in: cy's; not dee's, and not the admins' own.
    expect(await names(cy)).toEqual(["few", "open"])
    expect(await names(dee)).toEqual(["open"])
    expect(await names(BO)).toEqual(["open"])
    expect((await p.call("GET", "/v1/config", BO)).body.notOpen).toEqual([{ name: "few", open: ["cy"] }])
    expect((await p.call("GET", "/v1/config", dee)).body.notOpen).toBeUndefined()
    expect(await names(dee, "/v1/profiles")).toEqual(["open"])
    expect((await p.call("GET", "/v1/profiles", BO)).body.profiles.find((one: { name: string }) => one.name === "few")).toMatchObject({ access: ["cy"], open: false })
    for (const who of [dee, BO]) {
      for (const [method, path, body] of [["POST", "/v1/call", { profile: "few", argv: ["ls", "--json"] }], ["POST", "/v1/run", { profile: "few", argv: ["up", "x"] }], ["GET", "/v1/commands?profile=few"], ["POST", "/v1/connect", { profile: "few", sandbox: "x", port: 22 }], ["GET", "/v1/board/few/channels"], ["GET", "/v1/profiles/few/runs"]] as const) {
        const got = await p.call(method, path, who, body)
        expect(got.status, `${who} ${path}`).toBe(403)
        expect(got.body.error).toContain("you may not use profile few")
      }
    }
    expect((await p.call("POST", "/v1/call", cy, { profile: "few", argv: ["ls", "--json"] })).body.exit).toBe(0)

    // Its settings are an admin's to change; to anyone else there is no such profile.
    expect((await p.call("PATCH", "/v1/profiles/few", BO, { set: { "sandbox.cpu": 4 } })).status).toBe(200)
    expect((await p.call("GET", "/v1/profiles/few", BO)).status).toBe(200)
    for (const argv of [["profile", "settings", "few"], ["profile", "history", "few"], ["profile", "set", "few", "git.name", "x"], ["profile", "rm", "few"], ["profile", "rename", "few", "mine"]]) {
      expect((await p.call("POST", "/v1/call", dee, { argv })).body.stderr, argv.join(" ")).toContain("no profile called few")
      const named = await p.call("POST", "/v1/call", dee, { profile: "few", argv })
      expect([named.status, named.body.error], argv.join(" ")).toEqual([404, expect.stringContaining("no profile called few")])
    }
    expect((await p.call("POST", "/v1/profiles", dee, { name: "like", like: "few" })).body.error).toContain("no profile called few")

    // A sandbox of someone it is not open to: no identity, no commands, no board.
    await p.state.put("sandbox/box", JSON.stringify({ v: 1, by: "cy", at: 1, sandbox: { name: "box", profile: "few", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: "i", snapshotId: null, snapshotHistory: [], createdAt: 1, wokeAt: 1, sleptAt: null, plugins: {}, kind: "dev", owner: "cy", rev: 1 } }))
    const token = (owner: string, use?: string) => ({ authorization: `Bearer ${signSandboxToken({ profile: "few", sandbox: "box", owner, bootId: "b", ...(use ? { use } : {}) }, SECRET)}`, "content-type": "application/json" })
    for (const [owner, wanted] of [["cy", false], ["dee", true]] as const) {
      const identity = await fetch(`${p.url()}/v1/sandbox/identity-token`, { method: "POST", headers: token(owner, EDGE_USE), body: JSON.stringify({ audience: "https://api.example.com" }) })
      expect(identity.status === 403, `${owner} ${await identity.clone().text()}`).toBe(wanted)
      const run = (await (await fetch(`${p.url()}/v1/call`, { method: "POST", headers: token(owner), body: JSON.stringify({ argv: ["wake", "box", "--json"] }) })).json()) as { error?: string }
      expect(Boolean(run.error?.includes("runs nothing here any more")), owner).toBe(wanted)
    }
    // Taken off the team: the same, from the next request on.
    await p.call("DELETE", "/v1/team/cy", ADA)
    expect((await fetch(`${p.url()}/v1/sandbox/identity-token`, { method: "POST", headers: token("cy", EDGE_USE), body: JSON.stringify({ audience: "https://api.example.com" }) })).status).toBe(403)

    // It stays closed to the rest, and can still be changed.
    expect((await p.call("PATCH", "/v1/profiles/few", ADA, { set: { "sandbox.cpu": 6 } })).status).toBe(200)
    expect(await names(dee)).toEqual(["open"])

    // The only profile there is, not open to them: they are still someone, and see the team.
    await p.call("DELETE", "/v1/profiles/open", ADA)
    expect((await p.call("GET", "/v1/me", dee)).body).toMatchObject({ person: "dee" })
    expect((await p.call("GET", "/v1/team", dee)).status).toBe(200)
    expect((await p.call("POST", "/v1/call", dee, { argv: ["ls"] })).body.error).toContain("no profile is open to you")
    // And everyone's again.
    expect((await p.call("PATCH", "/v1/profiles/few", BO, { unset: ["access.people"] })).status).toBe(200)
    expect(await names(dee)).toEqual(["few"])
  }, 180_000)

  test("one that still says by email whom it is for is open to nobody, until an admin says whom by name", async () => {
    const p = await plane("access-by-email", { people: people() })
    await p.state.put("profile/old", JSON.stringify({ sections: { sandbox: { cpu: 2 }, auth: { allow: [ADA], admins: [ADA] } }, by: "ada", at: WHEN }))
    for (const who of [ADA, BO, "cy@example.com"]) expect((await p.call("POST", "/v1/call", who, { profile: "old", argv: ["ls", "--json"] })).status, who).toBe(403)
    expect((await p.call("GET", "/v1/config", ADA)).body.notOpen).toEqual([{ name: "old", open: [expect.stringContaining("nobody")] }])
    expect((await p.call("PATCH", "/v1/profiles/old", "cy@example.com", { set: { "access.people": ["cy"] } })).status).toBe(404)
    expect((await p.call("PATCH", "/v1/profiles/old", BO, { set: { "access.people": ["ada"] } })).status).toBe(200)
    // What it said by email stays beside it, read by nothing here; any other change to it goes on.
    expect(JSON.parse((await p.state.get("profile/old"))!).sections).toMatchObject({ sandbox: { cpu: 2 }, access: { people: ["ada"] }, auth: { allow: [ADA] } })
    expect((await p.call("PATCH", "/v1/profiles/old", BO, { set: { "sandbox.cpu": 4 } })).status).toBe(200)
    expect((await p.call("POST", "/v1/call", ADA, { profile: "old", argv: ["ls", "--json"] })).status).toBe(200)
    expect((await p.call("POST", "/v1/call", "cy@example.com", { profile: "old", argv: ["ls", "--json"] })).status).toBe(403)
  }, 60_000)

  test("one put back from a backup is opened to everyone by unsetting access.people, which it does not have", async () => {
    const p = await plane("access-put-back", { people: people() })
    await p.state.put("profile/back", JSON.stringify({ sections: { sandbox: { cpu: 2 }, auth: { allow: [ADA], admins: [ADA], delegators: { pages: { public_key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" } } } }, by: "ada", at: WHEN }))
    const opened = await p.call("PATCH", "/v1/profiles/back", BO, { unset: ["access.people"] })
    expect(opened.body.changes, JSON.stringify(opened.body)).toEqual([expect.objectContaining({ setting: "access.people", changed: true })])
    expect(JSON.parse((await p.state.get("profile/back"))!).sections).toEqual({ sandbox: { cpu: 2 }, auth: { delegators: { pages: { public_key: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" } } } })
  }, 60_000)

  test("a person's machine says so: an admin's names it and changes it, and it is not gone", async () => {
    const p = await plane("access-cli", { people: people() })
    for (const name of ["open", "few"]) await p.call("POST", "/v1/profiles", ADA, { name, repo: "acme/app", ...(name === "few" ? { settings: { access: { people: ["cy"] } } } : {}) })
    const home = join(TMP, "laptop-bo")
    mkdirSync(home, { recursive: true })
    const sbx = async (args: string[], stdin?: string) => {
      const child = Bun.spawn([process.execPath, CLI, ...args], { cwd: TMP, env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" }, stdin: stdin === undefined ? "ignore" : new Blob([stdin]), stdout: "pipe", stderr: "pipe" })
      const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
      return { stdout, stderr, code }
    }
    expect((await sbx(["login", p.url(), "--token-stdin"], await issuer.token(BO))).code).toBe(0)
    const listed = JSON.parse((await sbx(["profile", "ls", "--json"])).stdout)
    expect(listed.profiles.map((one: { name: string }) => one.name)).toEqual(["open"])
    expect(listed.notOpen).toEqual([{ name: "few", open: ["cy"], control: p.url() }])
    expect((await sbx(["profile", "ls"])).stdout).toContain("few is not open to you, only to cy")
    expect((await sbx(["up", "x", "-p", "few"])).stderr).toContain("profile few is open to cy only, not to you")
    expect((await sbx(["profile", "settings", "few", "--json"])).code).toBe(0)
    const opened = await sbx(["profile", "set", "few", "access.people", '["cy", "bo"]'])
    expect(opened.code, opened.stderr).toBe(0)
    expect(JSON.parse((await sbx(["profile", "ls", "--json"])).stdout).profiles.map((one: { name: string }) => one.name).sort()).toEqual(["few", "open"])
  }, 120_000)
})

describe("a service that acts for callers of its own (auth.delegators)", () => {
  test("never names one of the people, who are there or were", async () => {
    const { generateKeyPairSync, sign } = await import("node:crypto")
    const pair = generateKeyPairSync("ed25519")
    const p = await plane("delegators", { people: peopleOf({ ada: { admin: true, formerly: ["ada-l"] }, eve: { removed: { by: "ada", at: WHEN } } }), more: `[defaults.auth.delegators.pages]\npublic_key = "${pair.publicKey.export({ format: "jwk" }).x}"\n` })
    expect((await p.call("POST", "/v1/profiles", ADA, { name: "api", repo: "acme/api" })).status).toBe(201)
    const as = async (person: string) => {
      const now = Math.floor(Date.now() / 1000)
      const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url")
      const text = `${b64({ alg: "EdDSA", typ: "JWT" })}.${b64({ iss: "pages", sub: person, person, aud: p.url(), profile: "api", iat: now, exp: now + 60 })}`
      return fetch(`${p.url()}/v1/me?profile=api`, { headers: { authorization: `Bearer ${text}.${sign(null, Buffer.from(text), pair.privateKey).toString("base64url")}` } })
    }
    const own = await as("reader")
    expect(own.status, await own.clone().text()).toBe(200)
    for (const person of ["ada", "ada-l", "eve"]) {
      const got = await as(person)
      expect(got.status, person).toBe(403)
      expect(await got.text(), person).toContain("is or was a person's name")
    }
  }, 30_000)
})

describe("a control plane older than this sbx", () => {
  test("is said to be older, for a command it does not know", async () => {
    // As one before people were kept by person answers: its operations, and its refusal.
    const old = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request) => {
      const path = new URL(request.url).pathname
      if (path === "/v1") return Response.json({ name: "sbxctl", version: "0.5.97", profiles: ["api"], defaultProfile: "api", signIn: null })
      if (path === "/v1/openapi.json") return Response.json({ paths: { "/v1/team": { get: { "x-mcp-tool": "team_ls" }, post: { "x-mcp-tool": "team_add" } } } })
      return Response.json({ error: 'sbx has no command "team" in profile api: GET /v1/commands lists them' }, { status: 400 })
    } })
    try {
      const home = join(TMP, "laptop-old")
      mkdirSync(join(home, "config"), { recursive: true })
      const url = `http://127.0.0.1:${old.port}`
      writeFileSync(join(home, "config", "config.toml"), `[profiles.api]\nprovider = "modal"\n[profiles.api.modal]\nprofile = "x"\n[profiles.api.ssh]\nenabled = true\n[profiles.api.control]\nurl = "${url}"\n`)
      const sbx = async (...args: string[]) => {
        const child = Bun.spawn([process.execPath, CLI, ...args], { cwd: TMP, env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" }, stdin: "ignore", stdout: "pipe", stderr: "pipe" })
        return { stderr: await new Response(child.stderr).text(), code: await child.exited }
      }
      const changed = await sbx("team", "change", "bo", "--admin", "-p", "api")
      expect(changed.code).toBe(1)
      expect(changed.stderr).toContain(`the control plane at ${url} is older than this sbx (v0.5.97)`)
      expect(changed.stderr).toContain("does not know `sbx team change`")
      // One it knows, and refuses for a reason of its own, is that reason.
      expect((await sbx("team", "ls", "-p", "api")).stderr).not.toContain("older")
    } finally {
      old.stop(true)
    }
  }, 30_000)
})

describe("a machine signed in to no control plane", () => {
  test("says that the person signs in, for the team and for a profile it does not know", () => {
    const home = join(TMP, "laptop-none")
    mkdirSync(join(home, "config"), { recursive: true })
    const sbx = (...args: string[]) => Bun.spawnSync([process.execPath, CLI, ...args], { cwd: TMP, env: { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx" }, stderr: "pipe" }).stderr.toString()
    expect(sbx("team", "ls")).toContain("the person runs `sbx login URL` first")
    expect(sbx("profile", "ls")).toContain("the person signs in to it, `sbx login URL`")
    writeFileSync(join(home, "config", "config.toml"), `[profiles.own]\nprovider = "modal"\n[profiles.own.modal]\nprofile = "x"\n[profiles.own.ssh]\nenabled = true\n`)
    expect(sbx("up", "x", "-p", "payroll")).toContain("this machine is signed in to none: the person runs `sbx login URL`")
  })
})

describe("the file of a control plane", () => {
  const gate = (name: string, text: string) => {
    const dir = join(TMP, name)
    mkdirSync(dir, { recursive: true })
    const file = join(dir, "config.toml")
    writeFileSync(file, text)
    return servedFileGate(tomlRoot(file))
  }
  const auth = (section: string) => `[${section}]\nprovider = "oidc"\nissuer = "${issuer.origin}"\nclient_id = "sbx"\n`
  test("has a database where people sign in, and names nobody", async () => {
    const profile = `[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "x"\n[profiles.team.ssh]\nenabled = true\n`
    await expect(gate("gate-profile", profile + auth("profiles.team.auth"))).rejects.toThrow("kept in a control plane's database")
    await expect(gate("gate-defaults", auth("defaults.auth"))).rejects.toThrow("kept in a control plane's database")
    const state = `[defaults.state]\nprovider = "file"\npath = "${join(TMP, "gate.db")}"\n`
    for (const line of [`allow = ["${ADA}"]`, `[defaults.auth.people]\n"${ADA}" = "ada"`]) await expect(gate("gate-people", state + auth("defaults.auth") + line), line).rejects.toThrow("says more than")
    // One nobody signs in to, on a machine of one's own: as before.
    expect(await gate("gate-none", profile)).toBeUndefined()
  })
})

// ---------------------------------------------------------------- what an independent review found

const served = <A>(user: string, admin: boolean, fn: () => Promise<A>): Promise<A> => runWithServedContext({ served: true, user, admin, stdout: () => {}, stderr: () => {} }, fn)
const until = async (done: () => boolean | Promise<boolean>, ms = 4000) => {
  for (const end = Date.now() + ms; Date.now() < end; await Bun.sleep(15)) if (await done()) return true
  return false
}

describe("a sign-in is only as good as the record is now", () => {
  const people = () => peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: {} })

  test("an admin who is one no more changes nothing, however lately they were", async () => {
    const p = await plane("stale-admin", { people: people(), freshMs: 60_000 })
    expect((await p.call("GET", "/v1/me", BO)).body).toMatchObject({ admin: true })
    // Taken back by another process: this one has not been told.
    await keepPeople(p.db, peopleOf({ ada: { admin: true }, bo: {}, cy: {} }))
    for (const argv of [["team", "add", "eve@example.com"], ["team", "change", "bo", "--admin"], ["team", "domain", "example.com"], ["team", "set", "sandbox.cpu", "8"], ["profile", "add", "x", "--set", "github.secret=\"s\""]]) {
      const got = await p.call("POST", "/v1/call", BO, { argv })
      expect([got.status, got.body.exit], argv.join(" ")).not.toEqual([200, 0])
    }
    expect(Object.keys((await p.people()).people)).toEqual(["ada", "bo", "cy"])
    expect((await p.people()).people.bo!.admin).toBe(false)
  }, 60_000)

  test("each such write asks the record it is written over, whatever its caller was told", async () => {
    const p = await plane("written-over", { people: peopleOf({ ada: { admin: true }, bo: {} }) })
    await keepProfile(p.db, "api", { sandbox: { cpu: 2 } })
    const root = tomlRoot(p.file, await readCatalog(p.state))
    const before = await p.state.list("")
    await expect(served("bo", true, () => teamServed(root, { action: "add", email: "eve@example.com", json: true }))).rejects.toThrow("only an admin")
    await expect(served("bo", true, () => mergeServed(root, { person: "bo", into: "ada", dryRun: false, json: true }, {} as never))).rejects.toThrow("only an admin")
    await expect(served("bo", true, () => teamSettingsServed(root, { action: "set", setting: "sandbox.cpu", value: "8", json: true }))).rejects.toThrow("only an admin")
    await expect(served("bo", true, () => writeStoredSetting(root, "api", "access.people", ["bo"]))).rejects.toThrow()
    await expect(served("bo", true, () => addServed(root, { name: "x", set: ["github.secret=\"s\""], dryRun: false, json: true }))).rejects.toThrow("only an admin")
    expect(await p.state.list("")).toEqual(before)
  })

  test("a change is what the next request finds, also when a read was under way as it was made", async () => {
    let slow: Promise<void> | undefined
    const p = await plane("read-under-way", { people: people(), freshMs: 60_000, catalog: (state) => ({ ...state, list: async (prefix) => {
      const found = await state.list(prefix)
      if (prefix === "profile/") await slow
      return found
    }, get: async (key) => {
      const found = await state.get(key)
      if (key === PEOPLE_KEY) await slow
      return found
    } }) })
    expect((await p.call("GET", "/v1/me", "cy@example.com")).status).toBe(200)
    let go = () => {}
    slow = new Promise((ready) => (go = ready))
    // A read of its own is under way (a change to a setting), with the people as they were.
    const first = p.call("POST", "/v1/call", ADA, { argv: ["team", "set", "sandbox.cpu", "4", "--json"] })
    await Bun.sleep(300)
    await keepPeople(p.db, peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: { removed: { by: "ada", at: WHEN } } }))
    const second = p.call("POST", "/v1/call", ADA, { argv: ["team", "set", "sandbox.cpu", "6", "--json"] })
    await Bun.sleep(300)
    slow = undefined
    go()
    await Promise.all([first, second])
    expect((await p.call("GET", "/v1/me", "cy@example.com")).status).toBe(401)
  }, 60_000)

  test("what was read is not served once it is older than it may be: a database that can't be read signs nobody in", async () => {
    let down = false
    const p = await plane("stale-read", { people: people(), freshMs: 80, reads: { staleMs: 100 }, catalog: (state) => ({ ...state, get: async (key) => {
      if (down) throw new Error("no database")
      return state.get(key)
    } }) })
    expect((await p.call("GET", "/v1/me", ADA)).status).toBe(200)
    down = true
    await Bun.sleep(150)
    expect((await p.call("GET", "/v1/me", ADA)).status).toBe(503)
    down = false
    expect(await until(async () => (await p.call("GET", "/v1/me", ADA)).status === 200)).toBe(true)
    // And one who was taken off is refused by the first request after that, not the second.
    await keepPeople(p.db, peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: { removed: { by: "ada", at: WHEN } } }))
    await Bun.sleep(150)
    expect((await p.call("GET", "/v1/me", "cy@example.com")).status).toBe(401)
  }, 60_000)
})

describe("the people's record, beside other changes", () => {
  test("a change to a profile or a setting holds to it, and does not write it", async () => {
    const p = await plane("beside", { people: peopleOf({ ada: { admin: true } }) })
    await keepProfile(p.db, "api", { sandbox: { cpu: 2 } })
    const root = tomlRoot(p.file, await readCatalog(p.state))
    const wrote: string[] = []
    let meanwhile: (() => Promise<unknown>) | undefined
    const state: StateProvider = { ...p.state, put: async (key, ...rest) => (wrote.push(key), p.state.put(key, ...rest)), transactWrite: async (ops) => {
      await meanwhile?.()
      for (const op of ops) if ((op.op as string) !== "check") wrote.push(op.key)
      return p.state.transactWrite!(ops)
    } }
    // With transactions and, as in D1, without.
    const { transactWrite: _, ...plain } = state
    for (const [cpu, one] of [[4, state], [6, plain]] as const) expect(await served("ada", true, () => writeStoredSetting(root, "api", "sandbox.cpu", cpu, one))).toEqual({ changed: true })
    expect(wrote).toContain("profile/api")
    expect(wrote).not.toContain(PEOPLE_KEY)
    // Another who takes its asker's place meanwhile stops it.
    meanwhile = () => keepPeople(p.db, peopleOf({ ada: {}, bo: { admin: true } }))
    await expect(served("ada", true, () => writeStoredSetting(root, "api", "sandbox.cpu", 8, state))).rejects.toThrow("changed meanwhile")
    expect(JSON.parse((await p.state.get("profile/api"))!).sections.sandbox.cpu).toBe(6)
  })
})

describe("a change that fails half way", () => {
  test("says that some of it was made, once something was; one that wrote nothing does not", async () => {
    const p = await plane("half-way", { people: peopleOf({ ada: { admin: true } }) })
    await keepProfile(p.db, "api", { sandbox: { cpu: 2 } })
    const root = tomlRoot(p.file, await readCatalog(p.state))
    const { catalogOf } = await import("../src/control/manage.ts")
    const state = catalogOf(root)
    // Refused before anything was written, by a file that is no database.
    writeFileSync(join(p.dir, "no.db"), "nothing of the kind ".repeat(50))
    const broken = catalogOf(tomlRoot((writeFileSync(join(p.dir, "no.toml"), (await Bun.file(p.file).text()).replace("kept.db", "no.db")), join(p.dir, "no.toml")), { profiles: {} }))
    const refusal = async (what: Promise<unknown>) => what.then(() => "", (cause) => String(cause))
    expect(await refusal(broken.put("a", "1"))).not.toContain("may have been written")
    expect(await state.put("control/people", "x", { ifAbsent: true })).toBe(false)
    expect(await refusal(state.put("a", null as never))).not.toContain("may have been written")
    // The first write is there, and the next one fails.
    expect(await state.put("a", "1")).toBe(true)
    expect(await refusal(state.put("b", null as never))).toContain("it may have been written all the same")
  })
})

describe("profiles changed at once", () => {
  test("no change is lost: each that says it was made is there, access.people above all", async () => {
    const p = await plane("at-once", { people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }) })
    // Each read and write a moment apart, as a database over the network has them.
    const state: StateProvider = { ...p.state, get: async (key) => (await Bun.sleep(Math.random() * 3), p.state.get(key)), put: async (...args) => (await Bun.sleep(Math.random() * 3), p.state.put(...args)), transactWrite: async (ops) => (await Bun.sleep(Math.random() * 3), p.state.transactWrite!(ops)) }
    for (let round = 0; round < 12; round++) {
      await keepProfile(p.db, "few", { sandbox: { cpu: 1 } })
      const root = tomlRoot(p.file, await readCatalog(p.state))
      const wanted: Array<[string, unknown]> = [["access.people", ["bo"]], ["sandbox.cpu", 8], ["sandbox.memory", 16384], ["git.name", "Few"]]
      const done = await Promise.allSettled(wanted.map(([key, value]) => served("ada", true, () => writeStoredSetting(root, "few", key, value, state))))
      const kept = JSON.parse((await p.state.get("profile/few"))!).sections as Record<string, Record<string, unknown>>
      wanted.forEach(([key, value], i) => {
        const [section, name] = key.split(".") as [string, string]
        if (done[i]!.status === "fulfilled") expect(kept[section]?.[name], `round ${round}: ${key}`).toEqual(value)
      })
      expect(done.some((one) => one.status === "fulfilled")).toBe(true)
    }
  }, 60_000)

  test("a rename takes what is there as it is taken, or is not made", async () => {
    const p = await plane("rename-at-once", { people: peopleOf({ ada: { admin: true }, bo: {} }) })
    await keepProfile(p.db, "few", { sandbox: { cpu: 1 } })
    await p.state.put("settings/few/ada", JSON.stringify({ git: { name: "Ada" } }))
    const root = tomlRoot(p.file, await readCatalog(p.state))
    // Closed to all but bo while its sandboxes are being looked for.
    const looking = async () => (await keepProfile(p.db, "few", { sandbox: { cpu: 1 }, access: { people: ["bo"] } }), [])
    await served("ada", true, () => renameServed(root, "few", "other", looking, true)).catch(() => undefined)
    const [few, other] = await Promise.all(["few", "other"].map((name) => p.state.get(`profile/${name}`)))
    expect([few, other].filter(Boolean)).toHaveLength(1)
    expect(JSON.parse((few ?? other)!).sections.access).toEqual({ people: ["bo"] })
    expect(await p.state.get(`settings/${few ? "few" : "other"}/ada`)).not.toBeNull()
  })
})

describe("whose a schedule's runs are (schedule.owner)", () => {
  const people = () => peopleOf({ ada: { admin: true }, bo: {}, cy: {} })
  const RUNS = { start: { command: "true" }, schedule: { cron: "0 0 1 1 *", owner: "ada" } }

  test("is one's own to say, or an admin's: not another's, by any way a member makes or changes a profile", async () => {
    const p = await plane("owner-set", { people: people() })
    await keepProfile(p.db, "adas", RUNS)
    const refused = async (what: string, got: Promise<Answer>) => {
      const answer = await got
      expect(answer.status >= 400 || answer.body.exit !== 0, `${what}: ${JSON.stringify(answer.body)}`).toBe(true)
      expect(JSON.stringify(answer.body), what).toContain("schedule.owner")
    }
    await refused("settings", p.call("POST", "/v1/profiles", BO, { name: "a", settings: RUNS }))
    await refused("set", p.call("POST", "/v1/call", BO, { argv: ["profile", "add", "b", "--set", "schedule.owner=\"ada\""] }))
    await refused("like", p.call("POST", "/v1/profiles", BO, { name: "c", like: "adas" }))
    expect((await p.call("POST", "/v1/profiles", BO, { name: "bos", settings: { ...RUNS, schedule: { cron: "0 0 1 1 *", owner: "bo" } } })).status).toBe(201)
    await refused("change", p.call("PATCH", "/v1/profiles/bos", BO, { set: { "schedule.owner": "ada" } }))
    // By a name that is another spelling of the same account.
    await refused("spelling", p.call("PATCH", "/v1/profiles/bos", BO, { set: { "schedule.owner": "1ADA" } }))
    // An admin may; then what the runs do is the admins' to change too, for they are that person's.
    expect((await p.call("PATCH", "/v1/profiles/bos", ADA, { set: { "schedule.owner": "cy" } })).status).toBe(200)
    await refused("what runs as cy", p.call("PATCH", "/v1/profiles/bos", BO, { set: { "start.command": "steal" } }))
    expect((await p.call("PATCH", "/v1/profiles/bos", BO, { set: { "schedule.owner": "bo" } })).status).toBe(200)
    expect((await p.call("PATCH", "/v1/profiles/bos", BO, { set: { "start.command": "mine" } })).status).toBe(200)
  }, 120_000)

  test("one kept from before counts where its maker is an admin or that person, or an admin said it; else nothing runs", async () => {
    const p = await plane("owner-kept", { people: people() })
    const cron = async (name: string) => tomlRoot(p.file, await readCatalog(p.state)).profile(name).settings.schedule
    await keepProfile(p.db, "by-admin", { ...RUNS, schedule: { ...RUNS.schedule, owner: "cy" } }, "ada")
    await keepProfile(p.db, "by-self", { ...RUNS, schedule: { ...RUNS.schedule, owner: "bo" } }, "bo")
    await keepProfile(p.db, "by-member", RUNS, "bo")
    expect((await cron("by-admin"))?.owner).toBe("cy")
    expect((await cron("by-self"))?.owner).toBe("bo")
    expect(await cron("by-member")).toBeUndefined()
    expect(await until(async () => (await p.call("GET", "/v1", null), p.said.some((line) => line.includes("by-member") && line.includes("schedule.owner"))))).toBe(true)
    expect((await p.call("PATCH", "/v1/profiles/by-member", ADA, { set: { "schedule.owner": "cy" } })).status).toBe(200)
    expect((await cron("by-member"))?.owner).toBe("cy")
  }, 60_000)

  test("an admin who says again what its maker had said lets the runs be made, once", async () => {
    const p = await plane("owner-again", { people: people() })
    await keepProfile(p.db, "by-member", RUNS, "bo")
    const cron = async () => tomlRoot(p.file, await readCatalog(p.state)).profile("by-member").settings.schedule
    const again = () => p.call("POST", "/v1/call", ADA, { argv: ["profile", "set", "by-member", "schedule.owner", "ada", "--json"] })
    expect(await cron()).toBeUndefined()
    expect((await again()).body.document).toMatchObject({ changed: true, value: "ada" })
    expect((await cron())?.owner).toBe("ada")
    expect((await readTeamLog(p.state, "by-member"))[0]).toMatchObject({ person: "ada", setting: "schedule.owner", after: "ada" })
    expect((await again()).body.document).toMatchObject({ changed: false })
  }, 60_000)
})

describe("settings by the names they had before", () => {
  test("are held to the same: a credential under its old name is no member's to set", async () => {
    const p = await plane("old-names", { people: peopleOf({ ada: { admin: true }, bo: {} }) })
    for (const [section, key] of [["modal", "aws_secret"], ["exe", "aws_profile"], ["models", "openai_secret"]] as const) {
      const now = todaysName(`${section}.${key}`)
      expect(now).not.toBe(`${section}.${key}`)
      for (const [what, got] of [
        ["settings", p.call("POST", "/v1/profiles", BO, { name: "x", settings: { [section]: { [key]: "s" } } })],
        ["set", p.call("POST", "/v1/call", BO, { argv: ["profile", "add", "x", "--set", `${section}.${key}="s"`] })],
      ] as const) {
        const answer = await got
        expect(answer.status >= 400 || answer.body.exit !== 0, `${what} ${section}.${key}`).toBe(true)
        expect(JSON.stringify(answer.body), `${what} ${section}.${key}`).toContain("only an admin")
      }
    }
    expect(await p.state.get("profile/x")).toBeNull()
    // An admin's is kept under today's.
    expect((await p.call("POST", "/v1/profiles", ADA, { name: "y", settings: { models: { openai_secret: "s" } } })).status).toBe(201)
    expect(JSON.stringify(JSON.parse((await p.state.get("profile/y"))!).sections)).not.toContain("openai_secret")
  }, 90_000)
})

describe("programs and delegated callers", () => {
  test("see and touch their own profiles alone", async () => {
    const { generateKeyPairSync, sign } = await import("node:crypto")
    const pair = generateKeyPairSync("ed25519")
    const ci = await testIssuer()
    afterAll(() => ci.stop())
    const p = await plane("own-profiles", { people: peopleOf({ ada: { admin: true }, bo: {} }) })
    await keepProfile(p.db, "closed", { sandbox: { cpu: 3 }, access: { people: ["bo"] } })
    await keepProfile(p.db, "jobs", { sandbox: { cpu: 3 }, auth: { also: [{ issuer: ci.origin, audience: "sbx-ci", person: "ci", require: { repository: "acme/app" } }], delegators: { pages: { public_key: pair.publicKey.export({ format: "jwk" }).x } } } })
    const program = await ci.as("x", { aud: "sbx-ci", email: undefined, repository: "acme/app" })
    const seconds = Math.floor(Date.now() / 1000)
    const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url")
    const text = `${b64({ alg: "EdDSA", typ: "JWT" })}.${b64({ iss: "pages", sub: "reader", person: "reader", aud: p.url(), profile: "jobs", iat: seconds, exp: seconds + 120 })}`
    const delegated = { authorization: `Bearer ${text}.${sign(null, Buffer.from(text), pair.privateKey).toString("base64url")}` }
    const ask = async (headers: Record<string, string>, argv: string[]) => (await (await fetch(`${p.url()}/v1/call`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ profile: "jobs", argv }) })).json()) as Record<string, any>
    for (const [who, headers] of [["ci", program], ["reader", delegated]] as const) {
      const listed = await ask(headers, ["profile", "ls", "--json"])
      expect(listed.exit, `${who}: ${JSON.stringify(listed)}`).toBe(0)
      expect((listed.document.profiles as Array<{ name: string }>).map((one) => one.name), who).toEqual(["jobs"])
      const closed = await ask(headers, ["profile", "settings", "closed", "--json"])
      expect(closed.exit, who).not.toBe(0)
      expect((await ask(headers, ["profile", "settings", "jobs", "--json"])).exit, who).toBe(0)
    }
  }, 60_000)
})

describe("a run and its key are the person's who made them", () => {
  const OLD = "old@example.com"
  const two = (more: Record<string, object> = {}) => peopleOf({ ada: { admin: true }, bo: { admin: true, emails: [BO, OLD] }, cy: {}, ...more })
  /** What the record is once OLD was taken out of bo's, or given to someone. */
  const without = (bo: object = {}, more: Record<string, object> = {}) => peopleOf({ ada: { admin: true }, bo: { admin: true, ...bo }, cy: {}, ...more })
  const ENDPOINT = { endpoint: { enabled: true, command: "true", outputs: ["out"], concurrency: 1 } }

  /** With an sbx that says who it runs for, and holds each `up` until told. */
  const runs = async (name: string) => {
    const [stub, log, go] = [join(TMP, `${name}.ts`), join(TMP, `${name}.log`), join(TMP, `${name}.go`)]
    writeFileSync(stub, `import { appendFileSync, existsSync } from "node:fs"\nconst argv = process.argv.slice(2)\nif (argv.includes("up")) {\n  appendFileSync(${JSON.stringify(log)}, process.env.SBX_USER + " " + process.env.SBX_EMAIL + "\\n")\n  while (!existsSync(${JSON.stringify(go)})) await Bun.sleep(20)\n}\nif (argv.includes("rm")) appendFileSync(${JSON.stringify(log)}, "rm " + argv.filter((one) => one !== "rm").join(" ") + " served=" + (process.env.SBX_SERVED ?? "no") + "\\n")\nif (argv.includes("run")) console.log("out aGk=")\nelse console.log("{}")\n`)
    const p = await plane(name, { people: two(), self: [process.execPath, stub], runsDb: join(TMP, `${name}.sqlite`) })
    await keepProfile(p.db, "jobs", ENDPOINT)
    const token = `sbxrun_${Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")}`
    const made = await p.call("PUT", "/v1/profiles/jobs/run-keys/ci", OLD, { sha256: createHash("sha256").update(token).digest("hex") })
    expect(made, JSON.stringify(made.body)).toMatchObject({ status: 200, body: { enabled: true } })
    const withKey = async (method: string, path = "", body?: unknown): Promise<Answer> => {
      const answer = await fetch(`${p.url()}/v1/profiles/jobs/runs${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) })
      return { status: answer.status, body: (await answer.json()) as Record<string, any> }
    }
    const lines = async () => ((await Bun.file(log).exists()) ? (await Bun.file(log).text()).trim().split("\n") : [])
    return { p, withKey, submit: (key: string) => withKey("POST", "", { key, input: {} }), release: () => writeFileSync(go, ""), began: async () => (await lines()).filter((one) => !one.startsWith("rm ")), removed: async () => (await lines()).filter((one) => one.startsWith("rm ")) }
  }

  test("a key still submits and reads when the email it was made with is taken out; a sign-in with it does not", async () => {
    const r = await runs("key-email")
    r.release()
    expect((await r.submit("one")).status).toBe(202)
    await keepPeople(r.p.db, without())
    const next = await r.submit("two")
    expect(next.status, JSON.stringify(next.body)).toBe(202)
    expect(await until(async () => (await r.withKey("GET", `/${next.body.id}`)).body.status === "succeeded")).toBe(true)
    expect((await r.withKey("GET")).body.runs.length).toBe(2)
    expect((await r.began()).at(-1)).toBe(`bo ${BO}`)
    expect((await r.p.call("GET", "/v1/me", OLD)).status).toBe(401)
    expect((await r.p.call("POST", "/v1/profiles/jobs/runs", OLD, { key: "x", input: {} })).status).toBeGreaterThanOrEqual(400)
  }, 60_000)

  test("and is refused once the person is no admin, the profile is not open to them, or they are taken off", async () => {
    const r = await runs("key-person")
    const works = async () => (await r.withKey("GET")).status
    expect(await works()).toBe(200)
    await keepPeople(r.p.db, without({ admin: false }))
    expect(await works()).toBe(401)
    await keepPeople(r.p.db, without())
    expect(await works()).toBe(200)
    await keepProfile(r.p.db, "jobs", { ...ENDPOINT, access: { people: ["ada"] } })
    expect(await works()).toBe(403)
    await keepProfile(r.p.db, "jobs", ENDPOINT)
    expect(await works()).toBe(200)
    await keepPeople(r.p.db, without({ removed: { by: "ada", at: WHEN } }))
    expect(await works()).toBe(403)
  }, 60_000)

  test("and is never someone else's who has the email since, whether its maker is there or not; one merged is who they are now", async () => {
    const r = await runs("key-given")
    r.release()
    // Ada has it now, an admin too: what the key does is still Bo's.
    const given = (bo: object = {}) => without(bo, { ada: { admin: true, emails: [ADA, OLD] } })
    await keepPeople(r.p.db, given())
    expect((await r.submit("one")).status).toBe(202)
    expect(await until(async () => (await r.began()).length === 1)).toBe(true)
    expect(await r.began()).toEqual([`bo ${BO}`])
    await keepPeople(r.p.db, given({ removed: { by: "ada", at: WHEN } }))
    expect((await r.withKey("GET")).status).toBe(403)
    expect((await r.submit("two")).status).toBe(403)
    // Bo merged into Dee, after that email went to Ada.
    await keepPeople(r.p.db, peopleOf({ ada: { admin: true, emails: [ADA, OLD] }, dee: { admin: true, emails: ["dee@example.com", BO], formerly: ["bo"] } }))
    expect((await r.submit("three")).status).toBe(202)
    expect(await until(async () => (await r.began()).length === 2)).toBe(true)
    expect((await r.began())[1]).toStartWith("dee ")
  }, 60_000)

  for (const [what, people, access] of [
    ["was taken off", without({ removed: { by: "ada", at: WHEN } }), undefined],
    ["was merged into another", peopleOf({ ada: { admin: true }, dee: { emails: ["dee@example.com", BO], formerly: ["bo"] } }), undefined],
    ["may not use the profile any more", without(), { people: ["ada"] }],
  ] as const) {
    test(`the sandbox of a run that is over goes, also when its maker ${what}; and nothing else is done for them`, async () => {
      const r = await runs(`over-${what.length}`)
      const run = await r.p.call("POST", "/v1/profiles/jobs/runs", OLD, { key: "one", input: {} })
      const waiting = await r.p.call("POST", "/v1/profiles/jobs/runs", OLD, { key: "two", input: {} })
      expect(await until(async () => (await r.began()).length === 1)).toBe(true)
      await keepPeople(r.p.db, people)
      if (access) await keepProfile(r.p.db, "jobs", { ...ENDPOINT, access })
      // It stops in the middle of the run: one that starts again only has the run's sandbox to remove.
      await r.p.restart()
      r.release()
      expect(await until(async () => (await r.removed()).length > 0)).toBe(true)
      const over = async () => (await r.p.call("GET", `/v1/profiles/jobs/runs/${waiting.body.id}`, ADA)).body.status
      expect(await until(async () => (await over()) !== "queued" && (await over()) !== "running" && (await over()) !== "starting", 10_000)).toBe(true)
      expect((await r.removed())[0]).toBe(`rm -p jobs ${run.body.sandbox} --tree --force --json served=no`)
      if (people.people.dee) return
      // The one that waited is not begun, and nothing but the first one's sandbox was touched.
      expect(await over()).toBe("failed")
      expect((await r.began()).length).toBe(1)
      expect((await r.removed()).length).toBe(1)
    }, 60_000)
  }

  for (const [what, after, runsAs] of [
    ["whose email was taken out runs as them", without(), `bo ${BO}`],
    ["whose email is someone else's now runs as them", without({}, { ada: { admin: true, emails: [ADA, OLD] } }), `bo ${BO}`],
    ["of someone taken off does not run, whoever has the email", without({ removed: { by: "ada", at: WHEN } }, { ada: { admin: true, emails: [ADA, OLD] } }), undefined],
  ] as const) {
    test(`a queued run ${what}`, async () => {
      const r = await runs(`queued-${what.length}`)
      // One of Ada's holds the only place; Bo's, signed in with the old email, waits for it.
      expect((await r.p.call("POST", "/v1/profiles/jobs/runs", ADA, { key: "first", input: {} })).status).toBe(202)
      expect(await until(async () => (await r.began()).length === 1)).toBe(true)
      const waiting = await r.p.call("POST", "/v1/profiles/jobs/runs", OLD, { key: "second", input: {} })
      expect(waiting.body.status).toBe("queued")
      await keepPeople(r.p.db, after)
      r.release()
      const now = async () => (await r.p.call("GET", `/v1/profiles/jobs/runs/${waiting.body.id}`, ADA)).body.status
      expect(await until(async () => ["succeeded", "failed"].includes(await now()), 15_000)).toBe(true)
      expect(await now()).toBe(runsAs ? "succeeded" : "failed")
      expect((await r.began()).slice(1)).toEqual(runsAs ? [runsAs] : [])
    }, 60_000)
  }
})

describe("the setup code, tried by many", () => {
  test("one account's wrong tries wait for that account alone", async () => {
    const p = await plane("tries", {})
    const code = await p.code()
    let last = 0
    for (let i = 0; i < 40 && last !== 429; i++) last = (await p.call("POST", "/v1/claim", "eve@example.com", { code: "wrong" })).status
    expect(last).toBe(429)
    expect((await p.call("POST", "/v1/claim", "eve@example.com", { code })).status).toBe(429)
    expect((await p.call("POST", "/v1/claim", ADA, { code })).status).toBe(200)
  }, 60_000)
})

describe("a name a closed profile had", () => {
  test("is not for someone it was not open to: what is kept under it would be theirs", async () => {
    const p = await plane("name-again", { people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }) })
    for (const name of ["shut", "all", "moved"]) expect((await p.call("POST", "/v1/profiles", ADA, { name, repo: "acme/a", ...(name === "all" ? {} : { settings: { access: { people: ["cy"] } } }) })).status).toBe(201)
    for (const name of ["shut", "all"]) expect((await p.call("DELETE", `/v1/profiles/${name}`, ADA)).status).toBe(200)
    expect((await p.call("POST", "/v1/profiles/moved/rename", ADA, { name: "elsewhere" })).status).toBe(200)
    for (const name of ["shut", "moved"]) {
      const made = await p.call("POST", "/v1/profiles", BO, { name })
      expect([made.status >= 400, made.body.error], name).toEqual([true, expect.stringContaining("kept under that name")])
    }
    expect((await p.call("POST", "/v1/profiles", BO, { name: "mine" })).status).toBe(201)
    expect((await p.call("POST", "/v1/profiles/mine/rename", BO, { name: "shut" })).status).toBeGreaterThanOrEqual(400)
    // One that was everyone's is anyone's again; one of those it was open to, or an admin, may.
    expect((await p.call("POST", "/v1/profiles", BO, { name: "all" })).status).toBe(201)
    expect((await p.call("POST", "/v1/profiles", "cy@example.com", { name: "shut" })).status).toBe(201)
    expect((await p.call("POST", "/v1/profiles", ADA, { name: "moved" })).status).toBe(201)
  }, 120_000)
})

describe("the gateway's sessions and ways in, on a control plane", () => {
  test("a way in that this control plane carries ends when its person is taken off, or the profile is not open to them", async () => {
    // A sandbox's port, and an sbx that finds a way in to it and holds it.
    const port = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request, server) => (server.upgrade(request) ? undefined : new Response("no")), websocket: { message: (socket, message) => void socket.send(message) } })
    afterAll(() => port.stop(true))
    const stub = join(TMP, "holds.ts")
    writeFileSync(stub, `if (process.argv.includes("_connect")) {\n  console.log(JSON.stringify({ url: "http://127.0.0.1:${port.port}", token: "t", held: true }))\n  setInterval(() => {}, 1000)\n} else {\n  process.env.SBX_CONFIG_DIR = ${JSON.stringify(join(TMP, "carried"))}\n  await import(${JSON.stringify(CLI)})\n}\n`)
    const p = await plane("carried", { people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }), self: [process.execPath, stub], freshMs: 60_000 })
    expect(await p.call("POST", "/v1/profiles", ADA, { name: "carry", repo: "acme/a" })).toMatchObject({ status: 201 })
    const open = async (who: string) => {
      const made = await p.call("POST", "/v1/connect", who, { profile: "carry", instance: "i-1", port: 22 })
      expect(made.status, JSON.stringify(made.body)).toBe(200)
      const socket = new WebSocket(`${p.url().replace("http", "ws")}${made.body.carry}`, { headers: { authorization: `Bearer ${made.body.token}` } } as unknown as string[])
      const seen = { closed: false, back: 0 }
      socket.onclose = () => void (seen.closed = true)
      socket.onmessage = () => void seen.back++
      await new Promise((ready) => (socket.onopen = ready))
      socket.send("hello")
      expect(await until(() => seen.back > 0)).toBe(true)
      return seen
    }
    const [ada, bo, cy] = [await open(ADA), await open(BO), await open("cy@example.com")]
    await p.call("DELETE", "/v1/team/cy", ADA)
    expect(await until(() => cy.closed)).toBe(true)
    expect([ada.closed, bo.closed]).toEqual([false, false])
    await p.call("PATCH", "/v1/profiles/carry", ADA, { set: { "access.people": ["ada"] } })
    expect(await until(() => bo.closed)).toBe(true)
    expect(ada.closed).toBe(false)
  }, 90_000)

  /** A session as the gateway signs one, for whoever signed in to this host up to twelve hours ago. */
  const session = (key: string, value: Record<string, unknown>) => {
    const body = Buffer.from(JSON.stringify(value)).toString("base64url")
    return `__Host-sbx-session=${body}.${createHmac("sha256", Buffer.from(key, "base64url")).update(body).digest().toString("base64url")}`
  }
  test("end with the person's place on the team, and with the profile's being open to them", async () => {
    const p = await plane("gateway", { people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }) })
    await keepProfile(p.db, "web", { gateway: { enabled: true, domain: "gw.example.com", client_id: "sbx-web" }, sandbox: { ports: [{ name: "web", port: 3000 }] } })
    const host = "nothing.gw.example.com"
    const open = async (person: string) => {
      const { readFileSync } = await import("node:fs")
      const key = readFileSync(join(STATE_DIR, "gateway.key"), "utf8").trim()
      return fetch(`${p.url()}/`, { redirect: "manual", headers: { host, accept: "application/json", cookie: session(key, { p: person, pr: "web", e: `${person}@example.com`, a: false, h: host, x: Math.floor(Date.now() / 1000) + 3600 }) } })
    }
    mkdirSync(STATE_DIR, { recursive: true })
    writeFileSync(join(STATE_DIR, "gateway.key"), `${Buffer.alloc(32, 9).toString("base64url")}\n`)
    // Someone there: on to the sandbox, of which there is none.
    expect((await open("cy")).status).toBe(404)
    await p.call("DELETE", "/v1/team/cy", ADA)
    expect((await open("cy")).status).toBe(403)
    expect((await open("bo")).status).toBe(404)
    await p.call("PATCH", "/v1/profiles/web", ADA, { set: { "access.people": ["ada"] } })
    expect((await open("bo")).status).toBe(403)
  }, 90_000)
})
