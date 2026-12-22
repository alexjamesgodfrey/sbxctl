/**
 * The people of a control plane (src/core/people.ts, src/control/people.ts), on one run for real:
 * its first admin by the setup code, who signs in as whom, what an admin changes and what is never
 * allowed, and a profile that is open to some (`access.people`). A SQLite file is where it keeps
 * things, the issuer is a stand-in, and the real `sbx` runs each request.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { testIssuer } from "./issuer.ts"
import { AT as WHEN, keepPeople, peopleOf } from "./people.ts"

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
const { setupCode, claimWith, joinByDomain, writePeople, TRIES } = await import("../src/control/people.ts")
const { readTeamLog } = await import("../src/core/team-settings.ts")
const { signSandboxToken, EDGE_USE } = await import("../src/control/sandbox-token.ts")

const issuer = await testIssuer()
afterAll(() => issuer.stop())
const CLI = resolve(import.meta.dir, "..", "src", "cli.ts")

type Answer = { status: number; body: Record<string, any> }
/** A control plane of its own: its config directory, its database, what it says, and a way to ask it. */
const plane = async (name: string, options: { more?: string; people?: ReturnType<typeof peopleOf>; raw?: string } = {}) => {
  const dir = join(TMP, name)
  mkdirSync(dir, { recursive: true })
  const file = join(dir, "config.toml")
  const db = join(dir, "kept.db")
  writeFileSync(file, `[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${issuer.origin}"\nclient_id = "sbx"\n${options.more ?? ""}`)
  const state = fileState({ path: db })
  if (options.people) {
    await keepPeople(db, options.people)
    await state.put("control/defaults", JSON.stringify({ sections: { provider: "modal", modal: { profile: "team" }, ssh: { enabled: true } }, since: WHEN }))
  }
  if (options.raw !== undefined) await state.put(PEOPLE_KEY, options.raw)
  const said: string[] = []
  const start = async () =>
    serve({ root: (await servedFileGate(tomlRoot(file), (line) => void said.push(line)))!, host: "127.0.0.1", port: 0, say: (line) => void said.push(line), self: [process.execPath, CLI], wakeEveryMs: 0, rolesEveryMs: 0, freshMs: 0, settingsCacheTtlMs: 0, telemetrySecret: SECRET })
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
    for (let i = 0; i < TRIES; i++) expect(setup.try(`${setup.code}x`)).toBe("no")
    expect(setup.try(setup.code)).toBe("wait")
    now += 61_000
    expect(setup.try(`${setup.code}\n`)).toBe("yes")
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
    expect(JSON.parse((await p.state.get("profile/old"))!).sections).toEqual({ sandbox: { cpu: 2 }, access: { people: ["ada"] } })
    expect((await p.call("POST", "/v1/call", ADA, { profile: "old", argv: ["ls", "--json"] })).status).toBe(200)
    expect((await p.call("POST", "/v1/call", "cy@example.com", { profile: "old", argv: ["ls", "--json"] })).status).toBe(403)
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
