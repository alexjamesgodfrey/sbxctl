/**
 * The team a control plane kept by email, made into people once when it starts
 * (src/control/convert-people.ts): what each record becomes, who may use which profile before and
 * after, and that one stopped anywhere is taken up again without anyone getting more meanwhile.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import type { StateProvider } from "../src/core/state-provider.ts"
import { AT } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-convert-")))
const ENV = { SBX_CONFIG_DIR: join(TMP, "none"), SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home") }
const BEFORE = Object.fromEntries(Object.keys(ENV).map((key) => [key, process.env[key]]))
beforeAll(() => void Object.assign(process.env, ENV))
afterAll(() => {
  for (const [key, value] of Object.entries(BEFORE)) if (value === undefined) delete process.env[key]
  else process.env[key] = value
  rmSync(TMP, { recursive: true, force: true })
})

const { convert, convertPeople, ConvertStopped, sameOf } = await import("../src/control/convert-people.ts")
const { fileState } = await import("../src/state/file.ts")
const { servedFileGate, DatabaseUnreadable } = await import("../src/control/file-gate.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { parsePeople, PEOPLE_KEY, whoIs } = await import("../src/core/people.ts")
const { readTeamLog } = await import("../src/core/team-settings.ts")

const member = (more: Record<string, unknown> = {}) => ({ admin: false, by: "ada", at: AT, ...more }) as never
/** As a team really was kept: two people with two emails, one of them renamed and an old one taken off, a test person taken off. */
const TEAM = {
  "ada@example.com": member({ admin: true, person: "ada", formerly: ["ada-l"] }),
  "ada.l@example.com": member({ admin: true, person: "ada", removed: true }),
  "bo@example.com": member({ admin: true, person: "bo" }),
  "bo.b@home.example": member({ person: "bo" }),
  "cy@example.com": member(),
  "e2e-roles@example.com": member({ person: "e2etest", removed: true }),
}
const PROFILES = {
  open: { sandbox: { repo: "acme/app" } },
  infra: { sandbox: { cpu: 4 }, auth: { allow: ["ada@example.com"], admins: ["ada@example.com"] } },
  ci: { auth: { also: [{ issuer: "https://ci.example.com", audience: "sbx", person: "ci", require: { repository: "acme/app" } }] } },
  agents: { auth: { delegators: { pages: { public_key: "k" } } } },
}
const FILE = { defaults: { auth: { provider: "oidc", admins: ["ada@example.com"] } } }

describe("what the team becomes", () => {
  test("a person for each name, an admin when one of their emails was; what was taken off stays off; a profile's list is names", () => {
    const made = convert({ team: TEAM, auth: FILE.defaults.auth, profiles: PROFILES, at: AT })
    expect(made.people).toEqual({
      version: 1,
      people: {
        ada: { admin: true, emails: ["ada@example.com"], by: "ada", at: AT, formerly: ["ada-l"] },
        bo: { admin: true, emails: ["bo.b@home.example", "bo@example.com"], by: "ada", at: AT },
        cy: { admin: false, emails: ["cy@example.com"], by: "ada", at: AT },
        e2etest: { admin: false, emails: ["e2e-roles@example.com"], by: "ada", at: AT, removed: { by: "ada", at: AT } },
      },
      removedEmails: { "ada.l@example.com": { person: "ada", by: "ada", at: AT } },
    })
    expect(made.notes.join("\n")).toContain("bo is an admin by every email now")
    // Only the profile that named people changes; programs and delegators are none.
    expect(Object.keys(made.profiles)).toEqual(["infra"])
    // What it said by email stays beside it: an older sbx, put back, reads that.
    expect(made.profiles.infra!.sections).toEqual({ ...PROFILES.infra, access: { people: ["ada"] } })
    for (const email of ["ada.l@example.com", "e2e-roles@example.com"]) expect(() => whoIs(made.people, email), email).toThrow("taken off")
  })

  test("an admin only the file names is one; the file's domain is kept; its admins count over what the record says of them", () => {
    const made = convert({ team: { "bo@example.com": member() }, auth: { admins: ["Ada@Example.com", "bo@example.com"], allow_domain: "@Example.org" }, profiles: {}, at: AT })
    expect(made.people).toMatchObject({ domain: "example.org", people: { ada: { admin: true, by: "config file" }, bo: { admin: true } } })
  })

  test("it never guesses whose an email is: it stops, and takes the word of who runs it", () => {
    const from = { team: { "bo.b@home.example": member({ person: "bo" }) }, auth: { admins: ["ada@example.com", "bo@example.com"] }, profiles: {}, at: AT }
    expect(() => convert(from)).toThrow("--same bo@example.com=bo")
    expect(convert({ ...from, same: { "bo@example.com": "bo" } }).people.people.bo).toMatchObject({ admin: true, emails: ["bo.b@home.example", "bo@example.com"] })
    expect(Object.keys(convert({ ...from, same: { "bo@example.com": "bobby" } }).people.people).sort()).toEqual(["ada", "bo", "bobby"])
    expect(() => convert({ ...from, same: { "bo@example.com": "bo", "zed@example.com": "bo" } })).toThrow("nobody signs in with that email")
    expect(() => convert({ team: {}, auth: { admins: ["42@example.com"] }, profiles: {}, at: AT })).toThrow("gives no name")
    expect(sameOf(["Bo@Example.com=bo"])).toEqual({ "bo@example.com": "bo" })
    for (const bad of ["bo", "bo@example.com", "bo@example.com=Root!", "bo@example.com=root"]) expect(() => sameOf([bad]), bad).toThrow(ConvertStopped)
  })

  test("what it can't say in the new way stops it, rather than open a profile to more or fewer", () => {
    const base = { team: TEAM, auth: FILE.defaults.auth, at: AT }
    expect(() => convert({ ...base, profiles: { x: { auth: { allow: ["zed@example.com"] } } } })).toThrow("open to zed@example.com")
    expect(() => convert({ ...base, profiles: { x: { auth: { allow: ["ada.l@example.com"] } } } })).toThrow("open to ada.l@example.com")
    expect(() => convert({ ...base, profiles: { x: { auth: { allow_domain: "example.com" } } } })).toThrow("everyone at example.com")
    expect(() => convert({ ...base, profiles: { x: { auth: { people: { "bo@example.com": "robert" } } } } })).toThrow("calls bo@example.com robert")
    // As it was: those a list names and the admins, who were let in with it.
    expect(convert({ ...base, profiles: { x: { auth: { allow: ["cy@example.com"] } } } }).profiles.x!.people).toEqual(["ada", "bo", "cy"])
    expect(convert({ ...base, profiles: { x: { auth: { allow: ["cy@example.com"], admins: [] } } } }).profiles.x!.people).toEqual(["cy"])
    // With admins only it was everyone's, and is.
    const everyones = convert({ ...base, profiles: { x: { sandbox: { cpu: 1 }, auth: { admins: ["cy@example.com"] } } } }).profiles.x!
    expect(everyones.people).toBeUndefined()
    expect(everyones.sections).toEqual({ sandbox: { cpu: 1 } })
    // A list with no one in it was the admins' alone, never everyone's.
    expect(convert({ ...base, profiles: { x: { auth: { allow: [] } } } }).profiles.x!.people).toEqual(["ada", "bo"])
    expect(convert({ ...base, profiles: { x: { auth: { allow: [], admins: ["cy@example.com"] } } } }).profiles.x!.people).toEqual(["cy"])
    expect(() => convert({ ...base, profiles: { x: { auth: { allow: [], admins: [] } } } })).toThrow("open to nobody")
    expect(() => convert({ ...base, profiles: { x: { auth: { allow: "ada@example.com" } } } })).toThrow("not a list")
    expect(() => convert({ team: { "cy@example.com": member() }, auth: {}, profiles: {}, at: AT })).toThrow("nobody would be an admin")
  })
})

const seeded = async (name: string): Promise<StateProvider & { path: string }> => {
  const path = join(TMP, `${name}.db`)
  const state = fileState({ path })
  await state.put("control/team", JSON.stringify(TEAM))
  for (const [profile, sections] of Object.entries(PROFILES)) await state.put(`profile/${profile}`, JSON.stringify({ sections, by: "ada", at: AT }))
  return { ...state, path }
}
const people = async (state: StateProvider) => parsePeople((await state.get(PEOPLE_KEY))!, "test")
const infra = async (state: StateProvider) => (JSON.parse((await state.get("profile/infra"))!) as { sections: Record<string, any> }).sections

describe("done once, in the database", () => {
  test("a dry run changes nothing; then it is done and written down; again there is nothing to do; what it read stays", async () => {
    const state = await seeded("once")
    const before = await state.list("")
    expect((await convertPeople(state, FILE, { dryRun: true }))!.people.people.ada).toBeDefined()
    expect(await state.list("")).toEqual(before)
    expect(await convertPeople(state, FILE)).toBeDefined()
    expect(Object.keys((await people(state)).people)).toEqual(["ada", "bo", "cy", "e2etest"])
    expect(await infra(state)).toEqual({ ...PROFILES.infra, access: { people: ["ada"] } })
    expect(await state.get("control/team")).toBe(JSON.stringify(TEAM))
    const log = await readTeamLog(state, "defaults")
    expect(log.map((one) => one.setting).sort()).toEqual(["(profile infra) access.people", "(team) made into people"])
    expect(log.find((one) => one.setting.startsWith("(profile"))).toMatchObject({ before: PROFILES.infra.auth, after: ["ada"] })
    const after = await state.list("")
    expect(await convertPeople(state, FILE)).toBeUndefined()
    expect(await state.list("")).toEqual(after)
  })

  test("stopped after any write, in a store that has no transactions, nobody signs in and the next start finishes it", async () => {
    for (const stopAt of [1, 2, 3, 4, 5]) {
      const state = await seeded(`stopped-${stopAt}`)
      let writes = 0
      const { transactWrite: _, ...plain } = state
      const failing: StateProvider = { ...plain, put: async (...args) => {
        if (++writes === stopAt) throw new Error("the process ended here")
        return state.put(...args)
      } }
      await expect(convertPeople(failing, FILE), `${stopAt}`).rejects.toThrow("ended here")
      // No people yet: no one is let in, and a profile that was some people's never is everyone's.
      expect(await state.get(PEOPLE_KEY)).toBeNull()
      const now = await infra(state)
      // What it is going to do is written down before any of it is done.
      if (stopAt > 2) expect((await readTeamLog(state, "defaults")).map((one) => one.setting)).toContain("(team) made into people")
      expect(Boolean(now.access?.people?.length || now.auth?.allow?.length), JSON.stringify(now)).toBe(true)
      expect(await convertPeople(plain, FILE)).toBeDefined()
      expect((await people(state)).people.ada).toBeDefined()
      expect((await infra(state)).access).toEqual({ people: ["ada"] })
    }
  })

  test("two processes at once: one does it, both go on with the same people", async () => {
    const state = await seeded("two")
    const dir = join(TMP, "two")
    mkdirSync(dir, { recursive: true })
    const script = join(dir, "run.ts")
    const src = resolve(import.meta.dir, "..", "src")
    writeFileSync(script, `import { convertPeople } from ${JSON.stringify(join(src, "control/convert-people.ts"))}\nimport { fileState } from ${JSON.stringify(join(src, "state/file.ts"))}\nconst done = await convertPeople(fileState({ path: ${JSON.stringify(state.path)} }), ${JSON.stringify(FILE)})\nconsole.log(done ? "did it" : "was done")\n`)
    const runs = [1, 2, 3].map(() => Bun.spawn([process.execPath, script], { env: { ...process.env }, stdout: "pipe", stderr: "pipe" }))
    const said = await Promise.all(runs.map(async (run) => ({ out: (await new Response(run.stdout).text()).trim(), err: await new Response(run.stderr).text(), code: await run.exited })))
    expect(said.map((one) => one.code), JSON.stringify(said)).toEqual([0, 0, 0])
    expect(said.filter((one) => one.out === "did it")).toHaveLength(1)
    expect((await readTeamLog(state, "defaults")).filter((one) => one.setting === "(team) made into people")).toHaveLength(1)
  })

  test("a hundred keys at once where the store can; more, or in one that can't, one after another", async () => {
    const state = await seeded("many")
    for (let i = 0; i < 60; i++) await state.put(`profile/p${i}`, JSON.stringify({ sections: PROFILES.infra, by: "ada", at: AT }))
    const sizes: number[] = []
    const counted: StateProvider = { ...state, transactWrite: async (ops) => (sizes.push(ops.length), state.transactWrite!(ops)) }
    expect(await convertPeople(counted, FILE)).toBeDefined()
    // 61 profiles, their 61 entries and more: too many for one.
    expect(sizes).toEqual([])
    const fewer = await seeded("fewer")
    for (let i = 0; i < 40; i++) await fewer.put(`profile/p${i}`, JSON.stringify({ sections: PROFILES.infra, by: "ada", at: AT }))
    expect(await convertPeople({ ...fewer, transactWrite: async (ops) => (sizes.push(ops.length), fewer.transactWrite!(ops)) }, FILE)).toBeDefined()
    expect(sizes).toHaveLength(1)
    expect(sizes[0]).toBeGreaterThan(25)
    expect(sizes[0]).toBeLessThanOrEqual(100)
  })

  test("a team an older sbx changed since stops it, naming what, until it is said which counts", async () => {
    const changes: Array<[string, (state: StateProvider) => Promise<unknown>, string]> = [
      ["people", (state) => state.put("control/team", JSON.stringify({ ...TEAM, "dee@example.com": member() })), "its people"],
      ["profile", (state) => state.put("profile/infra", JSON.stringify({ sections: { ...PROFILES.infra, access: { people: ["ada"] }, auth: { allow: ["ada@example.com", "cy@example.com"] } }, by: "ada", at: AT })), "profile infra"],
    ]
    for (const [what, change, said] of changes) {
      const state = await seeded(`changed-${what}`)
      await convertPeople(state, FILE)
      expect(await convertPeople(state, FILE)).toBeUndefined()
      await change(state)
      const before = await state.list("")
      const stopped = await convertPeople(state, FILE).catch((cause) => cause)
      expect(stopped, what).toBeInstanceOf(ConvertStopped)
      expect(stopped.message).toContain(said)
      expect(stopped.message).toContain("--keep")
      expect((await convertPeople(state, FILE, { again: true, dryRun: true }))!.people.version).toBe(1)
      expect(await state.list("")).toEqual(before)
      // Made anew from it, or left as it is; then there is nothing more to say.
      const other = await seeded(`changed-${what}-kept`)
      await convertPeople(other, FILE)
      await change(other)
      expect(await convertPeople(other, FILE, { keep: true })).toBeUndefined()
      expect(Object.keys((await people(other)).people)).toEqual(["ada", "bo", "cy", "e2etest"])
      expect(await convertPeople(other, FILE)).toBeUndefined()
      expect(await convertPeople(state, FILE, { again: true })).toBeDefined()
      if (what === "people") expect((await people(state)).people.dee).toBeDefined()
      else expect((await infra(state)).access).toEqual({ people: ["ada", "bo", "cy"] })
      expect(await convertPeople(state, FILE)).toBeUndefined()
    }
  })

  test("what is changed here, by person, is no change of that team's", async () => {
    const state = await seeded("changed-here")
    await convertPeople(state, FILE)
    await state.put("profile/infra", JSON.stringify({ sections: { sandbox: { cpu: 4 } }, by: "ada", at: AT }))
    await state.put(PEOPLE_KEY, JSON.stringify({ ...(await people(state)), domain: "example.org" }))
    expect(await convertPeople(state, FILE)).toBeUndefined()
  })

  test("nothing kept and nobody named: nothing to do, and the setup code is what comes next", async () => {
    const state = fileState({ path: join(TMP, "empty.db") })
    expect(await convertPeople(state, { defaults: { auth: { provider: "oidc" } } })).toBeUndefined()
    expect(await state.get(PEOPLE_KEY)).toBeNull()
  })
})

describe("when `sbx serve` starts", () => {
  const start = async (name: string, state: StateProvider & { path: string }, admins: string) => {
    const dir = join(TMP, `serve-${name}`)
    mkdirSync(dir, { recursive: true })
    const file = join(dir, "config.toml")
    writeFileSync(file, `[defaults.state]\nprovider = "file"\npath = "${state.path}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "https://auth.example.com"\nclient_id = "sbx"\nadmins = ${admins}\n`)
    const said: string[] = []
    return { said, dir, root: () => servedFileGate(tomlRoot(file), (line) => void said.push(line)) }
  }

  test("it converts, says what it made, and says that the file's admins are not read any more", async () => {
    const one = await start("whole", await seeded("serve-whole"), '["ada@example.com"]')
    expect(await one.root()).toBeDefined()
    // Each person by each address, and whether they are an admin: one whose admin was only the file's is seen.
    for (const line of ["ada@example.com is ada, an admin", "bo.b@home.example is bo, an admin", "cy@example.com is cy, not an admin", "ada.l@example.com stays taken off ada", "e2e-roles@example.com is e2etest, taken off"]) expect(one.said.join("\n")).toContain(line)
    expect(one.said.join("\n")).toContain("admins in")
  })

  test("one that has to be told whose an email is waits, telling only its log, until the command on its machine says", async () => {
    const state = await seeded("serve-unsure")
    const one = await start("unsure", state, '["cy@example.com", "c-y@example.com", "bo@corp.example"]')
    const stopped = await one.root().catch((cause) => cause)
    expect(stopped).toBeInstanceOf(DatabaseUnreadable)
    expect(stopped.message).toContain("--same bo@corp.example=bo")
    expect(stopped.told).not.toContain("@")
    expect(await state.get(PEOPLE_KEY)).toBeNull()
    mkdirSync(ENV.SBX_STATE_DIR, { recursive: true })
    const sbx = (...args: string[]) => Bun.spawnSync([process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts"), "team", "convert", ...args, "--json"], { env: { ...process.env, SBX_CONFIG_DIR: one.dir }, stdout: "pipe", stderr: "pipe" })
    expect(sbx("--dry-run").stderr.toString()).toContain("--same bo@corp.example=bo")
    // Looked at on that machine meanwhile, the team is not an empty one.
    const listed = Bun.spawnSync([process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts"), "team", "ls"], { env: { ...process.env, SBX_CONFIG_DIR: one.dir }, stdout: "pipe", stderr: "pipe" })
    expect(listed.exitCode).toBe(1)
    expect(listed.stderr.toString()).toContain("`sbx team convert`")
    const dry = sbx("--dry-run", "--same", "bo@corp.example=bo")
    expect(dry.exitCode, dry.stderr.toString()).toBe(0)
    expect(JSON.parse(dry.stdout.toString())).toMatchObject({ converted: false, dryRun: true, profiles: { infra: { people: ["ada"] } } })
    expect(await state.get(PEOPLE_KEY)).toBeNull()
    expect(JSON.parse(sbx("--same", "bo@corp.example=bo").stdout.toString())).toMatchObject({ converted: true })
    expect((await people(state)).people.bo!.emails).toEqual(["bo.b@home.example", "bo@corp.example", "bo@example.com"])
    expect(await one.root()).toBeDefined()
  })

  test("a team that can't be read is never taken for no team", async () => {
    const state = fileState({ path: join(TMP, "bad-team.db") })
    await state.put("control/team", "{not json")
    const one = await start("bad", { ...state, path: join(TMP, "bad-team.db") }, "[]")
    await expect(one.root()).rejects.toBeInstanceOf(DatabaseUnreadable)
    expect(await state.get(PEOPLE_KEY)).toBeNull()
  })
})
