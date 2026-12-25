/**
 * What a control plane does while its database is slow, does not answer, fails or holds something
 * that makes no sense (src/control/reader.ts, and server.ts, which takes what was read): who is
 * still signed in, for how long, how often it is read, and what its log says. A SQLite file is the
 * database, behind a stand-in that misbehaves as told; the issuer is a stand-in too.
 */
import { afterAll, describe, expect, spyOn, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import type { StateProvider } from "../src/core/state-provider.ts"
import { testIssuer } from "./issuer.ts"
import { AT, keepPeople, keepProfile, peopleOf } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-reads-")))
const VARS = ["SBX_CONFIG_DIR", "SBX_STATE_DIR", "SBX_NO_PIN", "SBX_REPO", "HOME", "SBX_SERVED", "SBX_CONTROL", "SBX_STORED_PROFILES"]
const BEFORE = Object.fromEntries(VARS.map((key) => [key, process.env[key]]))
for (const key of VARS) delete process.env[key]
Object.assign(process.env, { SBX_CONFIG_DIR: join(TMP, "none"), SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home") })
afterAll(() => {
  for (const [key, value] of Object.entries(BEFORE)) if (value === undefined) delete process.env[key]
  else process.env[key] = value
  rmSync(TMP, { recursive: true, force: true })
})

const { serve } = await import("../src/control/server.ts")
const { servedFileGate } = await import("../src/control/file-gate.ts")
const toml_ = await import("../src/core/toml.ts")
const { tomlRoot } = toml_
const { fileState } = await import("../src/state/file.ts")
const { PEOPLE_KEY } = await import("../src/core/people.ts")

const issuer = await testIssuer()
afterAll(() => issuer.stop())
const CLI = resolve(import.meta.dir, "..", "src", "cli.ts")
const [ADA, BO, CY] = ["ada@example.com", "bo@example.com", "cy@example.com"]
const people = () => peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: {} })
const withoutCy = () => peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: { removed: { by: "ada", at: AT } } })

const until = async (done: () => boolean | Promise<boolean>, ms = 8_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await Bun.sleep(15)) if (await done()) return true
  return false
}

/** How the database behaves: called before each of its answers. */
type Trouble = (what: { readonly key: string; readonly read: boolean }) => Promise<void> | void
const never = () => new Promise<void>(() => {})

/** What each plane leaves running, ended at the end: a test that runs beside others can't call afterAll. */
const closing: Array<() => unknown> = []
afterAll(() => Promise.all(closing.map((close) => close())))

const plane = async (name: string, options: { freshMs?: number; reads?: { staleMs?: number; deadlineMs?: number; retryMs?: number }; wakeEveryMs?: number; self?: string[]; slow?: boolean; before?: (db: string) => Promise<void> } = {}) => {
  const dir = join(TMP, name)
  mkdirSync(dir, { recursive: true })
  const [file, db] = [join(dir, "config.toml"), join(dir, "kept.db")]
  const config = `[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${issuer.origin}"\nclient_id = "sbx"\n`
  writeFileSync(file, config)
  const state = fileState({ path: db })
  await keepPeople(db, people())
  const defaults = JSON.stringify({ sections: { provider: "modal", modal: { profile: "team" }, ssh: { enabled: true } }, since: AT })
  await state.put("control/defaults", defaults)
  await options.before?.(db)
  const it = { trouble: undefined as Trouble | undefined, catalogs: 0, peoples: 0 }
  const catalog: StateProvider = {
    ...state,
    list: async (prefix) => {
      if (prefix === "profile/") it.catalogs++
      await it.trouble?.({ key: prefix, read: true })
      return state.list(prefix)
    },
    get: async (key) => {
      if (key === PEOPLE_KEY) it.peoples++
      await it.trouble?.({ key, read: true })
      return state.get(key)
    },
  }
  const said: string[] = []
  const running = serve({ root: (await servedFileGate(tomlRoot(file)))!, host: "127.0.0.1", port: 0, say: (line) => void said.push(line), self: options.self ?? [process.execPath, CLI], wakeEveryMs: options.wakeEveryMs ?? 0, rolesEveryMs: 0, settingsCacheTtlMs: 0, freshMs: options.freshMs ?? 200, reads: { staleMs: 1_500, deadlineMs: 300, retryMs: 40, ...options.reads }, catalog })
  closing.push(() => running.stop())
  const url = `http://127.0.0.1:${running.server.port}`
  /** The answer's status, or 0 when there was none in three seconds. */
  const call = async (method: string, path: string, who: string, body?: unknown, headers: Record<string, string> = {}) => {
    try {
      const answer = await fetch(`${url}${path}`, { method, signal: AbortSignal.timeout(options.self || options.slow ? 20_000 : 3_000), headers: { "content-type": "application/json", ...(await issuer.as(who)), ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
      return { status: answer.status, body: (await answer.json().catch(() => null)) as Record<string, any> }
    } catch {
      return { status: 0, body: {} as Record<string, any> }
    }
  }
  const me = async (who = ADA) => (await call("GET", "/v1/me", who)).status
  expect(await until(async () => (await me()) === 200)).toBe(true)
  said.length = 0
  /** How often what is served is made again: its [defaults] are resolved each time. */
  const watchBuilds = () => {
    const real = toml_.defaultsProfileOf
    const toml = { count: 0, stop: () => spy.mockRestore() }
    const spy = spyOn(toml_, "defaultsProfileOf").mockImplementation((...given) => (toml.count++, real(...given)))
    return { toml }
  }
  return Object.assign(it, { watchBuilds, file, config, db, state, defaults, said, call, me, url })
}

/** Everyone asking, all the time, for so long: every status there was, and the longest wait. */
const load = async (p: { me: (who?: string) => Promise<number> }, ms: number) => {
  const statuses = new Map<number, number>()
  let longest = 0
  const end = Date.now() + ms
  await Promise.all(
    Array.from({ length: 12 }, async () => {
      while (Date.now() < end) {
        const began = Date.now()
        const status = await p.me()
        statuses.set(status, (statuses.get(status) ?? 0) + 1)
        longest = Math.max(longest, Date.now() - began)
        await Bun.sleep(5)
      }
    }),
  )
  return { statuses: [...statuses.keys()].sort(), asked: [...statuses.values()].reduce((a, b) => a + b, 0), longest }
}

describe("a database in trouble", () => {
  test("one that never answers holds nobody up: what was read last is used, then nobody is signed in, and it recovers", async () => {
    const p = await plane("hangs")
    p.trouble = never
    const during = await load(p, 900)
    expect(during.statuses).toEqual([200])
    expect(during.longest).toBeLessThan(900)
    expect(await until(async () => (await p.me()) === 503, 3_000)).toBe(true)
    // Turned away at once, not after a wait each.
    const over = await load(p, 400)
    expect(over.statuses).toEqual([503])
    p.trouble = undefined
    expect(await until(async () => (await p.me()) === 200)).toBe(true)
  }, 30_000)

  test("one that fails for less than the time what was read may be used for is noticed by nobody, and read now and then, one read at a time", async () => {
    const p = await plane("blip")
    await Bun.sleep(100)
    p.trouble = () => {
      throw new Error("ThrottlingException")
    }
    p.catalogs = 0
    const during = await load(p, 900)
    expect(during.statuses).toEqual([200])
    expect(during.asked).toBeGreaterThan(200)
    // 40 ms, 80, 160, 320, 640 (each less up to half of it), and not one for each request.
    expect(p.catalogs).toBeLessThanOrEqual(8)
    p.trouble = undefined
    expect(await until(() => p.said.some((line) => line.includes("is read again")))).toBe(true)
    expect(await p.me()).toBe(200)
    // Said as it began and as it ended.
    expect(p.said.filter((line) => line.includes("ThrottlingException")).length).toBe(1)
    expect(p.said.length).toBe(2)
  }, 30_000)

  test("one that fails for longer signs nobody in, says why once, and signs them in again at the first read", async () => {
    const p = await plane("long", { reads: { staleMs: 500 } })
    p.trouble = () => {
      throw new Error("no database")
    }
    expect(await until(async () => (await p.me()) === 503, 3_000)).toBe(true)
    p.catalogs = 0
    const over = await load(p, 800)
    expect(over.statuses).toEqual([503])
    expect(p.catalogs).toBeLessThanOrEqual(8)
    expect((await p.call("GET", "/v1/me", ADA)).body.error).toContain("database can't be read just now")
    expect(p.said.filter((line) => line.includes("no database")).length).toBe(2)
    expect(p.said.filter((line) => line.includes("nobody is signed in")).length).toBe(1)
    p.trouble = undefined
    expect(await until(async () => (await p.me()) === 200)).toBe(true)
    expect(p.said.length).toBe(3)
  }, 30_000)

  test("one that throttles in bursts turns nobody away", async () => {
    const p = await plane("bursts", { freshMs: 80 })
    let n = 0
    p.trouble = () => {
      if (Math.floor(n++ / 5) % 2) throw new Error("ThrottlingException")
    }
    const during = await load(p, 1_500)
    expect(during.statuses).toEqual([200])
    // Two lines for each burst at most, whatever the number of requests.
    expect(p.said.length).toBeLessThan(during.asked / 10)
  }, 30_000)

  test("in normal use no request waits for a read: it is read in the background", async () => {
    const p = await plane("ahead", { freshMs: 600, reads: { deadlineMs: 1_000 } })
    p.trouble = () => Bun.sleep(200)
    p.catalogs = 0
    const during = await load(p, 1_800)
    expect(during.statuses).toEqual([200])
    expect(during.longest).toBeLessThan(150)
    expect(p.catalogs).toBeLessThanOrEqual(6)
    expect(p.catalogs).toBeGreaterThanOrEqual(2)
  }, 30_000)

  test("someone taken off here is refused at once, also when the read after it fails", async () => {
    const p = await plane("removal", { freshMs: 60_000, reads: { staleMs: 60_000 } })
    expect(await p.me(CY)).toBe(200)
    // Its own reads fail from the moment it is written; the command, a process of its own, writes.
    let removing = true
    p.trouble = async ({ key }) => {
      if (removing && key === "profile/") throw new Error("no database")
    }
    expect((await p.call("DELETE", "/v1/team/cy", ADA)).status).not.toBe(0)
    expect(await until(async () => JSON.parse((await p.state.get(PEOPLE_KEY))!).people.cy.removed !== undefined)).toBe(true)
    for (let i = 0; i < 10; i++) expect(await p.me(CY)).toBe(503)
    removing = false
    expect(await until(async () => (await p.me(ADA)) === 200)).toBe(true)
    expect(await p.me(CY)).toBe(401)
  }, 30_000)

  test("one who is not signed in by the people as they are now changes nothing by those before, when they can't be read whole", async () => {
    const p = await plane("known-others", { freshMs: 60_000, reads: { staleMs: 60_000 } })
    await keepPeople(p.db, withoutCy())
    p.trouble = ({ key }) => {
      if (key === "profile/") throw new Error("ThrottlingException")
    }
    expect((await p.call("POST", "/v1/call", CY, { argv: ["profile", "add", "mine"] })).status).toBe(503)
  }, 30_000)
})

describe("a healthy database that others change all the time", () => {
  for (const [ms, changes] of [[100, 6], [300, 6], [1_000, 6], [2_000, 6]] as const) {
    test.concurrent(`nobody's change is turned away, nor their reads: reads of ${ms} ms, a change every second`, async () => {
      const p = await plane(`busy-${ms}`, { freshMs: 15_000, reads: { staleMs: 120_000, deadlineMs: 10_000, retryMs: 500 }, slow: true })
      p.trouble = ({ key }) => (key === "profile/" ? Bun.sleep(ms) : undefined)
      const seen = new Map<string, number>()
      let longest = 0
      const end = Date.now() + changes * 1_000
      const changing = (async () => {
        // The people, by another process, one second after another.
        for (let i = 0; Date.now() < end; i++) {
          await keepPeople(p.db, peopleOf({ ada: { admin: true }, bo: { admin: true }, cy: {}, [`new-${i}`]: {} }))
          await Bun.sleep(1_000)
        }
      })()
      const ask = async (method: string) => {
        while (Date.now() < end) {
          const began = Date.now()
          // A command that is refused before anything runs: how it is let in is what counts.
          const { status } = method === "GET" ? await p.call("GET", "/v1/me", BO) : await p.call("POST", "/v1/call", BO, { argv: ["tui"] })
          seen.set(`${method} ${status}`, (seen.get(`${method} ${status}`) ?? 0) + 1)
          longest = Math.max(longest, Date.now() - began)
          await Bun.sleep(20)
        }
      }
      await Promise.all([changing, ...Array.from({ length: 6 }, () => ask("POST")), ...Array.from({ length: 3 }, () => ask("GET"))])
      if (process.env.READS_REPORT) console.error(`reads of ${ms} ms: ${JSON.stringify(Object.fromEntries(seen))}, longest ${longest} ms`)
      expect([...seen.keys()].sort()).toEqual(["GET 200", "POST 400"])
      // The read under way, and the one it needs.
      expect(longest).toBeLessThan(2 * ms + 1_500)
    }, 40_000)
  }
})

describe("a command, and what it does to everyone else", () => {
  test("one that reads, or is refused, ends nobody's time while the database is down; that ends when it is over", async () => {
    const p = await plane("harmless", { reads: { staleMs: 4_000 }, slow: true })
    expect(await p.me(BO)).toBe(200)
    p.trouble = () => {
      throw new Error("no database")
    }
    const down = Date.now()
    const statuses = new Set<number>()
    const admins = (async () => {
      while (Date.now() - down < 3_000) {
        for (const who of [ADA, BO]) statuses.add(await p.me(who))
        await Bun.sleep(20)
      }
    })()
    const harmless = [
      await p.call("GET", "/v1/team/settings", CY),
      await p.call("POST", "/v1/call", CY, { argv: ["profile", "set", "nothing", "sandbox.cpu", "2"] }),
      await p.call("POST", "/v1/run", CY, { argv: ["profile", "set", "nothing", "sandbox.cpu", "2"] }),
      await p.call("POST", "/v1/call", ADA, { argv: ["team", "domain", "--json"] }),
    ]
    expect(harmless.map((one) => one.status)).not.toContain(503)
    await admins
    expect([...statuses]).toEqual([200])
    expect(await until(async () => (await p.me()) === 503, 4_000)).toBe(true)
    expect(Date.now() - down).toBeGreaterThan(3_300)
  }, 30_000)

  for (const path of ["/v1/call", "/v1/run"]) {
    test(`${path}: someone taken off is refused by the next request; and after a write nobody knows the end of, none is let in unread`, async () => {
      const name = path.slice(4)
      const p = await plane(`settled-${name}`, { freshMs: 60_000, reads: { staleMs: 60_000 }, slow: true })
      expect(await p.me(CY)).toBe(200)
      const gone = await p.call("POST", path, ADA, { argv: ["team", "rm", "cy", "--json"] })
      expect(gone.status).toBe(200)
      expect(await p.me(CY)).toBe(401)
      expect(await p.me(BO)).toBe(200)

      // An sbx that failed, and may have written.
      const stub = join(TMP, `unsure-${name}.ts`)
      writeFileSync(stub, `console.error("sbx: could not reach the database (it did not answer): it may have been written all the same")\nprocess.exit(1)\n`)
      const u = await plane(`unsure-${name}`, { freshMs: 60_000, reads: { staleMs: 60_000 }, self: [process.execPath, stub] })
      u.trouble = ({ key }) => {
        if (key === "profile/") throw new Error("no database")
      }
      await u.call("POST", path, ADA, { argv: ["team", "rm", "cy"] })
      expect(await u.me(CY)).toBe(503)
      u.trouble = undefined
      expect(await until(async () => (await u.me(CY)) === 200)).toBe(true)
    }, 60_000)
  }
})

describe("what was read and makes no control plane", () => {
  test("team settings that make no sense keep nobody signed in who was taken off, and take nothing down", async () => {
    const p = await plane("bad-settings", { before: (db) => keepProfile(db, "api", { sandbox: { cpu: 2 } }) })
    await p.state.put("control/defaults", "{ not json")
    await keepPeople(p.db, withoutCy())
    expect(await until(async () => (await p.me(CY)) === 401)).toBe(true)
    expect(await p.me(ADA)).toBe(200)
    expect((await p.call("GET", "/v1", ADA)).body.profiles).toEqual(["api"])
    await Bun.sleep(500)
    expect(p.said.filter((line) => line.includes("makes no control plane")).length).toBe(1)
    await p.state.put("control/defaults", p.defaults)
    await keepPeople(p.db, people())
    expect(await until(async () => (await p.me(CY)) === 200)).toBe(true)
  }, 30_000)

  test("broken settings are not made again, nor people's AWS roles, at every read: only when what is served changes", async () => {
    const p = await plane("bad-once", { freshMs: 60, before: (db) => keepProfile(db, "api", { sandbox: { cpu: 2 } }) })
    await p.state.put("control/defaults", "{ not json")
    expect(await until(async () => (await p.me(), p.said.some((line) => line.includes("makes no control plane"))))).toBe(true)
    const { toml } = p.watchBuilds()
    p.catalogs = 0
    await load(p, 700)
    expect(p.catalogs).toBeGreaterThan(5)
    expect(toml.count).toBe(0)
    await keepPeople(p.db, withoutCy())
    expect(await until(async () => (await p.me(CY)) === 401)).toBe(true)
    expect(toml.count).toBeGreaterThan(0)
    toml.stop()
  }, 30_000)

  test("nor does a config file that is broken as it runs", async () => {
    const p = await plane("bad-file")
    writeFileSync(p.file, "[defaults\n")
    await keepPeople(p.db, withoutCy())
    expect(await until(async () => (await p.me(CY)) === 401)).toBe(true)
    expect(await p.me(ADA)).toBe(200)
    writeFileSync(p.file, p.config)
  }, 30_000)

  test("one profile that is none, or signs people in elsewhere, takes nothing else with it", async () => {
    const p = await plane("one-bad")
    await keepProfile(p.db, "good", { sandbox: { cpu: 2 } })
    const odd: Array<[string, Record<string, unknown>]> = [
      ["elsewhere", { auth: { issuer: `${issuer.origin}/other`, client_id: "other" } }],
      ["odd-a", { sandbox: "x", auth: ["y"], access: 5, schedule: "z", plugins: 7 }],
      ["odd-b", { sandbox: null, schedule: { owner: 5 }, provider: { a: 1 }, locked: "q" }],
      ["odd-c", { access: { people: "ada" }, plugins: { x: 5 } }],
    ]
    for (const [name, sections] of odd) await keepProfile(p.db, name, sections)
    await keepPeople(p.db, withoutCy())
    expect(await until(async () => (await p.me(CY)) === 401)).toBe(true)
    expect(await p.me(ADA)).toBe(200)
    const served = (await p.call("GET", "/v1", ADA)).body.profiles as string[]
    expect(served).toContain("good")
    expect(served).not.toContain("elsewhere")
    expect(p.said.join("\n")).toContain("not serving profile elsewhere")
  }, 30_000)

  test("a profile that was there as it started, and was removed since, is not served", async () => {
    const p = await plane("removed-since", { before: (db) => keepProfile(db, "old", { sandbox: { cpu: 2 } }) })
    expect((await p.call("GET", "/v1", ADA)).body.profiles).toEqual(["old"])
    await p.state.delete("profile/old")
    expect(await until(async () => (await p.call("GET", "/v1", ADA)).body.profiles.length === 0)).toBe(true)
  }, 30_000)
})

test("a profile whose plugin takes long to load holds nobody up, says so, and follows by itself", async () => {
  const p = await plane("slow-plugin", { freshMs: 60_000, slow: true })
  const dir = join(TMP, "slow-plugin", "slow")
  mkdirSync(dir)
  writeFileSync(join(dir, "sbx-plugin.toml"), `id = "slow"\nversion = "0.1.0"\ndescription = "d"\nentry = "index.ts"\n`)
  writeFileSync(join(dir, "index.ts"), `await Bun.sleep(6000)\nexport default () => ({ id: "slow", kind: "tool" as const })\n`)
  await keepProfile(p.db, "quick", { sandbox: { cpu: 2 } })
  await keepProfile(p.db, "slow", { plugins: { slow: dir } })
  const began = Date.now()
  // A change of its own, for which it reads.
  expect((await p.call("POST", "/v1/call", ADA, { argv: ["team", "change", "cy", "--admin"] })).status).toBe(200)
  expect(Date.now() - began).toBeLessThan(5_500)
  expect((await p.call("GET", "/v1", ADA)).body.profiles).toEqual(["quick"])
  expect(p.said.join("\n")).toContain("is still loading: the profile follows once it is there")
  // Nobody asks anything meanwhile.
  expect(await until(() => p.said.some((line) => /^serving .*slow/.test(line)), 10_000)).toBe(true)
}, 30_000)

describe("what goes on by itself", () => {
  /** An sbx that has a sandbox of cy's with a schedule, and writes down whom it was asked to wake for. */
  const waker = (name: string) => {
    const [stub, log] = [join(TMP, `${name}.ts`), join(TMP, `${name}.log`)]
    writeFileSync(stub, `import { appendFileSync } from "node:fs"\nif (process.argv.includes("_records")) console.log(JSON.stringify({ sandboxes: [{ name: "s", owner: "cy", plugins: { core: { wake: { cron: "* * * * *" } } } }] }))\nelse { appendFileSync(${JSON.stringify(log)}, (process.env.SBX_WAKE_FOR ?? "") + "\\n"); console.log("{}") }\n`)
    return { self: [process.execPath, stub], woken: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []) }
  }

  test("schedules go by the people as they are now, though nobody asked anything since", async () => {
    const w = waker("wakes-now")
    const p = await plane("wakes-now", { freshMs: 60_000, wakeEveryMs: 700, self: w.self, before: (db) => keepProfile(db, "api", { sandbox: { cpu: 2 } }) })
    await keepPeople(p.db, withoutCy())
    expect(await until(() => p.said.some((line) => line.includes("cy's sandboxes are not woken")))).toBe(true)
    expect(w.woken()).toEqual([])
  }, 30_000)

  test("and none is acted on while who the people are is not known", async () => {
    const w = waker("wakes-stale")
    const p = await plane("wakes-stale", { freshMs: 50, reads: { staleMs: 60 }, wakeEveryMs: 700, self: w.self, before: (db) => keepProfile(db, "api", { sandbox: { cpu: 2 } }) })
    p.trouble = () => {
      throw new Error("no database")
    }
    await Bun.sleep(2_000)
    expect(w.woken()).toEqual([])
    p.trouble = undefined
    expect(await until(() => w.woken().includes("cy"))).toBe(true)
  }, 30_000)
})

describe("a connection being made", () => {
  test("a way in is not given to someone taken off while it was made", async () => {
    const stub = join(TMP, "slow-way.ts")
    writeFileSync(stub, `if (process.argv.includes("_connect")) {\n  await Bun.sleep(3000)\n  console.log(JSON.stringify({ url: "http://127.0.0.1:9", token: "t", held: process.argv.includes("i-held") }))\n  setInterval(() => {}, 1000)\n} else {\n  process.env.SBX_CONFIG_DIR = ${JSON.stringify(join(TMP, "slow-way"))}\n  await import(${JSON.stringify(CLI)})\n}\n`)
    const p = await plane("slow-way", { freshMs: 60_000, self: [process.execPath, stub], before: (db) => keepProfile(db, "api", { sandbox: { cpu: 2 } }) })
    const asked = ["i-held", "i-direct"].map((instance) => p.call("POST", "/v1/connect", CY, { profile: "api", instance, port: 22 }))
    await Bun.sleep(300)
    expect((await p.call("DELETE", "/v1/team/cy", ADA)).status).toBe(200)
    for (const one of await Promise.all(asked)) {
      expect(one.status).toBe(403)
      expect(JSON.stringify(one.body)).not.toContain("carry")
    }
  }, 40_000)

  test("a request to a sandbox's address reads no people of its own: the gateway asks who it is each time", async () => {
    const p = await plane("gateway-host", { freshMs: 60_000, before: (db) => keepProfile(db, "web", { gateway: { enabled: true, domain: "gw.example.com", client_id: "sbx-web" }, sandbox: { ports: [{ name: "web", port: 3000 }] } }) })
    await p.call("GET", "/", BO, undefined, { host: "nothing.gw.example.com" })
    p.peoples = 0
    for (let i = 0; i < 5; i++) await p.call("POST", "/", BO, {}, { host: "nothing.gw.example.com" })
    expect(p.peoples).toBe(0)
    // One that only says it is one is asked all the same.
    await p.call("POST", "/v1/call", BO, { argv: ["profile", "ls", "--json"] })
    expect(p.peoples).toBeGreaterThan(0)
  }, 30_000)
})
