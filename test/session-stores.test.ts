/**
 * Where sessions are kept, and both ways they get there:
 *
 *   - every store does the same things (the same test, run against the knowledge store, SQLite,
 *     and PostgreSQL when SBX_TEST_POSTGRES_URL names one: `docker run -e POSTGRES_PASSWORD=x
 *     -p 55432:5432 postgres:17`, then SBX_TEST_POSTGRES_URL=postgres://postgres:x@127.0.0.1:55432/postgres);
 *   - a list of stores takes every session in each, and the one with an index answers;
 *   - end to end: a sandbox's own sbx sends its sessions to a control plane (`sbx serve`, the real
 *     CLI behind it) with its token, and searches them there; the daemon's last push before a
 *     sleep; what a sandbox may and may not run; `sbx sessions reindex`.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-session-stores-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const SECRET = "s".repeat(40)
process.env.SBX_SANDBOX_SECRET = SECRET
// With SBX_TEST_POSTGRES_URL, the control plane's index is a database of its own made there.
const POSTGRES = process.env.SBX_TEST_POSTGRES_URL?.trim()
let SESSIONS_DB = `sqlite://${join(TMP, "sessions.db")}`
if (POSTGRES) {
  const { SQL } = await import("bun")
  const name = `sbx_test_${Date.now().toString(36)}`
  const admin = new SQL(POSTGRES)
  await admin.unsafe(`CREATE DATABASE ${name}`)
  await admin.close()
  const url = new URL(POSTGRES)
  url.pathname = `/${name}`
  SESSIONS_DB = url.toString()
  afterAll(async () => {
    const again = new SQL(POSTGRES)
    await again.unsafe(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`).catch(() => {})
    await again.close()
  })
}
process.env.SBX_SESSIONS_DATABASE_URL = SESSIONS_DB
for (const name of ["SBX_TOKEN", "SBX_SERVED", "SBX_CONTROL", "SBX_SANDBOX_CALLER"]) delete process.env[name]
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

const { localStore } = await import("../src/knowledge/local.ts")
const { knowledgeSessions, sqlSessions, sessionStores } = await import("../src/sessions/stores.ts")
const { signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { serve } = await import("../src/control/server.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
type SessionStore = import("../src/sessions/stores.ts").SessionStore

const CLI = join(import.meta.dir, "../src/cli.ts")
const GUEST = join(import.meta.dir, "../src/guest/main.ts")
const HEAD = "0123456789abcdef0123456789abcdef01234567"
let n = 0
const dir = () => join(TMP, `d${++n}`)

// ---------------------------------------------------------------- every store does the same

const kinds: Array<[string, () => SessionStore]> = [
  ["the knowledge store (a directory)", () => knowledgeSessions(localStore({ path: dir() }))],
  ["SQLite", () => sqlSessions({ url: `sqlite://${dir()}.db` })],
  ...(POSTGRES ? [["PostgreSQL", () => sqlSessions({ url: POSTGRES })] as [string, () => SessionStore]] : []),
]
if (!POSTGRES) test.skip("PostgreSQL: set SBX_TEST_POSTGRES_URL to run the same tests against one", () => {})

for (const [kind, make] of kinds) {
  describe(`a session store: ${kind}`, () => {
    const store = make()
    // Each run its own profile and sandboxes, so a database that is kept between runs is no matter.
    const run = `r${Date.now().toString(36)}`
    const profile = `work-${run}`
    const ana = { profile, sandbox: `api-${run}`, person: "ana", repo: "acme/app", branch: "main", commit: HEAD }
    const bo = { profile, sandbox: `web-${run}`, person: "bo", repo: "acme/site", branch: "dark", commit: null }
    afterAll(() => store.close())

    test("takes sessions, says what it has, and skips one that has not changed", async () => {
      const first = await store.put(ana, [
        { harness: "claude", id: "aaa-111", title: "Fix the login bug", updatedAt: "2026-12-01T10:00:00Z", createdAt: "2026-12-01T09:00:00Z", cwd: "/work/app", transcript: "## User\n\nthe login page throws a TypeError on submit\n\n## Claude\n\nThe form handler reads a null ref.\n", native: "{}" },
        { harness: "codex", id: "bbb-222", title: "Postgres lock contention", updatedAt: "2026-12-02T10:00:00Z", transcript: "Resolved advisory lock deadlock in the migration runner during boot.\n" },
      ])
      expect(first).toEqual({ stored: 2, skipped: 0 })
      expect(await store.put(bo, [{ harness: "claude", id: "ccc-333", title: "Dark mode", updatedAt: "2026-12-03T10:00:00Z", transcript: "add a dark mode toggle to the settings page\n" }])).toEqual({ stored: 1, skipped: 0 })
      expect(await store.known(ana)).toEqual({ claude: { "aaa-111": "2026-12-01T10:00:00Z" }, codex: { "bbb-222": "2026-12-02T10:00:00Z" } })
      // The same again: nothing to write. A changed one: written.
      expect(await store.put(ana, [{ harness: "codex", id: "bbb-222", title: "Postgres lock contention", updatedAt: "2026-12-02T10:00:00Z", transcript: "Resolved advisory lock deadlock in the migration runner during boot.\n" }])).toEqual({ stored: 0, skipped: 1 })
      expect(await store.put(ana, [{ harness: "codex", id: "bbb-222", title: "Postgres lock contention", updatedAt: "2026-12-02T11:00:00Z", transcript: "Resolved advisory lock deadlock in the migration runner during boot, and added a retry.\n" }])).toEqual({ stored: 1, skipped: 0 })
    })

    test("lists newest first, narrowed by person, sandbox, harness, branch and time", async () => {
      const ids = async (filter: Record<string, string> = {}) => (await store.list({ profile, ...filter })).sessions.filter((s) => s.sandbox.endsWith(run)).map((s) => s.id)
      expect(await ids()).toEqual(["ccc-333", "bbb-222", "aaa-111"])
      expect(await ids({ person: "bo" })).toEqual(["ccc-333"])
      expect(await ids({ sandbox: ana.sandbox, harness: "claude" })).toEqual(["aaa-111"])
      expect(await ids({ branch: "dark" })).toEqual(["ccc-333"])
      expect(await ids({ repo: "acme/app" })).toEqual(["bbb-222", "aaa-111"])
      expect(await ids({ since: "2026-12-02T10:30:00Z" })).toEqual(["ccc-333", "bbb-222"])
      const one = (await store.list({ profile, sandbox: ana.sandbox, harness: "claude" })).sessions[0]!
      expect(one).toMatchObject({ id: "aaa-111", title: "Fix the login bug", harness: "claude", sandbox: ana.sandbox, person: "ana", repo: "acme/app", branch: "main", commit: HEAD, cwd: "/work/app" })
    })

    test("searches title and transcript, best first, with a snippet", async () => {
      const found = await store.search("typeerror login", { profile })
      expect(found.results.filter((s) => s.sandbox.endsWith(run)).map((s) => s.id)).toEqual(["aaa-111"])
      expect(found.results[0]!.snippet.toLowerCase()).toContain("typeerror")
      expect((await store.search("deadlock", { profile, person: "bo" })).results.filter((s) => s.sandbox.endsWith(run))).toEqual([])
      expect((await store.search("dark mode", { profile })).results.filter((s) => s.sandbox.endsWith(run)).map((s) => s.id)).toEqual(["ccc-333"])
    })

    test("reads one by its id or the start of it, and says when that names several", async () => {
      const got = await store.get({ profile }, "bbb")
      expect(got.kind).toBe("found")
      if (got.kind === "found") expect(got.session).toMatchObject({ id: "bbb-222", truncated: false, transcript: expect.stringContaining("added a retry") })
      const cut = await store.get({ profile }, "aaa-111", 10)
      expect(cut.kind === "found" && cut.session.transcript.length === 10 && cut.session.truncated).toBe(true)
      await store.put(bo, [{ harness: "codex", id: "aaa-999", title: "Another", updatedAt: "2026-12-04T10:00:00Z", transcript: "x\n" }])
      expect((await store.get({ profile }, "aaa")).kind).toBe("ambiguous")
      expect((await store.get({ profile, sandbox: bo.sandbox }, "aaa")).kind).toBe("found")
      expect((await store.get({ profile }, "zzz")).kind).toBe("not_found")
    })
  })
}

describe("a search of the knowledge store over a network", () => {
  const target = { profile: "work", sandbox: "api", person: "ana", repo: "acme/app" }
  /** `sizes.length` sessions, s0 the newest, in a store whose transcripts `answer` can stand in for; what was asked of it is counted. */
  const world = async (sizes: ReadonlyArray<number>, answer: (id: string, read: () => Promise<string | null>, now: number) => Promise<string | null> = async (_, read) => (await Bun.sleep(2), read())) => {
    const base = localStore({ path: dir() })
    await knowledgeSessions(base).put(target, sizes.map((size, i) => ({ harness: "claude", id: `s${i}`, title: `t${i}`, updatedAt: new Date(Date.UTC(2026, 11, 1) - i * 60_000).toISOString(), transcript: `needle ${i} `.padEnd(size, ".") })))
    const seen = { asked: [] as string[], now: 0, most: 0, chars: 0, mostChars: 0 }
    const get = async (key: string) => {
      const id = /claude\/(s\d+)\/transcript/.exec(key)?.[1]
      if (!id) return base.get(key)
      const size = sizes[Number(id.slice(1))]!
      seen.asked.push(id)
      seen.most = Math.max(seen.most, ++seen.now)
      seen.mostChars = Math.max(seen.mostChars, (seen.chars += size))
      try {
        return await answer(id, () => base.get(key), seen.now)
      } finally {
        seen.now--
        seen.chars -= size
      }
    }
    return { seen, search: (query = "needle") => knowledgeSessions({ ...base, get }).search(query, { profile: "work", limit: 1000 }) }
  }
  const ids = (n: number) => Array.from({ length: n }, (_, i) => `s${i}`)

  test("reads 16 transcripts at once, each one once, and answers in the same order whichever comes first", async () => {
    const { seen, search } = await world(Array(50).fill(100), async (id, read) => (await Bun.sleep(Number(id.slice(1)) % 7), read()))
    const found = await search()
    expect(found.total).toBe(50)
    expect(found.results.map((s) => s.id)).toEqual(ids(50))
    expect(found.results.map((s) => s.snippet.slice(0, 9).trim())).toEqual(ids(50).map((_, i) => `needle ${i}`))
    expect(seen.asked).toEqual(ids(50))
    expect(seen.most).toBe(16)
  })

  test("holds no more than two of the longest transcripts", async () => {
    const { seen, search } = await world([2_000_000, 2_000_000, 2_000_000, 1_500_000, 1_500_000, 1_500_000, 10, 10])
    expect((await search()).results.map((s) => s.id)).toEqual(ids(8))
    expect(seen.mostChars).toBe(4_000_000)
  })

  test("a transcript that can't be read fails the search with its own reason, the first in order", async () => {
    const { search } = await world(Array(30).fill(100), async (id, read) => {
      await Bun.sleep(id === "s5" ? 10 : 1)
      if (id === "s5" || id === "s9") throw new Error(`no ${id}`)
      return read()
    })
    await expect(search()).rejects.toThrow("no s5")
  })

  test("one that never answers holds up no failure that comes before it", async () => {
    const { search } = await world(Array(30).fill(100), async (id, read) => {
      if (id === "s6") return new Promise(() => {})
      await Bun.sleep(1)
      if (id === "s4") throw new Error("no s4")
      return read()
    })
    await expect(search()).rejects.toThrow("no s4")
  })

  test("a store that refuses more than a few at once is read one by one from then on", async () => {
    const { seen, search } = await world(Array(40).fill(100), async (_, read, now) => {
      if (now > 3) throw new Error("too many at once")
      await Bun.sleep(2)
      return read()
    })
    expect((await search()).results.map((s) => s.id)).toEqual(ids(40))
    // The 13 of the first 16 that were refused, once more.
    expect(seen.asked.length).toBe(53)
  })
})

describe("a list of stores", () => {
  test("each takes every session; a session counts as kept only where all have it; the one with an index answers", async () => {
    const knowledge = knowledgeSessions(localStore({ path: dir() }))
    const sql = sqlSessions({ url: `sqlite://${dir()}.db` })
    const stores = sessionStores([knowledge, sql])
    expect(stores.reader).toBe(sql)
    const target = { profile: "work", sandbox: "api", person: "ana", repo: "acme/app" }
    const done = await stores.put(target, [{ harness: "claude", id: "s1", title: "One", updatedAt: "2026-12-01T10:00:00Z", transcript: "hello\n" }])
    expect(done).toEqual({ stored: { knowledge: 1, sql: 1 }, skipped: { knowledge: 0, sql: 0 }, failed: {} })
    expect(await stores.known(target)).toEqual({ claude: { s1: "2026-12-01T10:00:00Z" } })
    // One store missing a session: it is not counted as kept, so the next sync sends it again.
    await knowledge.put(target, [{ harness: "claude", id: "s2", title: "Two", updatedAt: "2026-12-01T11:00:00Z", transcript: "only here\n" }])
    expect(await stores.known(target)).toEqual({ claude: { s1: "2026-12-01T10:00:00Z" } })
    // A store that fails is said; the others still take them. All failing is an error.
    const broken: SessionStore = { ...sql, name: "sql", put: async () => Promise.reject(new Error("database is gone")) }
    expect(await sessionStores([knowledge, broken]).put(target, [{ harness: "claude", id: "s3", title: "Three", updatedAt: "2026-12-01T12:00:00Z", transcript: "x\n" }])).toEqual({ stored: { knowledge: 1 }, skipped: { knowledge: 0 }, failed: { sql: "database is gone" } })
    expect(sessionStores([broken]).put(target, [{ harness: "claude", id: "s4", title: "Four", updatedAt: "2026-12-01T12:00:00Z", transcript: "x\n" }])).rejects.toThrow("no store took the sessions: sql: database is gone")
    expect(() => sessionStores([])).toThrow("[sessions] stores is empty")
    await stores.close()
  })

  test("the config: stores is a list of known names, each once; push_seconds is 0 or at least 30", () => {
    const oauth = join(TMP, "oauth.json")
    writeFileSync(oauth, "{}")
    const at = (extra: string) => {
      const file = join(dir(), "config.toml")
      mkdirSync(join(file, ".."), { recursive: true })
      writeFileSync(file, `[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\noauth_file = "${oauth}"\n[profiles.a.modal]\nprofile = "m"\n[profiles.a.knowledge]\npath = "${dir()}"\nperson = "ana"\n[profiles.a.sessions]\nenabled = true\n${extra}`)
      return () => tomlRoot(file).profile("a")
    }
    expect(at('stores = ["knowledge", "sql"]\n')().plugins.map((p) => p.id)).toContain("sessions")
    expect(at('stores = ["sql"]\n')().plugins.map((p) => p.id)).toContain("sessions")
    expect(at('stores = ["s3"]\n')).toThrow('[sessions] stores is a list of "knowledge" and "sql"')
    expect(at('stores = ["sql", "sql"]\n')).toThrow("each at most once")
    expect(at("push_seconds = 5\n")).toThrow("push_seconds is 0")
  })
})

// ---------------------------------------------------------------- end to end

describe("a sandbox's sessions, through its control plane", () => {
  const knowledgeDir = join(TMP, "knowledge")
  const oauth = join(TMP, "oauth-e2e.json")
  const configFile = join(TMP, "config", "config.toml")
  let cp: ReturnType<typeof serve>
  let api = ""
  /** What the sandbox's fake harness has: it prints those it is not told it sent already. */
  const harnessFile = join(TMP, "harness.json")
  const exporter = join(TMP, "exporter.ts")
  const guestDir = join(TMP, "guest")
  const write = (sessions: object[]) => writeFileSync(harnessFile, JSON.stringify(sessions))

  beforeAll(() => {
    writeFileSync(oauth, "{}")
    mkdirSync(join(TMP, "config"), { recursive: true })
    const profile = (name: string, stores: string) =>
      `[profiles.${name}.modal]\nprofile = "m"\n[profiles.${name}.knowledge]\npath = "${knowledgeDir}"\nperson = "ana"\n[profiles.${name}.sessions]\nenabled = true\nstores = ${stores}\n`
    writeFileSync(configFile, `default_profile = "work"\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\noauth_file = "${oauth}"\n${profile("work", '["knowledge", "sql"]')}${profile("other", '["knowledge"]')}`)
    writeFileSync(
      exporter,
      `const known = JSON.parse(await Bun.stdin.text() || "{}")
for (const s of JSON.parse(await Bun.file(${JSON.stringify(harnessFile)}).text())) if (known[s.id] !== s.updatedAt) console.log(JSON.stringify(s))
`,
    )
    write([
      { id: "ses-ada-1", title: "Fix postgres lock contention", updatedAt: "2026-12-06T09:00:00Z", cwd: "/work/app", transcript: "Resolved the advisory lock deadlock in the migration runner during boot.\n" },
      { id: "ses-ada-2", title: "Flaky upload test", updatedAt: "2026-12-06T10:00:00Z", transcript: "The upload test timed out because the presigned URL expired.\n" },
    ])
    mkdirSync(join(guestDir, "guest.d"), { recursive: true })
    cp = serve({ root: tomlRoot(configFile), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, CLI], wakeEveryMs: 0 })
    api = `http://127.0.0.1:${cp.server.port}`
    writeFileSync(join(guestDir, "guest.d", "sessions.json"), JSON.stringify({ sources: [{ harness: "claude", command: `${process.execPath} ${exporter}` }], pushSeconds: 30 }))
  })
  afterAll(() => cp?.stop())

  /** The sandbox's own sbx, as sandbox `name` of `profile`, its token signed for `tokenProfile`. */
  const guest = async (args: string[], options: { name?: string; profile?: string; tokenProfile?: string; token?: string | null; input?: string } = {}) => {
    const name = options.name ?? "api"
    const profile = options.profile ?? "work"
    const at = join(guestDir, name)
    mkdirSync(at, { recursive: true })
    writeFileSync(join(at, "guest.json"), JSON.stringify({ v: 1, version: "test", commit: "", profile, sandbox: name, owner: "ada", bootId: "b1", repo: "https://github.com/acme/app", branch: "main", workdir: TMP, api }))
    const token = options.token === undefined ? signSandboxToken({ profile: options.tokenProfile ?? profile, sandbox: name, owner: "ada", bootId: "b1" }, SECRET) : options.token
    if (token === null) rmSync(join(at, "token"), { force: true })
    else writeFileSync(join(at, "token"), `${token}\n`)
    const env = { PATH: process.env.PATH ?? "", HOME: TMP, SBX_GUEST_CONFIG: join(at, "guest.json"), SBX_GUEST_PARTS: join(guestDir, "guest.d"), SBX_GUEST_TOKEN_FILE: join(at, "token"), SBX_GUEST_STATE: join(at, "state"), SBX_GUEST_PID: join(at, "daemon.pid"), SBX_GUEST_LOG: join(at, "daemon.log") }
    // Not spawnSync: the control plane answering it is in this process.
    const child = Bun.spawn([process.execPath, GUEST, ...args], { env, stdin: options.input === undefined ? "ignore" : new TextEncoder().encode(options.input), stdout: "pipe", stderr: "pipe" })
    const [stdout, stderr, status] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
    return { stdout, stderr, status }
  }
  const parsed = (ran: { stdout: string; stderr: string; status: number }) => {
    if (ran.status !== 0) throw new Error(`exit ${ran.status}: ${ran.stderr}`)
    return JSON.parse(ran.stdout)
  }

  test("a sandbox sends what is new, into every store, and only what is new the next time", async () => {
    const first = parsed(await guest(["sessions", "push", "--json"]))
    expect(first).toMatchObject({ sent: 2, skipped: 0, batches: 1, warnings: [] })
    // In the knowledge store, under the repo and the person who made the sandbox…
    const index = readFileSync(join(knowledgeDir, "v1/repos/acme/app/people/ada/sessions/_index/api.jsonl"), "utf8")
    expect(index).toContain("ses-ada-1")
    // …and nothing to send again.
    expect(parsed(await guest(["sessions", "push", "--json"]))).toMatchObject({ sent: 0, batches: 0 })
    write([
      { id: "ses-ada-1", title: "Fix postgres lock contention", updatedAt: "2026-12-06T11:00:00Z", transcript: "Resolved the advisory lock deadlock in the migration runner during boot. Added a retry with backoff.\n" },
      { id: "ses-ada-2", title: "Flaky upload test", updatedAt: "2026-12-06T10:00:00Z", transcript: "The upload test timed out because the presigned URL expired.\n" },
    ])
    expect(parsed(await guest(["sessions", "push", "--json"]))).toMatchObject({ sent: 1, batches: 1 })
  })

  test("searches, lists and reads them there, from the store with an index", async () => {
    const found = parsed(await guest(["sessions", "search", "deadlock", "--json"]))
    expect(found.source).toBe("control plane")
    expect(found.results.map((s: { id: string }) => s.id)).toEqual(["ses-ada-1"])
    expect(found.results[0]).toMatchObject({ person: "ada", sandbox: "api", repo: "acme/app", harness: "claude" })
    expect(found.results[0].snippet.toLowerCase()).toContain("deadlock")
    expect(parsed(await guest(["sessions", "ls", "--json"])).sessions.map((s: { id: string }) => s.id)).toEqual(["ses-ada-1", "ses-ada-2"])
    expect(parsed(await guest(["sessions", "show", "ses-ada-2", "--json"])).session.transcript).toContain("presigned URL")
    const missing = await guest(["sessions", "show", "nope"])
    expect(missing.status).toBe(1)
    expect(missing.stderr).toBe("sbx: no stored session nope (sbx sessions ls lists them)\n")
    // The MCP server is the same commands.
    const mcp = await guest(["mcp"], { input: `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search_sessions", arguments: { query: "presigned" } } })}\n` })
    expect(JSON.parse(JSON.parse(mcp.stdout).result.content[0].text).results.map((s: { id: string }) => s.id)).toEqual(["ses-ada-2"])
  })

  test("a sandbox sets when it wakes from inside: its own schedule, each option changing only what it names", async () => {
    const { Store } = await import("../src/core/state.ts")
    new Store().create("api", "work", "https://github.com/acme/app", null, "/work/app", { owner: "ada" })
    const once = parsed(await guest(["wake", "--at", "2030-01-02T08:00", "--json"]))
    expect(once).toMatchObject({ sandbox: "api", wake: { at: "2030-01-02T08:00:00.000Z", cron: null } })
    // A cron line keeps the single time still to come; the record says the sandbox set it.
    const both = parsed(await guest(["wake", "--cron", "0 6 * * *", "--json"]))
    expect(both.wake).toMatchObject({ cron: "0 6 * * *", tz: "UTC", at: "2030-01-02T08:00:00.000Z", by: "sandbox api" })
    expect(parsed(await guest(["wake", "--json"])).wake).toMatchObject({ cron: "0 6 * * *" })
    expect(parsed(await guest(["wake", "--off", "--json"]))).toEqual({ sandbox: "api", wake: null })
    expect((await guest(["wake", "web"])).status).toBe(2)
  })

  test("a sandbox runs only what a sandbox may, in its own profile, with a token that is good", async () => {
    const call = (body: object, token: string) => fetch(`${api}/v1/call`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) })
    const token = signSandboxToken({ profile: "work", sandbox: "api", owner: "ada", bootId: "b1" }, SECRET)
    const refused = await call({ command: "ls", args: [] }, token)
    expect(refused.status).toBe(403)
    expect(((await refused.json()) as { error: string }).error).toContain("a sandbox may run only `sbx wake` for itself, `sbx sessions ls`")
    // Its own wake schedule, and no one else's; never --due.
    expect((await call({ command: "wake", args: ["api"], options: { at: "+2h", json: true } }, token)).status).toBe(200)
    expect((await call({ command: "wake", args: ["web"], options: { at: "+2h" } }, token)).status).toBe(403)
    expect((await call({ command: "wake", options: { due: true } }, token)).status).toBe(403)
    expect((await call({ command: "wake", args: ["api"], options: { due: true } }, token)).status).toBe(403)
    expect((await call({ profile: "other", command: "sessions ls" }, token)).status).toBe(403)
    expect((await call({ argv: ["sessions", "ls", "-p", "other"] }, token)).status).toBe(400)
    expect((await call({ command: "sessions ls" }, signSandboxToken({ profile: "work", sandbox: "api", owner: "ada", bootId: "b1" }, "x".repeat(40)))).status).toBe(401)
    // Answered as it goes (/v1/run) by the same rules: what a sandbox may run, and nothing else.
    expect((await fetch(`${api}/v1/run`, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ command: "sessions ls" }) })).status).toBe(200)
    expect((await fetch(`${api}/v1/run`, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ command: "ls" }) })).status).toBe(403)
    expect((await fetch(`${api}/v1/sessions`, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ command: "sessions ls" }) })).status).toBe(403)
    // A person (here: this machine, nobody signs in) can't store sessions as if a sandbox.
    const person = await fetch(`${api}/v1/call`, { method: "POST", body: JSON.stringify({ command: "sessions ingest", stdin: "{}" }) })
    expect(((await person.json()) as { stderr: string }).stderr).toContain("only a sandbox stores its sessions this way")
    // From inside: no token, or the token of another profile.
    // Without its token it says so, and reads what it was handed instead.
    const none = parsed(await guest(["sessions", "ls", "--json"], { token: null }))
    expect(none.source).toContain("/token is missing")
    const wrong = await guest(["sessions", "ls"], { profile: "work", tokenProfile: "other" })
    expect(wrong.stderr).toContain("runs commands in its own profile only")
  })

  test("the daemon sends a last time when it is stopped before a sleep", async () => {
    write([
      { id: "ses-ada-1", title: "Fix postgres lock contention", updatedAt: "2026-12-06T11:00:00Z", transcript: "Resolved the advisory lock deadlock in the migration runner during boot. Added a retry with backoff.\n" },
      { id: "ses-ada-2", title: "Flaky upload test", updatedAt: "2026-12-06T10:00:00Z", transcript: "The upload test timed out because the presigned URL expired.\n" },
      { id: "ses-ada-3", title: "Late night refactor", updatedAt: "2026-12-07T02:00:00Z", transcript: "Split the scheduler into a queue and a worker.\n" },
    ])
    const at = join(guestDir, "api")
    const env = { PATH: process.env.PATH ?? "", HOME: TMP, SBX_GUEST_CONFIG: join(at, "guest.json"), SBX_GUEST_PARTS: join(guestDir, "guest.d"), SBX_GUEST_TOKEN_FILE: join(at, "token"), SBX_GUEST_STATE: join(at, "state"), SBX_GUEST_PID: join(at, "daemon.pid"), SBX_GUEST_LOG: join(at, "daemon.log") }
    writeFileSync(join(at, "token"), signSandboxToken({ profile: "work", sandbox: "api", owner: "ada", bootId: "b1" }, SECRET))
    const daemon = spawn(process.execPath, [GUEST, "daemon"], { env, stdio: "ignore" })
    for (let i = 0; i < 50 && !(await Bun.file(join(at, "daemon.pid")).exists()); i++) await Bun.sleep(100)
    daemon.kill("SIGTERM")
    const ended = await Promise.race([new Promise((resolve) => daemon.on("exit", () => resolve(true))), Bun.sleep(25_000).then(() => false)])
    if (!ended) {
      daemon.kill("SIGKILL")
      throw new Error(`the daemon did not end: ${readFileSync(join(at, "daemon.log"), "utf8")}`)
    }
    expect(readFileSync(join(at, "daemon.log"), "utf8")).toContain("sessions (before sleep): stored 1")
    expect(parsed(await guest(["sessions", "search", "scheduler", "--json"])).results.map((s: { id: string }) => s.id)).toEqual(["ses-ada-3"])
  })

  test("sbx sessions reindex fills a new index from the knowledge store and preserves per-session branch and commit", () => {
    const dbPath = join(TMP, "fresh.db")
    const env = { ...process.env, SBX_SESSIONS_DATABASE_URL: `sqlite://${dbPath}` }
    const sbx = (...args: string[]) => spawnSync(process.execPath, [CLI, "-p", "work", ...args], { env, encoding: "utf8", timeout: 30_000 })
    expect(JSON.parse(sbx("sessions", "ls", "--json").stdout).sessions).toEqual([])
    const done = sbx("sessions", "reindex", "--json")
    expect(done.status).toBe(0)
    expect(JSON.parse(done.stdout)).toEqual({ sessions: 3, stored: { sql: 3 } })
    expect(JSON.parse(sbx("sessions", "search", "advisory", "lock", "--json").stdout).results.map((s: { id: string }) => s.id)).toEqual(["ses-ada-1"])

    // Sessions from the same sandbox on different branches/commits retain their own metadata through reindex.
    const commitA = "a".repeat(40)
    const commitB = "b".repeat(40)
    const k = knowledgeSessions(localStore({ path: knowledgeDir }))
    const storePut = async () => {
      await k.put(
        { profile: "work", sandbox: "multi", person: "ada", repo: "acme/app", branch: "feat-a", commit: commitA },
        [{ harness: "claude", id: "multi-a", title: "Branch A", updatedAt: "2026-12-08T10:00:00Z", transcript: "branch a work" }],
      )
      await k.put(
        { profile: "work", sandbox: "multi", person: "ada", repo: "acme/app", branch: "feat-b", commit: commitB },
        [{ harness: "claude", id: "multi-b", title: "Branch B", updatedAt: "2026-12-08T11:00:00Z", transcript: "branch b work" }],
      )
    }
    return storePut().then(() => {
      rmSync(dbPath, { force: true })
      expect(sbx("sessions", "reindex", "--json").status).toBe(0)
      const listed = JSON.parse(sbx("sessions", "ls", "--sandbox", "multi", "--json").stdout).sessions as Array<{ id: string; branch: string; commit: string }>
      expect(listed).toMatchObject([
        { id: "multi-b", branch: "feat-b", commit: commitB },
        { id: "multi-a", branch: "feat-a", commit: commitA },
      ])
    })
  })

  test("sessionsPush retries batches when a store fails in `failed`, and --limit 0 is rejected", async () => {
    let failSql = true
    let calls = 0
    const mockCp = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        if (u.pathname === "/v1/call") {
          calls++
          return new Response(
            JSON.stringify({
              exit: 0,
              stdout: "",
              stderr: "",
              document: failSql
                ? { sandbox: "retry-box", received: 1, stored: { knowledge: 1 }, skipped: { knowledge: 0 }, failed: { sql: "temporary outage" } }
                : { sandbox: "retry-box", received: 1, stored: { knowledge: 0, sql: 1 }, skipped: { knowledge: 1, sql: 0 }, failed: {} },
            }),
            { headers: { "content-type": "application/json" } },
          )
        }
        return new Response("not found", { status: 404 })
      },
    })
    try {
      const retryDir = join(guestDir, "retry-box")
      mkdirSync(retryDir, { recursive: true })
      const retryHarness = join(TMP, "retry-harness.json")
      const retryExporter = join(TMP, "retry-exporter.ts")
      writeFileSync(retryHarness, JSON.stringify([{ id: "retry-1", title: "Retry", updatedAt: "2026-12-09T10:00:00Z", transcript: "retry me" }]))
      writeFileSync(
        retryExporter,
        `const known = JSON.parse(await Bun.stdin.text() || "{}")
for (const s of JSON.parse(await Bun.file(${JSON.stringify(retryHarness)}).text())) if (known[s.id] !== s.updatedAt) console.log(JSON.stringify(s))
`,
      )
      const partsDir = join(TMP, "retry-parts")
      mkdirSync(partsDir, { recursive: true })
      writeFileSync(join(partsDir, "sessions.json"), JSON.stringify({ sources: [{ harness: "claude", command: `${process.execPath} ${retryExporter}` }], pushSeconds: 30 }))
      writeFileSync(join(retryDir, "guest.json"), JSON.stringify({ v: 1, version: "test", commit: "", profile: "work", sandbox: "retry-box", owner: "ada", bootId: "b1", repo: "https://github.com/acme/app", branch: "main", workdir: TMP, api: `http://127.0.0.1:${mockCp.port}` }))
      writeFileSync(join(retryDir, "token"), `${signSandboxToken({ profile: "work", sandbox: "retry-box", owner: "ada", bootId: "b1" }, SECRET)}\n`)
      const env = { PATH: process.env.PATH ?? "", HOME: TMP, SBX_GUEST_CONFIG: join(retryDir, "guest.json"), SBX_GUEST_PARTS: partsDir, SBX_GUEST_TOKEN_FILE: join(retryDir, "token"), SBX_GUEST_STATE: join(retryDir, "state"), SBX_GUEST_PID: join(retryDir, "daemon.pid"), SBX_GUEST_LOG: join(retryDir, "daemon.log") }

      const runPush = async () => {
        const child = Bun.spawn([process.execPath, GUEST, "sessions", "push", "--json"], { env, stdout: "pipe", stderr: "pipe" })
        const [stdout, stderr, status] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
        return { stdout, stderr, status }
      }

      const first = JSON.parse((await runPush()).stdout)
      expect(first.warnings).toEqual(["claude retry-1: the sql store did not take them: temporary outage (tried again in 5 minutes)"])
      expect(calls).toBe(1)

      failSql = false
      const second = JSON.parse((await runPush()).stdout)
      expect(second.warnings).toEqual([])
      expect(second.sent).toBe(1)
      expect(calls).toBe(2)

      // Once all stores succeeded, the checkpoint advances so a third push sends nothing.
      const third = JSON.parse((await runPush()).stdout)
      expect(third).toMatchObject({ sent: 0, batches: 0 })
      expect(calls).toBe(2)
    } finally {
      mockCp.stop(true)
    }

    const sbxLimitZero = spawnSync(process.execPath, [CLI, "-p", "work", "sessions", "ls", "--limit", "0", "--json"], { env: process.env, encoding: "utf8", timeout: 15_000 })
    expect(sbxLimitZero.status).not.toBe(0)
    expect(sbxLimitZero.stderr).toContain("--limit is a whole number from 1 to 100")
  })
})

describe("guest boot permissions", () => {
  test("chmod 755 includes /run/sbx so non-root accounts in Modal stdin-boot can read guest config and token", async () => {
    const { guest } = await import("../src/plugins/guest/index.ts")
    const contrib = await guest().guest!({
      planning: true,
      profile: { name: "work", sandboxUrl: "" },
      provider: { lifetimeLimit: false },
      settings: { timeoutHours: 24 },
      sandbox: { name: "api", owner: "ada", repo: null, branch: null, workdir: "/work" },
    } as never)
    const bootStep = (contrib as { steps?: Array<{ kind: string; script: string }> }).steps?.find((s) => s.kind === "boot")
    expect(bootStep?.script).toContain("chmod 755 /run/sbx ")
  })
})

describe("the sandbox's own sbx", () => {
  test("every file of src/guest is shipped, and each imports nothing from outside it", async () => {
    const { readdirSync } = await import("node:fs")
    const { guestFiles } = await import("../src/plugins/guest/files.ts")
    const here = join(import.meta.dir, "../src/guest")
    const files = await guestFiles()
    expect(Object.keys(files).sort()).toEqual(readdirSync(here).filter((f) => f.endsWith(".ts")).sort())
    for (const [name, text] of Object.entries(files)) {
      expect(text).toBe(readFileSync(join(here, name), "utf8"))
      for (const [, from] of text.matchAll(/^\s*(?:import|export)[^"']*?from\s+["']([^"']+)["']/gm)) expect([name, from]).toEqual([name, expect.stringMatching(/^(\.\/[a-z0-9-]+\.ts|node:[a-z_/]+|bun)$/)])
    }
  })
})

describe("a database's sign-in in Secrets Manager", () => {
  test("RDS's own secret fills in the user and password; a URL secret is the whole URL; failures say which", async () => {
    const { withDatabaseSecret } = await import("../src/control/database-secret.ts")
    const asked: string[][] = []
    const answer = (value: string, status = 0) => (args: ReadonlyArray<string>) => (asked.push([...args]), { status, stdout: `${value}\n`, stderr: status ? "AccessDeniedException: no" : "" })
    process.env.T1_SECRET = "arn:aws:secretsmanager:us-west-2:123456789012:secret:rds!db-abc-XyZ"
    expect(withDatabaseSecret("T1", "postgres://db.example.rds.amazonaws.com:5432/sessions?sslmode=require", answer(JSON.stringify({ username: "sbx", password: "p@ss/w:rd" })))).toBe(
      "postgres://sbx:p%40ss%2Fw%3Ard@db.example.rds.amazonaws.com:5432/sessions?sslmode=require",
    )
    expect(asked[0]).toEqual(["secretsmanager", "get-secret-value", "--secret-id", "arn:aws:secretsmanager:us-west-2:123456789012:secret:rds!db-abc-XyZ", "--query", "SecretString", "--output", "text", "--region", "us-west-2"])
    process.env.T2_SECRET = "whole"
    expect(withDatabaseSecret("T2", undefined, answer("postgres://u:p@h:5432/d"))).toBe("postgres://u:p@h:5432/d")
    process.env.T3_SECRET = "denied"
    expect(() => withDatabaseSecret("T3", "postgres://h/d", answer("", 255))).toThrow("T3_SECRET: could not read denied from Secrets Manager: AccessDeniedException: no")
    process.env.T4_SECRET = "nohost"
    expect(() => withDatabaseSecret("T4", undefined, answer(JSON.stringify({ username: "a", password: "b" })))).toThrow("T4_URL says where the database is")
    expect(withDatabaseSecret("T5", "sqlite:///x.db")).toBe("sqlite:///x.db")
    for (const n of ["T1", "T2", "T3", "T4"]) delete process.env[`${n}_SECRET`]
  })
})
