/**
 * What makes a PostgreSQL store's search for a file name or part of a word fast
 * (`src/sessions/sql-grams.ts`): the answer is the same with it, without it and half filled. What needs
 * a real database runs with SBX_TEST_POSTGRES_URL (TESTING.md), in one of its own made there.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { SQL } from "bun"
import type { SqlClient } from "../src/control/telemetry-db.ts"
import { fillGrams, gramsOf, keepGramsFilled, stretchesOf } from "../src/sessions/sql-grams.ts"
import { openSessionSearchStore } from "../src/sessions/sql.ts"

const has = (all: ReadonlyArray<number>, some: ReadonlyArray<number>) => some.every((one) => all.includes(one))

describe("runs of five characters", () => {
  test("a text has every run of any part of it, in either case", () => {
    const text = 'see src/app/Login-Form.test.ts:42 "useConnectionPool" => x\n'
    for (let from = 0; from < text.length; from++) {
      for (let to = from + 1; to <= text.length; to++) expect(has(gramsOf(text), gramsOf(text.slice(from, to).toLowerCase()))).toBe(true)
    }
    expect(has(gramsOf(text), gramsOf("login.form"))).toBe(false)
  })

  test("a term too short, or with nothing but spaces and other alphabets, says nothing", () => {
    for (const term of ["pool", "a b c d e", "日本語のテスト", ""]) expect(gramsOf(term)).toEqual([])
  })

  test("letters some locales fold to ASCII are taken as that", () => {
    expect(has(gramsOf("\u0130stanbul"), gramsOf("istanbul"))).toBe(true)
    expect(has(gramsOf("\u212Aelvin"), gramsOf("kelvin"))).toBe(true)
  })

  test("a term across the end of a stretch is whole in one", () => {
    const term = `${"longest-text".repeat(41)}12345678`
    expect(term).toHaveLength(500)
    for (const before of [7_501, 7_999, 8_000, 15_700]) {
      const stretches = stretchesOf("a title", `${"x".repeat(before)}${term}${"y".repeat(9_000)}`)
      expect(stretches.some((grams) => has(grams, gramsOf(term)))).toBe(true)
    }
    expect(has(stretchesOf("the-title", "text")[0]!, gramsOf("the-title"))).toBe(true)
  })

  test("text added at the end changes the last stretches only", () => {
    const text = Array.from({ length: 4_000 }, (_, i) => `word${i}`).join(" ")
    const before = stretchesOf("t", text)
    const after = stretchesOf("t", `${text} and one more line`)
    expect(after.slice(0, before.length - 1)).toEqual(before.slice(0, -1))
  })
})

const row = { profile: "p", sandbox: "s", owner: "o", repo: "a/b", harness: "claude", session_id: "one", title: "t", transcript: "see src/login.ts", transcript_chars: 16, updated_at: "2026-06-01T00:00:00Z", indexed_at: "2026-06-01T00:00:00Z", total_count: 1 }

describe("a search the full-text index has nothing for", () => {
  const ask = async (q: string, ready: boolean, narrow: () => unknown[]) => {
    const sent: string[] = []
    const unsafe = async (sql: string) => {
      sent.push(sql.includes("to_regclass") ? "ready?" : sql.includes("smallint[]") ? "narrow" : sql.includes("ILIKE") ? "all" : "")
      if (sql.includes("to_regclass")) return [{ ready }]
      if (sql.includes("smallint[]")) return narrow()
      return sql.includes("ILIKE") ? [row] : []
    }
    const client: SqlClient = { unsafe, begin: (fn) => fn({ unsafe }), close: async () => {} }
    const got = await openSessionSearchStore({ url: "postgres://u:p@db.example.com/x", client }).search({ profile: "p", q })
    return { sent: sent.filter(Boolean), total: got.total }
  }
  test("reads only what may hold it when the tables are there", async () => {
    expect(await ask("login.ts", true, () => [row])).toEqual({ sent: ["ready?", "narrow"], total: 1 })
    expect(await ask("nobodywrote", true, () => [])).toEqual({ sent: ["ready?", "narrow"], total: 0 })
  })
  test("reads everything, as before, without them, for a short term, and when anything goes wrong", async () => {
    expect(await ask("login.ts", false, () => [])).toEqual({ sent: ["ready?", "all"], total: 1 })
    expect(await ask("n.ts", true, () => [])).toEqual({ sent: ["ready?", "all"], total: 1 })
    const broken = () => {
      throw new Error("relation does not exist")
    }
    expect(await ask("login.ts", true, broken)).toEqual({ sent: ["ready?", "narrow", "all"], total: 1 })
  })
  test("a round that fails is said once, and nothing more after it is stopped", async () => {
    const said: string[] = []
    let asked = 0
    const unsafe = async () => {
      asked++
      throw new Error("permission denied")
    }
    const stop = keepGramsFilled(() => ({ unsafe, begin: (fn) => fn({ unsafe }), close: async () => {} }), (line) => said.push(line), 5)
    while (asked < 3) await Bun.sleep(5)
    stop()
    await Bun.sleep(20)
    const then = asked
    await Bun.sleep(30)
    expect(asked).toBe(then)
    expect(said).toHaveLength(1)
    expect(said[0]).toContain("permission denied")
  })
})

const POSTGRES = process.env.SBX_TEST_POSTGRES_URL?.trim()
describe.skipIf(!POSTGRES)("in PostgreSQL", () => {
  const name = `sbx_grams_${Date.now().toString(36)}`
  const admin = async (sql: string) => {
    const client = new SQL(POSTGRES!)
    await client.unsafe(sql)
    await client.close()
  }
  afterAll(() => admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`))

  test("the answers stay the same while it is filled, changed, swept and dropped, by two at once", async () => {
    await admin(`CREATE DATABASE ${name}`)
    const url = new URL(POSTGRES!)
    url.pathname = `/${name}`
    const store = openSessionSearchStore({ url: url.toString() })
    const raw = new SQL(url.toString()) as unknown as SqlClient
    const put = (id: string, transcript: string) =>
      store.ingest({ profile: "p", sandbox: "s", owner: "o" }, { repo: "a/b", branch: null, commit: null, sessions: [{ harness: "claude", id, title: id, transcript, cwd: null, createdAt: null, updatedAt: "2026-06-01T00:00:00Z", branch: null, commit: null }] })
    const ids = async (q: string) => (await store.search({ profile: "p", q, limit: 100 })).results.map((hit) => hit.id).sort()
    const count = async (table: string) => Number((await raw.unsafe(`SELECT count(*) AS n FROM ${table}`))[0].n)
    const now = { quietMinutes: -1 }
    try {
      await store.setup()
      await put("file", "I changed src/app/login-form.test.ts:42 and <Button>")
      await put("camel", "call useConnectionPool() here")
      await put("apart", "login first, then form, test and ts")
      await put("long", `${"word ".repeat(1_598)}zz/straddle.ts ${"word ".repeat(300_000)}far/away.ts`)
      const queries = ["login-form.test.ts", "form.test", "orm.test", "<Button>", "ConnectionPool", "useConn", "raddle.ts", "away.ts", "nobodywrote", "=>", "s:42", "%form%"]
      const answers = () => Promise.all(queries.map(ids))
      const before = await answers()
      expect(before.slice(0, 7)).toEqual([["file"], ["file"], ["file"], ["file"], ["camel"], ["camel"], ["long"]])

      // Stored a moment ago, so an agent may still be at them.
      expect(await fillGrams(raw)).toBe(0)
      expect(await answers()).toEqual(before)
      const both = await Promise.all([fillGrams(raw, now), fillGrams(raw, now)])
      expect(Math.max(...both)).toBeGreaterThan(0)
      await fillGrams(raw, now)
      expect(await count("sandbox_session_grams_done")).toBe(4)
      expect(await answers()).toEqual(before)

      // Changed, added and deleted by an sbx that knows nothing of the tables.
      await put("file", "now it is src/other-name.ts")
      await put("new", "and src/login-form.test.ts too")
      await raw.unsafe("DELETE FROM sandbox_session_transcripts WHERE session_id = 'long'")
      const changed = async () => {
        expect(await ids("login-form.test")).toEqual(["new"])
        expect(await ids("ther-name")).toEqual(["file"])
        expect(await ids("raddle.ts")).toEqual([])
      }
      await changed()
      expect(await fillGrams(raw, now)).toBe(2)
      await changed()
      expect(await count("sandbox_session_grams_done")).toBe(4)
      expect(await count("sandbox_session_grams")).toBe(4)

      await raw.unsafe("DROP TABLE sandbox_session_grams, sandbox_session_grams_done")
      await changed()
    } finally {
      await Promise.all([store.close(), raw.close()])
    }
  }, 60_000)
})
