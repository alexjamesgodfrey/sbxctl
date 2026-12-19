import { afterEach, describe, expect, test } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { copyPerson, indexKey, readIndex, type KnowledgeStore } from "../src/core/knowledge.ts"
import { mergeProfileSessions, mergeSessionStores } from "../src/core/merge-sessions.ts"
import { localStore } from "../src/knowledge/local.ts"
import { knowledgeSessions, sqlSessions, type IncomingSession, type SessionStore, type Target } from "../src/sessions/stores.ts"
import type { Root } from "../src/core/config.ts"

const dirs: string[] = []
const scratch = () => {
  const dir = mkdtempSync(join(tmpdir(), "sbx-merge-sessions-"))
  dirs.push(dir)
  return dir
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

const session = (id: string, transcript = `what ${id} said`): IncomingSession => ({ harness: "claude", id, title: `about ${id}`, updatedAt: "2026-12-01T10:00:00Z", transcript, native: `{"id":"${id}"}` })
const target = (profile: string, sandbox: string, person: string): Target => ({ profile, sandbox, person, repo: "acme/app", branch: "main" })

describe("the sessions database", () => {
  test("gives the profile's rows of the old name to the new one, and only those", async () => {
    const store = sqlSessions({ url: `sqlite://${join(scratch(), "sessions.db")}` })
    try {
      await store.put(target("app", "api", "kim-l"), [session("a"), session("b")])
      await store.put(target("app", "web", "kim"), [session("c")])
      await store.put(target("app", "docs", "ada"), [session("d")])
      await store.put(target("other", "api", "kim-l"), [session("e")])

      const dry = await mergeSessionStores("app", [store], "kim-l", "kim", true)
      expect(dry.sessions).toBe(2)
      expect((await store.list({ profile: "app", person: "kim" })).total).toBe(1)

      const done = await mergeSessionStores("app", [store], "kim-l", "kim", false)
      expect(done).toMatchObject({ profile: "app", dryRun: false, sessions: 2, knowledge: null })
      expect((await store.list({ profile: "app", person: "kim" })).total).toBe(3)
      expect((await store.list({ profile: "app", person: "kim-l" })).total).toBe(0)
      expect((await store.list({ profile: "app", person: "ada" })).total).toBe(1)
      // Another profile's are that profile's merge.
      expect((await store.list({ profile: "other", person: "kim-l" })).total).toBe(1)
      // Still found by what they say.
      expect((await store.search("what", { profile: "app", person: "kim" })).total).toBe(3)

      const again = await mergeSessionStores("app", [store], "kim-l", "kim", false)
      expect(again.sessions).toBe(0)
    } finally {
      await store.close()
    }
  })
})

describe("the knowledge store", () => {
  const keys = (store: KnowledgeStore) => store.list("v1/repos/").then((all) => [...all].sort())

  test("copies the old name's place to the new one, with its index lines rewritten", async () => {
    const knowledge = localStore({ path: scratch() })
    const sessions = knowledgeSessions(knowledge)
    await sessions.put(target("app", "api", "kim-l"), [session("a"), session("b")])
    // Another folder kept under the person (a start command's runs): it moves too.
    await knowledge.put("v1/repos/acme/app/people/kim-l/runs/items/api/r1/out.txt", "ran")
    const before = await keys(knowledge)

    const dry = await copyPerson(knowledge, ["kim-l"], "kim", { dryRun: true })
    expect(dry).toEqual({ copied: 5, entries: 2, kept: 0 })
    expect(await keys(knowledge)).toEqual(before)

    const done = await copyPerson(knowledge, ["kim-l"], "kim")
    expect(done).toEqual({ copied: 5, entries: 2, kept: 0 })
    const moved = await readIndex(knowledge, "acme/app", "kim", "sessions", "api")
    expect(moved.map((e) => e.id).sort()).toEqual(["a", "b"])
    for (const entry of moved) {
      expect(entry.person).toBe("kim")
      expect(entry.bodyKey).toStartWith("v1/repos/acme/app/people/kim/sessions/items/api/")
      expect(entry.extra?.nativeKey).toStartWith("v1/repos/acme/app/people/kim/sessions/items/api/")
      expect(await knowledge.get(entry.bodyKey)).toBe(`what ${entry.id} said`)
    }
    expect(await knowledge.get("v1/repos/acme/app/people/kim/runs/items/api/r1/out.txt")).toBe("ran")
    // The old copy stays: the store can't take anything away.
    expect(await knowledge.get(indexKey("acme/app", "kim-l", "sessions", "api"))).not.toBeNull()
    // What the new name lists.
    expect((await sessions.list({ profile: "app", person: "kim" })).total).toBe(2)

    expect(await copyPerson(knowledge, ["kim-l"], "kim")).toEqual({ copied: 0, entries: 0, kept: 0 })
  })

  test("keeps what the new name already had", async () => {
    const knowledge = localStore({ path: scratch() })
    const sessions = knowledgeSessions(knowledge)
    // The same sandbox and session under both names, said differently, and one only the old name has.
    await sessions.put(target("app", "api", "kim"), [session("a", "kim's own")])
    await sessions.put(target("app", "api", "kim-l"), [session("a", "the old one"), session("b")])

    const done = await copyPerson(knowledge, ["kim-l"], "kim")
    // b's transcript and record copied; a's transcript and index line kept as kim's (its record,
    // the same under both names, is no difference).
    expect(done).toEqual({ copied: 2, entries: 1, kept: 2 })
    const index = await readIndex(knowledge, "acme/app", "kim", "sessions", "api")
    expect(index.map((e) => e.id).sort()).toEqual(["a", "b"])
    const a = index.find((e) => e.id === "a")!
    expect(await knowledge.get(a.bodyKey)).toBe("kim's own")
  })

  test("the same name twice, or one the store doesn't have, does nothing", async () => {
    const knowledge = localStore({ path: scratch() })
    await knowledgeSessions(knowledge).put(target("app", "api", "kim"), [session("a")])
    const before = await keys(knowledge)
    expect(await copyPerson(knowledge, ["kim"], "kim")).toEqual({ copied: 0, entries: 0, kept: 0 })
    expect(await copyPerson(knowledge, ["nobody"], "kim")).toEqual({ copied: 0, entries: 0, kept: 0 })
    expect(await keys(knowledge)).toEqual(before)
  })
})

describe("one profile's sessions", () => {
  test("both stores at once, with what was not moved said", async () => {
    const dir = scratch()
    const knowledge = localStore({ path: join(dir, "knowledge") })
    const stores = (): SessionStore[] => [knowledgeSessions(knowledge), sqlSessions({ url: `sqlite://${join(dir, "sessions.db")}` })]
    const seed = stores()
    for (const store of seed) await store.put(target("app", "api", "kim-l"), [session("a")])
    await Promise.all(seed.map((store) => store.close()))

    const root = { profile: () => ({ plugins: [] }) } as unknown as Root
    const report = await mergeProfileSessions({ root, profileName: "app", stores }, "kim-l", "kim", false)
    expect(report).toMatchObject({ profile: "app", dryRun: false, sessions: 1, knowledge: { copied: 2, entries: 1, kept: 0 } })
    expect(report.notes.some((note) => note.includes("can't take anything away"))).toBe(true)
    expect(report.notes.some((note) => note.includes("GitHub name"))).toBe(true)

    const again = await mergeProfileSessions({ root, profileName: "app", stores }, "kim-l", "kim", false)
    expect(again).toMatchObject({ sessions: 0, knowledge: { copied: 0, entries: 0, kept: 0 } })
  })

  test("a profile with sessions off has none to move", async () => {
    const root = { profile: () => ({ plugins: [{ id: "ssh" }] }) } as unknown as Root
    const report = await mergeProfileSessions({ root, profileName: "app" }, "kim-l", "kim", false)
    expect(report).toEqual({ profile: "app", dryRun: false, sessions: null, knowledge: null, notes: ["sessions are off for app ([sessions] enabled): it keeps none to move"] })
  })

  test("by default, the stores of the profile's sessions plugin", async () => {
    const dir = scratch()
    const opened: string[] = []
    const stores = () => {
      opened.push("open")
      return [sqlSessions({ url: `sqlite://${join(dir, "sessions.db")}` })]
    }
    const root = { profile: () => ({ plugins: [{ id: "sessions", stores }] }) } as unknown as Root
    const report = await mergeProfileSessions({ root, profileName: "app" }, "kim-l", "kim", true)
    expect(report).toMatchObject({ sessions: 0, knowledge: null, dryRun: true })
    expect(opened).toEqual(["open"])
  })
})
