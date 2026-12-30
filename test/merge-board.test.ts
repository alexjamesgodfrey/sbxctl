/**
 * `sbx team merge` on a profile's board (control/merge-board.ts): the channel scopes a person made
 * become the one's they were merged into, and a running board host reads that change.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-merge-board-")))
const ORIG_STATE = process.env.SBX_STATE_DIR
const ORIG_BOARD = process.env.SBX_BOARD_DIR
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_BOARD_DIR

const { mergeBoardPerson } = await import("../src/control/merge-board.ts")
const { createBoardHost } = await import("../src/control/board-host.ts")
// Where this process keeps its state: fixed by the first test file that loaded it, which may not be this one.
const { STATE_DIR } = await import("../src/core/host.ts")

afterAll(() => {
  if (ORIG_STATE === undefined) delete process.env.SBX_STATE_DIR
  else process.env.SBX_STATE_DIR = ORIG_STATE
  if (ORIG_BOARD === undefined) delete process.env.SBX_BOARD_DIR
  else process.env.SBX_BOARD_DIR = ORIG_BOARD
  rmSync(TMP, { recursive: true, force: true })
})

const scopesFile = (dir: string, profile: string) => join(dir, profile, "sbx-scopes.json")

const writeScopes = (dir: string, profile: string, scopes: unknown[], extra: Record<string, unknown> = {}) => {
  mkdirSync(join(dir, profile), { recursive: true })
  writeFileSync(scopesFile(dir, profile), `${JSON.stringify({ version: 1, ...extra, scopes }, null, 2)}\n`)
}

const readScopes = (dir: string, profile: string) => JSON.parse(readFileSync(scopesFile(dir, profile), "utf8")) as { version: number; publicChannels?: string[]; note?: string; scopes: Array<Record<string, unknown>> }

const SCOPES = [
  { path: "ops", pattern: "ops/", createdBy: "user:sbx:user:kim-l", members: ["api", "web"], createdAt: "2026-12-01T00:00:00.000Z" },
  { path: "eng", pattern: "eng/", createdBy: "user:sbx:user:kim", members: ["api"], createdAt: "2026-12-02T00:00:00.000Z", extra: "kept" },
  { path: "bots", pattern: "bots/", createdBy: "sandbox:api", members: ["api"], createdAt: "2026-12-03T00:00:00.000Z" },
  { path: "more", pattern: "more/", createdBy: "user:sbx:user:kim-l", members: [], createdAt: "2026-12-04T00:00:00.000Z" },
]

describe("mergeBoardPerson", () => {
  test("a profile with no board here: nothing", () => {
    expect(mergeBoardPerson({ profile: "none", dir: join(TMP, "nowhere"), from: "kim-l", to: "kim", dryRun: false })).toBeNull()
  })

  test("the scopes a person made become the other's; the rest stays as it was", () => {
    const dir = join(TMP, "boards-a")
    writeScopes(dir, "app", SCOPES, { note: "kept too" })
    const before = readFileSync(scopesFile(dir, "app"), "utf8")

    // A dry run says what would change, and changes nothing.
    expect(mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: true })).toEqual({ profile: "app", scopes: 2, left: [] })
    expect(readFileSync(scopesFile(dir, "app"), "utf8")).toBe(before)

    expect(mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: false })).toEqual({ profile: "app", scopes: 2, left: [] })
    const after = readScopes(dir, "app")
    expect(after.version).toBe(1)
    expect(after.note).toBe("kept too")
    expect(after.scopes.map((one) => [one.path, one.createdBy])).toEqual([
      ["ops", "user:sbx:user:kim"],
      ["eng", "user:sbx:user:kim"],
      ["bots", "sandbox:api"],
      ["more", "user:sbx:user:kim"],
    ])
    // Members are sandboxes, by name: no person's, so the same as before.
    expect(after.scopes.map((one) => one.members)).toEqual(SCOPES.map((one) => one.members))
    expect(after.scopes[1]!.extra).toBe("kept")

    // Again: nothing left to give.
    const once = readFileSync(scopesFile(dir, "app"), "utf8")
    expect(mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: false })).toEqual({ profile: "app", scopes: 0, left: [] })
    expect(readFileSync(scopesFile(dir, "app"), "utf8")).toBe(once)
  })

  test("names are compared as the board makes its actors", () => {
    const dir = join(TMP, "boards-b")
    writeScopes(dir, "app", [{ path: "x", pattern: "x/", createdBy: "user:sbx:user:ada.l", members: [], createdAt: "2026-12-01T00:00:00.000Z" }])
    expect(mergeBoardPerson({ profile: "app", dir, from: "Ada.L", to: "ada", dryRun: false })!.scopes).toBe(1)
    expect(readScopes(dir, "app").scopes[0]!.createdBy).toBe("user:sbx:user:ada")
    // The same actor either way: nothing to do.
    expect(mergeBoardPerson({ profile: "app", dir, from: "ADA", to: "ada", dryRun: false })!.scopes).toBe(0)
  })

  test("a scopes file that can't be read is left as it is, and said", () => {
    const dir = join(TMP, "boards-c")
    mkdirSync(join(dir, "app"), { recursive: true })
    writeFileSync(scopesFile(dir, "app"), "{ not json")
    const report = mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: false })!
    expect(report.scopes).toBe(0)
    expect(report.left[0]).toContain("can't be read")
    expect(readFileSync(scopesFile(dir, "app"), "utf8")).toBe("{ not json")
  })

  test("with the board's own file there, what stays with the old actor is said", () => {
    const dir = join(TMP, "boards-d")
    writeScopes(dir, "app", [])
    writeFileSync(join(dir, "app", "app.db"), "")
    const report = mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: true })!
    expect(report.scopes).toBe(0)
    expect(report.left.join("\n")).toContain("sbx:user:kim-l")
    expect(report.left).toHaveLength(3)
  })

  test("mergeBoardPerson preserves version 2 and publicChannels", () => {
    const dir = join(TMP, "boards-v2")
    writeScopes(dir, "app", SCOPES, { version: 2, publicChannels: ["dev", "shared/"] })
    expect(mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: false })!.scopes).toBe(2)
    const after = readScopes(dir, "app")
    expect(after.version).toBe(2)
    expect(after.publicChannels).toEqual(["dev", "shared/"])
  })

  test("the default place is the control plane's: SBX_BOARD_DIR, else the state's board", () => {
    writeScopes(join(STATE_DIR, "board"), "def", [SCOPES[0]])
    expect(mergeBoardPerson({ profile: "def", from: "kim-l", to: "kim", dryRun: true })!.scopes).toBe(1)
    process.env.SBX_BOARD_DIR = join(TMP, "env-boards")
    try {
      expect(mergeBoardPerson({ profile: "def", from: "kim-l", to: "kim", dryRun: true })).toBeNull()
      writeScopes(join(TMP, "env-boards"), "def", [SCOPES[0], SCOPES[3]])
      expect(mergeBoardPerson({ profile: "def", from: "kim-l", to: "kim", dryRun: true })!.scopes).toBe(2)
    } finally {
      delete process.env.SBX_BOARD_DIR
    }
  })
})

describe("a running board host", () => {
  test("reads the scopes again once another process wrote them, and doesn't write over that", async () => {
    const dir = join(TMP, "boards-host")
    writeScopes(dir, "app", [SCOPES[0], SCOPES[2]])
    const host = createBoardHost({ dir })
    const scopes = async (person: string, admin = false) => {
      const response = await host.handleRequest("app", new Request("http://127.0.0.1/v1/board/app/scopes"), { kind: "user", person, admin })
      expect(response.status).toBe(200)
      return ((await response.json()) as { scopes: Array<{ path: string; createdBy: string }> }).scopes.map((one) => one.path)
    }
    try {
      // Mounted: kim sees none of them (ops is kim-l's, bots a sandbox's).
      expect(await scopes("kim")).toEqual([])
      expect(await scopes("kim-l")).toEqual(["ops"])

      expect(mergeBoardPerson({ profile: "app", dir, from: "kim-l", to: "kim", dryRun: false })!.scopes).toBe(1)
      expect(await scopes("kim")).toEqual(["ops"])
      expect(await scopes("kim-l")).toEqual([])

      // A change the host makes now starts from the merged file, so the merge stays.
      const removed = await host.handleRequest("app", new Request("http://127.0.0.1/v1/board/app/scopes", { method: "DELETE", body: JSON.stringify({ path: "bots" }), headers: { "content-type": "application/json" } }), { kind: "user", person: "ada", admin: true })
      expect(removed.status).toBeLessThan(300)
      const after = readScopes(dir, "app")
      expect(after.version).toBe(2)
      expect(after.publicChannels).toEqual(["bots"])
      expect(after.scopes.map((one) => [one.path, one.createdBy])).toEqual([["ops", "user:sbx:user:kim"]])
    } finally {
      await host.close()
    }
  })
})
