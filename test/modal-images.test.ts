import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { keptImageIds } from "../src/providers/modal/index.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-modal-images-"))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

describe("ids of built Modal images", () => {
  test("are kept for the next process, by what the image was built from, and apart for each environment", () => {
    const dir = join(TMP, "a")
    keptImageIds("acme/dev", dir).keep("spec", "im-1")
    expect(keptImageIds("acme/dev", dir).get("spec")).toBe("im-1")
    expect(keptImageIds("acme/dev", dir).get("another")).toBeUndefined()
    expect(keptImageIds("acme/prod", dir).get("spec")).toBeUndefined()
  })

  test("one Modal no longer has is forgotten; the others stay", () => {
    const ids = keptImageIds("acme/dev", join(TMP, "b"))
    ids.keep("one", "im-1")
    ids.keep("two", "im-2")
    ids.forget("one")
    expect([ids.get("one"), ids.get("two")]).toEqual([undefined, "im-2"])
  })

  test("a file that can't be used is as none, and old ids go", () => {
    const dir = join(TMP, "c")
    const ids = keptImageIds("acme/dev", dir)
    for (let i = 0; i < 70; i++) ids.keep(`k${i}`, `im-${i}`)
    expect([ids.get("k0"), ids.get("k69")]).toEqual([undefined, "im-69"])
    writeFileSync(join(dir, readdirSync(dir)[0]!), "not json")
    expect(ids.get("k69")).toBeUndefined()
  })
})
