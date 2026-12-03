/** A repo's pinned sbxctl (core/pin.ts). */
import { describe, expect, test } from "bun:test"
import { pinOf } from "../src/core/pin.ts"

describe("a repo's pin", () => {
  test("is a commit of sbxctl, at the top of its config", () => {
    expect(pinOf('sbxctl = "3a4b9e1b0a8017fa1ed272a6e24894312b352a8a"\n[profiles.app]\nshared = true\n')).toBe("3a4b9e1b0a8017fa1ed272a6e24894312b352a8a")
    expect(pinOf('sbxctl = "3a4b9e1"\n')).toBe("3a4b9e1")
    expect(pinOf("[profiles.app]\nshared = true\n")).toBeUndefined()
    // Unreadable config: no pin; loading it says what is wrong.
    expect(pinOf("not = [toml")).toBeUndefined()
  })

  test("a branch, a tag or anything else is refused", () => {
    for (const bad of ['"main"', '"v1.0"', '"3A4B9E1"', "42", '"; rm -rf /"']) {
      expect(() => pinOf(`sbxctl = ${bad}\n`)).toThrow("must be a commit of sbxctl")
    }
  })
})
