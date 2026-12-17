/**
 * The plugin matrix, layer A (matrix.ts): every stack of stacks.ts on every provider, planned with
 * the real engine and plugins. A test per cell, so a failure names the stack and the provider.
 * `bun test/matrix/run.ts` runs the same outside `bun test`; `bun test/matrix/view.ts` draws it.
 */
import { describe, expect, test } from "bun:test"
import { runMatrix } from "./matrix.ts"
import { FACTORIES } from "./stacks.ts"

const report = await runMatrix()

describe("plugin matrix", () => {
  for (const cell of report.results) {
    test(`${cell.stack} on ${cell.provider}`, () => {
      const failed = cell.checks.filter((c) => !c.ok).map((c) => `${c.label}: ${c.detail ?? ""}`)
      expect(failed).toEqual([])
    })
  }

  test("every built-in plugin is in a stack", () => {
    expect(FACTORIES.length).toBeGreaterThan(0)
    expect(report.uncovered).toEqual([])
  })

  test("it runs in well under a second a cell", () => {
    for (const cell of report.results) expect(cell.t1 - cell.t0).toBeLessThan(1000)
  })
})
