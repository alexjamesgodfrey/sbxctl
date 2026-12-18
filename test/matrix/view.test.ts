/**
 * The viewer's parts that are not drawing (test/matrix/view): a run folded from its events, the
 * sample made from it, the film of both, and where the grid puts each cell. The drawing itself is
 * looked at, not tested.
 */
import { describe, expect, test } from "bun:test"
import type { MatrixEvent } from "./events.ts"
import { runMatrix } from "./matrix.ts"
import { STACKS } from "./stacks.ts"
import { modelOf, type RunModel } from "./view/model.ts"
import { sampleEvents } from "./view/sample.ts"
import { H, layoutOf, W, type Rect } from "./view/layout.ts"
import { pickSpots, sceneAt, timelineOf } from "./view/timeline.ts"

const events: MatrixEvent[] = []
await runMatrix({ only: ["docker", "exe"], onEvent: (e) => events.push(e) })
const plan = modelOf(events)

describe("the viewer", () => {
  test("a run's events give every cell its result", () => {
    expect(plan.info.ids.length).toBe(2 * STACKS.length)
    for (const id of plan.info.ids) expect(plan.cells.get(id)?.result?.id).toBe(id)
    expect(plan.ms).toBeGreaterThan(0)
  })

  test("the sample is the plan's cells, the same every time, and says it is a sample", () => {
    const a = sampleEvents(plan)
    const b = sampleEvents(plan)
    expect(JSON.stringify(a)).toBe(JSON.stringify(b))
    const sample = modelOf(a)
    expect(sample.info.sample).toBe(true)
    expect(sample.info.tier).toBe("live")
    for (const id of plan.info.ids) {
      const was = plan.cells.get(id)!.result!
      const now = sample.cells.get(id)!.result!
      // A refusal stays one; a planned cell is made and checked plugin by plugin.
      expect(now.status === "refused").toBe(was.status === "refused")
      if (now.status !== "refused" && was.plugins.length) expect(now.checks.some((c) => c.plugin !== undefined)).toBe(true)
    }
    expect([...sample.cells.values()].some((c) => c.result?.status === "failed")).toBe(true)
  })

  test("the film shows failures first among its cells, and ends on the summary", () => {
    const sample = modelOf(sampleEvents(plan))
    const failed = [...sample.cells.values()].filter((c) => c.result?.status === "failed").map((c) => c.id)
    const spots = pickSpots(sample)
    for (const id of failed) expect(spots).toContain(id)
    const tl = timelineOf(sample, { tour: true })
    expect(tl.speed).toBeGreaterThan(1)
    expect(sceneAt(tl, sample, 0).rt).toBe(0)
    const end = sceneAt(tl, sample, tl.total)
    expect(end.overlay).toBe(1)
    expect(end.rt).toBe(sample.ms!)
  })

  test("a plan run plays in real time", () => {
    const tl = timelineOf(plan, { tour: false })
    expect(tl.speed).toBe(1)
    expect(tl.spots).toEqual([])
  })
})

describe("the grid", () => {
  // The layout reads only which providers and stacks a run has.
  const gridOf = (providers: number, stacks: number) =>
    layoutOf({
      info: { providers: Array.from({ length: providers }, (_, i) => ({ id: `p${i}` })), stacks: STACKS.slice(0, stacks).map((s) => ({ id: s.id })) },
    } as unknown as RunModel)
  const overlap = (a: Rect, b: Rect) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h

  test("the plan's twelve stacks on four providers: two blocks to a row, at the size tiles are drawn", () => {
    const grid = gridOf(4, 12)
    const [p0, p1, p2] = ["p0", "p1", "p2"].map((id) => grid.providers.get(id)!)
    expect(p0!.y).toBe(p1!.y)
    expect(p2!.y).toBeGreaterThan(p0!.y)
    expect(grid.scale).toBe(1)
  })

  test("a live run's three stacks: each provider a row of its own, with larger tiles", () => {
    const grid = gridOf(3, 3)
    const ys = ["p0", "p1", "p2"].map((id) => grid.providers.get(id)!.y)
    expect(new Set(ys).size).toBe(3)
    expect(grid.scale).toBeGreaterThan(1.5)
    for (const r of grid.tiles.values()) expect(r.w).toBeLessThanOrEqual(320)
  })

  test("every tile is on the stage and clear of the others", () => {
    for (const providers of [1, 2, 3, 4, 5])
      for (const stacks of [1, 3, 5, 12]) {
        const rects = [...gridOf(providers, stacks).tiles.values(), ...gridOf(providers, stacks).providers.values()]
        expect(rects.length).toBe(providers * stacks + providers)
        for (const r of rects) {
          expect(r.x).toBeGreaterThanOrEqual(0)
          expect(r.y).toBeGreaterThanOrEqual(0)
          expect(r.x + r.w).toBeLessThanOrEqual(W)
          expect(r.y + r.h).toBeLessThanOrEqual(H)
        }
        rects.forEach((a, i) => rects.slice(i + 1).forEach((b) => expect(overlap(a, b)).toBe(false)))
      }
  })

  test("a tile scaled up still has the room it is drawn for: two rows of marks above a refusal", () => {
    for (const providers of [1, 2, 3, 4, 5])
      for (const stacks of [1, 3, 5, 12]) {
        const grid = gridOf(providers, stacks)
        if (grid.scale === 1) continue
        for (const r of grid.tiles.values()) {
          expect(r.w / grid.scale).toBeGreaterThanOrEqual(180 - 1e-9)
          expect(r.h / grid.scale).toBeGreaterThanOrEqual(131 - 1e-9)
        }
      }
    // Two providers' twelve stacks are wide and short: drawn at their size, not scaled.
    expect(gridOf(2, 12).scale).toBe(1)
  })
})
