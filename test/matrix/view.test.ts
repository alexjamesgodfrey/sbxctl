/**
 * The viewer's parts that are not drawing (test/matrix/view): a run folded from its events, the
 * sample made from it, and the film of both. The drawing itself is looked at, not tested.
 */
import { describe, expect, test } from "bun:test"
import type { MatrixEvent } from "./events.ts"
import { runMatrix } from "./matrix.ts"
import { STACKS } from "./stacks.ts"
import { modelOf } from "./view/model.ts"
import { sampleEvents } from "./view/sample.ts"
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
