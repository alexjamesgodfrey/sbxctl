/**
 * The film of a run: an empty grid, the cells filling in as they ran, a hold, a few cells shown
 * whole, back to the grid and the summary over it. A pure function of time, so a video is the same
 * frames every time and the page and the export draw alike.
 */
import type { CellResult } from "../events.ts"
import type { RunModel } from "./model.ts"

export interface Spot {
  readonly id: string
  readonly start: number
  readonly end: number
}

export interface Timeline {
  /** Seconds of empty grid before the run's first moment. */
  readonly intro: number
  /** Run milliseconds per film millisecond: 1 is real time. */
  readonly speed: number
  /** When the last cell is in. */
  readonly fillEnd: number
  readonly spots: ReadonlyArray<Spot>
  readonly zoomIn: number
  readonly zoomOut: number
  /** When the summary starts to show. */
  readonly overlayAt: number
  readonly total: number
}

export interface Scene {
  /** Film seconds. */
  readonly t: number
  /** Run milliseconds shown. */
  readonly rt: number
  /** A cell shown whole: `zoom` 0 is its tile, 1 the whole stage; `fresh` how far its content has faded in. */
  readonly spot?: { readonly id: string; readonly zoom: number; readonly fresh: number }
  /** The summary, 0 to 1. */
  readonly overlay: number
}

export const INTRO = 0.6
const HOLD = 0.7
const SPOT = 0.52
const ZOOM_IN = 0.26
const ZOOM_OUT = 0.3
const OVERLAY_HOLD = 2.6
/** A run longer than this is sped up to fit it. */
const REAL_TIME_LIMIT_MS = 2500
const FILL_SECONDS = 3.4

export const speedFor = (ms: number) => (ms <= REAL_TIME_LIMIT_MS ? 1 : ms / (FILL_SECONDS * 1000))

/** When, in film seconds, the run reaches `runMs`. */
export const filmTime = (tl: Pick<Timeline, "intro" | "speed">, runMs: number) => tl.intro + runMs / 1000 / tl.speed

/** The cells shown whole: every failure (up to three), two refusals, the rest planned, in run order. */
export const pickSpots = (model: RunModel, count = 8): string[] => {
  const done = model.info.ids.map((id) => model.cells.get(id)?.result).filter((c) => c !== undefined)
  // Round robin over the providers, bigger stacks first, a stack once while others are left.
  const tour = (list: CellResult[], n: number, taken: CellResult[]): CellResult[] => {
    const out: CellResult[] = []
    const queues = [...new Set(list.map((c) => c.provider))].map((p) => list.filter((c) => c.provider === p).sort((a, b) => b.plugins.length - a.plugins.length))
    for (let round = 0; out.length < n && queues.some((q) => q.length); round++) {
      const q = queues[round % queues.length]!
      if (!q.length) continue
      const seen = new Set([...taken, ...out].map((c) => c.stack))
      const at = q.findIndex((c) => !seen.has(c.stack))
      out.push(q.splice(at >= 0 ? at : 0, 1)[0]!)
    }
    return out
  }
  const chosen = done.filter((c) => c.status === "failed").slice(0, 3)
  chosen.push(...tour(done.filter((c) => c.status === "refused"), 2, chosen))
  chosen.push(...tour(done.filter((c) => c.status === "planned"), Math.max(0, count - chosen.length), chosen))
  const order = new Map(model.info.ids.map((id, i) => [id, i]))
  return chosen.map((c) => c.id).sort((a, b) => order.get(a)! - order.get(b)!)
}

/**
 * The film of a finished run. `holdFrom`: the film second the hold starts at, for a run that was
 * watched live (by default when the last cell came in).
 */
export const timelineOf = (
  model: RunModel,
  options: { readonly tour?: boolean; readonly holdFrom?: number; readonly spots?: number; readonly realTime?: boolean } = {},
): Timeline => {
  const ms = model.ms ?? model.latest
  const speed = options.realTime ? 1 : speedFor(ms)
  const fillEnd = filmTime({ intro: INTRO, speed }, ms)
  const holdFrom = Math.max(fillEnd, options.holdFrom ?? fillEnd)
  const ids = options.tour === false ? [] : pickSpots(model, options.spots ?? 8)
  const first = holdFrom + HOLD + ZOOM_IN
  const spots = ids.map((id, i) => ({ id, start: first + i * SPOT, end: first + (i + 1) * SPOT }))
  const afterSpots = spots.length ? spots[spots.length - 1]!.end + ZOOM_OUT + 0.15 : holdFrom + HOLD
  return { intro: INTRO, speed, fillEnd, spots, zoomIn: ZOOM_IN, zoomOut: ZOOM_OUT, overlayAt: afterSpots, total: afterSpots + OVERLAY_HOLD }
}

const clamp = (x: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, x))
export const easeInOut = (x: number) => (x < 0.5 ? 4 * x * x * x : 1 - (-2 * x + 2) ** 3 / 2)
export const easeOut = (x: number) => 1 - (1 - x) ** 3

export const sceneAt = (tl: Timeline, model: RunModel, t: number): Scene => {
  const ms = model.ms ?? model.latest
  const rt = clamp((t - tl.intro) * 1000 * tl.speed, 0, ms)
  let spot: Scene["spot"]
  const n = tl.spots.length
  for (let i = 0; i < n; i++) {
    const s = tl.spots[i]!
    const from = i === 0 ? s.start - tl.zoomIn : s.start
    const to = i === n - 1 ? s.end + tl.zoomOut : s.end
    if (t < from || t >= to) continue
    const zoom = i === 0 && t < s.start ? easeInOut(clamp((t - from) / tl.zoomIn)) : i === n - 1 && t > s.end ? 1 - easeInOut(clamp((t - s.end) / tl.zoomOut)) : 1
    spot = { id: s.id, zoom, fresh: i === 0 ? 1 : clamp((t - s.start) / 0.09) }
    break
  }
  return { t, rt, ...(spot ? { spot } : {}), overlay: easeOut(clamp((t - tl.overlayAt) / 0.5)) }
}
