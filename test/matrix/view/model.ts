/**
 * A run as the viewer holds it: the events of matrix.ts (or of the sample), folded into the state
 * of each cell. The same events give the same model, whether they stream in or are replayed.
 */
import type { CellResult, CheckResult, MatrixEvent, MatrixInfo } from "../events.ts"

/** An event of a run, with when it happened (ms since the run began) where the event lacks it. */
export type RunEvent = MatrixEvent

export interface CellTrack {
  readonly id: string
  readonly provider: string
  readonly stack: string
  t0?: number
  t1?: number
  readonly checks: CheckResult[]
  result?: CellResult
}

export interface RunModel {
  info: MatrixInfo & { readonly at: string; readonly sample?: boolean }
  readonly cells: Map<string, CellTrack>
  /** When it ended, ms since it began. */
  ms?: number
  passed?: number
  failed?: number
  checkCount?: number
  /** The latest time any event names. */
  latest: number
  readonly events: RunEvent[]
}

export const newModel = (begin: Extract<RunEvent, { type: "begin" }>): RunModel => {
  const cells = new Map<string, CellTrack>()
  for (const id of begin.ids) {
    const [provider, stack] = id.split("/") as [string, string]
    cells.set(id, { id, provider, stack, checks: [] })
  }
  const { type: _type, ...info } = begin
  return { info, cells, latest: 0, events: [begin] }
}

export const apply = (model: RunModel, event: RunEvent): void => {
  model.events.push(event)
  switch (event.type) {
    case "begin":
      return
    case "cell-start": {
      const cell = model.cells.get(event.id)
      if (cell) cell.t0 = event.t
      model.latest = Math.max(model.latest, event.t)
      return
    }
    case "check": {
      const cell = model.cells.get(event.id)
      if (cell) cell.checks.push(event.check)
      model.latest = Math.max(model.latest, event.check.t)
      return
    }
    case "cell": {
      const cell = model.cells.get(event.cell.id)
      if (cell) {
        cell.t0 ??= event.cell.t0
        cell.t1 = event.cell.t1
        cell.result = event.cell
        cell.checks.splice(0, cell.checks.length, ...event.cell.checks)
      }
      model.latest = Math.max(model.latest, event.cell.t1)
      return
    }
    case "end":
      model.ms = event.ms
      model.passed = event.passed
      model.failed = event.failed
      model.checkCount = event.checks
      model.latest = Math.max(model.latest, event.ms)
  }
}

export const modelOf = (events: ReadonlyArray<RunEvent>): RunModel => {
  const begin = events.find((e): e is Extract<RunEvent, { type: "begin" }> => e.type === "begin")
  if (!begin) throw new Error("a run starts with a begin event")
  const model = newModel(begin)
  for (const e of events) if (e !== begin) apply(model, e)
  return model
}

/** A finished cell's outcome in the words of its tier. */
export const statusWord = (model: RunModel, cell: CellResult): string =>
  cell.status === "failed" ? "failed" : cell.status === "refused" ? "refused as expected" : model.info.tier === "plan" ? "planned" : "passed"

export const isLive = (model: RunModel) => model.info.tier !== "plan"
