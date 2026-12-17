/**
 * What a run of the plugin matrix reports, as it happens and at its end: the events matrix.ts sends
 * and the viewer (view/) draws. No imports, so the page can use it as well as Bun.
 */

export type CheckId = "outcome" | "stable" | "counts" | "clashes" | "saved"

export interface CheckResult {
  readonly id: CheckId | string
  readonly label: string
  readonly ok: boolean
  /** The plugin it is about, when it is about one (a live tier's checks are). */
  readonly plugin?: string
  /** What was wrong, or what was found. */
  readonly detail?: string
  /** Since the run began. */
  readonly t: number
}

/**
 * A plugin of the cell's stack, as the cell found it. `counts`: it changes the plan. `quiet`: it
 * doesn't, and the stack says why. `blocks`: the provider refuses the stack because of it.
 * `failed`: it should have counted and didn't. `waiting`: not checked (the cell was refused).
 */
export interface CellPlugin {
  readonly id: string
  readonly factory: string
  readonly state: "counts" | "quiet" | "blocks" | "failed" | "waiting"
  /** What it adds to the plan on its own, in words: "a layer, 6 files, 4 variables". */
  readonly adds?: string
  readonly note?: string
}

export interface PlanOutline {
  readonly layers: ReadonlyArray<{ readonly id: string; readonly commands: number }>
  readonly boot: ReadonlyArray<string>
  readonly post: ReadonlyArray<string>
  readonly egress: ReadonlyArray<string>
  readonly sidecars: ReadonlyArray<string>
  readonly volumes: ReadonlyArray<string>
  readonly files: number
  readonly env: number
}

export interface CellResult {
  /** `<provider>/<stack>`. */
  readonly id: string
  readonly provider: string
  readonly stack: string
  readonly status: "planned" | "refused" | "failed"
  /** Since the run began, when it started and ended. */
  readonly t0: number
  readonly t1: number
  readonly plugins: ReadonlyArray<CellPlugin>
  readonly checks: ReadonlyArray<CheckResult>
  /** The provider's words, for a refused cell (or a cell that failed by being refused). */
  readonly refusal?: { readonly message: string; readonly plugin?: string; readonly needs?: string }
  readonly plan?: PlanOutline
  /** What the sandbox asked its provider for (a live cell): what its cost is reckoned from. */
  readonly resources?: { readonly cpu: number; readonly memoryMiB: number }
}

export interface MatrixInfo {
  readonly tier: string
  readonly title: string
  readonly providers: ReadonlyArray<{ readonly id: string; readonly name: string; readonly mark: string; readonly capabilities: ReadonlyArray<string> }>
  /** `plugins`: the ids of the stack's plugins, in its order; `byProvider` when they differ by provider. */
  readonly stacks: ReadonlyArray<{
    readonly id: string
    readonly name: string
    readonly about: string
    readonly plugins: ReadonlyArray<string>
    readonly byProvider?: Readonly<Record<string, ReadonlyArray<string>>>
  }>
  readonly cells: number
  /** The cells this run plans, in order (`<provider>/<stack>`). */
  readonly ids: ReadonlyArray<string>
}

export type MatrixEvent =
  | ({ readonly type: "begin"; readonly at: string } & MatrixInfo)
  | { readonly type: "cell-start"; readonly id: string; readonly t: number }
  | { readonly type: "check"; readonly id: string; readonly check: CheckResult }
  | { readonly type: "cell"; readonly cell: CellResult }
  | { readonly type: "end"; readonly ms: number; readonly passed: number; readonly failed: number; readonly checks: number; readonly coverage: ReadonlyArray<string> }

export interface MatrixReport extends MatrixInfo {
  readonly at: string
  readonly ms: number
  readonly passed: number
  readonly failed: number
  readonly checks: number
  /** Built-in plugins that are in no stack. */
  readonly uncovered: ReadonlyArray<string>
  readonly results: ReadonlyArray<CellResult>
}
