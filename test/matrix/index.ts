/**
 * The plugin matrix, as a package (`sbxctl/matrix`): what a control plane's own setup needs to run
 * it there. Its config (`defineMatrix`) says which profiles, on which providers, with which
 * plugins; control.ts runs it (one profile run each, children.ts inside them) and report.ts makes
 * the report. sbxctl's own stacks and tiers are here too, for reading.
 */
export { defineMatrix, mergeRuns, runProfile, type MatrixConfig, type MatrixProfile } from "./control.ts"
export { runChildren, validInput, type ChildrenInput } from "./children.ts"
export { costOf, PRICES, reportHtml } from "./report.ts"
export { PROBES, probeOf, PROVIDER_NAMES } from "./probes.ts"
export type { CellResult, CheckResult, MatrixEvent, MatrixInfo, MatrixReport } from "./events.ts"
