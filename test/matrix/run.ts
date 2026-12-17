#!/usr/bin/env bun
/**
 * Runs the plugin matrix (matrix.ts) outside `bun test`.
 *
 *   bun test/matrix/run.ts                 every cell, a line each on stderr, a summary
 *   bun test/matrix/run.ts --json          the report as one JSON document on stdout
 *   bun test/matrix/run.ts --events        each event as a line of JSON on stdout, as it happens
 *   bun test/matrix/run.ts --update        save the plans as they are now (plans.json)
 *   bun test/matrix/run.ts --only modal,work,exe/team
 *
 * It never reads this machine's sbx configuration or state: both are pointed at a temp directory
 * before anything is loaded, and so is HOME.
 */
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parseArgs } from "node:util"

const { values } = parseArgs({
  args: Bun.argv.slice(2),
  strict: true,
  options: {
    json: { type: "boolean" },
    events: { type: "boolean" },
    update: { type: "boolean" },
    only: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
})
if (values.help) {
  console.error("usage: bun test/matrix/run.ts [--json | --events] [--update] [--only provider,stack,provider/stack]")
  process.exit(0)
}
if (values.json && values.events) {
  console.error("matrix: --json and --events both print to stdout; pick one")
  process.exit(2)
}

const root = mkdtempSync(join(tmpdir(), "sbx-matrix-run-"))
process.env.SBX_CONFIG_DIR = join(root, "config")
process.env.SBX_STATE_DIR = join(root, "state")
process.env.HOME = join(root, "home")
// What a plugin says while it plans (core/host.ts `say`) is for people: keep stdout for the result.
const quiet = values.json || values.events

const { runMatrix } = await import("./matrix.ts")
const write = (line: string) => process.stdout.write(line + "\n")
try {
  const report = await runMatrix({
    ...(values.update ? { update: true } : {}),
    ...(values.only ? { only: values.only.split(",").map((s) => s.trim()).filter(Boolean) } : {}),
    onEvent: (event) => {
      if (values.events) write(JSON.stringify(event))
      if (event.type !== "cell") return
      const c = event.cell
      const bad = c.checks.filter((k) => !k.ok)
      const mark = c.status === "failed" ? "✗" : c.status === "refused" ? "⊘" : "✓"
      const line = `${mark} ${c.id.padEnd(26)} ${(c.t1 - c.t0).toFixed(1).padStart(6)} ms  ${c.status}${bad.length ? `: ${bad.map((k) => `${k.id}: ${k.detail ?? ""}`).join("; ")}` : ""}`
      if (quiet) console.error(line)
      else console.log(line)
    },
  })
  if (values.json) write(JSON.stringify(report, null, 2))
  const summary = `${report.results.length} cells, ${report.checks} checks in ${(report.ms / 1000).toFixed(2)} s: ${report.passed} passed, ${report.failed} failed`
  console.error(summary + (report.uncovered.length ? `\nin no stack: ${report.uncovered.join(", ")} (add them to a stack in test/matrix/stacks.ts)` : ""))
  process.exitCode = report.failed || report.uncovered.length ? 1 : 0
} finally {
  rmSync(root, { recursive: true, force: true })
}
