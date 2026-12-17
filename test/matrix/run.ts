#!/usr/bin/env bun
/**
 * Runs the plugin matrix outside `bun test`: its plans (matrix.ts), or with `--tier life` each
 * stack made, slept, woken and removed on the providers' stand-ins (life.ts).
 *
 *   bun test/matrix/run.ts                 every cell, a line each on stderr, a summary
 *   bun test/matrix/run.ts --tier life     the lifecycle (in a Linux container on a Mac)
 *   bun test/matrix/run.ts --tier boot     each cell's boot run in a container of its own (needs Docker)
 *   bun test/matrix/run.ts --tier live     a few stacks on the real providers (live.ts says which)
 *   bun test/matrix/run.ts --json          the report as one JSON document on stdout
 *   bun test/matrix/run.ts --events        each event as a line of JSON on stdout, as it happens
 *   bun test/matrix/run.ts --update        save the plans as they are now (plans.json)
 *   bun test/matrix/run.ts --only modal,work,exe/team
 *
 * It never reads this machine's sbx configuration or state: both are pointed at a temp directory
 * before anything is loaded, and so is HOME. The lifecycle runs plugins' own code for the
 * person's machine, so it runs in Linux: in a container with no network on a Mac (linux.ts), with
 * stub programs first on PATH and `fetch` refused.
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
    tier: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
})
if (values.help) {
  console.error("usage: bun test/matrix/run.ts [--tier plan|life|boot|live] [--json | --events] [--update] [--only provider,stack,provider/stack]")
  process.exit(0)
}
if (values.json && values.events) {
  console.error("matrix: --json and --events both print to stdout; pick one")
  process.exit(2)
}
const tier = values.tier ?? "plan"
if (!["plan", "life", "boot", "live"].includes(tier)) {
  console.error(`matrix: --tier is "plan", "life", "boot" or "live", not ${JSON.stringify(tier)}`)
  process.exit(2)
}
if (tier !== "plan" && values.update) {
  console.error("matrix: --update saves plans: it goes with --tier plan")
  process.exit(2)
}
if (tier === "life") {
  const { inContainer, placeOf } = await import("./linux.ts")
  if (placeOf() === "container") process.exit(inContainer(["test/matrix/run.ts", ...Bun.argv.slice(2)], { say: (line) => console.error(`matrix: ${line}`) }))
}

const root = mkdtempSync(join(tmpdir(), "sbx-matrix-run-"))
process.env.SBX_CONFIG_DIR = join(root, "config")
process.env.SBX_STATE_DIR = join(root, "state")
process.env.SBX_MATRIX_REAL_HOME ??= process.env.HOME
process.env.HOME = join(root, "home")
process.env.SBX_USER = "matrix"
process.env.SBX_MATRIX_ROOT = root
if (tier === "life") {
  const { mkdirSync, writeFileSync, chmodSync } = await import("node:fs")
  const { STUBS } = await import("./life-stubs.ts")
  const bin = join(root, "stub-bin")
  const log = join(root, "stub-calls.log")
  mkdirSync(bin, { recursive: true })
  mkdirSync(process.env.HOME, { recursive: true })
  for (const name of STUBS) {
    writeFileSync(join(bin, name), `#!/bin/sh\nprintf '%s\\n' "${name} $*" >> '${log}'\nexit 0\n`)
    chmodSync(join(bin, name), 0o755)
  }
  process.env.PATH = `${bin}:${process.env.PATH}`
  process.env.SBX_MATRIX_STUB_LOG = log
}
// What a plugin says while it plans (core/host.ts `say`) is for people: keep stdout for the result.
const quiet = values.json || values.events

const { runMatrix } = await import("./matrix.ts")
const { runLife, matrixFetch } = await import("./life.ts")
const { runBoot } = await import("./boot.ts")
const { runLive } = await import("./live.ts")
// Nothing here reaches a network: a plugin that would is told so at once (but for a tailnet's API, in memory).
if (tier === "life") globalThis.fetch = matrixFetch
const { writeOut, writeErr } = await import("./life.ts")
const write = (line: string) => writeOut(line + "\n")
const tell = (line: string) => writeErr(line + "\n")
try {
  const report = await (tier === "life" ? runLife : tier === "boot" ? runBoot : tier === "live" ? runLive : runMatrix)({
    say: (line: string) => tell(`matrix: ${line}`),
    ...(values.update ? { update: true } : {}),
    ...(values.only ? { only: values.only.split(",").map((s) => s.trim()).filter(Boolean) } : {}),
    onSaid: (id, text) => tell(`--- what ${id} printed\n${text.trimEnd()}\n---`),
    onEvent: (event) => {
      if (values.events) write(JSON.stringify(event))
      if (event.type !== "cell") return
      const c = event.cell
      const bad = c.checks.filter((k) => !k.ok)
      const mark = c.status === "failed" ? "✗" : c.status === "refused" ? "⊘" : "✓"
      const line = `${mark} ${c.id.padEnd(26)} ${(c.t1 - c.t0).toFixed(1).padStart(6)} ms  ${c.status}${bad.length ? `: ${bad.map((k) => `${k.id}: ${k.detail ?? ""}`).join("; ")}` : ""}`
      if (quiet) tell(line)
      else write(line)
    },
  })
  if (values.json) write(JSON.stringify(report, null, 2))
  const summary = `${report.results.length} cells, ${report.checks} checks in ${(report.ms / 1000).toFixed(2)} s: ${report.passed} passed, ${report.failed} failed`
  console.error(summary + (report.uncovered.length ? `\nin no stack: ${report.uncovered.join(", ")} (add them to a stack in test/matrix/stacks.ts)` : ""))
  process.exitCode = report.failed || report.uncovered.length ? 1 : 0
} finally {
  rmSync(root, { recursive: true, force: true })
}
