/**
 * The plugin matrix, layer B (life.ts): every stack made, slept, woken and removed on the stand-ins
 * for exe.dev and AWS Nitro. It runs plugins' own code for a person's machine, so here it runs only
 * on Linux (CI), in a process of its own (run.ts points HOME and sbx's folders at a temp directory
 * and puts stubs first on PATH). On a Mac: `bun test/matrix/run.ts --tier life` runs it in Docker.
 */
import { beforeAll, describe, expect, test } from "bun:test"
import { join } from "node:path"
import type { MatrixReport } from "./events.ts"
import { LIFE_PROVIDERS } from "./life.ts"
import { STACKS } from "./stacks.ts"

const linux = process.platform === "linux"
let report: MatrixReport | undefined
let broke = ""

describe.skipIf(!linux)("plugin matrix, lifecycle", () => {
  beforeAll(async () => {
    const proc = Bun.spawn(["bun", "test/matrix/run.ts", "--tier", "life", "--json"], { cwd: join(import.meta.dir, "../.."), stdout: "pipe", stderr: "pipe" })
    const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()])
    await proc.exited
    try {
      report = JSON.parse(out) as MatrixReport
    } catch {
      broke = err.trim().split("\n").slice(-20).join("\n")
    }
  }, 180_000)

  for (const provider of LIFE_PROVIDERS) {
    for (const stack of STACKS) {
      test(`${stack.id} on ${provider}`, () => {
        expect(broke).toBe("")
        const cell = report!.results.find((r) => r.id === `${provider}/${stack.id}`)
        expect(cell).toBeDefined()
        expect(cell!.checks.filter((c) => !c.ok).map((c) => `${c.label}: ${c.detail ?? ""}`)).toEqual([])
      })
    }
  }
})
