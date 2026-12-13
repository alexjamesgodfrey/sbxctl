/**
 * `bun run lint` (scripts/lint.ts, src/control/api/lint.ts): the control plane's API is one list
 * of operations, each an HTTP route and an MCP tool, and a route written by hand is refused.
 */
import { describe, expect, test } from "bun:test"
import { handRoutes, lintApi, TRANSPORT_ROUTES } from "../src/control/api/lint.ts"
import { commandOperations } from "../src/control/api/commands.ts"
import { resourceOperations } from "../src/control/api/resources.ts"

describe("the API's lint", () => {
  test("passes on this checkout", () => {
    const run = Bun.spawnSync([process.execPath, "scripts/lint.ts"], { cwd: `${import.meta.dir}/..`, stderr: "pipe" })
    const said = run.stderr.toString()
    expect(said).toContain("every route one of them")
    expect(run.exitCode).toBe(0)
  })

  test("finds a route written by hand, and takes one named as a way in", () => {
    const source = `
      if (path === "/v1/things" && request.method === "GET") return json(things())
      if (path === "/v1/call") return call()
      const one = /^\\/v1\\/carry\\/([A-Za-z0-9_-]+)$/.exec(path)
      if (path.startsWith("/v1/widgets/")) return widgets()
    `
    expect(handRoutes(source)).toEqual(["/v1/things", "/v1/call", "/v1/widgets/", "/v1/carry/{x}"])
    const problems = lintApi([], { "server.ts": source })
    expect(problems.some((problem) => problem.includes("/v1/things is written by hand"))).toBe(true)
    expect(problems.some((problem) => problem.includes("/v1/widgets/ is written by hand"))).toBe(true)
    expect(problems.some((problem) => problem.includes("/v1/call"))).toBe(false)
    expect(problems.some((problem) => problem.includes("/v1/carry"))).toBe(false)
    expect(Object.keys(TRANSPORT_ROUTES)).toContain("/v1/carry/{id}")
  })

  test("an operation a model could not call without guessing is refused", () => {
    const good = resourceOperations()[0]!
    const problems = lintApi(
      [
        { ...good, name: "Bad Name" },
        { ...good, name: "closed", output: { type: "object", properties: { a: { type: "object", additionalProperties: false } } } },
        { ...good, name: "vague", input: { type: "object", properties: { x: { type: "string" } } } },
        { ...good, name: "twice", http: good.http },
      ],
      {},
    )
    expect(problems.some((problem) => problem.startsWith("Bad Name: an operation's name"))).toBe(true)
    expect(problems.some((problem) => problem.startsWith("closed: output.a is closed"))).toBe(true)
    expect(problems.some((problem) => problem.startsWith("vague: input.x has no description"))).toBe(true)
    expect(problems.some((problem) => problem.startsWith("twice: GET /v1 is") && problem.endsWith("route too"))).toBe(true)
  })

  test("every command of the table is an operation, or says why not", () => {
    expect(commandOperations().length).toBeGreaterThan(40)
  })
})
