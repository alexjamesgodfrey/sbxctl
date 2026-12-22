/**
 * Contract test for non-CLI control-plane operations (profile-runs + resources):
 * validates real outputs from the handlers against each operation's declared JSON Schema
 * using the same validator (`validate`) that MCP enforces at runtime (`answer_shape`).
 *
 * Covers both minimal (optional fields omitted, e.g. untagged runs) and maximal shapes
 * so a REST-only test cannot hide an MCP `answer_shape` regression.
 */
import { describe, expect, test } from "bun:test"
import { createHash, randomBytes } from "node:crypto"
import { profileRunOperations } from "../src/control/api/profile-runs.ts"
import { resourceOperations } from "../src/control/api/resources.ts"
import { validate } from "../src/control/mcp/schema.ts"
import { profileRuns } from "../src/control/profile-runs.ts"

const opByName = (ops: ReturnType<typeof profileRunOperations>, name: string) => {
  const op = ops.find((one) => one.name === name)
  if (!op) throw new Error(`missing operation ${name}`)
  return op
}

describe("profileRunOperations output schemas match real profileRuns() answers", () => {
  const ops = profileRunOperations()

  test("every profile_run* operation validates for minimal (untagged) and maximal (tagged) answers", () => {
    const endpoint = {
      command: "true",
      concurrency: 1,
      retentionDays: 1,
      timeoutMinutes: 1,
      outputs: ["report.json", "change.patch"],
      mcpOutputs: ["report.json"],
      submitters: ["ada"],
    }
    const admin = {
      identity: { subject: "sub-ada", person: "ada", email: "ada@example.com", admin: true },
      endpoint,
      execute: async () => ({ stdout: "", stderr: "", document: null, exit: 0 }),
    }
    const service = profileRuns({ path: ":memory:", resolve: async () => admin, remove: () => admin.execute(), say: () => {} })
    const checked = new Set<string>()
    const assertValid = (name: string, answer: unknown) => {
      checked.add(name)
      const op = opByName(ops, name)
      expect(validate(op.output, answer, name), `${name}: ${JSON.stringify(answer)}`).toBeUndefined()
    }
    try {
      const keyHash = createHash("sha256").update("sbxrun_" + randomBytes(32).toString("base64url")).digest("hex")
      assertValid("profile_run_key_set", service.request(admin, "jobs", "setKey", { name: "worker", sha256: keyHash }))
      assertValid("profile_run_keys", service.request(admin, "jobs", "keys", {}))
      assertValid("profile_run_access", service.request(admin, "jobs", "access", {}))

      // Untagged run (minimal: `tags` omitted by summary()).
      const untagged = service.request(admin, "jobs", "submit", { key: "k-untagged", input: { a: 1 } }) as { id: string }
      assertValid("profile_run_submit", untagged)
      assertValid("profile_runs", service.request(admin, "jobs", "list", {}))
      assertValid("profile_runs", service.request(admin, "jobs", "list", { key: "k-untagged" }))
      assertValid("profile_run", service.request(admin, "jobs", "read", { id: untagged.id }, false))
      assertValid("profile_run", service.request(admin, "jobs", "read", { id: untagged.id }, true))
      assertValid("profile_run_cancel", service.request(admin, "jobs", "cancel", { id: untagged.id }))

      // Tagged run (maximal: `tags` present).
      const tagged = service.request(admin, "jobs", "submit", { key: "k-tagged", input: { a: 2 }, tags: { kind: "smoke" } }) as { id: string }
      assertValid("profile_run_submit", tagged)
      assertValid("profile_runs", service.request(admin, "jobs", "list", {}))
      assertValid("profile_run", service.request(admin, "jobs", "read", { id: tagged.id }, false))
      assertValid("profile_run", service.request(admin, "jobs", "read", { id: tagged.id }, true))
      assertValid("profile_run_cancel", service.request(admin, "jobs", "cancel", { id: tagged.id }))

      assertValid("profile_run_key_revoke", service.request(admin, "jobs", "revokeKey", { name: "worker" }))
      // Every operation exported by profileRunOperations() must be covered.
      expect([...checked].sort()).toEqual(ops.map((op) => op.name).sort())
    } finally {
      service.stop()
    }
  })

  test("profile_run output schema stays in sync with profile_runs summary required fields", () => {
    const submitOp = opByName(ops, "profile_run_submit")
    const readOp = opByName(ops, "profile_run")
    const summaryReq = ((submitOp.output.required as string[] | undefined) ?? []).slice().sort()
    const detailReq = ((readOp.output.required as string[] | undefined) ?? []).filter((k) => k !== "outputs").sort()
    expect(detailReq).toEqual(summaryReq)
  })
})

describe("resourceOperations output schemas validate minimal and maximal shapes", () => {
  const ops = resourceOperations()

  test("every resource operation accepts minimal required fields", () => {
    const samples: Record<string, ReadonlyArray<unknown>> = {
      about: [
        { name: "sbxctl", version: "0.5.60", profiles: [], defaultProfile: "", signIn: null },
        { name: "sbxctl", version: "0.5.60", profiles: ["work"], defaultProfile: "work", signIn: { issuer: "https://auth.example", clientId: "cli" } },
      ],
      me: [
        { person: "ada", email: null, admin: false, signedIn: false },
        { person: "ada", email: "ada@example.com", admin: true, signedIn: true },
      ],
      config: [{ profiles: {}, defaultProfile: "" }, { profiles: { work: { provider: "modal" } }, defaultProfile: "work", person: "ada" }],
      commands: [{ commands: [] }, { commands: [{ name: "up", usage: "up NAME", summary: "wake" }] }],
      profile_update: [{ profile: "work", changes: [] }, { profile: "work", changes: [{ setting: "sandbox.cpu", before: 2, after: 4 }] }],
      secret: [{ ok: true }, { exists: true }],
      connect: [{ target: "ws://127.0.0.1:1/v1/carry/abc", token: "tok", header: "authorization" }],
      telemetry_ls: [
        { profile: "work", sandboxes: [] },
        { profile: "work", dialect: "sqlite", database: ":memory:", sandboxes: [{ profile: "work", sandbox: "api", owner: "ada", stale: false }] },
      ],
      telemetry_agents: [
        { profile: "work", sessions: [] },
        { profile: "work", sessions: [{ sandbox: "api", source: "rex", recordId: "r1", sessionId: "s1", app: null, state: "idle", title: null, updatedAt: "2026-12-15T00:00:00Z" }] },
      ],
      telemetry_show: [
        { profile: "work", sandbox: "api", latest: { profile: "work", sandbox: "api" }, history: [] },
        { profile: "work", sandbox: "api", latest: { profile: "work", sandbox: "api", owner: "ada" }, history: [{ event: "boot" }] },
      ],
      telemetry_rm: [{ deleted: true, profile: "work", sandbox: "api" }],
      dashboard_sandboxes: [
        { sandboxes: [], sources: { tracking: { ok: true }, state: { ok: true } } },
        { sandboxes: [{ sandbox_id: "id-1", name: "api", status: "awake", team: null, provider: null, repo: null, branch: null, woke_at: null, slept_at: null }], sources: {} },
      ],
      dashboard_sandbox: [{ sandbox: { sandbox_id: "id-1", name: "api", status: "asleep" }, history: [] }],
      dashboard_history: [{ bucket: "1h", buckets: [] }],
      board_ls: [{ profiles: [] }, { profiles: [{ profile: "work", url: "https://sbx.test/v1/board/work", board: true }] }],
    }
    expect(Object.keys(samples).sort()).toEqual(ops.map((op) => op.name).sort())
    for (const op of ops) {
      for (const sample of samples[op.name]!) {
        expect(validate(op.output, sample, op.name), `${op.name}: ${JSON.stringify(sample)}`).toBeUndefined()
      }
    }
  })
})
