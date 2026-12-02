/** The T3 plugin's answers to the engine: activity for the idle reaper, and the removal guard. */
import { describe, expect, test } from "bun:test"
import type { SandboxHandle, WorkspaceContext } from "../src/core/plugin.ts"
import { t3 } from "../src/plugins/t3/index.ts"

const ctx = { workspace: { name: "api", workdir: "/work/app", repos: ["app"], repo: null, branch: null, firstBoot: false }, registry: { agents: [], forwards: [] } } as unknown as WorkspaceContext

/** A sandbox whose `t3 thread list` prints `threads` (or fails when given null). */
const sandbox = (threads: unknown[] | null): SandboxHandle => ({
  id: "sb-1",
  exec: async () => (threads === null ? { code: 1, stdout: "", stderr: "t3 is down" } : { code: 0, stdout: JSON.stringify(threads), stderr: "" }),
  tunnelUrl: async () => "",
})

describe("activity, for the idle reaper", () => {
  const activity = (threads: unknown[] | null) => Promise.resolve(t3().activity!(ctx, sandbox(threads)))

  test("a running thread means busy", async () => {
    expect(await activity([{ status: "running", updatedAt: "2026-01-01T00:00:00Z" }])).toBe("busy")
  })

  test("so does a thread with pending background tasks", async () => {
    expect(await activity([{ status: "completed", pendingBackgroundTasks: [{ id: "task" }], updatedAt: "2026-01-01T00:00:00Z" }])).toBe("busy")
  })

  test("an empty list of pending tasks is not busy: the last update counts", async () => {
    const last = await activity([
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-01T10:00:00Z" },
      { status: "completed", pendingBackgroundTasks: [], updatedAt: "2026-01-02T10:00:00Z" },
    ])
    expect(last).toEqual(new Date("2026-01-02T10:00:00Z"))
  })

  test("no threads at all: nothing has happened, so only the wake time counts", async () => {
    expect(await activity([])).toEqual(new Date(0))
  })

  test("when T3 can't be asked there is no opinion, and the engine keeps the workspace", async () => {
    expect(await activity(null)).toBeNull()
  })
})

describe("the removal guard", () => {
  const guard = (handle: SandboxHandle | null) => Promise.resolve(t3().beforeRemove!(ctx, handle))

  test("an asleep workspace can't be checked, so removing it needs --force", async () => {
    expect(await guard(null)).toContain("sbx rm --force api")
  })

  test("unarchived threads are named", async () => {
    expect(await guard(sandbox([{ threadId: "t1", title: "Fix login", archivedAt: null }]))).toContain('"Fix login"')
  })

  test("with every thread archived, removal goes ahead", async () => {
    expect(await guard(sandbox([{ threadId: "t1", title: "Fix login", archivedAt: "2026-01-01T00:00:00Z" }]))).toBeNull()
  })
})
