import { describe, expect, test } from "bun:test"
import { mkdtempSync, readdirSync, readlinkSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { waitingOutput, type Answer } from "../src/control/waiting-output.ts"
import { withRequestContext, type RequestContext } from "../src/core/context.ts"
import { run } from "../src/core/host.ts"

/** The stream, and what a command does to it: `say` as it prints, `answer.close` as it ends. */
const made = (options: Parameters<typeof waitingOutput>[1] = {}) => {
  let answer!: Answer
  let cancelled = 0
  const stream = waitingOutput({ start: (a) => void (answer = a), cancel: () => void cancelled++ }, options)
  return { stream, answer, cancelled: () => cancelled }
}
const bytes = (n: number, seed: number) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + seed * 7) & 255)
/** This process's open files that wait for a reader in `place`. */
const filesOpen = (place: string) =>
  readdirSync("/proc/self/fd").filter((fd) => {
    try {
      return readlinkSync(`/proc/self/fd/${fd}`).startsWith(join(place, "sbx-waiting-"))
    } catch {
      return false
    }
  }).length

const LINUX = process.platform === "linux"
const inDirectory = async (use: (place: string) => Promise<void>) => {
  const place = mkdtempSync(join(tmpdir(), "sbx-waiting-test-"))
  try {
    await use(place)
  } finally {
    rmSync(place, { recursive: true, force: true })
  }
}

describe("an answer whose reader is behind", () => {
  test("is whole and in order, however the reader and the command take turns", async () => {
    await inDirectory(async (place) => {
      for (let round = 0; round < 60; round++) {
        // Some with a disk, some without.
        const { stream, answer } = made({ inMemory: 2_000, places: round % 3 ? [place] : ["/dev/null/nowhere"] })
        const reader = stream.getReader()
        const [sent, got]: [Uint8Array[], Uint8Array[]] = [[], []]
        for (let i = 0; i < 80; i++) {
          const chunk = bytes(Math.floor(Math.random() * 20_000), i)
          sent.push(chunk)
          answer.enqueue(chunk)
          while (Math.random() < 0.3 && Buffer.concat(got).length < Buffer.concat(sent).length) got.push((await reader.read()).value!)
        }
        answer.close()
        for (let next = await reader.read(); !next.done; next = await reader.read()) got.push(next.value)
        expect(Buffer.concat(got).equals(Buffer.concat(sent))).toBe(true)
        if (LINUX) expect(filesOpen(place)).toBe(0)
      }
    })
  })

  test("the command is never held back, and what waits leaves no name on the disk", async () => {
    await inDirectory(async (place) => {
      const { stream, answer } = made({ inMemory: 100_000, places: [place] })
      for (let i = 0; i < 300; i++) answer.enqueue(bytes(10_000, i))
      answer.close()
      expect(readdirSync(place)).toEqual([])
      if (LINUX) expect(filesOpen(place)).toBe(1)
      expect((await new Response(stream).bytes()).length).toBe(3_000_000)
      if (LINUX) expect(filesOpen(place)).toBe(0)
    })
  })

  test("one that goes away takes with it what waited", async () => {
    await inDirectory(async (place) => {
      const left = made({ inMemory: 10, places: [place] })
      for (let i = 0; i < 100; i++) left.answer.enqueue(bytes(10_000, i))
      await left.stream.cancel()
      expect(left.cancelled()).toBe(1)
      expect(() => left.answer.enqueue(bytes(1, 1))).toThrow()

      const gone = new AbortController()
      const aborted = made({ inMemory: 10, places: [place], signal: gone.signal })
      for (let i = 0; i < 100; i++) aborted.answer.enqueue(bytes(10_000, i))
      gone.abort()
      expect(() => aborted.answer.enqueue(bytes(1, 1))).toThrow()
      if (LINUX) expect(filesOpen(place)).toBe(0)
    })
  })
})

describe("output that is handed over as it comes", () => {
  test("is not kept by the request's context too; without a taker it is", async () => {
    const heard: string[] = []
    const context = (more: Partial<RequestContext>): RequestContext => ({ env: {}, stdout: [], stderr: [], ...more })
    const print = async () => {
      process.stdout.write("a")
      console.log("b")
      process.stderr.write("c")
      console.error("d")
    }
    const taken = context({ onStdout: (t) => void heard.push(t), onStderr: (t) => void heard.push(t) })
    await withRequestContext(taken, print)
    expect(heard).toEqual(["a", "b\n", "c", "d\n"])
    expect([taken.stdout, taken.stderr]).toEqual([[], []])
    const alone = context({})
    await withRequestContext(alone, print)
    expect([alone.stdout, alone.stderr]).toEqual([["a", "b\n"], ["c", "d\n"]])
  })

  test("is not in a local command's result with `onlyStream`, and all else is as without", async () => {
    const both: string[] = []
    const only: string[] = []
    const line = "printf 'one\\ntwo'; echo bad >&2; exit 3"
    expect(await run("bash", ["-c", line], { onStdout: (t) => void both.push(t) })).toEqual({ code: 3, stdout: "one\ntwo", stderr: "bad\n" })
    expect(await run("bash", ["-c", line], { onStdout: (t) => void only.push(t), onlyStream: true })).toEqual({ code: 3, stdout: "", stderr: "bad\n" })
    expect(only.join("")).toBe(both.join(""))
    // Without anyone to hand it to it is kept, whatever was asked.
    expect((await run("bash", ["-c", line], { onlyStream: true })).stdout).toBe("one\ntwo")
  })
})
