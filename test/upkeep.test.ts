/** What plugins do for their profiles on a schedule (core/upkeep.ts), and the image plugin's: baking anew. */
import { describe, expect, test } from "bun:test"
import type { ProfileConfig } from "../src/core/config.ts"
import type { SandboxPlugin } from "../src/core/plugin.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { createUpkeep, readUpkeep, upkeepFinding } from "../src/core/upkeep.ts"
import { prebuiltId } from "../src/plugins/image/id.ts"
import { image, todays } from "../src/plugins/image/index.ts"

const at = (iso: string) => Date.parse(iso) / 1000
const memory = () => {
  const kept = new Map<string, string>()
  return { get: async (key: string) => kept.get(key) ?? null, put: async (key: string, value: string, options?: { ifValueEquals?: string }) => (options?.ifValueEquals !== undefined && options.ifValueEquals !== kept.get(key) ? false : (kept.set(key, value), true)) } as unknown as StateProvider
}
const profile = (name: string, state: StateProvider, plugins: ReadonlyArray<SandboxPlugin>) => ({ name, state, plugins }) as unknown as ProfileConfig
const id = (n: number) => prebuiltId("fake", `im-${n}`, { base: "python:3.12", steps: [] })

describe("a plugin's upkeep", () => {
  const setup = (work: (n: number) => Promise<Record<string, unknown>>) => {
    const state = memory()
    const said: string[] = []
    const given: unknown[] = []
    let runs = 0
    const plugin = { id: "tidy", kind: "tool", upkeep: { cron: "0 10 * * *", run: async ({ kept }) => (given.push(kept), work(++runs)) } } as SandboxPlugin
    const upkeep = createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async () => ({ exit: 0, stderr: "", document: null }), say: (line) => void said.push(line) })
    return { state, said, given, upkeep, runs: () => runs }
  }

  test("is done once each time it is due, with what the last one kept; nothing from before it was seen", async () => {
    const { upkeep, given, runs } = setup(async (n) => ({ n }))
    await upkeep.due(at("2026-12-10T10:30:00Z"))
    await upkeep.due(at("2026-12-11T09:59:00Z"))
    expect(runs()).toBe(0)
    await upkeep.due(at("2026-12-11T10:00:30Z"))
    await upkeep.due(at("2026-12-11T10:01:30Z"))
    expect(runs()).toBe(1)
    await upkeep.due(at("2026-12-12T10:00:30Z"))
    expect(given).toEqual([{}, { n: 1 }])
  })

  test("one that fails is said and kept, not tried again before its next time, and loses nothing", async () => {
    const { upkeep, state, said, given, runs } = setup(async (n) => {
      if (n === 2) throw new Error("no room\nat a line")
      return { n }
    })
    await upkeep.due(at("2026-12-10T09:00:00Z"))
    await upkeep.due(at("2026-12-10T10:00:10Z"))
    await upkeep.due(at("2026-12-11T10:00:10Z"))
    await upkeep.due(at("2026-12-11T10:05:10Z"))
    expect(runs()).toBe(2)
    expect(said).toEqual(["work: the tidy plugin's upkeep failed: no room"])
    expect(await readUpkeep(state, "work", "tidy")).toMatchObject({ error: "no room", kept: { n: 1 } })
    await upkeep.due(at("2026-12-12T10:00:10Z"))
    expect(given.at(-1)).toEqual({ n: 1 })
    expect((await readUpkeep(state, "work", "tidy"))!.error).toBeUndefined()
  })

  test("of two control planes with the same state, one does it", async () => {
    const state = memory()
    let runs = 0
    const plugin = { id: "tidy", kind: "tool", upkeep: { cron: "0 10 * * *", run: async () => (runs++, {}) } } as SandboxPlugin
    const one = () => createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async () => ({ exit: 0, stderr: "", document: null }), say: () => {} })
    const [a, b] = [one(), one()]
    await a.due(at("2026-12-10T09:00:00Z"))
    await Promise.all([a.due(at("2026-12-10T10:00:10Z")), b.due(at("2026-12-10T10:00:10Z"))])
    expect(runs).toBe(1)
  })

  test("doctor tells one at work from one that is done, failed or was cut off", () => {
    const [since, last, now] = [0, 100_000, 100_600]
    expect(upkeepFinding(null, now)).toEqual({ said: "not yet done" })
    expect(upkeepFinding({ since, last, beat: now - 60 }, now)).toEqual({ said: "begun 10m ago, still at it" })
    expect(upkeepFinding({ since, last, ended: last + 300 }, now)).toEqual({ said: "last done 5m ago" })
    expect(upkeepFinding({ since, last, ended: now, error: "no room" }, now)).toEqual({ said: "failed 10m ago", fix: "no room" })
    expect(upkeepFinding({ since, last }, last + 3 * 3600).fix).toContain("begun again by itself")
    expect(upkeepFinding({ since, last, beat: last + 3 * 3600 - 60 }, last + 3 * 3600)).toEqual({ said: "begun 3h 00m ago, still at it" })
    expect(upkeepFinding({ since, last, again: 2 }, last + 3 * 3600).fix).toContain("at its next time only")
  })

  describe("cut off by a restart", () => {
    const cut = (state: StateProvider, record: object) => state.put("upkeep/work/tidy", JSON.stringify(record))
    const [since, last] = [at("2026-12-10T09:00:00Z"), at("2026-12-10T10:00:10Z")]

    test("is begun again once nobody was at it for some minutes, with what the last one kept", async () => {
      const { upkeep, state, given, said } = setup(async (n) => ({ n }))
      await cut(state, { since, last, kept: { n: 7 } })
      await upkeep.due(last + 4 * 60)
      expect(given).toEqual([])
      await upkeep.due(last + 5 * 60)
      expect(given).toEqual([{ n: 7 }])
      expect(said[0]).toContain("begun again")
      await upkeep.due(last + 30 * 60)
      expect(given).toHaveLength(1)
    })

    test("is left alone while another control plane is at it, however long that takes", async () => {
      const { upkeep, state, runs } = setup(async () => ({}))
      await cut(state, { since, last, beat: last + 3600 })
      await upkeep.due(last + 3600 + 60)
      expect(runs()).toBe(0)
    })

    test("each time: twice, then not before its next time, which counts anew", async () => {
      const { upkeep, state, runs } = setup(async () => ({}))
      await cut(state, { since, last, again: 1 })
      await upkeep.due(last + 600)
      expect(runs()).toBe(1)
      await cut(state, { since, last, again: 2 })
      await upkeep.due(last + 600)
      expect(runs()).toBe(1)
      await upkeep.due(at("2026-12-11T10:00:10Z"))
      expect(runs()).toBe(2)
      expect((await readUpkeep(state, "work", "tidy"))!.again).toBeUndefined()
    })

    test("what fails as the control plane stops is not kept as failed", async () => {
      const state = memory()
      const plugin = { id: "tidy", kind: "tool", upkeep: { cron: "0 10 * * *", run: async () => Promise.reject(new Error("exit 130")) } } as SandboxPlugin
      const upkeep = createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async () => ({ exit: 0, stderr: "", document: null }), say: () => {}, stopping: () => true })
      await cut(state, { since })
      await upkeep.due(last)
      const record = await readUpkeep(state, "work", "tidy")
      expect(record).toMatchObject({ since, last })
      expect(record!.error).toBeUndefined()
      expect(record!.ended).toBeUndefined()
    })

    test("one that was taken over writes and runs nothing more", async () => {
      const state = memory()
      const ran: string[] = []
      const said: string[] = []
      const going: Array<() => void> = []
      const one = (name: string) => {
        const plugin = {
          id: "tidy",
          kind: "tool",
          upkeep: {
            cron: "0 10 * * *",
            run: async ({ sbx }) => {
              await new Promise<void>((resolve) => going.push(resolve))
              await sbx(["set", name])
              return { by: name }
            },
          },
        } as SandboxPlugin
        return createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async (_, argv) => (ran.push(argv[1]!), { exit: 0, stderr: "", document: null }), say: (line) => void said.push(line) })
      }
      await cut(state, { since })
      const a = one("a").due(last)
      while (going.length < 1) await Bun.sleep(1)
      // Nothing was heard of a for long: its record is as old as its last word.
      const b = one("b").due(Date.now() / 1000 + 600)
      while (going.length < 2) await Bun.sleep(1)
      going[0]!()
      await a
      expect(ran).toEqual([])
      expect(said.at(-1)).toContain("left to the control plane that began it again")
      going[1]!()
      await b
      expect(ran).toEqual(["b"])
      expect(await readUpkeep(state, "work", "tidy")).toMatchObject({ kept: { by: "b" } })
    })

    test("a write whose answer was lost does not lose it its place", async () => {
      const kept = memory()
      let lose = false
      const state = { ...kept, put: async (...args: Parameters<StateProvider["put"]>) => {
        const wrote = await kept.put(...args)
        if (lose) throw ((lose = false), new Error("timed out"))
        return wrote
      } } as StateProvider
      let done = () => {}
      const plugin = { id: "tidy", kind: "tool", upkeep: { cron: "0 10 * * *", run: () => new Promise((resolve) => (done = () => resolve({ n: 1 }))) } } as SandboxPlugin
      const upkeep = createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async () => ({ exit: 0, stderr: "", document: null }), say: () => {}, beatMs: 2 })
      await cut(state, { since })
      const work = upkeep.due(last)
      while ((await readUpkeep(state, "work", "tidy"))?.beat === undefined) await Bun.sleep(1)
      lose = true
      while (lose) await Bun.sleep(1)
      done()
      await work
      expect(await readUpkeep(state, "work", "tidy")).toMatchObject({ kept: { n: 1 }, ended: expect.any(Number) })
    })

    test("one at work says so, and how it ended is what stays", async () => {
      const state = memory()
      let done = () => {}
      const plugin = { id: "tidy", kind: "tool", upkeep: { cron: "0 10 * * *", run: () => new Promise((resolve) => (done = () => resolve({ n: 1 }))) } } as SandboxPlugin
      const upkeep = createUpkeep({ profiles: () => [profile("work", state, [plugin])], run: async () => ({ exit: 0, stderr: "", document: null }), say: () => {}, beatMs: 2 })
      await cut(state, { since })
      const work = upkeep.due(last)
      const beat = async () => (await readUpkeep(state, "work", "tidy"))?.beat
      while ((await beat()) === undefined) await Bun.sleep(1)
      const first = await beat()
      while ((await beat()) === first) await Bun.sleep(1)
      done()
      await work
      await Bun.sleep(10)
      const record = await readUpkeep(state, "work", "tidy")
      expect(record).toMatchObject({ last, kept: { n: 1 } })
      expect(record!.ended).toBeDefined()
      expect(record!.beat).toBeUndefined()
    })
  })

  test("a look that comes while one is at work starts nothing", async () => {
    let done = () => {}
    const { upkeep, runs } = setup(() => new Promise((resolve) => (done = () => resolve({}))))
    await upkeep.due(at("2026-12-10T09:00:00Z"))
    const first = upkeep.due(at("2026-12-10T10:00:10Z"))
    while (runs() === 0) await Bun.sleep(1)
    void upkeep.due(at("2026-12-11T10:00:10Z"))
    await Bun.sleep(5)
    expect(runs()).toBe(1)
    done()
    await first
  })
})

describe("[image] rebake", () => {
  test("bakes, gives new sandboxes the image, and deletes the one before the one it replaced", async () => {
    const state = memory()
    let prebuilt = id(0)
    let baked = 0
    const ran: string[][] = []
    const upkeep = createUpkeep({
      profiles: () => [profile("work", state, [image({ prebuilt, rebake: "0 10 * * *" })])],
      run: async (_, argv) => {
        ran.push([...argv])
        if (argv[1] === "set") prebuilt = argv[4]!
        return { exit: 0, stderr: "", document: argv[1] === "bake" ? { image: id(++baked) } : {} }
      },
      say: () => {},
    })
    await upkeep.due(at("2026-12-10T09:00:00Z"))
    await upkeep.due(at("2026-12-10T10:00:10Z"))
    expect(ran).toEqual([["image", "bake", "--fresh", "--json"], ["profile", "set", "work", "image.prebuilt", id(1), "--json"]])
    ran.length = 0
    await upkeep.due(at("2026-12-11T10:00:10Z"))
    expect(ran).toEqual([["image", "bake", "--fresh", "--json"], ["profile", "set", "work", "image.prebuilt", id(2), "--json"], ["image", "rm", id(0), "--json"]])
  })

  test("a fresh one builds every layer anew once a day: by a RUN, since Docker keeps what follows a changed LABEL", () => {
    const first = (iso: string) => todays({ base: "python:3.12", steps: [{ id: "tools", order: 1, commands: ["RUN install"] }] }, Date.parse(iso)).steps.toSorted((a, b) => a.order - b.order)[0]!.commands
    expect(first("2026-12-10T00:10:00Z")[0]).toMatch(/^RUN /)
    expect(first("2026-12-10T00:10:00Z")).toEqual(first("2026-12-10T23:50:00Z"))
    expect(first("2026-12-10T00:10:00Z")).not.toEqual(first("2026-12-11T00:10:00Z"))
  })

  test("a bake that fails leaves the image there is; without a schedule there is no upkeep", async () => {
    const state = memory()
    const ran: string[][] = []
    const upkeep = createUpkeep({
      profiles: () => [profile("work", state, [image({ prebuilt: id(0), rebake: "0 10 * * *" })])],
      run: async (_, argv) => (ran.push([...argv]), { exit: 1, stderr: "sbx: a line\nsbx: no image was made: a setup script failed (exit 1)\n", document: null }),
      say: () => {},
    })
    await upkeep.due(at("2026-12-10T09:00:00Z"))
    await upkeep.due(at("2026-12-10T10:00:10Z"))
    expect(ran).toEqual([["image", "bake", "--fresh", "--json"]])
    expect((await readUpkeep(state, "work", "image"))!.error).toContain("no image was made")
    expect(image({ prebuilt: id(0) }).upkeep).toBeUndefined()
    expect(() => image({ rebake: "every day" })).toThrow("a cron line has five fields")
  })
})
