/** The doorman's request handler (src/core/doorman.ts), with a stand-in for the workspaces. */
import { describe, expect, test } from "bun:test"
import { doorman, type Door } from "../src/core/doorman.ts"

/** Workspaces that are awake answer with their addresses; waking takes until `finish` is called. */
const world = (awake: Record<string, Array<{ name: string; url: string }>>, asleep: string[] = []) => {
  const wakes: string[] = []
  const pending = new Map<string, { resolve: () => void; reject: (e: Error) => void }>()
  const door: Door = {
    urls: async (name) => {
      if (awake[name]) return awake[name]!
      throw new Error(asleep.includes(name) ? `${name} is asleep; \`sbx up ${name}\` first` : `no workspace named ${name}`)
    },
    wake: (name) => {
      wakes.push(name)
      return new Promise<void>((resolve, reject) => pending.set(name, { resolve, reject }))
    },
    list: async () => [...Object.keys(awake).map((name) => ({ name, status: "awake", kind: "dev", owner: "dana" })), ...asleep.map((name) => ({ name, status: "asleep", kind: "preview", owner: "ci" }))],
  }
  const handle = doorman(door)
  const get = (path: string, method = "GET") => handle(new Request(`http://doorman.test${path}`, { method }))
  return {
    get, wakes,
    /** The wake of `name` comes to an end: it is up at `urls`, or it failed. */
    finish: async (name: string, urls: Array<{ name: string; url: string }> | Error) => {
      if (urls instanceof Error) pending.get(name)!.reject(urls)
      else {
        awake[name] = urls
        pending.get(name)!.resolve()
      }
      await new Promise((r) => setTimeout(r, 0))
    },
  }
}
const WEB = [{ name: "workspace", url: "https://w-api.example.ts.net" }, { name: "web", url: "https://w-api.example.ts.net:3000" }, { name: "docs", url: "https://w-api.example.ts.net:4000" }]

describe("a link to a workspace that is awake", () => {
  test("goes on to its first published port, or to the one named", async () => {
    const { get, wakes } = world({ api: WEB })
    const response = await get("/api")
    expect(response.status).toBe(302)
    expect(response.headers.get("location")).toBe("https://w-api.example.ts.net:3000")
    expect((await get("/api/docs")).headers.get("location")).toBe("https://w-api.example.ts.net:4000")
    expect((await get("/api/workspace")).headers.get("location")).toBe("https://w-api.example.ts.net")
    expect(wakes).toEqual([])
  })

  test("goes on to the workspace itself when it publishes nothing", async () => {
    const { get } = world({ api: [WEB[0]!] })
    expect((await get("/api")).headers.get("location")).toBe("https://w-api.example.ts.net")
  })

  test("a port it doesn't publish is not found", async () => {
    const { get } = world({ api: WEB })
    const response = await get("/api/admin")
    expect(response.status).toBe(404)
    expect(await response.text()).toBe("api publishes no port called admin\n")
  })
})

describe("a link to a workspace that is asleep", () => {
  test("wakes it, once however many are waiting, and shows a page that comes back by itself", async () => {
    const { get, wakes, finish } = world({}, ["pr-7"])
    const first = await get("/pr-7")
    expect(first.status).toBe(202)
    const html = await first.text()
    expect(html).toContain("Waking pr-7")
    expect(html).toContain('<meta http-equiv="refresh" content="4">')
    await get("/pr-7")
    await get("/pr-7/web")
    expect(wakes).toEqual(["pr-7"])

    await finish("pr-7", WEB)
    const after = await get("/pr-7")
    expect(after.status).toBe(302)
    expect(after.headers.get("location")).toBe("https://w-api.example.ts.net:3000")
  })

  test("people arriving in the same instant start one wake between them", async () => {
    const { get, wakes } = world({}, ["pr-7"])
    const responses = await Promise.all([get("/pr-7"), get("/pr-7"), get("/pr-7/web")])
    expect(responses.map((r) => r.status)).toEqual([202, 202, 202])
    expect(wakes).toEqual(["pr-7"])
  })

  test("a wake that failed is said once, and the next visit tries again", async () => {
    const { get, wakes, finish } = world({}, ["pr-7"])
    await get("/pr-7")
    await finish("pr-7", new Error("pr-7 is busy: dana is removing it"))
    const failed = await get("/pr-7")
    expect(failed.status).toBe(502)
    expect(await failed.text()).toBe("pr-7 did not wake: pr-7 is busy: dana is removing it\n")
    expect((await get("/pr-7")).status).toBe(202)
    expect(wakes).toEqual(["pr-7", "pr-7"])
  })
})

describe("everything else", () => {
  test("the front page lists the workspaces with their links", async () => {
    const { get } = world({ api: WEB }, ["pr-7"])
    const html = await (await get("/")).text()
    expect(html).toContain('<a href="/api">api</a> · awake · dana')
    expect(html).toContain('<a href="/pr-7">pr-7</a> · asleep · preview · ci')
  })

  test("a name nobody has, or that is no name, is not found and wakes nothing", async () => {
    const { get, wakes } = world({ api: WEB })
    expect((await get("/ghost")).status).toBe(404)
    expect((await get("/..%2Fetc")).status).toBe(404)
    expect(wakes).toEqual([])
  })

  test("it only answers to being opened", async () => {
    const { get, wakes } = world({}, ["pr-7"])
    expect((await get("/pr-7", "POST")).status).toBe(405)
    expect((await get("/pr-7", "DELETE")).status).toBe(405)
    expect(wakes).toEqual([])
  })
})
