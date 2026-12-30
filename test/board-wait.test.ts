/** Requests that wait on a board (src/control/board-wait.ts): who is woken, when, and what they may see. */
import { afterAll, describe, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { BoardLog, hold } from "../src/control/board-wait.ts"
import { createBoardHost, sandboxActorId, type BoardHost, type BoardRequestAuth } from "../src/control/board-host.ts"
import { DEFAULT_SANDBOX_CAN } from "../src/control/board-token.ts"

const TMP = mkdtempSync(join(tmpdir(), "sbx-board-wait-"))
const hosts: BoardHost[] = []
afterAll(async () => {
  await Promise.all(hosts.map((host) => host.close()))
  rmSync(TMP, { recursive: true, force: true })
})

/** Without the wake, a request that has waited for `SETTLED` hears of a post up to 2 s later. */
const SETTLED = 1_700
const SOON = 900
/** What another process wrote is looked for once a second. */
const ELSEWHERE = 1_200

const newDir = () => mkdtempSync(join(TMP, "board-"))
const hostOn = (dir: string, publicChannels: ReadonlyArray<string> = ["c", "elsewhere"]) => {
  const host = createBoardHost({ dir, resolvePublicChannels: () => publicChannels })
  hosts.push(host)
  return host
}
const sandbox = (name: string, owner = "ada"): BoardRequestAuth =>
  ({ kind: "sandbox", claims: { profile: "p", sandbox: name, owner, bootId: "b", can: DEFAULT_SANDBOX_CAN } }) as unknown as BoardRequestAuth

const ask = async (host: BoardHost, who: string | BoardRequestAuth, method: string, path: string, body?: unknown, signal?: AbortSignal) => {
  const request = new Request(`http://127.0.0.1/v1/board/p${path}`, {
    method,
    ...(signal ? { signal } : {}),
    ...(body !== undefined ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : {}),
  })
  const answer = await host.handleRequest("p", request, typeof who === "string" ? sandbox(who) : who)
  const text = await answer.text()
  return { status: answer.status, json: (text ? JSON.parse(text) : {}) as any }
}
const post = async (host: BoardHost, who: string, channel: string, text: string) => (await ask(host, who, "POST", "/messages", { channel, text })).json.message.id as string
/** How long after `act` a waiting request was answered, and with what. */
const after = async (waiting: ReturnType<typeof ask>, act: () => Promise<unknown>) => {
  await Bun.sleep(SETTLED)
  const at = performance.now()
  await act()
  const answer = await waiting
  return { ms: performance.now() - at, ...answer }
}

describe("a request that waits on a board", () => {
  test("hears a post at once: /events, with and without a cursor, and the inbox of who is mentioned", async () => {
    const host = hostOn(newDir())
    await post(host, "a", "c", "first")
    const cursor = (await ask(host, "b", "GET", "/events")).json.cursor
    const inbox = (await ask(host, "b", "GET", "/me/inbox")).json.cursor
    const waits = [`/events?wait=20&channel=c&after=${cursor}`, "/events?wait=20", `/me/inbox/events?wait=20&after=${inbox}`].map((path) => ask(host, "b", "GET", path))
    let id = ""
    const heard = await Promise.all(waits.map((wait, i) => after(wait, async () => void (i === 0 && (id = await post(host, "a", "c", "@[sbx:user:ada+b] look"))))))
    for (const one of heard) {
      expect(one.status).toBe(200)
      expect(one.ms).toBeLessThan(SOON)
      expect(one.json.events).toHaveLength(1)
    }
    expect(heard.slice(0, 2).map((one) => one.json.events[0].message.id)).toEqual([id, id])
    expect(heard[2]!.json.events[0].item.last.id).toBe(id)
  }, 15_000)

  test("hears what another process wrote, and what a person's own other session did", async () => {
    const dir = newDir()
    const [host, other] = [hostOn(dir), hostOn(dir)]
    const id = await post(host, "a", "c", "first")
    const wait = ask(host, "b", "GET", "/events?wait=20")
    expect((await after(wait, () => post(other, "a", "c", "from elsewhere"))).ms).toBeLessThan(ELSEWHERE)
    const ada: BoardRequestAuth = { kind: "user", person: "ada", admin: true }
    await ask(host, ada, "GET", "/me/inbox")
    const added = await after(ask(host, ada, "GET", "/me/inbox/events?wait=20"), () => ask(other, ada, "POST", "/me/inbox", { id }))
    expect(added.ms).toBeLessThan(ELSEWHERE)
    expect(added.json.events[0].change).toBe("added")
  }, 15_000)

  test("a post between the look and the wait is not missed, nor any post told twice", async () => {
    const host = hostOn(newDir())
    await post(host, "a", "c", "first")
    let cursor = (await ask(host, "b", "GET", "/events")).json.cursor
    const heard: string[] = []
    const sent: string[] = []
    const reader = (async () => {
      while (heard.length < 150) {
        const { json } = await ask(host, "b", "GET", `/events?wait=20&after=${cursor}`)
        cursor = json.cursor
        heard.push(...json.events.map((event: any) => event.message.id))
      }
    })()
    for (let i = 0; i < 150; i++) {
      sent.push(await post(host, "a", "c", `n${i}`))
      if (i % 3) await Bun.sleep(i % 5)
    }
    await reader
    expect(heard).toEqual(sent)
  }, 15_000)

  test("nothing came: the same answer at the same time, and a cancelled wait ends at once", async () => {
    const host = hostOn(newDir())
    await post(host, "a", "c", "first")
    const cursor = (await ask(host, "b", "GET", "/events")).json.cursor
    let at = performance.now()
    expect((await ask(host, "b", "GET", "/events?wait=0.6&channel=c")).json).toEqual({ events: [], cursor })
    expect(performance.now() - at).toBeGreaterThanOrEqual(590)
    const stop = new AbortController()
    const wait = ask(host, "b", "GET", "/events?wait=20", undefined, stop.signal)
    await Bun.sleep(200)
    at = performance.now()
    stop.abort()
    await wait.catch(() => {})
    expect(performance.now() - at).toBeLessThan(500)
    expect((await ask(host, "b", "GET", "/events?wait=nonsense")).status).toBe(400)
    expect((await ask(host, "b", "GET", "/events?wait=301")).status).toBe(400)
    expect((await ask(host, "b", "GET", "/events?wait=5&last=3")).status).toBe(400)
  })

  test("whoever is woken sees only what they could read by asking: taken out of a channel during the wait, they hear nothing of it", async () => {
    const host = hostOn(newDir())
    await ask(host, "a", "POST", "/channels", { path: "room", members: ["b"], text: "hello" })
    const inside = ask(host, "b", "GET", "/events?wait=3")
    const outside = ask(host, "x", "GET", "/events?wait=3")
    await Bun.sleep(300)
    await ask(host, "a", "PATCH", "/scopes", { path: "room", remove: ["b"] })
    await post(host, "a", "room", "not for b any more")
    for (const { json } of await Promise.all([inside, outside])) expect(json.events).toEqual([])
  }, 10_000)

  test("a snooze that ends during the wait is told when it ends", async () => {
    const host = hostOn(newDir())
    const id = await post(host, "a", "c", "first")
    await ask(host, "b", "POST", "/me/inbox", { id })
    const until = Date.now() + 1_500
    await ask(host, "b", "POST", "/me/inbox/snooze", { id, until: new Date(until).toISOString() })
    const { json } = await ask(host, "b", "GET", "/me/inbox/events?wait=20")
    expect(json.events[0].change).toBe("woke")
    expect(Date.now() - until).toBeLessThan(SOON)
  }, 10_000)

  test("a log that can't be read: the board holds the request, as it did before", async () => {
    const dir = newDir()
    const host = hostOn(dir)
    await post(host, "a", "c", "first")
    // Two files, so which one is the board's can't be told.
    writeFileSync(join(dir, "p", "copy.db"), readFileSync(join(dir, "p", readdirSync(join(dir, "p")).find((name) => name.endsWith(".db"))!)))
    const wait = ask(host, "b", "GET", "/events?wait=20")
    await Bun.sleep(300)
    const id = await post(host, "a", "c", "second")
    expect((await wait).json.events.map((event: any) => event.message.id)).toEqual([id])
  }, 10_000)

  test("closing the board lets its waits go", async () => {
    const host = hostOn(newDir())
    await post(host, "a", "c", "first")
    const wait = ask(host, "b", "GET", "/events?wait=20")
    await Bun.sleep(300)
    const at = performance.now()
    await host.close()
    const { status, json } = await wait
    expect(status).toBe(200)
    expect(json.events).toEqual([])
    expect(performance.now() - at).toBeLessThan(1_000)
  })

  // The wake reads the board library's own tables. When an update of it changes them, this says so.
  test("the board's log has the shape the wake reads", async () => {
    const dir = newDir()
    const host = hostOn(dir)
    const names = [["b.c", "ada"], ["Agent A", "Bob B"], ["x_1", ""]] as const
    for (const [name, owner] of names) await ask(host, sandbox(name, owner), "GET", "/me/inbox")
    await post(host, "a", "c", names.map(([name, owner]) => `@[${sandboxActorId(owner, name).toLowerCase()}]`).join(" "))
    for (const [name, owner] of names) expect((await ask(host, sandbox(name, owner), "GET", "/me/inbox")).json.items).toHaveLength(1)
    const file = join(dir, "p", readdirSync(join(dir, "p")).find((name) => name.endsWith(".db"))!)
    const db = new Database(file, { readonly: true })
    const sessions = (db.query("select distinct session_id as id from a2_events").all() as Array<{ id: string }>).map((row) => row.id)
    db.close()
    expect(sessions).toContain("board\u001fboard")
    for (const [name, owner] of names) expect(sessions).toContain(`board-readers\u001freader:${sandboxActorId(owner, name).toLowerCase()}`)
  })

  test("a sandbox with zero visible channels wakes on /me/inbox/events when mentioned in a brand-new auto-scoped channel", async () => {
    const host = hostOn(newDir(), [])
    const inboxWait = ask(host, "b", "GET", "/me/inbox/events?wait=20")
    await Bun.sleep(300)
    const id = await post(host, "a", "pr-new-room", "hey @[sbx:user:ada+b] review please")
    const answer = await inboxWait
    expect(answer.status).toBe(200)
    expect(answer.json.events).toHaveLength(1)
    expect(answer.json.events[0].item.last.id).toBe(id)
    expect((await ask(host, "b", "GET", "/channels")).json.channels.map((c: { path: string }) => c.path)).toEqual(["pr-new-room"])
    expect((await ask(host, "x", "GET", "/channels")).json.channels).toEqual([])
  }, 10_000)

  test("lose() does not busy-loop sleep(), empty dir does not wake every 1s, and snooze recomputes cleanly past 5s", async () => {
    // 1. After lose(), sleep() still waits for the timer instead of spinning at 0ms.
    const errDir = newDir()
    const errLog = new BoardLog(errDir)
    hosts.push({ handleRequest: async () => new Response(), close: async () => errLog.close() })
    const w1 = errLog.enter(() => true)
    ;(errLog as unknown as { lose: () => void }).lose()
    w1.news = false
    const ac1 = new AbortController()
    const t0 = performance.now()
    await errLog.sleep(w1, 120, ac1.signal)
    expect(performance.now() - t0).toBeGreaterThanOrEqual(100)
    errLog.leave(w1)

    // 2. Empty directory with 0 .db files does not wake waiters on look(false).
    const emptyLog = new BoardLog(newDir())
    hosts.push({ handleRequest: async () => new Response(), close: async () => emptyLog.close() })
    const w2 = emptyLog.enter(() => true)
    let woken = false
    const sleeping = emptyLog.sleep(w2, 400, new AbortController().signal).then(() => {
      if (w2.news) woken = true
    })
    await Bun.sleep(50)
    emptyLog.look(false)
    await sleeping
    expect(woken).toBe(false)
    emptyLog.leave(w2)

    // 3. Clearing a short snooze recomputes snoozeMs instead of getting stuck polling at 25ms.
    const snoozeLog = new BoardLog(null)
    hosts.push({ handleRequest: async () => new Response(), close: async () => snoozeLog.close() })
    let listCalls = 0
    const res = await hold({
      log: snoozeLog,
      request: new Request("http://127.0.0.1/v1/board/p/me/inbox/events?wait=0.5"),
      seconds: 0.5,
      actor: { id: "sbx:user:ada+b", exact: true },
      ask: async (req) => {
        if (req.url.includes("snoozed=true")) {
          listCalls++
          return new Response(JSON.stringify({ items: listCalls === 1 ? [{ snoozed: new Date(Date.now() + 80).toISOString() }] : [] }), { headers: { "content-type": "application/json" } })
        }
        return new Response(JSON.stringify({ events: [], cursor: "0" }), { headers: { "content-type": "application/json" } })
      },
    })
    expect(res.status).toBe(200)
    expect(listCalls).toBe(2)

    // 4. A snooze longer than 5s wakes near its actual expiry instead of slipping by a second 5s cap.
    const longLog = new BoardLog(null)
    hosts.push({ handleRequest: async () => new Response(), close: async () => longLog.close() })
    const targetAt = Date.now() + 6_200
    let longListCalls = 0
    const longStart = Date.now()
    const longRes = await hold({
      log: longLog,
      request: new Request("http://127.0.0.1/v1/board/p/me/inbox/events?wait=8"),
      seconds: 8,
      actor: { id: "sbx:user:ada+b", exact: true },
      ask: async (req) => {
        if (req.url.includes("snoozed=true")) {
          longListCalls++
          return new Response(JSON.stringify({ items: Date.now() < targetAt ? [{ snoozed: new Date(targetAt).toISOString() }] : [] }), { headers: { "content-type": "application/json" } })
        }
        const woke = Date.now() >= targetAt
        return new Response(
          JSON.stringify({ events: woke ? [{ type: "inbox.item", cursor: "1", change: "woke" }] : [], cursor: woke ? "1" : "0" }),
          { headers: { "content-type": "application/json" } },
        )
      },
    })
    const elapsed = Date.now() - longStart
    expect(longRes.status).toBe(200)
    expect(longListCalls).toBe(1)
    expect(elapsed).toBeGreaterThanOrEqual(6_000)
    expect(elapsed).toBeLessThan(7_500)
  }, 15_000)
})

const MCP_PY = join(import.meta.dir, "..", "src/plugins/board/guest/mcp.py")

/** A board over HTTP that counts what is asked of it. `change` stands between it and the guest. */
const served = (host: BoardHost, change: (request: Request, answer: () => Promise<Response>) => Promise<Response> = (_, answer) => answer()) => {
  const asked: string[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    idleTimeout: 60,
    fetch: (request) => {
      const url = new URL(request.url)
      asked.push(url.pathname.replace("/v1/board/p", ""))
      return change(request, () => host.handleRequest("p", request, sandbox("b")))
    },
  })
  return { url: `http://127.0.0.1:${server.port}/v1/board/p`, asked, stop: () => server.stop(true) }
}
const boardWait = async (url: string, args: Record<string, unknown>, env: Record<string, string> = {}) => {
  const child = Bun.spawn(["python3", MCP_PY], {
    stdin: new TextEncoder().encode(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "board_wait", arguments: args } })}\n`),
    stdout: "pipe",
    env: { PATH: process.env.PATH, SBX_BOARD_URL: url, SBX_BOARD_TOKEN: "t", ...env },
  })
  const reply = JSON.parse(await new Response(child.stdout).text())
  return JSON.parse(reply.result.content[0].text)
}

describe("board_wait in a sandbox", () => {
  const start = async () => {
    const host = hostOn(newDir())
    return { host, root: await post(host, "a", "c", "root") }
  }
  const reply = async (host: BoardHost, re: string, text: string) => (await ask(host, "a", "POST", "/messages", { re, text })).json.message.id as string

  test("holds a few requests where it asked four times a second, and answers the same", async () => {
    const { host, root } = await start()
    const board = served(host)
    const [quiet, thread, channel] = [boardWait(board.url, { id: root, timeout_seconds: 1 }), boardWait(board.url, { id: root, timeout_seconds: 10, from: ["a"] }), boardWait(board.url, { channel: "c", timeout_seconds: 10 })]
    expect((await quiet).replies).toEqual([])
    await Bun.sleep(1_000)
    await post(host, "a", "elsewhere", "not for them")
    const at = performance.now()
    const id = await reply(host, root, "here")
    expect((await thread).replies.map((one: any) => one.id)).toEqual([id])
    expect((await channel).threads.map((one: any) => one.message.id)).toEqual([root])
    expect(performance.now() - at).toBeLessThan(1_000)
    expect(board.asked.length).toBeLessThanOrEqual(14)
    board.stop()
  }, 15_000)

  test("asks as before where a wait is not woken: an older control plane, an external board, a proxy in between that ends it", async () => {
    const { host, root } = await start()
    const older = served(host, async (_, answer) => {
      const made = await answer()
      made.headers.delete("x-sbx-board-wakes")
      return made
    })
    const cutting = served(host, async (request, answer) => (request.url.includes("wait=") ? new Response("", { status: 504 }) : answer()))
    const without = served(host, async (request, answer) => (request.url.includes("/events") ? new Response("no", { status: 404 }) : answer()))
    const external = served(host)
    const waits = [older, cutting, without].map((board) => boardWait(board.url, { id: root, timeout_seconds: 10 }))
    waits.push(boardWait(external.url, { id: root, timeout_seconds: 10 }, { SBX_BOARD_TOKEN_FILE: "none" }))
    // Each has asked again and again by itself before there is anything to hear, however slow this machine is.
    for (const end = Date.now() + 8_000; Date.now() < end && [older, cutting, without, external].some((board) => board.asked.length <= 5); ) await Bun.sleep(20)
    const id = await reply(host, root, "here")
    for (const { replies } of await Promise.all(waits)) expect(replies.map((one: any) => one.id)).toEqual([id])
    expect(external.asked.filter((path) => path === "/events")).toEqual([])
    for (const board of [older, cutting, without]) expect(board.asked.filter((path) => path === "/events").length).toBeLessThanOrEqual(2)
    for (const board of [older, cutting, without, external]) {
      expect(board.asked.length).toBeGreaterThan(3)
      board.stop()
    }
  }, 15_000)
})
