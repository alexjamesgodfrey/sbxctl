/**
 * What becomes of a client that reads more slowly than the sandbox sends (control/slow-reader.ts).
 * That every byte arrives through the real server is in control.test.ts.
 */
import { describe, expect, test } from "bun:test"
import { drained, MOST_WAITING, MOST_WAITING_BRIDGED, passOn } from "../src/control/slow-reader.ts"

const stand = (waiting: number) => {
  const did: string[] = []
  const client = {
    waiting,
    getBufferedAmount: () => client.waiting,
    send: (message: unknown) => (did.push(`send ${message}`), 1),
    close: (code: number) => void did.push(`close ${code}`),
  }
  const upstream = {
    isPaused: false,
    pause: () => (did.push("pause"), (upstream.isPaused = true)),
    resume: () => (did.push("resume"), (upstream.isPaused = false), true),
  }
  return { did, client, upstream, ws: upstream as unknown as WebSocket }
}

describe("a client that reads slowly", () => {
  test("up to the limit is only sent to: the sandbox's side is neither held back nor ended", () => {
    for (const waiting of [0, 1, MOST_WAITING]) {
      for (const bridged of [false, true]) {
        const { did, client, ws } = stand(waiting)
        passOn(client, ws, "one", bridged)
        drained(client, ws)
        expect(did).toEqual(["send one"])
      }
    }
  })

  test("past it holds the sandbox back, still gets what was read already, and lets it go on after", () => {
    const { did, client, ws } = stand(MOST_WAITING + 1)
    passOn(client, ws, "one")
    passOn(client, ws, "two")
    drained(client, ws)
    expect(did).toEqual(["pause", "send one", "send two"])
    client.waiting = MOST_WAITING
    drained(client, ws)
    drained(client, ws)
    expect(did).toEqual(["pause", "send one", "send two", "resume"])
  })

  test("where the sandbox's side can't be held back is closed with a code, and nothing is sent after the gap", () => {
    // Later than messages were once dropped (over 16 MB): what only just got by still does.
    expect(MOST_WAITING_BRIDGED).toBeGreaterThan(MOST_WAITING)
    const { did, client, ws } = stand(MOST_WAITING_BRIDGED)
    passOn(client, ws, "one", true)
    client.waiting++
    passOn(client, ws, "two", true)
    expect(did).toEqual(["send one", "close 1013"])
  })

  test("before there is a sandbox's side, nothing happens", () => {
    const { did, client } = stand(0)
    drained(client, undefined)
    expect(did).toEqual([])
  })
})
