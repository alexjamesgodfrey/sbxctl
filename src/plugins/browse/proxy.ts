/**
 * What a sandbox reaches when a person lends it their browser: a small HTTP server on that
 * person's loopback, in front of one browse relay.
 *
 * browse's clients speak plain HTTP to their relay: a version check, the tool list, the
 * instructions for agents and tool calls, each with the relay's token. The sandbox has neither
 * the token nor the relay's address, so this adds both, and passes on only those requests: not
 * the extension's own connection, not pairing.
 *
 * It is a door, not a guard. One of the tools (`execute`) runs a script on the relay that can
 * call every other tool on any tab of any browser paired with that relay, so nothing here could
 * hold a sandbox to some tabs. What a sandbox can touch is decided by which relay is lent: a
 * context of its own, paired with a browser profile kept for agents, when that matters.
 */
import { ensureRelay, relayToken, type Relay } from "./local.ts"

const ROUTES: ReadonlyArray<readonly [method: string, path: string]> = [
  ["GET", "/version"],
  ["GET", "/extension/status"],
  ["GET", "/tools"],
  ["GET", "/instructions"],
  ["POST", "/tools/call"],
]

export interface ProxyOptions {
  readonly relay: Relay
  /** The sandbox it is lent to: the label of the tab groups its agents open. */
  readonly sandbox: string
  /** Added to browse's instructions for agents: what is different from a browser of their own. */
  readonly note: string
  /**
   * What to tell an agent in the sandbox when the relay has no browser. The relay's own advice
   * (`theirs`) names commands for the machine it runs on, which do nothing in a sandbox.
   */
  readonly noBrowser?: (theirs: string) => string
  readonly log: (message: string) => void
  /** Stand-in for starting the relay (tests). */
  readonly ensure?: (relay: Relay) => Promise<boolean>
}

const json = (status: number, error: string) => Response.json({ error }, { status })

/**
 * Tabs opened without a group get the sandbox's, so that one can tell whose a tab is. That covers
 * the tools that open a tab themselves; a script (`execute`) opens tabs on the relay, where
 * nothing of ours can label them, so the note for agents asks them to.
 */
const labeled = (body: string, group: string): string => {
  try {
    const call = JSON.parse(body) as { name?: string; arguments?: Record<string, unknown> }
    const args = call.arguments ?? {}
    const opens = (call.name === "navigate" && args.tab === undefined) || (call.name === "tabs" && args.action === "new")
    if (!opens || args.group !== undefined) return body
    return JSON.stringify({ ...call, arguments: { ...args, group } })
  } catch {
    return body
  }
}

/** `text` as it reads inside `depth` JSON strings, one in the other. */
const quoted = (text: string, depth: number): string => (depth ? quoted(JSON.stringify(text).slice(1, -1), depth - 1) : text)

/**
 * A relay's answer with one piece of its text replaced. The text is in a JSON string (an error,
 * a status) or in one inside another (the `status` tool's result), so each form is replaced by
 * the same form of the new text.
 */
export const reworded = (answer: string, from: string, to: string): string => {
  let out = answer
  const marks: Array<readonly [mark: string, text: string]> = []
  for (const depth of [2, 1]) {
    const form = quoted(from, depth)
    if (!out.includes(form)) continue
    // A control character can't be in JSON as it is: nothing in the answer reads like the mark.
    const mark = `\u0001${depth}\u0001`
    out = out.split(form).join(mark)
    marks.push([mark, quoted(to, depth)])
  }
  for (const [mark, text] of marks) out = out.split(mark).join(text)
  return out
}

const toolOf = (body: string) => {
  try {
    return String((JSON.parse(body) as { name?: unknown }).name ?? "?")
  } catch {
    return "?"
  }
}

export const startProxy = (options: ProxyOptions): { readonly port: number; readonly close: () => void } => {
  const { relay, log } = options
  const ensure = options.ensure ?? ensureRelay
  const group = `sbx-${options.sandbox}`
  let token = relayToken(relay)

  const ask = (method: string, target: string, body: string | undefined) =>
    fetch(`http://127.0.0.1:${relay.port}${target}`, {
      method,
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      ...(body !== undefined ? { body } : {}),
      // A call may wait for a person (a handoff): no time limit of ours.
      timeout: false,
    } as RequestInit)

  /** What the relay advises when it has no browser (`said`: its status, when already asked). */
  const advice = async (said?: string): Promise<string | undefined> => {
    try {
      const now = JSON.parse(said ?? (await (await ask("GET", "/extension/status", undefined)).text())) as { connected?: unknown; nextStep?: unknown }
      return now.connected === false && typeof now.nextStep === "string" && now.nextStep ? now.nextStep : undefined
    } catch {
      return undefined
    }
  }

  const handle = async (request: Request): Promise<Response> => {
    const url = new URL(request.url)
    if (!ROUTES.some(([method, path]) => method === request.method && path === url.pathname)) return json(404, `${request.method} ${url.pathname} is not available from a sandbox`)
    const sent = request.method === "POST" ? await request.text() : undefined
    const body = sent !== undefined && url.pathname === "/tools/call" ? labeled(sent, group) : sent
    const started = Date.now()
    let answer: Response
    try {
      answer = await ask(request.method, `${url.pathname}${url.search}`, body)
    } catch {
      // The relay isn't running: browse starts it when asked.
      if (!(await ensure(relay))) return json(503, "browse's relay isn't running on the machine that lends this sandbox its browser, and didn't start. There: sbx browse status")
      token = relayToken(relay)
      try {
        answer = await ask(request.method, `${url.pathname}${url.search}`, body)
      } catch (cause) {
        return json(503, `browse's relay doesn't answer on the machine that lends this sandbox its browser: ${(cause as Error).message}`)
      }
    }
    if (answer.status === 401) {
      // A relay that was set up again has a new token.
      token = relayToken(relay)
      answer = await ask(request.method, `${url.pathname}${url.search}`, body)
    }
    if (url.pathname === "/tools/call") log(`${toolOf(body ?? "")} ${answer.status} ${Date.now() - started} ms`)
    if (url.pathname === "/instructions" && answer.ok) {
      try {
        const told = (await answer.json()) as { instructions?: string }
        return Response.json({ ...told, instructions: `${told.instructions ?? ""}\n\n${options.note}` })
      } catch {
        return json(502, "the relay's instructions could not be read")
      }
    }
    const headers = { "Content-Type": answer.headers.get("content-type") ?? "application/json" }
    const status = url.pathname === "/extension/status"
    if (options.noBrowser && answer.ok && (status || url.pathname === "/tools/call")) {
      const text = await answer.text()
      // Only a call that failed, or one that asks how things stand, can carry the relay's advice.
      const theirs = status || text.includes('"isError":true') || toolOf(body ?? "") === "status" ? await advice(status ? text : undefined) : undefined
      return new Response(theirs ? reworded(text, theirs, options.noBrowser(theirs)) : text, { status: answer.status, headers })
    }
    return new Response(answer.body, { status: answer.status, headers })
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    idleTimeout: 0,
    fetch: (request) => handle(request).catch((cause) => json(502, `could not ask the relay: ${(cause as Error).message}`)),
  })
  return { port: server.port!, close: () => void server.stop(true) }
}
