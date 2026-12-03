/**
 * The doorman (`sbx doorman`): a small web server that wakes a sandbox when someone opens its
 * link, and sends the browser on to it once it is up. A sleeping sandbox can't answer for
 * itself, so a link that should work at any time has to point at something that is always on.
 *
 *   GET /             the sandboxes this machine knows, each with its link
 *   GET /NAME         wake NAME if it is asleep; then on to its first published port, or to
 *                     the sandbox itself when it publishes none
 *   GET /NAME/PORT    the same, on to the published port called PORT
 *
 * It only ever wakes: nothing else can be done through it. It listens on loopback, and whoever
 * runs it decides who may reach it, e.g. `tailscale serve` for the people on a tailnet.
 */

export interface Door {
  /** Where the sandbox and its published ports are reached; fails while it is not running. */
  readonly urls: (name: string) => Promise<ReadonlyArray<{ readonly name: string; readonly url: string }>>
  /** Wake it. Resolves when it is up. */
  readonly wake: (name: string) => Promise<void>
  /** The sandboxes to list, read fresh. */
  readonly list: () => Promise<ReadonlyArray<{ readonly name: string; readonly status: string; readonly kind: string; readonly owner: string }>>
}

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
const escape = (text: string) => text.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!)
const page = (title: string, body: string, refreshSeconds?: number) =>
  new Response(
    `<!doctype html><meta charset="utf-8">${refreshSeconds ? `<meta http-equiv="refresh" content="${refreshSeconds}">` : ""}<title>${escape(title)}</title>` +
      `<body style="font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 15vh auto; padding: 0 1rem"><h1 style="font-size: 1.25rem">${escape(title)}</h1>${body}</body>`,
    { status: refreshSeconds ? 202 : 200, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } },
  )

type Urls = ReadonlyArray<{ readonly name: string; readonly url: string }>

/** The request handler, apart from the server, so that it can be tested. */
export const doorman = (door: Door, now: () => number = Date.now) => {
  /** Wakes under way, and the ones that failed (shown once, then forgotten). */
  const waking = new Map<string, { readonly since: number; error?: string }>()
  /** Looks under way: requests that arrive together share one, and so start one wake at most. */
  const looking = new Map<string, Promise<Urls | "waking" | { readonly missing: string }>>()

  /** Where the sandbox is, if it is up; else see to it that it is being woken. */
  const look = (name: string) => {
    const under = looking.get(name)
    if (under) return under
    const found = door
      .urls(name)
      .catch((cause: unknown) => {
        const why = cause instanceof Error ? cause.message : String(cause)
        if (/^no sandbox named /.test(why)) return { missing: why }
        const entry: { since: number; error?: string } = { since: now() }
        waking.set(name, entry)
        door.wake(name).then(
          () => void waking.delete(name),
          (error: unknown) => void (entry.error = error instanceof Error ? error.message : String(error)),
        )
        return "waking" as const
      })
      .finally(() => void looking.delete(name))
    looking.set(name, found)
    return found
  }

  return async (request: Request): Promise<Response> => {
    const [name = "", port] = new URL(request.url).pathname.split("/").filter(Boolean)
    if (request.method !== "GET") return new Response("only GET\n", { status: 405 })
    if (!name) {
      const rows = (await door.list()).map((sandbox) => `<li><a href="/${sandbox.name}">${sandbox.name}</a> · ${sandbox.status}${sandbox.kind === "preview" ? " · preview" : ""}${sandbox.owner ? ` · ${escape(sandbox.owner)}` : ""}</li>`)
      return page("Sandboxes", rows.length ? `<ul>${rows.join("")}</ul><p>A link wakes its sandbox if it is asleep.</p>` : "<p>None yet.</p>")
    }
    if (!NAME_RE.test(name)) return new Response("no such sandbox\n", { status: 404 })

    const state = waking.get(name)
    if (state?.error) {
      waking.delete(name)
      return new Response(`${name} did not wake: ${state.error}\n`, { status: 502 })
    }
    if (!state) {
      const found = await look(name)
      if (typeof found === "object" && "missing" in found) return new Response(`${found.missing}\n`, { status: 404 })
      if (found !== "waking") {
        const target = port ? found.find((u) => u.name === port) : (found.find((u) => u.name !== "sandbox") ?? found[0])
        if (!target) return new Response(`${name} publishes no port called ${port}\n`, { status: 404 })
        return new Response(null, { status: 302, headers: { location: target.url, "cache-control": "no-store" } })
      }
    }
    const seconds = Math.round((now() - (waking.get(name)?.since ?? now())) / 1000)
    return page(`Waking ${name}`, `<p>It was asleep. This page goes on to it by itself once it is up, usually within a minute${seconds >= 5 ? ` (${seconds}s so far)` : ""}.</p>`, 4)
  }
}
