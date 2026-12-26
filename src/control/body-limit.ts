/**
 * How large a request may be. The gateway passes an upload on to the app as it comes, so one of
 * someone who signed in may be large (MOST_CARRIED). A visit to a public profile, where nobody did,
 * keeps to MOST_HELD (gateway.ts counts it). Everything else reads a request whole, into this process's memory, and
 * keeps Bun's own limit (MOST_HELD), which the server had for every request before. Bun has one
 * limit for a whole server, so that has the larger one, and `bounded` is what the rest is given.
 */
export const MOST_HELD = 128 * 1024 ** 2
export const MOST_CARRIED = 5 * 1024 ** 3

/**
 * The length a request says its body has; undefined for one that says none (chunked, or no body).
 * Said twice, the same, it is that length (RFC 9112, 6.3): Bun takes it, and joins the two with a comma.
 */
export const lengthOf = (request: Request): number | undefined => {
  const said = request.headers.get("content-length")
  const [one, ...more] = new Set(said?.split(",").map((each) => each.trim()))
  return one !== undefined && !more.length && /^\d+$/.test(one) ? Number(one) : undefined
}

/** Answered with 413. */
export class TooLarge extends Error {
  constructor() {
    super(`the request is larger than ${MOST_HELD / 1024 ** 2} MB`)
  }
}

/** A body that fails once more than `most` came of it (and says so to `over`); `end` is told when all of it came. Nothing of `body` is touched before this is read. */
export const atMost = (body: () => ReadableStream<Uint8Array> | null, most: number, over?: () => void, end?: () => void): ReadableStream<Uint8Array> => {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  let came = 0
  return new ReadableStream<Uint8Array>(
    {
      pull: async (to) => {
        reader ??= body()?.getReader() as ReadableStreamDefaultReader<Uint8Array> | undefined
        const next = await reader?.read()
        if (!next || next.done) {
          end?.()
          return to.close()
        }
        came += next.value.byteLength
        if (came > most) {
          over?.()
          void reader!.cancel().catch(() => undefined)
          throw new TooLarge()
        }
        to.enqueue(next.value)
      },
      cancel: (why) => reader?.cancel(why),
    },
    { highWaterMark: 0 },
  )
}

/** Requests that `bounded` cut off. */
const cut = new WeakSet<Request>()

/** The request for whoever reads it whole: the same one, unless more than MOST_HELD could come of it. */
export const bounded = (request: Request): Request => {
  if (request.method === "GET" || request.method === "HEAD") return request
  const length = lengthOf(request)
  if (length === undefined ? !request.headers.has("transfer-encoding") && !request.headers.has("content-length") : length <= MOST_HELD) return request
  return new Request(request.url, { method: request.method, headers: request.headers, signal: request.signal, body: atMost(() => request.body, length === undefined ? MOST_HELD : 0, () => void cut.add(request)), duplex: "half" } as RequestInit)
}

/**
 * The answer to a request, as it goes out. One that `bounded` cut off is told so, whatever its reader
 * made of a body that failed. And where a large body may still be coming (over MOST_HELD, or without a
 * length and not read), the connection ends with the answer, as it does at Bun's own limit: Bun would
 * read what is left to use the connection again, and someone who was refused could go on sending up to
 * MOST_CARRIED. Any other answer is left as it is.
 */
export const answered = (request: Request, answer: Response): Response => {
  if (request.method === "GET" || request.method === "HEAD") return answer
  if (cut.has(request)) return Response.json({ error: new TooLarge().message }, { status: 413, headers: { connection: "close" } })
  const length = lengthOf(request)
  const coming = length === undefined ? request.headers.has("transfer-encoding") && (!request.bodyUsed || answer.status === 413) : length > MOST_HELD
  if (coming) answer.headers.set("connection", "close")
  return answer
}
