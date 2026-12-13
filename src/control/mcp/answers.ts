/**
 * What an MCP client gets back, shaped for one that calls tools from code (Claude Code's code
 * mode, a client that types each tool from its schemas, an agent's script) as much as for a model
 * reading the text. The same rules as Spandrel's own MCP server:
 *
 *   - Every answer is in the shape its tool's `outputSchema` declares, checked here before it is
 *     sent: a client that holds the schema fails a call whose answer differs, so one that would is
 *     the error `answer_shape` instead, which names the difference and still carries the data.
 *   - A list comes in pages, the same way everywhere: `limit` (50, at most 100), `cursor` and
 *     `filter` (every word, ignoring case) in, and one page with `nextCursor` (null at the end)
 *     out. The items come in the order of their keys (a list whose own order is fixed, such as a
 *     history, keeps it), and a cursor carries short hashes of the last keys it gave: an item that
 *     moves or comes and goes between calls is neither repeated nor skips another; one used with
 *     another filter is refused.
 *   - An answer past 100,000 characters has its longest strings cut, each with a mark that says
 *     so, and keeps its shape; one of too many short items is `answer_too_large`, which says how
 *     to ask for less.
 *
 * Paging is MCP's alone: the operation runs as it does for its HTTP route, and the page is taken
 * from its whole answer.
 */
import { createHash } from "node:crypto"
import { OpError, type JsonSchema, type Operation } from "../api/operation.ts"
import { validate } from "./schema.ts"

export const DEFAULT_LIMIT = 50
export const MAX_LIMIT = 100
export const MAX_ANSWER = 100_000
const MAX_FILTER = 256
const MAX_ANCHORS = 8
const CURSOR = /^c2\.[A-Za-z0-9_-]{1,600}$/

const PAGING_INPUT: Record<string, JsonSchema> = {
  limit: { type: "integer", minimum: 1, maximum: MAX_LIMIT, description: `how many to give (${DEFAULT_LIMIT} when not said, at most ${MAX_LIMIT})` },
  cursor: { type: "string", description: "the `nextCursor` an earlier call gave, for the page after it (the same filter)" },
  filter: { type: "string", maxLength: MAX_FILTER, description: "only items that have every one of these words, ignoring case" },
}

const fingerprint = (terms: ReadonlyArray<string>) => createHash("sha256").update(terms.join("\0")).digest("base64url").slice(0, 12)

/** An item's key, as its list says: its fields' values, joined (a missing one is empty). */
const keyOf = (item: unknown, key: ReadonlyArray<string>): string | undefined => {
  if (!item || typeof item !== "object") return undefined
  const parts = key.map((field) => (item as Record<string, unknown>)[field] ?? "")
  return parts.every((part) => typeof part === "string" || typeof part === "number") ? parts.join("\0") : undefined
}
/** What a cursor keeps of a key: a short hash, so that a cursor stays short whatever the keys are. */
const anchorOf = (key: string) => createHash("sha256").update(key).digest("base64url").slice(0, 16)

const words = (value: unknown): string[] => {
  if (typeof value === "string") return [value.toLowerCase()]
  if (typeof value === "number" || typeof value === "boolean") return [String(value)]
  if (Array.isArray(value)) return value.flatMap(words)
  if (value && typeof value === "object") return Object.entries(value).flatMap(([key, one]) => [key.toLowerCase(), ...words(one)])
  return []
}

/** One page of a list, and the cursor for the next; "stale" when what the cursor followed is gone. */
export const pageOf = (items: ReadonlyArray<unknown>, list: NonNullable<Operation["list"]>, request: { limit: number; after: ReadonlyArray<string>; terms: ReadonlyArray<string> }) => {
  const matching = request.terms.length
    ? items.filter((item) => {
        const text = list.text.flatMap((field) => words((item as Record<string, unknown>)?.[field])).join("\n")
        return request.terms.every((term) => text.includes(term))
      })
    : items
  // In the order of their keys, which does not change between calls (unless the list's own order is fixed).
  const ordered = list.order === "given" ? matching : [...matching].sort((a, b) => {
    const x = keyOf(a, list.key)
    const y = keyOf(b, list.key)
    return x === y ? 0 : x === undefined ? 1 : y === undefined ? -1 : x < y ? -1 : 1
  })
  let rest = ordered
  if (request.after.length) {
    const seen = new Set(request.after)
    const anchored = (item: unknown) => {
      const key = keyOf(item, list.key)
      return key === undefined ? undefined : anchorOf(key)
    }
    const at = [...request.after].reverse().map((anchor) => ordered.findIndex((item) => anchored(item) === anchor)).find((index) => index !== -1)
    if (at === undefined) return "stale" as const
    rest = ordered.slice(at + 1).filter((item) => {
      const anchor = anchored(item)
      return anchor === undefined || !seen.has(anchor)
    })
  }
  const page = rest.slice(0, request.limit)
  const more = rest.length > page.length
  const keys = page.map((item) => keyOf(item, list.key)).filter((key): key is string => key !== undefined)
  const anchors: string[] = []
  for (const key of [...keys].reverse()) {
    if (anchors.length === MAX_ANCHORS) break
    anchors.unshift(anchorOf(key))
  }
  const nextCursor = more && anchors.length ? `c2.${Buffer.from(JSON.stringify({ f: fingerprint(request.terms), k: anchors })).toString("base64url")}` : null
  return { page, nextCursor }
}

/** The paging part of a call's input; the rest goes to the operation. */
export const pageRequest = (input: Record<string, unknown>) => {
  const { limit, cursor, filter, ...rest } = input
  const terms = typeof filter === "string" ? filter.toLowerCase().split(/\s+/).filter(Boolean) : []
  let after: string[] = []
  if (typeof cursor === "string" && cursor) {
    const refuse = () => new OpError(400, "cursor is not a nextCursor this tool gave: start again without one")
    if (!CURSOR.test(cursor)) throw refuse()
    let body: { f?: unknown; k?: unknown }
    try {
      body = JSON.parse(Buffer.from(cursor.slice(3), "base64url").toString("utf8")) as typeof body
    } catch {
      throw refuse()
    }
    if (!Array.isArray(body.k) || !body.k.length || body.k.length > MAX_ANCHORS || body.k.some((key) => typeof key !== "string" || !/^[A-Za-z0-9_-]{16}$/.test(key))) throw refuse()
    if (body.f !== fingerprint(terms)) throw new OpError(400, "cursor came from a call with another filter: pass the same filter, or start again without a cursor")
    after = body.k as string[]
  }
  return { request: { limit: typeof limit === "number" ? limit : DEFAULT_LIMIT, after, terms }, rest }
}

/**
 * An operation as MCP serves it: a list one takes `limit`, `cursor` and `filter` and answers one
 * page with `nextCursor`; any other, as it is.
 */
export const asServed = (op: Operation): Operation => {
  const list = op.list
  if (!list) return op
  const properties = (op.input.properties ?? {}) as Record<string, JsonSchema>
  const outputProperties = (op.output.properties ?? {}) as Record<string, JsonSchema>
  return {
    ...op,
    description: `${op.description} One page at a time: pass \`nextCursor\` as \`cursor\` for the next.`,
    input: { ...op.input, properties: { ...properties, ...PAGING_INPUT } },
    output: {
      ...op.output,
      properties: { ...outputProperties, nextCursor: { anyOf: [{ type: "string" }, { type: "null" }], description: "pass it as `cursor` for the next page; null: this was the last" } },
      required: [...new Set([...((op.output.required ?? []) as string[]), "nextCursor"])],
    },
    run: async (ctx, input) => {
      const { request, rest } = pageRequest(input)
      const answer = (await op.run(ctx, rest)) as Record<string, unknown>
      const items = answer?.[list.items]
      if (!Array.isArray(items)) return { ...answer, nextCursor: null }
      const paged = pageOf(items, list, request)
      if (paged === "stale") throw new OpError(400, "what the cursor followed is gone: start again without one")
      return { ...answer, [list.items]: paged.page, nextCursor: paged.nextCursor }
    },
  }
}

const cutMark = (removed: number) => `\n… [cut: ${removed} more characters; an answer holds at most ${MAX_ANSWER}, so ask for less: a smaller limit, a cursor, a filter, fewer lines]`

/** The path to the longest string in a value, and its length. */
const longest = (value: unknown, path: Array<string | number> = []): { path: Array<string | number>; length: number } | undefined => {
  if (typeof value === "string") return { path, length: value.length }
  let best: { path: Array<string | number>; length: number } | undefined
  const entries: Array<[string | number, unknown]> = Array.isArray(value) ? value.map((one, i) => [i, one]) : value && typeof value === "object" ? Object.entries(value) : []
  for (const [key, one] of entries) {
    const found = longest(one, [...path, key])
    if (found && (!best || found.length > best.length)) best = found
  }
  return best
}

const replaced = (value: unknown, path: ReadonlyArray<string | number>, change: (text: string) => string): unknown => {
  if (!path.length) return typeof value === "string" ? change(value) : value
  const [head, ...tail] = path
  if (Array.isArray(value)) return value.map((one, i) => (i === head ? replaced(one, tail, change) : one))
  return { ...(value as Record<string, unknown>), [head as string]: replaced((value as Record<string, unknown>)[head as string], tail, change) }
}

/** An answer that fits, with its longest strings cut; null when cutting them is not enough. */
export const fit = (value: Record<string, unknown>): Record<string, unknown> | null => {
  let cut: unknown = value
  for (let round = 0; round < 64; round++) {
    const over = JSON.stringify(cut).length - MAX_ANSWER
    if (over <= 0) return cut as Record<string, unknown>
    const found = longest(cut)
    if (!found || found.length < 400) return null
    cut = replaced(cut, found.path, (text) => {
      const keep = Math.max(200, text.length - over - 300)
      return `${text.slice(0, keep)}${cutMark(text.length - keep)}`
    })
  }
  return null
}

export interface ToolAnswer {
  readonly content: Array<{ type: "text"; text: string }>
  readonly structuredContent?: Record<string, unknown>
  readonly isError: boolean
}

/** A tool's answer, as a client gets it: in its declared shape, or an error that says why not. */
export const answerOf = (op: Pick<Operation, "name" | "output">, value: Record<string, unknown>, say: (line: string) => void): ToolAnswer => {
  const sent = fit(value)
  if (sent === null) {
    const length = JSON.stringify(value).length
    return { content: [{ type: "text", text: JSON.stringify({ error: "answer_too_large", message: `the answer is ${length} characters, more than one answer holds (${MAX_ANSWER}): ask for less, with a smaller limit, a cursor or a filter` }) }], isError: true }
  }
  const differs = validate(op.output, sent, "answer")
  if (differs) {
    say(`mcp: ${op.name} answered out of its declared shape (${differs})`)
    return { content: [{ type: "text", text: JSON.stringify({ error: "answer_shape", message: `the answer is not in this tool's declared shape (${differs}), so it is sent as an error; its data is in answer`, answer: sent }) }], isError: true }
  }
  return { content: [{ type: "text", text: JSON.stringify(sent) }], structuredContent: sent, isError: false }
}
