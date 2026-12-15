/**
 * An operation of the control plane's API: one thing a program can ask of `sbx serve`, said once.
 *
 * Every way in is made from the same list (api/index.ts): the HTTP routes under /v1 that have an
 * `http` of their own, the MCP server's tools (control/mcp), and the functions code mode gives a
 * program (`sbx.<name>(input)`). So an operation that is added here is there in all three, with
 * the same name, the same input and the same answer, and nothing is written twice. A route that is
 * not an operation fails `bun run lint` (scripts/lint.ts), unless it is one of the few ways in
 * that carry something an operation can't (a WebSocket, a stream of bytes, a browser's page),
 * each named there with the reason.
 *
 * An operation says what it takes and what it gives as JSON Schema (2020-12), so that a client can
 * check a call before it makes it and type what comes back (code mode turns both into TypeScript),
 * and what it does to the world: whether it only reads, changes, or destroys, whether doing it
 * twice is the same as once, and whether it reaches past sbx (a sandbox provider, GitHub).
 */
import type { Asked, Kit } from "./kit.ts"

export type JsonSchema = { readonly [key: string]: unknown }

/** What running an operation does. */
export type Effect = "read" | "change" | "destroy"

/** What the token a program holds lets it do, as OAuth scopes. */
export const SCOPES = { read: "sbx:read", write: "sbx:write" } as const
export const ALL_SCOPES: ReadonlyArray<string> = [SCOPES.read, SCOPES.write]

/** The scope an operation needs: reading needs sbx:read, anything else sbx:write. */
export const scopeOf = (op: Pick<Operation, "effect">): string => (op.effect === "read" ? SCOPES.read : SCOPES.write)

export interface HttpBinding {
  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
  /** With `{param}` for a part of the path that is one of the input's: "/v1/profiles/{name}". */
  readonly path: string
  /** The status of an answer that worked (201 for one that made something). */
  readonly status?: number
  /** A field of the request's body that is an input of another name: { name: "new_name" } for a rename, whose path has the old one. */
  readonly body?: Readonly<Record<string, string>>
}

/** What an operation is run with. */
export interface OpContext {
  /** What the server it runs in gives it (server.ts makes it; tests make their own). */
  readonly kit: Kit
  /** Who asked: a REST request's sign-in, or the person an MCP token names. */
  readonly asked: Asked
  /** A line of what it is doing, for a client that shows progress (an `sbx up` takes a minute). */
  readonly progress?: (message: string) => void
  /** Whoever asked went away. */
  readonly signal?: AbortSignal
}

/** An operation that did not work, with the HTTP status that says why (400: the input; 403: not theirs; 404: nothing there). */
export class OpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** For HTTP, a document of its own instead of { error } (what was changed before it failed). */
    readonly body?: Record<string, unknown>,
  ) {
    super(message)
  }
}

/**
 * A list an operation answers: `items`, the field of its output that is the list; `key`, the
 * fields that tell an item from every other (together); `text`, those a filter looks in; `order`
 * "given" for a list whose order is fixed and means something (a history, the newest first), which
 * is kept instead of the keys' order.
 */
export interface ListOf {
  readonly items: string
  readonly key: ReadonlyArray<string>
  readonly text: ReadonlyArray<string>
  readonly order?: "given"
}

export interface Operation<I = Record<string, unknown>, O = unknown> {
  /** snake_case, unique: the MCP tool's name and code mode's `sbx.<name>`. */
  readonly name: string
  /** For people: "Create or wake a sandbox". */
  readonly title: string
  /** For a model choosing what to call: what it does, when to use it, what it gives back. */
  readonly description: string
  /** Where it is listed: "sandboxes", "profiles", "team", "board", "telemetry", "dashboard", "control", or a plugin's id. */
  readonly group: string
  /** JSON Schema of its input: always an object. */
  readonly input: JsonSchema
  /** JSON Schema of what it gives back: always an object (MCP's structured content). */
  readonly output: JsonSchema
  readonly effect: Effect
  /** Doing it again with the same input changes nothing more. */
  readonly idempotent?: boolean
  /** It reaches outside sbx: a sandbox provider, GitHub, a sandbox itself. */
  readonly openWorld?: boolean
  /** It may take minutes (a sandbox made or woken): a client is sent progress while it runs. */
  readonly long?: boolean
  /** Its own HTTP routes, besides POST /v1/call and MCP. */
  readonly http?: ReadonlyArray<HttpBinding>
  /** Only where nobody signs in (a machine's own control plane): it is about that machine. */
  readonly localOnly?: boolean
  /**
   * It answers a list (`items`, a field of its output that is an array): over MCP it takes
   * `limit`, `cursor` and `filter` and answers one page with `nextCursor` (control/mcp/answers.ts).
   * `key` names the fields that tell an item from the others; `text`, those a filter looks in.
   */
  readonly list?: ListOf
  /** Which profiles have it, for one a profile's plugins or providers add; undefined: every one. */
  readonly profiles?: ReadonlyArray<string>
  readonly run: (ctx: OpContext, input: I) => Promise<O>
}

/** An object schema, with `required` worked out from which properties are. */
export const object = (properties: Record<string, JsonSchema>, required: ReadonlyArray<string> = [], more: JsonSchema = {}): JsonSchema => ({
  type: "object",
  properties,
  ...(required.length ? { required: [...required] } : {}),
  additionalProperties: false,
  ...more,
})

/** An object schema whose properties are as said, and which may have more (what sbx prints grows). */
export const open = (properties: Record<string, JsonSchema>, required: ReadonlyArray<string> = [], description?: string): JsonSchema => ({
  type: "object",
  ...(description ? { description } : {}),
  properties,
  ...(required.length ? { required: [...required] } : {}),
})

/** Extend an open object schema with more properties, keeping its required fields. */
export const extend = (base: JsonSchema, properties: Record<string, JsonSchema>, required: ReadonlyArray<string> = [], description?: string): JsonSchema =>
  open(
    { ...((base.properties as Record<string, JsonSchema> | undefined) ?? {}), ...properties },
    [...new Set([...((base.required as ReadonlyArray<string> | undefined) ?? []), ...required])],
    description ?? (typeof base.description === "string" ? base.description : undefined),
  )

export const str = (description: string, more: JsonSchema = {}): JsonSchema => ({ type: "string", description, ...more })
export const int = (description: string, more: JsonSchema = {}): JsonSchema => ({ type: "integer", description, ...more })
export const num = (description: string, more: JsonSchema = {}): JsonSchema => ({ type: "number", description, ...more })
export const bool = (description: string): JsonSchema => ({ type: "boolean", description })
export const list = (items: JsonSchema, description: string): JsonSchema => ({ type: "array", items, description })
export const any = (description: string): JsonSchema => ({ description })
export const nullable = (schema: JsonSchema): JsonSchema => ({ anyOf: [schema, { type: "null" }] })

/** The input every operation in a profile takes: which profile. */
export const PROFILE_PARAM: JsonSchema = str("Which profile to act in (`profile_ls` lists them). Without it, the control plane's default profile.")
