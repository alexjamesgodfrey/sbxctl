/**
 * The control plane's API, as one list of operations (operation.ts says what one is). Everything
 * that serves it is made from this list: the HTTP routes that have one of their own (`routeOf`),
 * the MCP server's tools and code mode's `sbx.*` functions (control/mcp). To add to the API, add an
 * operation here (or a command to the table, or a command to a plugin, which become ones), never a
 * route by hand: `bun run lint` refuses one (scripts/lint.ts).
 *
 * Which operations there are depends on what is served: the commands of the profiles' plugins and
 * providers, a board where a profile has one, and, where nobody signs in (a machine's own control
 * plane, on loopback), the commands that are about that machine.
 */
import type { PluginCommand } from "../../core/plugin.ts"
import { profileRunOperations } from "./profile-runs.ts"
import { boardOperations } from "./board.ts"
import { commandOperations, NOT_OPERATIONS, pluginOperations } from "./commands.ts"
import { OpError, type HttpBinding, type JsonSchema, type Operation } from "./operation.ts"
import { COMMAND_ROUTES, resourceOperations } from "./resources.ts"

export { NOT_OPERATIONS }
export * from "./operation.ts"
export type { CommandDone, Kit } from "./kit.ts"

export interface Served {
  /** Whether people sign in (a team's control plane), or it is a machine's own on loopback. */
  readonly signsIn: boolean
  /** The commands the served profiles' plugins and providers add, and which profiles have each. */
  readonly pluginCommands: ReadonlyArray<{ readonly plugin: string; readonly command: PluginCommand; readonly profiles: ReadonlyArray<string> }>
  /** The profiles that have a board, and the board's OpenAPI document. */
  readonly boards?: { readonly profiles: ReadonlyArray<string>; readonly openapi: unknown }
}

/** Every operation, for what is served: unique names, in a fixed order. */
export const operations = (served: Served): Operation[] => {
  const made = new Map<string, Operation>()
  const add = (op: Operation) => {
    if (!made.has(op.name)) made.set(op.name, op)
  }
  // The control plane's own first: one of a command's name (`commands`) is that command, as the API has it.
  for (const op of resourceOperations()) add(op)
  for (const op of profileRunOperations()) add(op)
  for (const op of commandOperations()) add(COMMAND_ROUTES[op.name] ? { ...op, http: COMMAND_ROUTES[op.name] } : op)
  // A board's own operations before a plugin's command of the same name, which does the same through it.
  if (served.boards?.profiles.length) for (const op of boardOperations(served.boards.openapi as never, served.boards.profiles)) add(op)
  for (const op of pluginOperations(served.pluginCommands)) add(op)
  return [...made.values()].filter((op) => !(served.signsIn && op.localOnly))
}

/** A route of an operation, ready to match a request's path. */
interface Route {
  readonly op: Operation
  readonly binding: HttpBinding
  readonly pattern: RegExp
  readonly params: ReadonlyArray<string>
}

const routesCache = new WeakMap<ReadonlyArray<Operation>, ReadonlyArray<Route>>()
const routesOf = (ops: ReadonlyArray<Operation>): ReadonlyArray<Route> => {
  let routes = routesCache.get(ops)
  if (!routes) {
    routes = ops.flatMap((op) =>
      (op.http ?? []).map((binding) => {
        const params: string[] = []
        const pattern = new RegExp(`^${binding.path.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\\?\{([^}]+)\\?\}/g, (_, name: string) => (params.push(name), "([^/]+)"))}$`)
        return { op, binding, pattern, params }
      }),
    )
    routesCache.set(ops, routes)
  }
  return routes
}

/** The operation a request's method and path are, with its path's parameters; or the methods the path takes. */
export const routeOf = (ops: ReadonlyArray<Operation>, method: string, path: string): { readonly op: Operation; readonly binding: HttpBinding; readonly params: Record<string, string> } | { readonly allowed: ReadonlyArray<string> } | undefined => {
  const allowed: string[] = []
  for (const route of routesOf(ops)) {
    const found = route.pattern.exec(path)
    if (!found) continue
    if (route.binding.method !== method) {
      allowed.push(route.binding.method)
      continue
    }
    let params: Record<string, string>
    try {
      params = Object.fromEntries(route.params.map((name, i) => [name, decodeURIComponent(found[i + 1]!)]))
    } catch {
      throw new OpError(400, `${path} is not a path this takes`)
    }
    return { op: route.op, binding: route.binding, params }
  }
  return allowed.length ? { allowed } : undefined
}

/** A query parameter's value, as the input's schema has it: a number, a boolean, a list. */
const typed = (schema: JsonSchema | undefined, values: string[]): unknown => {
  const type = schema?.type
  const one = values[values.length - 1]!
  if (type === "array") return values.flatMap((value) => value.split(",")).filter(Boolean).map((value) => typed(schema?.items as JsonSchema | undefined, [value]))
  if (type === "integer" || type === "number") {
    const number = Number(one)
    if (!Number.isFinite(number)) throw new OpError(400, `${one} is not a number`)
    return number
  }
  if (type === "boolean") {
    if (/^(1|true|yes)$/i.test(one)) return true
    if (/^(0|false|no)$/i.test(one)) return false
    throw new OpError(400, `${one} is not true or false`)
  }
  return one
}

/** An operation's input from an HTTP request: its path's parameters, and its query (GET, DELETE) or its JSON body. */
export const inputOf = async (op: Operation, binding: HttpBinding, params: Record<string, string>, request: Request, url: URL): Promise<Record<string, unknown>> => {
  const properties = (op.input.properties ?? {}) as Record<string, JsonSchema>
  const input: Record<string, unknown> = {}
  if (binding.method === "GET" || binding.method === "DELETE") {
    for (const key of new Set(url.searchParams.keys())) {
      // A query parameter the operation does not take is left out, as a web server does.
      if (!(key in properties)) continue
      input[key] = typed(properties[key], url.searchParams.getAll(key))
    }
  } else {
    const raw = await request.text()
    if (raw.trim()) {
      let body: unknown
      try {
        body = JSON.parse(raw)
      } catch {
        throw new OpError(400, "the request is a JSON object")
      }
      if (typeof body !== "object" || body === null || Array.isArray(body)) throw new OpError(400, "the request is a JSON object")
      for (const [key, value] of Object.entries(body)) {
        const named = binding.body?.[key] ?? key
        // A field the operation does not take is left out, as before the routes were operations.
        if (named in properties) input[named] = value
      }
    }
    // The profile a request names in its query counts too (`?profile=`).
    const profile = url.searchParams.get("profile")
    if (profile && input.profile === undefined && "profile" in properties) input.profile = profile
  }
  return { ...input, ...params }
}
