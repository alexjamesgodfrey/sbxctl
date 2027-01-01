/**
 * The rules that keep the control plane's API one list (`bun run lint`, scripts/lint.ts; a test runs
 * them too). What they hold:
 *
 *   1. A route of `sbx serve` is an operation (api/), whose HTTP route and MCP tool are made from
 *      it. One written by hand in server.ts or gateway.ts is refused, unless it is a way in that
 *      carries what an operation can't, named in TRANSPORT_ROUTES with the reason.
 *   2. Every command of the command table is an operation, or is in NOT_OPERATIONS with the reason;
 *      and every one that is has its output described (command-docs.ts).
 *   3. Every operation can be called by a model without guessing: a name a tool may have (letters,
 *      digits and underscores, at most 64), a description, an object for its input with each field
 *      described, an object for its output that is never closed (sbx's documents grow), and no
 *      route that another has too.
 *   4. Lists page one way, for code that loops over them (control/mcp/answers.ts): an operation
 *      of sbx's own that lists (`ls`, `*_ls`) says so (`list`), the field it lists is an array of
 *      its output and its key fields are the items' own; and none takes or answers a `cursor` of
 *      its own. The board's operations page as the board does (`after`, `next`), and a plugin's
 *      command may page itself (`sessions ls`: `limit`, `offset`) or say it lists (PluginCommand
 *      `list`, with its `output`).
 */
import { COMMANDS } from "../../commands.ts"
import { commandOperations, NOT_OPERATIONS } from "./commands.ts"
import { COMMAND_DOCS } from "./command-docs.ts"
import type { JsonSchema, Operation } from "./operation.ts"

/**
 * The ways in to `sbx serve` that are not operations, each with why. A route written by hand that
 * is not here fails the lint: make it an operation instead (src/control/api), and it is an HTTP
 * route, an MCP tool and a code-mode function at once.
 */
export const TRANSPORT_ROUTES: Readonly<Record<string, string>> = {
  "/healthz": "a load balancer's check that the process answers",
  "/mcp": "the MCP server itself (control/mcp/server.ts): every operation as a tool (or, with ?mode=code, in code mode)",
  "/oauth/*": "the OAuth server MCP clients sign people in with (control/mcp/oauth.ts)",
  "/.well-known/oauth-*": "OAuth metadata: where an MCP client finds the OAuth server",
  "/v1/marks.json": "the static icon bundle for clients without dashboard cookies, with public caching and CORS",
  "/v1/openapi.json": "the document of the REST API, made from the operations",
  "/v1/auth/start": "a browser's sign-in at the profiles' issuer (the gateway's, the dashboard's, MCP clients')",
  "/v1/auth/callback": "the issuer's answer to that sign-in",
  "/v1/claim": "the setup code of a control plane that has no one yet: whoever gives it is nobody there, so it can't be an operation, which each has a caller (control/server.ts, claim)",
  "/dashboard": "the dashboard's page, for a browser",
  "/dashboard/": "the dashboard's pages, for a browser",
  "/dashboard/sign-out": "a browser's sign-out of the dashboard",
  "/dashboard/api/": "the dashboard's operations (dashboard_*) for the browser signed in to its page, with its cookie",
  "/dashboard/sign-in": "a browser's device sign-in for the dashboard (a control plane without a browser client)",
  "/dashboard/poll": "the same sign-in, waited on",
  "/dashboard/assets/": "the dashboard page's fonts, scripts and pictures",
  "/dashboard/workspace/": "the dashboard page's own calls, with its cookie: the profile and team operations (routed to them), and what only the page shows (a release to update to, the repos of each profile)",
  "/v1/hooks/{id}": "where a webhook arrives (control/webhooks.ts): sent by a service that is nobody here, signed its own way over the bytes of the body; webhooks are made and read by the webhook_* operations",
  "/v1/carry/{id}": "a WebSocket this process carries to a sandbox's port (`connect` makes one)",
  "/.well-known/openid-configuration": "the control plane as an OpenID Connect issuer of sandbox identities: the document a service that trusts it reads (control/sandbox-identity.ts), public and cached",
  "/.well-known/jwks.json": "the keys sandbox identity tokens are signed with, for that service to check them",
  "/v1/telemetry/report": "what a sandbox reports of itself, with its own token (not a person's)",
  "/v1/sandbox/identity-token": "a sandbox's identity token, asked for by its edge sidecar with the edge's own token (not a person's, not the sandbox's)",
  "/v1/sandbox/secrets": "a sandbox's secrets from the one store of them, fetched by its edge sidecar with the edge's own token, which names them: never an operation, which people and models call, since no person is handed a secret",
  "/v1/board/{profile}/*": "a profile's board as the board serves it (its own clients, sandboxes' tokens); its operations are the board_* ones, made from its OpenAPI document",
  "/v1/call": "any command by its words, to its end (each command is an operation of its own too)",
  "/v1/run": "any command by its words, streamed as it runs",
  "/v1/files": "raw streaming binary file upload and download (PUT/GET) with arbitrary byte lengths and application/octet-stream payloads",
}

const template = (path: string) => path.replace(/\{[^}]+\}/g, "{x}")

/** The hand-written routes of a source file: paths compared with `path`, and patterns run on it. */
export const handRoutes = (source: string): string[] => {
  const found: string[] = []
  for (const match of source.matchAll(/\bpath\s*(?:===|!==)\s*"([^"]+)"|\bpath\.startsWith\("([^"]+)"\)/g)) found.push(match[1] ?? match[2]!)
  for (const match of source.matchAll(/\/\^((?:\\.|[^/\n])+)\$\/\.(?:exec|test)\(path\)/g)) {
    // A pattern as a route: /^\/v1\/board\/([^/]+)(\/.*)?$/ is /v1/board/{x}/*.
    found.push(match[1]!.replace(/\(\\\/\.\*\)\?/g, "/*").replace(/\((?:\\.|[^)])*\)/g, "{x}").replace(/\\/g, ""))
  }
  return [...new Set(found)]
}

const walk = (schema: JsonSchema, visit: (schema: Record<string, unknown>, at: string) => void, at = "") => {
  if (!schema || typeof schema !== "object") return
  const s = schema as Record<string, unknown>
  visit(s, at)
  for (const [key, value] of Object.entries((s.properties ?? {}) as Record<string, JsonSchema>)) walk(value, visit, `${at}.${key}`)
  if (s.items && typeof s.items === "object") walk(s.items as JsonSchema, visit, `${at}[]`)
  if (s.additionalProperties && typeof s.additionalProperties === "object") walk(s.additionalProperties as JsonSchema, visit, `${at}{}`)
  for (const key of ["anyOf", "oneOf", "allOf"]) if (Array.isArray(s[key])) for (const one of s[key] as JsonSchema[]) walk(one, visit, at)
}

/** What is wrong with the API, in words; none when nothing is. */
export const lintApi = (ops: ReadonlyArray<Operation>, sources: Readonly<Record<string, string>>): string[] => {
  const problems: string[] = []
  // 1. Routes by hand.
  const transport = new Set(Object.keys(TRANSPORT_ROUTES).map(template))
  for (const [file, source] of Object.entries(sources)) {
    for (const route of handRoutes(source)) {
      if (!transport.has(template(route))) problems.push(`${file}: the route ${route} is written by hand: make it an operation (src/control/api), or name it in TRANSPORT_ROUTES (src/control/api/lint.ts) with why it can't be one`)
    }
  }
  // 2. Commands.
  const names = new Set(COMMANDS.map((info) => info.name))
  for (const name of Object.keys(NOT_OPERATIONS)) if (!names.has(name)) problems.push(`NOT_OPERATIONS names "${name}", which is no command`)
  for (const op of commandOperations()) {
    const info = COMMANDS.find((one) => one.name.replace(/[^A-Za-z0-9]+/g, "_").toLowerCase() === op.name)
    if (info && !COMMAND_DOCS[info.name]?.output) problems.push(`the command ${info.name} has no output in COMMAND_DOCS (src/control/api/command-docs.ts): say what its --json prints`)
  }
  for (const name of Object.keys(COMMAND_DOCS)) if (!names.has(name)) problems.push(`COMMAND_DOCS describes "${name}", which is no command`)
  // 3. Operations.
  const seen = new Set<string>()
  const routes = new Map<string, string>()
  for (const op of ops) {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(op.name)) problems.push(`${op.name}: an operation's name is lowercase letters, digits and underscores, at most 64 (it is a tool's name)`)
    if (seen.has(op.name)) problems.push(`${op.name}: two operations have this name`)
    seen.add(op.name)
    if (!op.description.trim() || !op.title.trim()) problems.push(`${op.name}: an operation says what it does (title, description)`)
    if (op.input.type !== "object") problems.push(`${op.name}: its input is an object`)
    if (op.output.type !== "object") problems.push(`${op.name}: its output is an object (MCP's structured content is one)`)
    for (const [key, schema] of Object.entries((op.input.properties ?? {}) as Record<string, Record<string, unknown>>)) {
      if (!schema?.description) problems.push(`${op.name}: input.${key} has no description`)
    }
    walk(op.output, (schema, at) => {
      if (schema.additionalProperties === false) problems.push(`${op.name}: output${at || ""} is closed (additionalProperties: false): sbx's documents grow, so an output is never closed`)
    })
    // 4. Lists.
    if (op.group !== "board") {
      if ((op.name === "ls" || op.name.endsWith("_ls")) && !op.list && !op.profiles) problems.push(`${op.name}: it lists, so it says what (list: { items, key, text }) and MCP gives it in pages`)
      const outputs = (op.output.properties ?? {}) as Record<string, Record<string, unknown>>
      if ("cursor" in outputs || "nextCursor" in outputs) problems.push(`${op.name}: its output names a cursor of its own: a list pages with \`list\` (nextCursor is MCP's)`)
      if ("cursor" in ((op.input.properties ?? {}) as object) && !op.profiles) problems.push(`${op.name}: it takes a cursor of its own: a list pages with \`list\` (cursor is MCP's)`)
      if (op.list) {
        const items = outputs[op.list.items]
        if (items?.type !== "array") problems.push(`${op.name}: list.items "${op.list.items}" is not an array of its output`)
        const fields = ((items?.items as Record<string, unknown> | undefined)?.properties ?? {}) as Record<string, unknown>
        for (const key of op.list.key) if (Object.keys(fields).length && !(key in fields)) problems.push(`${op.name}: list.key "${key}" is not a field of its items`)
      }
    }
    for (const binding of op.http ?? []) {
      if (!binding.path.startsWith("/v1")) problems.push(`${op.name}: its route ${binding.path} is under /v1`)
      const key = `${binding.method} ${template(binding.path)}`
      if (routes.has(key)) problems.push(`${op.name}: ${key} is ${routes.get(key)}'s route too`)
      routes.set(key, op.name)
      if (transport.has(template(binding.path))) problems.push(`${op.name}: ${binding.path} is a transport route too`)
    }
  }
  return problems
}
