/**
 * The control plane's REST API as an OpenAPI 3.1 document (GET /v1/openapi.json), made from the
 * same operations as its routes and its MCP tools: what each route takes and gives back, and the
 * MCP endpoint next to them. Nothing in it is written by hand but the ways in that are not
 * operations (POST /v1/call and /v1/run: any command by its words).
 */
import type { JsonSchema, Operation } from "./operation.ts"

const ERROR: JsonSchema = { type: "object", properties: { error: { type: "string", description: "what went wrong, and what to do instead" } }, required: ["error"] }

export const openapiOf = (ops: ReadonlyArray<Operation>, origin: string, version: string): Record<string, unknown> => {
  const paths: Record<string, Record<string, unknown>> = {}
  for (const op of ops) {
    for (const binding of op.http ?? []) {
      const properties = (op.input.properties ?? {}) as Record<string, JsonSchema>
      const required = new Set((op.input.required ?? []) as string[])
      const inPath = [...binding.path.matchAll(/\{([^}]+)\}/g)].map((found) => found[1]!)
      const query = binding.method === "GET" || binding.method === "DELETE"
      const parameters = [
        ...inPath.map((name) => ({ name, in: "path", required: true, schema: properties[name] ?? { type: "string" } })),
        ...(query ? Object.entries(properties).filter(([name]) => !inPath.includes(name)).map(([name, schema]) => ({ name, in: "query", required: required.has(name), schema })) : [{ name: "profile", in: "query", required: false, schema: { type: "string" }, description: "which profile (also taken in the body)" }]),
      ]
      const body = query
        ? undefined
        : {
            required: [...required].some((name) => !inPath.includes(name)),
            content: { "application/json": { schema: { ...op.input, properties: Object.fromEntries(Object.entries(properties).filter(([name]) => !inPath.includes(name))), required: [...required].filter((name) => !inPath.includes(name)) } } },
          }
      ;(paths[binding.path] ??= {})[binding.method.toLowerCase()] = {
        operationId: op.name,
        summary: op.title,
        description: op.description,
        tags: [op.group],
        parameters,
        ...(body ? { requestBody: body } : {}),
        responses: {
          [String(binding.status ?? 200)]: { description: op.title, content: { "application/json": { schema: op.output } } },
          default: { description: "it did not work", content: { "application/json": { schema: ERROR } } },
        },
        "x-mcp-tool": op.name,
        "x-effect": op.effect,
      }
    }
  }
  const command = {
    type: "object",
    properties: {
      profile: { type: "string", description: "which profile" },
      argv: { type: "array", items: { type: "string" }, description: "what follows `sbx` on a command line" },
      command: { type: "string", description: "or the command's words, with args and options" },
      args: { type: "array", items: { type: "string" } },
      options: { type: "object" },
      stdin: { type: "string" },
    },
  }
  paths["/v1/call"] = { post: { operationId: "call", summary: "Any command, to its end", description: "Any sbx command by its words, as the signed-in person: what it printed, and its document. Each command is also an operation of its own (see x-mcp-tool).", requestBody: { content: { "application/json": { schema: command } } }, responses: { 200: { description: "how it ended", content: { "application/json": { schema: { type: "object", properties: { exit: { type: "integer" }, stdout: { type: "string" }, stderr: { type: "string" }, document: {} } } } } } } } }
  paths["/v1/run"] = { post: { operationId: "run_streamed", summary: "Any command, as it runs", description: "The same, answered as it runs: a line of JSON for each piece it prints ({ out } or { err }) and one for how it ended ({ exit }).", requestBody: { content: { "application/json": { schema: command } } }, responses: { 200: { description: "newline-delimited JSON", content: { "application/x-ndjson": {} } } } } }
  return {
    openapi: "3.1.0",
    info: { title: "sbx control plane", version, description: `sbx's commands and the control plane's own resources. The same operations are an MCP server at ${origin}/mcp (code mode; ${origin}/mcp?mode=tools for a tool each), signed in to with OAuth (${origin}/.well-known/oauth-authorization-server).` },
    servers: [{ url: origin }],
    components: { securitySchemes: { bearer: { type: "http", scheme: "bearer", description: "a sign-in of the profiles' issuer (`sbx login`), or a token of this server's OAuth" } } },
    security: [{ bearer: [] }],
    paths,
  }
}
