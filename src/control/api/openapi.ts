/**
 * The control plane's REST API as an OpenAPI 3.1 document (GET /v1/openapi.json), made from the
 * same operations as its routes and its MCP tools: what each route takes and gives back, and the
 * MCP endpoint next to them. Nothing in it is written by hand but the ways in that are not
 * operations (POST /v1/call and /v1/run: any command by its words).
 */
import type { JsonSchema, Operation } from "./operation.ts"

const ERROR: JsonSchema = { type: "object", properties: { error: { type: "string", description: "what went wrong, and what to do instead" } }, required: ["error"] }

export const openapiOf = (ops: ReadonlyArray<Operation>, origin: string, version: string, only?: string): Record<string, unknown> => {
  const paths: Record<string, Record<string, unknown>> = {}
  for (const op of ops) {
    for (const binding of op.http ?? []) {
      const properties = (op.input.properties ?? {}) as Record<string, JsonSchema>
      const required = new Set((op.input.required ?? []) as string[])
      const inPath = [...binding.path.matchAll(/\{([^}]+)\}/g)].map((found) => found[1]!)
      const query = binding.method === "GET" || binding.method === "DELETE"
      const parameters = [
        ...inPath.map((name) => ({ name, in: "path", required: true, schema: name === "profile" ? { type: "string", description: "the profile" } : (properties[name] ?? { type: "string" }) })),
        ...(query ? Object.entries(properties).filter(([name]) => !inPath.includes(name)).map(([name, schema]) => ({ name, in: "query", required: required.has(name), schema })) : inPath.includes("profile") ? [] : [{ name: "profile", in: "query", required: false, schema: { type: "string" }, description: "which profile (also taken in the body)" }]),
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
  paths["/v1/hooks/{id}"] = {
    post: {
      operationId: "hook",
      summary: "Send to a webhook",
      description:
        "Where a service sends: the `url` of a webhook. No sign-in: the request shows it is the service's as the webhook's `verify` says (`token`: the webhook's secret in `Authorization: Bearer SECRET`, `X-Sbx-Token: SECRET`, or bare in the webhook's `header`). The body is JSON, a form or text, 256 KiB at most. For `token` and `hmac` the event is the header `X-Event`, else the body's `event` or `type`; and with an `Idempotency-Key` the same request sent twice is done once.",
      tags: ["sandboxes"],
      security: [],
      parameters: [
        { name: "id", in: "path", required: true, schema: { type: "string" } },
        { name: "Idempotency-Key", in: "header", required: false, schema: { type: "string" }, description: "which delivery this is" },
        { name: "X-Event", in: "header", required: false, schema: { type: "string" }, description: "which event this is" },
      ],
      requestBody: { content: { "application/json": { schema: {} } } },
      responses: {
        202: { description: "written down, and done next", content: { "application/json": { schema: { type: "object", properties: { delivery: { type: "string", description: "its id in the webhook's deliveries" }, status: { type: "string" } }, required: ["delivery", "status"] } } } },
        200: { description: "nothing to do: the same delivery again (`duplicate`), or an event the webhook does not take (`status` ignored, `why`)" },
        401: { description: "not shown to be the service's" },
        403: { description: "the webhook is paused, or webhooks are off in its profile" },
        404: { description: "no such webhook" },
        413: { description: "too large" },
        429: { description: "100 are waiting already, or it has done as many as it does in an hour: `Retry-After` says when to send it again" },
      },
    },
  }
  return {
    openapi: "3.1.0",
    info: { title: "sbx control plane", version, description: `sbx's commands and the control plane's own resources. The same operations are an MCP server at ${origin}/mcp (a tool each; ${origin}/mcp?mode=code for code mode), signed in to with OAuth (${origin}/.well-known/oauth-authorization-server). This document is long: ${origin}/v1/openapi.json?only=hooks,runs has the paths with either in them.` },
    servers: [{ url: origin }],
    components: { securitySchemes: { bearer: { type: "http", scheme: "bearer", description: "a sign-in of the profiles' issuer (`sbx login`), or a token of this server's OAuth" } } },
    security: [{ bearer: [] }],
    paths: only ? Object.fromEntries(Object.entries(paths).filter(([path]) => only.split(",").some((one) => one && path.includes(one)))) : paths,
  }
}
