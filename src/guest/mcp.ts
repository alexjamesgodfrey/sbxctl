/**
 * `sbx mcp`: the sandbox's sbx as an MCP server on stdio, for agents that look for tools there
 * rather than run commands. It adds nothing: each tool is one of `sbx sessions search|ls|show`,
 * answered with the same document `--json` prints.
 */
import { createInterface } from "node:readline"
import { sessionsList, sessionsSearch, sessionsShow, type Filter } from "./sessions.ts"

const FILTER_PROPS = {
  repo: { type: "string", description: "only this repo's (owner/name)" },
  person: { type: "string", description: "only this person's (their GitHub name)" },
  sandbox: { type: "string", description: "only this sandbox's" },
  harness: { type: "string", description: "only this harness's: claude, codex, opencode, antigravity, t3" },
  branch: { type: "string", description: "only those made on this branch" },
  since: { type: "string", description: "only those changed since: an ISO time, or 30m, 2h, 7d" },
  limit: { type: "integer", description: "at most this many (default 20, at most 100)" },
} as const

export const TOOLS = [
  {
    name: "search_sessions",
    description:
      "Search the coding-agent sessions kept for this profile: every sandbox, harness and person, this one's too. Use it to find earlier work on a problem, what someone tried, why something was done. Answers the best matches first, each with a snippet; read one with read_session. Same as `sbx sessions search QUERY --json`.",
    inputSchema: { type: "object", properties: { query: { type: "string", description: "words to look for; \"a phrase\" in quotes, -word to leave out" }, ...FILTER_PROPS }, required: ["query"] },
  },
  {
    name: "list_sessions",
    description: "List the kept sessions, newest first, narrowed by repo, person, sandbox, harness or branch. Same as `sbx sessions ls --json`.",
    inputSchema: { type: "object", properties: FILTER_PROPS },
  },
  {
    name: "read_session",
    description: "Read one kept session's transcript, by its id or the start of it (as search_sessions and list_sessions give it). Same as `sbx sessions show ID --json`.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        sandbox: FILTER_PROPS.sandbox,
        harness: FILTER_PROPS.harness,
        max_chars: { type: "integer", description: "at most this much of the transcript (default 60000)" },
      },
      required: ["id"],
    },
  },
]

const filterOf = (args: Record<string, unknown>): Filter => Object.fromEntries(["repo", "person", "sandbox", "harness", "branch", "since"].flatMap((k) => (typeof args[k] === "string" && args[k] ? [[k, args[k]]] : [])))
const limitOf = (args: Record<string, unknown>) => (args.limit === undefined ? undefined : String(args.limit))

export const callTool = async (name: string, args: Record<string, unknown>): Promise<unknown> => {
  if (name === "search_sessions") return sessionsSearch(String(args.query ?? ""), filterOf(args), limitOf(args))
  if (name === "list_sessions") return sessionsList(filterOf(args), limitOf(args))
  if (name === "read_session") {
    const sandbox = typeof args.sandbox === "string" ? args.sandbox : undefined
    const harness = typeof args.harness === "string" ? args.harness : undefined
    return sessionsShow(String(args.id ?? ""), { ...(sandbox ? { sandbox } : {}), ...(harness ? { harness } : {}), maxChars: String(args.max_chars ?? 60_000) })
  }
  throw new Error(`no tool ${JSON.stringify(name)}: search_sessions, list_sessions, read_session`)
}

/** One JSON-RPC request, answered; null for a notification. */
export const answer = async (request: { id?: unknown; method?: unknown; params?: Record<string, unknown> }): Promise<Record<string, unknown> | null> => {
  const { id, method } = request
  const params = request.params ?? {}
  const reply = (result: unknown) => ({ jsonrpc: "2.0", id, result })
  if (method === "initialize") return reply({ protocolVersion: typeof params.protocolVersion === "string" ? params.protocolVersion : "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "sbx-sessions", version: "2" } })
  if (method === "tools/list") return reply({ tools: TOOLS })
  if (method === "tools/call") {
    try {
      const result = await callTool(String(params.name ?? ""), (params.arguments ?? {}) as Record<string, unknown>)
      return reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }] })
    } catch (cause) {
      return reply({ content: [{ type: "text", text: cause instanceof Error ? cause.message : String(cause) }], isError: true })
    }
  }
  if (method === "ping") return reply({})
  if (id === undefined || id === null) return null
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `no method ${String(method)}` } }
}

export const mcp = async (): Promise<void> => {
  const lines = createInterface({ input: process.stdin })
  for await (const line of lines) {
    if (!line.trim()) continue
    let request: Parameters<typeof answer>[0]
    try {
      request = JSON.parse(line) as Parameters<typeof answer>[0]
    } catch {
      process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "not JSON" } })}\n`)
      continue
    }
    const out = await answer(request)
    if (out) process.stdout.write(`${JSON.stringify(out)}\n`)
  }
}
