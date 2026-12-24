/**
 * The control plane's MCP server (src/control/mcp) and the OAuth server its clients sign people in
 * with, against the real `sbx serve` on a loopback port: both eras of MCP (an `initialize` and a
 * request that carries its version), code mode and a tool for each operation, the official SDK's
 * clients of both eras, and a person signing an app in (registration, their browser's sign-in,
 * their consent, PKCE, refresh tokens that change, a token exchanged for one).
 *
 * What the server starts for a command is a stand-in for `sbx` that says what it was asked and as
 * whom; the issuer people sign in at is a stand-in in this process. Nothing leaves the machine.
 */
import { peopleOf } from "./people.ts"
import { afterAll, describe, expect, test } from "bun:test"
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-mcp-server-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_CONTROL_PUBLIC_URL
mkdirSync(process.env.SBX_CONFIG_DIR, { recursive: true })
const { serve } = await import("../src/control/server.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { SESSION_COOKIE } = await import("../src/control/gateway.ts")
const { oauth, privateAddress } = await import("../src/control/mcp/oauth.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// ---------------------------------------------------------------- an issuer, in this process

const subtle = crypto.subtle as unknown as {
  generateKey: (algorithm: unknown, extractable: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
  exportKey: (format: "jwk", key: unknown) => Promise<Record<string, unknown>>
  sign: (algorithm: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
}
const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
const b64 = (data: string | Uint8Array) => Buffer.from(data as Uint8Array).toString("base64url")
let issuerOrigin = ""
const codes = new Map<string, { email: string; nonce: string; aud: string }>()
const issuer = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: (request) => {
    const url = new URL(request.url)
    const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { "content-type": "application/json" } })
    if (url.pathname === "/.well-known/openid-configuration") return json({ issuer: issuerOrigin, jwks_uri: `${issuerOrigin}/jwks`, authorization_endpoint: `${issuerOrigin}/authorize`, token_endpoint: `${issuerOrigin}/token` })
    if (url.pathname === "/jwks") return json({ keys: [jwk] })
    // A browser's sign-in, approved at once as the person the test names (`as`).
    if (url.pathname === "/authorize") {
      const code = crypto.randomUUID()
      codes.set(code, { email: url.searchParams.get("as") ?? "", nonce: url.searchParams.get("nonce") ?? "", aud: url.searchParams.get("client_id") ?? "" })
      const back = new URL(url.searchParams.get("redirect_uri")!)
      back.searchParams.set("code", code)
      back.searchParams.set("state", url.searchParams.get("state") ?? "")
      return new Response(null, { status: 302, headers: { location: back.toString() } })
    }
    if (url.pathname === "/token") {
      return request.text().then(async (raw) => {
        const kept = codes.get(new URLSearchParams(raw).get("code") ?? "")
        if (!kept) return json({ error: "invalid_grant" })
        return json({ id_token: await idToken(kept.email, kept.aud, { nonce: kept.nonce }), access_token: "opaque", expires_in: 3600 })
      })
    }
    return new Response("not found", { status: 404 })
  },
})
issuerOrigin = `http://127.0.0.1:${issuer.port}`
afterAll(() => void issuer.stop(true))
const idToken = async (email: string, aud = "sbx", more: Record<string, unknown> = {}) => {
  const now = Math.floor(Date.now() / 1000)
  const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: issuerOrigin, aud, sub: `user-${email}`, email, email_verified: true, iat: now, exp: now + 600, ...more }))}`
  return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
}

// ---------------------------------------------------------------- a stand-in for sbx

const STUB = join(TMP, "stub.ts")
writeFileSync(
  STUB,
  `
const all = process.argv.slice(2)
let argv = all[0] === "-p" ? all.slice(2) : all
if (argv[0] === "--provider") argv = argv.slice(2)
const stdin = await Bun.stdin.text()
const said = { argv, user: process.env.SBX_USER ?? null, admin: process.env.SBX_PERSON_ADMIN === "1", stdin }
const record = (name, status, more = {}) => ({ name, profile: "own", status, kind: "dev", repo: null, branch: null, workdir: "/work/work", owner: "ada", provider: "modal", createdAt: "2026-12-01T00:00:00Z", wokeAt: null, sleptAt: null, wake: null, tags: {}, s3EnvironmentId: null, lastRun: null, ...more })
if (argv[0] === "_records") console.log(JSON.stringify({ sandboxes: [] }))
else if (argv[0] === "up") {
  process.stderr.write("sbx: making " + argv[1] + "\\n")
  await Bun.sleep(50)
  process.stderr.write("sbx: " + argv[1] + " ready in 0s\\n")
  console.log(JSON.stringify({ sandbox: record(argv[1], "awake"), urls: [], said }))
} else if (argv[0] === "rm" && argv.includes("nope")) {
  process.stderr.write("sbx: there is no sandbox nope\\n")
  process.exit(1)
} else if (argv[0] === "image" && argv[1] === "build") {
  process.stderr.write("sbx: building image\\n")
  await Bun.sleep(20)
  console.log(JSON.stringify({ image: "modal/aaaaaa/im-built", provider: "modal", base: "python:3.12-slim-trixie", layers: ["base"], seconds: 1, said }))
} else if (argv[0] === "image" && argv[1] === "bake") {
  process.stderr.write("sbx: baking image\\n")
  await Bun.sleep(20)
  console.log(JSON.stringify({ image: "modal/aaaaaa/im-baked", provider: "modal", base: "python:3.12-slim-trixie", layers: ["base"], repo: "https://github.com/acme/web", branch: "main", repos: [], seconds: 2, said }))
} else if (argv[0] === "ls") console.log(JSON.stringify({ sandboxes: argv.includes("--tag=many") ? ["web", "api", "worker", "search", "docs"].map((name) => record(name, name === "web" ? "awake" : "asleep", { tags: { team: name === "search" ? "search" : "core" } })) : [record("api", "asleep")], said }))
else console.log(JSON.stringify({ said }))
`,
)
const SELF = [process.execPath, STUB]

// ---------------------------------------------------------------- the servers

/** A machine's own control plane: loopback, nobody signs in. */
const localConfig = join(TMP, "local.toml")
writeFileSync(localConfig, ['default_profile = "own"', "[profiles.own]", 'provider = "modal"', "[profiles.own.modal]", 'profile = "x"', "[profiles.own.ssh]", "enabled = true", "[profiles.own.image]", "enabled = true"].join("\n"))
const local = serve({ root: tomlRoot(localConfig), host: "127.0.0.1", port: 0, say: () => {}, self: SELF, wakeEveryMs: 0 })
afterAll(() => local.stop())
const LOCAL = `http://127.0.0.1:${local.server.port}`

/** A team's: people sign in at the issuer; its browser sign-in is at sbx.test. */
const teamConfig = join(TMP, "team.toml")
writeFileSync(
  teamConfig,
  [
    'default_profile = "team"',
    "[profiles.team]",
    'provider = "modal"',
    "[profiles.team.modal]",
    'profile = "x"',
    "[profiles.team.ssh]",
    "enabled = true",
    "[profiles.team.auth]",
    'provider = "oidc"',
    `issuer = "${issuerOrigin}"`,
    'client_id = "sbx"',
    "[profiles.team.endpoint]",
    "enabled = true",
    'command = "true"',
    "[profiles.team.gateway]",
    'domain = "sbx.test"',
    'client_id = "sbx-browser"',
  ].join("\n"),
)
const said: string[] = []
const PEOPLE = peopleOf({ ada: { admin: true }, bob: {}, cy: {} })
const team = serve({ runsDb: ":memory:", root: tomlRoot(teamConfig, { profiles: {}, people: PEOPLE }), host: "127.0.0.1", port: 0, say: (line) => void said.push(line), self: SELF, wakeEveryMs: 0 })
afterAll(() => team.stop())
const TEAM = `http://127.0.0.1:${team.server.port}`
/** As a browser or client reaches it: at its own name, over https (CloudFront, in front of it). */
const ORIGIN = "https://sbx.test"
const at = (path: string, init: RequestInit = {}) => fetch(`${TEAM}${path}`, { redirect: "manual", ...init, headers: { host: "sbx.test", ...(init.headers as Record<string, string>) } })

// ---------------------------------------------------------------- talking MCP

const LEGACY_HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-06-18" }
let ids = 0
/** One JSON-RPC request, answered as JSON or as a stream (whose last message is the answer). */
const rpc = async (url: string, method: string, params: Record<string, unknown> = {}, headers: Record<string, string> = {}): Promise<{ status: number; body: Record<string, any>; events: Array<Record<string, any>>; headers: Headers }> => {
  const response = await fetch(url, { method: "POST", headers: { ...LEGACY_HEADERS, ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: ++ids, method, params }) })
  const text = await response.text()
  if ((response.headers.get("content-type") ?? "").includes("text/event-stream")) {
    const events = text
      .split("\n\n")
      .map((block) => block.split("\n").find((line) => line.startsWith("data: ")))
      .filter((line): line is string => Boolean(line))
      .map((line) => JSON.parse(line.slice(6)))
    return { status: response.status, body: events.at(-1) ?? {}, events, headers: response.headers }
  }
  return { status: response.status, body: text ? JSON.parse(text) : {}, events: [], headers: response.headers }
}
const modern = (method: string, extra: Record<string, string> = {}) => ({ "mcp-protocol-version": "2026-07-28", "mcp-method": method, ...extra })
const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}, "io.modelcontextprotocol/clientInfo": { name: "test", version: "1" } }

describe("MCP, on a machine's own control plane", () => {
  test("legacy: initialize names a version it has, and the server who it is", async () => {
    const { body } = await rpc(`${LOCAL}/mcp`, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } })
    expect(body.result.protocolVersion).toBe("2025-06-18")
    expect(body.result.serverInfo.name).toBe("sbx")
    expect(body.result.capabilities.tools).toBeDefined()
    expect(body.result.instructions).toContain("nextCursor")
    expect(body.result.instructions.length).toBeLessThanOrEqual(1024)
    const code = await rpc(`${LOCAL}/mcp?mode=code`, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } })
    expect(code.body.result.instructions).toContain("execute")
    expect(code.body.result.instructions.length).toBeLessThanOrEqual(1024)
    const older = await rpc(`${LOCAL}/mcp`, "initialize", { protocolVersion: "2024-01-01", capabilities: {}, clientInfo: { name: "t", version: "1" } })
    expect(older.body.result.protocolVersion).toBe("2025-11-25")
  })

  test("every operation is a tool, with its schemas and what it does; code mode, asked for, is two", async () => {
    const code = (await rpc(`${LOCAL}/mcp?mode=code`, "tools/list")).body.result.tools
    expect(code.map((tool: { name: string }) => tool.name)).toEqual(["search", "execute"])
    expect(JSON.stringify(code).length).toBeLessThan(12_000)
    const tools = (await rpc(`${LOCAL}/mcp`, "tools/list")).body.result.tools as Array<Record<string, any>>
    const names = tools.map((tool) => tool.name)
    for (const name of ["up", "sleep", "rm", "ls", "run", "profile_ls", "profile_add", "me", "about", "config", "telemetry_ls", "dashboard_sandboxes", "board_post", "connect", "secret"]) expect(names).toContain(name)
    for (const tool of tools) {
      expect(tool.inputSchema.type).toBe("object")
      expect(tool.outputSchema.type).toBe("object")
      expect(typeof tool.annotations.readOnlyHint).toBe("boolean")
    }
    const rm = tools.find((tool) => tool.name === "rm")!
    expect(rm.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true })
    expect(tools.find((tool) => tool.name === "ls")!.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false })
    // No sign-in here: no scheme to name.
    expect(rm._meta).toBeUndefined()
  })

  test("a tool runs its command, as the machine's person, and answers with its document", async () => {
    const { body } = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "ls", arguments: { tag: ["team=search"] } })
    expect(body.result.isError).toBe(false)
    expect(body.result.structuredContent.sandboxes.map((one: { name: string }) => one.name)).toEqual(["api"])
    expect(body.result.structuredContent.nextCursor).toBeNull()
    expect(body.result.structuredContent.said.argv).toEqual(["ls", "--tag=team=search", "--json"])
    expect(JSON.parse(body.result.content[0].text)).toEqual(body.result.structuredContent)
  })

  test("what a tool is given is checked first, and a command that fails is the tool's error", async () => {
    const bad = (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "up", arguments: { nme: "x" } })).body.result
    expect(bad.isError).toBe(true)
    expect(bad.content[0].text).toContain("input.name: is required")
    const failed = (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "rm", arguments: { names: ["nope"] } })).body.result
    expect(failed).toMatchObject({ isError: true, content: [{ type: "text", text: "there is no sandbox nope" }] })
    const unknown = (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "launch", arguments: {} })).body
    expect(unknown.error.code).toBe(-32602)
  })

  test("a long one is a stream that shows it working, with the answer last", async () => {
    const { body, events, headers } = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "up", arguments: { name: "api" }, _meta: { progressToken: "t1" } })
    expect(headers.get("content-type")).toContain("text/event-stream")
    const progress = events.filter((event) => event.method === "notifications/progress").map((event) => event.params)
    expect(progress.map((one) => one.message)).toEqual(["making api", "api ready in 0s"])
    expect(progress.every((one) => one.progressToken === "t1")).toBe(true)
    expect(body.result.structuredContent.sandbox).toMatchObject({ name: "api", status: "awake" })
    expect(body.result.structuredContent.said.argv).toEqual(["up", "api", "--no-open", "--json"])
  })

  test("a list comes in pages: limit, cursor and filter in, nextCursor out, the same in code", async () => {
    const page = async (args: Record<string, unknown>) => (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "ls", arguments: { tag: ["many"], ...args } })).body.result
    const first = await page({ limit: 2 })
    // In the order of their keys (profile, name), whatever order the command gave them in.
    expect(first.structuredContent.sandboxes.map((one: { name: string }) => one.name)).toEqual(["api", "docs"])
    expect(first.structuredContent.nextCursor).toStartWith("c2.")
    const second = await page({ limit: 2, cursor: first.structuredContent.nextCursor })
    expect(second.structuredContent.sandboxes.map((one: { name: string }) => one.name)).toEqual(["search", "web"])
    const last = await page({ limit: 2, cursor: second.structuredContent.nextCursor })
    expect(last.structuredContent.sandboxes.map((one: { name: string }) => one.name)).toEqual(["worker"])
    expect(last.structuredContent.nextCursor).toBeNull()
    // A filter is every word, ignoring case, in the item's fields (its tags too).
    const searched = await page({ filter: "SEARCH asleep" })
    expect(searched.structuredContent.sandboxes.map((one: { name: string }) => one.name)).toEqual(["search"])
    // A cursor with another filter, or one made up, is refused.
    expect((await page({ limit: 2, cursor: first.structuredContent.nextCursor, filter: "core" })).content[0].text).toContain("another filter")
    expect((await page({ cursor: "c2.bm9wZQ" })).isError).toBe(true)
    // The tool says it pages, and its schemas have the fields.
    const tool = ((await rpc(`${LOCAL}/mcp`, "tools/list")).body.result.tools as Array<Record<string, any>>).find((one) => one.name === "ls")!
    expect(Object.keys(tool.inputSchema.properties)).toEqual(expect.arrayContaining(["limit", "cursor", "filter"]))
    expect(tool.outputSchema.required).toContain("nextCursor")
    // Code mode's functions page the same way.
    const looped = (await rpc(`${LOCAL}/mcp?mode=code`, "tools/call", { name: "execute", arguments: { code: "const names = []; let cursor; do { const p = await sbx.ls({ tag: ['many'], limit: 2, cursor }); names.push(...p.sandboxes.map((s) => s.name)); cursor = p.nextCursor } while (cursor); return names" } })).body.result
    expect(looped.structuredContent.result).toEqual(["api", "docs", "search", "web", "worker"])
  })

  test("paging keeps every item reachable: items told apart by every key field, moved between calls, with long keys", async () => {
    const { pageOf, pageRequest } = await import("../src/control/mcp/answers.ts")
    const walk = (lists: Array<Array<Record<string, unknown>>>, list: { items: string; key: string[]; text: string[] }, limit: number) => {
      const seen: string[] = []
      let cursor: string | undefined
      for (const items of lists) {
        const { request } = pageRequest({ limit, ...(cursor ? { cursor } : {}) })
        const paged = pageOf(items, list, request)
        if (paged === "stale") throw new Error("stale")
        seen.push(...(paged.page as Array<Record<string, unknown>>).map((item) => String(item.id ?? item.name)))
        cursor = paged.nextCursor ?? undefined
        if (!cursor) break
      }
      return { seen, cursor }
    }
    // Three sessions of one sandbox with the same (empty) record id, told apart by their session id.
    const sessions = ["s1", "s2", "s3"].map((sessionId) => ({ id: sessionId, sandbox: "api", source: "psp", sessionId, recordId: "" }))
    expect(walk([sessions, sessions, sessions], { items: "sessions", key: ["sandbox", "source", "sessionId", "recordId"], text: [] }, 1).seen).toEqual(["s1", "s2", "s3"])
    // An item whose own position changes between calls (it reported again) is neither lost nor repeated.
    const before = ["a", "b", "c", "d"].map((name) => ({ name }))
    const after = ["c", "a", "b", "d"].map((name) => ({ name }))
    expect(walk([before, after, after], { items: "x", key: ["name"], text: [] }, 2).seen).toEqual(["a", "b", "c", "d"])
    // Keys of any length make a cursor that is short and is taken back.
    const long = Array.from({ length: 12 }, (_, i) => ({ name: `${String(i).padStart(2, "0")}-${"x".repeat(300)}` }))
    const first = walk([long], { items: "x", key: ["name"], text: [] }, 8)
    expect(first.cursor!.length).toBeLessThan(400)
    expect(walk([long, long], { items: "x", key: ["name"], text: [] }, 8).seen).toHaveLength(12)
  })

  test("every tool's schemas compile in the MCP SDK's own validator (Claude Code's), and its answers pass it", async () => {
    const { AjvJsonSchemaValidator } = await import("@modelcontextprotocol/sdk/validation/ajv")
    const validator = new AjvJsonSchemaValidator()
    const tools = (await rpc(`${LOCAL}/mcp`, "tools/list")).body.result.tools as Array<Record<string, any>>
    for (const tool of tools) {
      expect(() => validator.getValidator(tool.inputSchema), `${tool.name} input`).not.toThrow()
      expect(() => validator.getValidator(tool.outputSchema), `${tool.name} output`).not.toThrow()
    }
    const ls = tools.find((tool) => tool.name === "ls")!
    const answer = (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "ls", arguments: { tag: ["many"], limit: 2 } })).body.result.structuredContent
    expect(validator.getValidator(ls.outputSchema)(answer)).toMatchObject({ valid: true })
  })

  test("an answer out of its declared shape is an error that says so and carries the data, never a call the client fails", async () => {
    const shaped = (await rpc(`${LOCAL}/mcp`, "tools/call", { name: "inspect", arguments: { name: "api" } })).body.result
    expect(shaped.isError).toBe(true)
    expect(shaped.structuredContent).toBeUndefined()
    const said = JSON.parse(shaped.content[0].text)
    expect(said.error).toBe("answer_shape")
    expect(said.message).toContain("answer.")
    expect(said.answer.said.argv).toEqual(["inspect", "api", "--json"])
  })

  test("search gives operations as TypeScript, and execute runs a program that calls them", async () => {
    const found = (await rpc(`${LOCAL}/mcp?mode=code`, "tools/call", { name: "search", arguments: { query: "make or wake a sandbox", limit: 3 } })).body.result
    expect(found.structuredContent.operations[0].name).toBe("up")
    expect(found.content[0].text).toContain("function up(input: {")
    expect(found.content[0].text).toContain("name: string")
    const all = (await rpc(`${LOCAL}/mcp?mode=code`, "tools/call", { name: "search", arguments: {} })).body.result
    expect(all.structuredContent.total).toBe(all.structuredContent.operations.length)
    const ran = (
      await rpc(`${LOCAL}/mcp?mode=code`, "tools/call", {
        name: "execute",
        arguments: { code: "const [list, who] = await Promise.all([sbx.ls({}), sbx.me({})]); console.log('n', list.sandboxes.length); return { names: list.sandboxes.map((s) => s.name), who: who.person }" },
      })
    ).body.result
    expect(ran.isError).toBe(false)
    expect(ran.structuredContent.result.names).toEqual(["api"])
    expect(ran.structuredContent.logs).toEqual(["n 1"])
    expect(ran.structuredContent.calls.map((call: { name: string }) => call.name).sort()).toEqual(["ls", "me"])
  })

  test("a program that fails, loops or reaches for what it has not says so", async () => {
    const call = async (code: string) => (await rpc(`${LOCAL}/mcp?mode=code`, "tools/call", { name: "execute", arguments: { code } })).body.result
    expect((await call("await sbx.rm({ names: ['nope'] })")).structuredContent.error).toContain("there is no sandbox nope")
    expect((await call("return await sbx.nope({})")).structuredContent.error).toContain("not a function")
    expect((await call("return typeof fetch + typeof require + typeof process")).structuredContent.result).toBe("undefinedundefinedundefined")
    expect((await call("return await sbx.up({})")).structuredContent.error).toContain("input.name: is required")
    const caught = await call("try { await sbx.rm({ names: ['nope'] }) } catch (e) { return 'caught: ' + e.message }")
    expect(caught.structuredContent.result).toBe("caught: there is no sandbox nope")
  }, 20_000)

  test("resources: the guide, and every operation with its schemas", async () => {
    const list = (await rpc(`${LOCAL}/mcp`, "resources/list")).body.result.resources
    expect(list.map((one: { uri: string }) => one.uri)).toEqual(["sbx://guide", "sbx://operations"])
    const guide = (await rpc(`${LOCAL}/mcp`, "resources/read", { uri: "sbx://guide" })).body.result.contents[0]
    expect(guide.text).toContain("sbx")
    const ops = JSON.parse((await rpc(`${LOCAL}/mcp`, "resources/read", { uri: "sbx://operations" })).body.result.contents[0].text)
    expect(ops.find((op: { name: string }) => op.name === "profile_ls").http).toEqual([{ method: "GET", path: "/v1/profiles" }])
  })

  test("modern: every request says its version in _meta and in the headers, and is answered as complete", async () => {
    const discover = await rpc(`${LOCAL}/mcp`, "server/discover", { _meta: META }, modern("server/discover"))
    expect(discover.body.result).toMatchObject({ resultType: "complete", supportedVersions: ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"], cacheScope: "private" })
    expect(discover.body.result._meta["io.modelcontextprotocol/serverInfo"].name).toBe("sbx")
    const list = await rpc(`${LOCAL}/mcp`, "tools/list", { _meta: META }, modern("tools/list"))
    expect(list.body.result.resultType).toBe("complete")
    expect(list.body.result.ttlMs).toBeGreaterThan(0)
    const call = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "me", arguments: {}, _meta: META }, modern("tools/call", { "mcp-name": "me" }))
    expect(call.body.result).toMatchObject({ resultType: "complete", isError: false, structuredContent: { signedIn: false } })
    // The name may come Base64-encoded.
    const encoded = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "me", arguments: {}, _meta: META }, modern("tools/call", { "mcp-name": `=?base64?${Buffer.from("me").toString("base64")}?=` }))
    expect(encoded.body.result.isError).toBe(false)
  })

  test("modern: headers that do not say what the body does, and versions it does not speak, are refused as the spec says", async () => {
    const mismatch = await rpc(`${LOCAL}/mcp`, "tools/list", { _meta: META }, modern("tools/call"))
    expect(mismatch.status).toBe(400)
    expect(mismatch.body.error.code).toBe(-32020)
    const noName = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "me", arguments: {}, _meta: META }, modern("tools/call"))
    expect(noName.body.error.code).toBe(-32020)
    const future = await rpc(`${LOCAL}/mcp`, "tools/list", { _meta: { ...META, "io.modelcontextprotocol/protocolVersion": "2030-01-01" } }, { "mcp-protocol-version": "2030-01-01", "mcp-method": "tools/list" })
    expect(future.status).toBe(400)
    expect(future.body.error).toMatchObject({ code: -32022, data: { requested: "2030-01-01" } })
    const unknown = await rpc(`${LOCAL}/mcp`, "nope/nope", { _meta: META }, modern("nope/nope"))
    expect(unknown.status).toBe(404)
    expect(unknown.body.error.code).toBe(-32601)
    const noMeta = await rpc(`${LOCAL}/mcp`, "tools/list", {}, { "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/list" })
    expect(noMeta.status).toBe(400)
  })

  test("a page elsewhere can't use it (DNS rebinding), and GET has no stream", async () => {
    const elsewhere = await fetch(`${LOCAL}/mcp`, { method: "POST", headers: { ...LEGACY_HEADERS, origin: "https://evil.example" }, body: "{}" })
    expect(elsewhere.status).toBe(403)
    const rebound = await fetch(`${LOCAL}/mcp`, { method: "POST", headers: { ...LEGACY_HEADERS, host: "evil.example" }, body: "{}" })
    expect(rebound.status).toBe(403)
    const page = await fetch(`${LOCAL}/mcp`, { method: "POST", headers: { ...LEGACY_HEADERS, origin: "http://localhost:3000" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) })
    expect(page.status).toBe(200)
    expect(page.headers.get("access-control-allow-origin")).toBe("http://localhost:3000")
    expect((await fetch(`${LOCAL}/mcp`)).status).toBe(405)
    // A notification is taken, with nothing to say.
    expect((await fetch(`${LOCAL}/mcp`, { method: "POST", headers: LEGACY_HEADERS, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) })).status).toBe(202)
  })

  test("the official SDK's clients, of both eras", async () => {
    const legacy = await import("@modelcontextprotocol/sdk/client/index.js")
    const legacyHttp = await import("@modelcontextprotocol/sdk/client/streamableHttp.js")
    const one = new legacy.Client({ name: "sdk1", version: "1" })
    await one.connect(new legacyHttp.StreamableHTTPClientTransport(new URL(`${LOCAL}/mcp`)))
    const listed = await one.listTools()
    expect(listed.tools.length).toBeGreaterThan(50)
    // The client checks what comes back against the tool's output schema.
    const me = await one.callTool({ name: "me", arguments: {} })
    expect(me.isError).toBe(false)
    expect(me.structuredContent).toMatchObject({ signedIn: false })
    await one.close()

    const modernSdk = await import("@modelcontextprotocol/client")
    const two = new modernSdk.Client({ name: "sdk2", version: "1" }, { versionNegotiation: { mode: "auto" } } as never)
    await two.connect(new modernSdk.StreamableHTTPClientTransport(new URL(`${LOCAL}/mcp?mode=code`)))
    expect((two as unknown as { getNegotiatedProtocolVersion: () => string }).getNegotiatedProtocolVersion()).toBe("2026-07-28")
    const ran = (await two.callTool({ name: "execute", arguments: { code: "return (await sbx.ls({})).sandboxes.length" } })) as { structuredContent: { result: number } }
    expect(ran.structuredContent.result).toBe(1)
    await two.close()
  }, 20_000)
})

describe("REST: the same operations, at their routes", () => {
  test("a route is its operation, and what a route does not take is said", async () => {
    const about = (await (await fetch(`${LOCAL}/v1`)).json() as any) as Record<string, unknown>
    expect(about).toMatchObject({ name: "sbxctl", profiles: ["own"], defaultProfile: "own" })
    const profiles = await fetch(`${LOCAL}/v1/profiles`)
    expect(((await profiles.json() as any) as { said: { argv: string[] } }).said.argv).toEqual(["profile", "ls", "--json"])
    const wrong = await fetch(`${LOCAL}/v1/profiles`, { method: "PUT" })
    expect(wrong.status).toBe(405)
    expect(((await wrong.json() as any) as { error: string }).error).toContain("GET or POST only")
    const document = (await (await fetch(`${LOCAL}/v1/openapi.json`)).json()) as any
    expect(document.openapi).toBe("3.1.0")
    expect(document.paths["/v1/profiles/{name}"].patch.operationId).toBe("profile_update")
    expect(document.paths["/v1/team/{name}"].put["x-mcp-tool"]).toBe("team_change")
  })
})

describe("MCP and OAuth, on a team's control plane", () => {
  const verifier = randomBytes(32).toString("base64url")
  const challenge = createHash("sha256").update(verifier).digest("base64url")
  const REDIRECT = "https://client.example/callback"
  /** A browser's sign-in at the control plane, as it goes: start, the issuer, back. Its session cookie, or the callback's answer when it fails. */
  const signedIn = new Map<string, string>()
  const signInAs = async (email: string): Promise<string | Response> => {
    const start = await at(`/v1/auth/start?to=${encodeURIComponent(`${ORIGIN}/oauth/authorize`)}`)
    const pending = (start.headers.get("set-cookie") ?? "").split(";")[0]!
    const atIssuer = new URL(start.headers.get("location")!)
    atIssuer.searchParams.set("as", email)
    const back = new URL((await fetch(atIssuer, { redirect: "manual" })).headers.get("location")!)
    const done = await at(`${back.pathname}${back.search}`, { headers: { cookie: pending } })
    const cookie = done.headers.getSetCookie().find((one) => one.startsWith(`${SESSION_COOKIE}=`) && !one.startsWith(`${SESSION_COOKIE}=;`))
    return cookie ? cookie.split(";")[0]! : done
  }
  const session = (email: string) => {
    const cookie = signedIn.get(email)
    if (!cookie) throw new Error(`${email} has not signed in`)
    return cookie
  }

  test("without a token, a client is told where to sign in", async () => {
    const response = await at("/mcp", { method: "POST", headers: LEGACY_HEADERS, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) })
    expect(response.status).toBe(401)
    const challengeHeader = response.headers.get("www-authenticate")!
    expect(challengeHeader).toContain(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`)
    expect(challengeHeader).toContain('scope="sbx:read sbx:write"')
    const resource = await (await at("/.well-known/oauth-protected-resource/mcp")).json()
    expect(resource).toMatchObject({ resource: `${ORIGIN}/mcp`, authorization_servers: [ORIGIN], scopes_supported: ["sbx:read", "sbx:write"] })
    const server = await (await at("/.well-known/oauth-authorization-server")).json()
    expect(server).toMatchObject({
      issuer: ORIGIN,
      authorization_endpoint: `${ORIGIN}/oauth/authorize`,
      token_endpoint: `${ORIGIN}/oauth/token`,
      registration_endpoint: `${ORIGIN}/oauth/register`,
      code_challenge_methods_supported: ["S256"],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    })
  })

  let clientId = ""
  let clientSecret = ""
  let refresh = ""
  let access = ""

  test("a client registers (RFC 7591), and what it may not register is refused", async () => {
    const made = await at("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ client_name: "Test App", redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_post", application_type: "web" }) })
    expect(made.status).toBe(201)
    const client = (await made.json()) as any
    expect(client.client_id).toStartWith("sbxc_")
    expect(client.client_secret).toBeString()
    clientId = client.client_id
    clientSecret = client.client_secret
    const httpWeb = await at("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://client.example/cb"], application_type: "web" }) })
    expect((await httpWeb.json() as any).error).toBe("invalid_redirect_uri")
    const native = await at("/oauth/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:33418/callback", "com.example.app:/cb"], application_type: "native", token_endpoint_auth_method: "none" }) })
    expect(native.status).toBe(201)
    expect((await native.json() as any).client_secret).toBeUndefined()
  })

  const authorizeUrl = (more: Record<string, string> = {}) =>
    `/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256", state: "st-1", scope: "sbx:read sbx:write", resource: `${ORIGIN}/mcp`, ...more })}`

  test("a person who is not signed in in the browser is sent to sign in, and back", async () => {
    const response = await at(authorizeUrl())
    expect(response.status).toBe(302)
    const location = new URL(response.headers.get("location")!)
    expect(`${location.origin}${location.pathname}`).toBe(`${ORIGIN}/v1/auth/start`)
    expect(location.searchParams.get("to")).toBe(`${ORIGIN}${authorizeUrl()}`)
    // The sign-in itself goes to the issuer, with the browser client, and comes back to the control plane.
    const start = await at(`${location.pathname}${location.search}`)
    expect(start.status).toBe(302)
    const atIssuer = new URL(start.headers.get("location")!)
    expect(atIssuer.origin).toBe(issuerOrigin)
    expect(atIssuer.searchParams.get("client_id")).toBe("sbx-browser")
    expect(atIssuer.searchParams.get("redirect_uri")).toBe(`${ORIGIN}/v1/auth/callback`)
  })

  test("signed in, they are asked; what they say goes back to the client with the code and iss", async () => {
    for (const email of ["ada@example.com", "bob@example.com"]) {
      const cookie = await signInAs(email)
      if (typeof cookie !== "string") throw new Error(`${email}'s sign-in failed: ${cookie.status} ${await cookie.text()}`)
      signedIn.set(email, cookie)
    }
    const asked = await at(authorizeUrl(), { headers: { cookie: session("ada@example.com") } })
    expect(asked.status).toBe(200)
    expect(asked.headers.get("x-frame-options")).toBe("DENY")
    const page = await asked.text()
    expect(page).toContain("Let Test App use sbx?")
    expect(page).toContain("ada@example.com")
    expect(page).toContain("client.example")
    const consent = /name="consent" value="([^"]+)"/.exec(page)![1]!
    // From anywhere else, the answer is not theirs.
    const forged = await at("/oauth/authorize", { method: "POST", headers: { cookie: session("ada@example.com"), origin: "https://evil.example", "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent, decision: "allow" }) })
    expect(forged.status).toBe(403)
    // As someone else, neither.
    const other = await at("/oauth/authorize", { method: "POST", headers: { cookie: session("bob@example.com"), origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent, decision: "allow" }) })
    expect(other.status).toBe(400)
    const denied = await at("/oauth/authorize", { method: "POST", headers: { cookie: session("ada@example.com"), origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent, decision: "deny" }) })
    const deniedTo = new URL(denied.headers.get("location")!)
    expect(deniedTo.searchParams.get("error")).toBe("access_denied")
    expect(deniedTo.searchParams.get("iss")).toBe(ORIGIN)
    const allowed = await at("/oauth/authorize", { method: "POST", headers: { cookie: session("ada@example.com"), origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent, decision: "allow" }) })
    expect(allowed.status).toBe(302)
    const to = new URL(allowed.headers.get("location")!)
    expect(`${to.origin}${to.pathname}`).toBe(REDIRECT)
    expect(to.searchParams.get("state")).toBe("st-1")
    expect(to.searchParams.get("iss")).toBe(ORIGIN)
    const code = to.searchParams.get("code")!
    // The code, with the verifier (PKCE) and the client's secret: tokens.
    const wrongVerifier = await at("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id: clientId, client_secret: clientSecret, code_verifier: randomBytes(32).toString("base64url") }) })
    expect((await wrongVerifier.json() as any).error).toBe("invalid_grant")
    // A code is used once, even a failed time: start again.
    const again = await at(authorizeUrl(), { headers: { cookie: session("ada@example.com") } })
    const consentAgain = /name="consent" value="([^"]+)"/.exec(await again.text())![1]!
    const code2 = new URL((await at("/oauth/authorize", { method: "POST", headers: { cookie: session("ada@example.com"), origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent: consentAgain, decision: "allow" }) })).headers.get("location")!).searchParams.get("code")!
    const tokens = await at("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: code2, redirect_uri: REDIRECT, client_id: clientId, client_secret: clientSecret, code_verifier: verifier, resource: `${ORIGIN}/mcp` }) })
    expect(tokens.status).toBe(200)
    expect(tokens.headers.get("cache-control")).toBe("no-store")
    const made = (await tokens.json()) as any
    expect(made).toMatchObject({ token_type: "Bearer", expires_in: 3600, scope: "sbx:read sbx:write" })
    access = made.access_token
    refresh = made.refresh_token
    expect(refresh).toStartWith("sbxr1.")
    const reused = await at("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: code2, redirect_uri: REDIRECT, client_id: clientId, client_secret: clientSecret, code_verifier: verifier }) })
    expect((await reused.json() as any).error).toBe("invalid_grant")
  })

  test("profile-only consent survives refresh and confines tool, resource and code-mode access", async () => {
    const headers = { cookie: session("ada@example.com"), origin: ORIGIN }
    const page = await (await at(authorizeUrl(), { headers })).text()
    expect(page).toContain("Only read runs · team")
    const narrow = await (await at(authorizeUrl({ run_profile: "team" }), { headers })).text()
    expect(narrow).toContain("only read run history")
    expect(narrow).not.toContain("All requested permissions")
    expect(narrow).not.toContain("remove sandboxes")
    const consent = /name="consent" value="([^"]+)"/.exec(page)![1]!
    const approve = (profile: string) => at("/oauth/authorize", { method: "POST", headers, body: new URLSearchParams({ consent, decision: "allow", run_profile: profile }) })
    expect((await approve("unknown")).status).toBe(403)
    const code = new URL((await approve("team")).headers.get("location")!).searchParams.get("code")!
    const token = async (params: Record<string, string>) => await (await at("/oauth/token", { method: "POST", body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, ...params }) })).json() as { access_token: string; refresh_token: string; scope: string }
    const first = await token({ grant_type: "authorization_code", code, code_verifier: verifier })
    expect(first.scope).toBe("sbx:read")
    const refreshed = await token({ grant_type: "refresh_token", refresh_token: first.refresh_token, scope: "sbx:write" })
    for (const grant of [first, refreshed]) {
      expect(grant.scope).toBe("sbx:read")
      const auth = { authorization: `Bearer ${grant.access_token}`, host: "sbx.test" }
      const url = `${TEAM}/mcp`
      const tools = (await rpc(url, "tools/list", {}, auth)).body.result.tools
      expect(tools.map((t: { name: string }) => t.name).sort()).toEqual(["profile_run", "profile_run_access", "profile_runs"])
      const call = async (name: string, args: Record<string, unknown>, mode = "") => (await rpc(url + mode, "tools/call", { name, arguments: args }, auth)).body
      expect((await call("profile_run_access", { profile: "team" })).result.structuredContent).toEqual({ profile: "team", person: "ada", admin: true, canSubmit: true })
      expect((await call("profile_run_access", { profile: "elsewhere" })).result.isError).toBe(true)
      expect((await call("profile_runs", { profile: "team" })).result.structuredContent.runs).toEqual([])
      expect((await call("profile_runs", { profile: "elsewhere" })).result.isError).toBe(true)
      for (const name of ["ls", "me", "profile_run_submit", "profile_run_cancel", "call", "secret"]) expect((await call(name, {})).error).toBeDefined()
      const resource = (await rpc(url, "resources/read", { uri: "sbx://operations" }, auth)).body.result
      expect(JSON.parse(resource.contents[0].text)).toHaveLength(3)
      expect((await rpc(url, "resources/read", { uri: "sbx://guide" }, auth)).body.error).toBeDefined()
      expect((await call("search", {}, "?mode=code")).result.structuredContent.total).toBe(3)
      const executed = await call("execute", { code: 'return typeof sbx.up' }, "?mode=code")
      expect(executed.result.structuredContent.result).toBe("undefined")
    }
    const revoked = await at("/oauth/revoke", { method: "POST", body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, token: refreshed.refresh_token }) })
    expect(revoked.ok).toBe(true)
    expect((await at("/mcp", { method: "POST", headers: { ...LEGACY_HEADERS, authorization: "Bearer " + refreshed.access_token }, body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }) })).status).toBe(401)
  })

  test("a profile run service can submit, retry, inspect and cancel only its own jobs until revoked", async () => {
    const admin = await idToken("ada@example.com")
    const bob = await idToken("bob@example.com")
    const base = "/v1/profiles/team"
    const api = (access: string, path: string, method = "GET", body?: unknown) => at(base + path, {
      method, headers: { authorization: "Bearer " + access, "content-type": "application/json" },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    })
    const key = "sbxrun_" + randomBytes(32).toString("base64url")
    const input = { sha256: createHash("sha256").update(key).digest("hex") }
    expect((await api(bob, "/run-keys/app", "PUT", input)).status).toBe(403)
    expect((await api(admin, "/run-keys/app", "PUT", input)).status).toBe(200)
    expect(await (await api(admin, "/run-keys")).json()).toEqual({ keys: [{ name: "app" }] })
    expect((await api(key, "")).ok).toBe(false)
    expect((await api(key, "/run-keys/app", "DELETE")).status).toBe(403)
    const data = { key: "one", input: { task: "one", order: 1 } }
    const response = await api(key, "/runs", "POST", data)
    expect(response.status).toBe(202)
    const run = await response.json() as { id: string; statusUrl: string }
    expect(run.statusUrl).toBe(base + "/runs/" + run.id)
    const route = "/runs/" + run.id
    expect(await (await api(key, "/runs", "POST", { ...data, input: { order: 1, task: "one" } })).json()).toMatchObject({ id: run.id })
    expect((await api(key, "/runs", "POST", { ...data, input: true })).status).toBe(409)
    expect(await (await api(key, "/runs?after=0")).json()).toMatchObject({ runs: [{ id: run.id }] })
    expect((await api(bob, route)).status).toBe(404)
    expect((await api(bob, route + "/cancel", "POST")).status).toBe(404)
    expect((await api(admin, route)).status).toBe(200)
    expect(await (await api(admin, "/runs/access")).json()).toEqual({ profile: "team", person: "ada", admin: true, canSubmit: true })
    expect(await (await api(bob, "/runs/access")).json()).toEqual({ profile: "team", person: "bob", admin: false, canSubmit: true })
    expect(await (await api(key, "/runs/access")).json()).toMatchObject({ profile: "team", admin: false, canSubmit: true })
    expect(await (await api(key, route + "/cancel", "POST")).json()).toMatchObject({ status: "cancelled" })
    const grant = await at("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: admin, subject_token_type: "urn:ietf:params:oauth:token-type:id_token", scope: "sbx:read", run_profile: "team", resource: `${ORIGIN}/mcp` }),
    })
    const { access_token } = await grant.json() as { access_token: string }
    const read = await rpc(`${TEAM}/mcp`, "tools/call", { name: "profile_run", arguments: { profile: "team", id: run.id } }, { host: "sbx.test", authorization: "Bearer " + access_token })
    expect(read.body.result).toMatchObject({ isError: false, structuredContent: { id: run.id, profile: "team", outputs: {} } })
    // REST run_profile OAuth: a short-lived web client without refresh_token gets direct REST access to runs/access, runs, and runs/{id} only.
    const restResource = `${ORIGIN}/v1/profiles/team/runs`
    const noRefreshReg = await (await at("/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Inbox App", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", application_type: "web", grant_types: ["authorization_code"] }),
    })).json() as { client_id: string }
    // Requesting the REST runs resource without run_profile or with a mismatched run_profile is refused.
    const missingProfile = await at(`/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: noRefreshReg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256", scope: "sbx:read", resource: restResource })}`, { headers: { cookie: session("ada@example.com") } })
    expect(new URL(missingProfile.headers.get("location")!).searchParams.get("error")).toBe("invalid_target")
    const restAuthorize = await at(`/oauth/authorize?${new URLSearchParams({ response_type: "code", client_id: noRefreshReg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256", scope: "sbx:read", run_profile: "team", resource: restResource })}`, { headers: { cookie: session("ada@example.com") } })
    const restConsent = /name="consent" value="([^"]+)"/.exec(await restAuthorize.text())![1]!
    const restCode = new URL((await at("/oauth/authorize", { method: "POST", headers: { cookie: session("ada@example.com"), origin: ORIGIN }, body: new URLSearchParams({ consent: restConsent, decision: "allow" }) })).headers.get("location")!).searchParams.get("code")!
    const restTokens = await (await at("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: noRefreshReg.client_id, redirect_uri: REDIRECT, code: restCode, code_verifier: verifier, resource: restResource }),
    })).json() as { access_token: string; refresh_token?: string; scope: string; issued_token_type?: string }
    expect(restTokens.scope).toBe("sbx:read")
    expect(restTokens.refresh_token).toBeUndefined()
    expect(restTokens.issued_token_type).toBeUndefined()
    expect(await (await api(restTokens.access_token, "/runs/access")).json()).toEqual({ profile: "team", person: "ada", admin: true, canSubmit: true })
    expect(await (await api(restTokens.access_token, "/runs")).json()).toMatchObject({ runs: [{ id: run.id }] })
    expect(await (await api(restTokens.access_token, route)).json()).toMatchObject({ id: run.id, profile: "team", outputs: {} })
    // Confined strictly to read-only run endpoints on that profile; rejected on writes, keys, /mcp, and /v1/me.
    expect((await api(restTokens.access_token, "/runs", "POST", data)).status).toBe(403)
    expect((await api(restTokens.access_token, route + "/cancel", "POST")).status).toBe(403)
    expect((await api(restTokens.access_token, "/run-keys")).status).toBe(403)
    expect((await at("/mcp", { method: "POST", headers: { ...LEGACY_HEADERS, authorization: "Bearer " + restTokens.access_token }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) })).status).toBe(401)
    expect((await at("/v1/me", { headers: { authorization: "Bearer " + restTokens.access_token } })).status).toBe(401)
    // Non-admin REST run_profile token sees admin: false and cannot read service-key runs.
    const bobRest = await (await at("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: bob, subject_token_type: "urn:ietf:params:oauth:token-type:id_token", scope: "sbx:read", run_profile: "team", resource: restResource }),
    })).json() as { access_token: string }
    expect(await (await api(bobRest.access_token, "/runs/access")).json()).toEqual({ profile: "team", person: "bob", admin: false, canSubmit: true })
    expect((await api(bobRest.access_token, route)).status).toBe(404)
    expect((await api(admin, "/run-keys/app", "DELETE")).ok).toBe(true)
    expect((await api(key, route)).status).toBe(401)
    expect((await api(key, "/runs", "POST", data)).status).toBe(401)
  })

  test("with its token, the client acts as the person: their name, their admin-ness, their commands", async () => {
    const auth = { authorization: `Bearer ${access}` }
    const me = await rpc(`${TEAM}/mcp`, "tools/call", { name: "me", arguments: {} }, { host: "sbx.test", ...auth })
    expect(me.body.result.structuredContent).toEqual({ person: "ada", email: "ada@example.com", admin: true, signedIn: true })
    const ls = await rpc(`${TEAM}/mcp`, "tools/call", { name: "ls", arguments: {} }, { host: "sbx.test", ...auth })
    expect(ls.body.result.structuredContent.said).toMatchObject({ user: "ada", admin: true })
    // What is about the machine it is typed on is no tool here.
    const tools = (await rpc(`${TEAM}/mcp`, "tools/list", {}, { host: "sbx.test", ...auth })).body.result.tools.map((tool: { name: string }) => tool.name)
    expect(tools).toContain("up")
    expect(tools).not.toContain("config_path")
    expect(tools).not.toContain("login")
    const listed = (await rpc(`${TEAM}/mcp`, "tools/list", {}, { host: "sbx.test", ...auth })).body.result.tools
    expect(listed.find((tool: { name: string }) => tool.name === "rm")._meta.securitySchemes).toEqual([{ type: "oauth2", scopes: ["sbx:write"] }])
    // Code mode, as them.
    const ran = await rpc(`${TEAM}/mcp?mode=code`, "tools/call", { name: "execute", arguments: { code: "return (await sbx.me({})).person" } }, { host: "sbx.test", ...auth })
    expect(ran.body.result.structuredContent.result).toBe("ada")
    // Addresses it gives are the control plane's own, as the client reached it.
    const boards = await rpc(`${TEAM}/mcp`, "tools/call", { name: "board_ls", arguments: {} }, { host: "sbx.test", ...auth })
    expect(boards.body.result.structuredContent.profiles[0].url).toBe(`${ORIGIN}/v1/board/team`)
    // A way in to a sandbox by its name: one there is not is said.
    const way = await rpc(`${TEAM}/mcp`, "tools/call", { name: "connect", arguments: { sandbox: "nope", port: 22 } }, { host: "sbx.test", ...auth })
    expect(way.body.result).toMatchObject({ isError: true, content: [{ text: "no sandbox of profile team is called nope" }] })
    // A token for another server, or none of this one's, is not taken.
    const elsewhere = await rpc(`${TEAM}/mcp`, "tools/list", {}, { host: "other.test", ...auth })
    expect(elsewhere.status).toBe(401)
    expect((await rpc(`${TEAM}/mcp`, "tools/list", {}, { host: "sbx.test", authorization: `Bearer ${await idToken("ada@example.com")}` })).status).toBe(401)
  })

  test("refresh tokens change each time they are used; an old one used again ends the grant", async () => {
    const use = async (token: string) => (await at("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token, client_id: clientId, client_secret: clientSecret }) })).json() as any
    const first = await use(refresh)
    expect(first.refresh_token).not.toBe(refresh)
    expect(first.access_token).toBeString()
    const second = await use(first.refresh_token)
    expect(second.refresh_token).toBeString()
    // The very first one, used again after it was replaced twice: someone else has it.
    expect((await use(refresh)).error).toBe("invalid_grant")
    expect((await use(second.refresh_token)).error).toBe("invalid_grant")
    expect(said.some((line) => line.includes("was used again"))).toBe(true)
  })

  test("a token that may only read is told to ask for more when it changes something", async () => {
    const tokens = (await at("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: await idToken("bob@example.com"), subject_token_type: "urn:ietf:params:oauth:token-type:id_token", scope: "sbx:read", resource: `${ORIGIN}/mcp` }),
    }).then((response) => response.json() as any)) as { access_token: string; scope: string }
    expect(tokens.scope).toBe("sbx:read")
    const auth = { host: "sbx.test", authorization: `Bearer ${tokens.access_token}` }
    const me = await rpc(`${TEAM}/mcp`, "tools/call", { name: "me", arguments: {} }, auth)
    expect(me.body.result.structuredContent).toMatchObject({ person: "bob", admin: false })
    const up = await fetch(`${TEAM}/mcp`, { method: "POST", headers: { ...LEGACY_HEADERS, ...auth }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "up", arguments: { name: "x" } } }) })
    expect(up.status).toBe(403)
    expect(up.headers.get("www-authenticate")).toContain('error="insufficient_scope"')
    expect(up.headers.get("www-authenticate")).toContain("sbx:write")
  })

  test("someone the profile does not let in gets no token", async () => {
    const response = await at("/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: await idToken("eve@example.com"), subject_token_type: "urn:ietf:params:oauth:token-type:id_token" }),
    })
    expect(response.status).toBe(400)
    expect((await response.json() as any).error_description).toContain("may not use this control plane")
    // Nor a browser sign-in: the profile refuses it where it comes back.
    const refused = await signInAs("eve@example.com")
    expect(refused).toBeInstanceOf(Response)
    expect((refused as Response).status).toBe(403)
  })

  test("the REST API still takes a sign-in of the issuer", async () => {
    const response = await at("/v1/me", { headers: { authorization: `Bearer ${await idToken("ada@example.com")}` } })
    expect(await response.json() as any).toMatchObject({ person: "ada", admin: true, signedIn: true })
  })

  test("someone taken off the team has nothing left of what a client of theirs was given: no access, no refresh", async () => {
    signedIn.set("cy@example.com", (await signInAs("cy@example.com")) as string)
    const consent = /name="consent" value="([^"]+)"/.exec(await (await at(authorizeUrl(), { headers: { cookie: session("cy@example.com") } })).text())![1]!
    const code = new URL((await at("/oauth/authorize", { method: "POST", headers: { cookie: session("cy@example.com"), origin: ORIGIN }, body: new URLSearchParams({ consent, decision: "allow" }) })).headers.get("location")!).searchParams.get("code")!
    const given = async (params: Record<string, string>) => await (await at("/oauth/token", { method: "POST", body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, ...params }) })).json() as Record<string, string>
    const tokens = await given({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier })
    const asked = (token: string) => rpc(`${TEAM}/mcp`, "tools/call", { name: "me", arguments: {} }, { host: "sbx.test", authorization: `Bearer ${token}` })
    expect((await asked(tokens.access_token!)).body.result.structuredContent).toMatchObject({ person: "cy" })
    const removed = PEOPLE.people as Record<string, unknown>
    const was = removed.cy
    removed.cy = { ...(was as object), removed: { by: "ada", at: "" } }
    try {
      const after = await asked(tokens.access_token!)
      expect(after.body.result?.structuredContent?.person).toBeUndefined()
      expect(await given({ grant_type: "refresh_token", refresh_token: tokens.refresh_token! })).toMatchObject({ error: "invalid_grant" })
    } finally {
      removed.cy = was
    }
  })
})

describe("OAuth: a client by its metadata document (CIMD)", () => {
  const key = randomBytes(32)
  const keptGrants = new Map<string, string>()
  const documents: Record<string, unknown> = {
    "https://app.example/oauth/client.json": { client_id: "https://app.example/oauth/client.json", client_name: "App", redirect_uris: ["https://app.example/cb"], token_endpoint_auth_method: "none" },
    "https://short.example/oauth/client.json": { client_id: "https://short.example/oauth/client.json", client_name: "Short", redirect_uris: ["https://short.example/cb"], token_endpoint_auth_method: "none", grant_types: ["authorization_code"] },
    "https://badgrants.example/oauth/client.json": { client_id: "https://badgrants.example/oauth/client.json", client_name: "Bad", redirect_uris: ["https://badgrants.example/cb"], grant_types: ["refresh_token"] },
    "https://extra.example/oauth/client.json": { client_id: "https://extra.example/oauth/client.json", client_name: "Extra", redirect_uris: ["https://extra.example/cb"], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"] },
    "https://liar.example/client.json": { client_id: "https://other.example/client.json", client_name: "Liar", redirect_uris: ["https://liar.example/cb"] },
  }
  const server = oauth({
    key: () => key,
    grants: () => ({ get: async (id) => keptGrants.get(id) ?? null, put: async (id, value) => void keptGrants.set(id, value), delete: async (id) => void keptGrants.delete(id) }),
    session: async () => ({ subject: "session-ada", person: "ada", email: "ada@example.com", admin: false }),
    signIn: async () => null,
    admit: (who) => ({ subject: who.subject, email: who.email!, person: "ada", admin: false }),
    exchange: async () => {
      throw new Error("no")
    },
    say: () => {},
    fetch: async (url) => new Response(JSON.stringify(documents[url] ?? {}), { status: documents[url] ? 200 : 404, headers: { "content-type": "application/json" } }),
    resolve: async (host) => (host === "internal.example" ? ["10.0.0.5"] : ["93.184.216.34"]),
  })
  const origin = "https://sbx.test"
  const authorize = (clientId: string, redirect: string, extra: Record<string, string> = {}) => {
    const query = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: "a".repeat(43), code_challenge_method: "S256", ...extra })
    return server.handle(new Request(`${origin}/oauth/authorize?${query}`), new URL(`${origin}/oauth/authorize?${query}`), origin)
  }

  test("a document is read, and its client asked about by its name and host", async () => {
    const page = await authorize("https://app.example/oauth/client.json", "https://app.example/cb")
    expect(page!.status).toBe(200)
    expect(await page!.text()).toContain("app.example")
  })

  test("a document that also lists grants this server does not offer (as Claude's lists jwt-bearer) is taken, those grants left out", async () => {
    const page = await authorize("https://extra.example/oauth/client.json", "https://extra.example/cb")
    expect(page!.status).toBe(200)
    expect(await page!.text()).toContain("Extra")
  })

  test("a CIMD client with grant_types: [authorization_code] issues no refresh token or persisted grant", async () => {
    const verifier = "b".repeat(43)
    const challenge = createHash("sha256").update(verifier).digest("base64url")
    const page = await authorize("https://short.example/oauth/client.json", "https://short.example/cb", { code_challenge: challenge })
    expect(page!.status).toBe(200)
    const consent = /name="consent" value="([^"]+)"/.exec(await page!.text())![1]!
    const approve = await server.handle(
      new Request(`${origin}/oauth/authorize`, { method: "POST", headers: { origin, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ consent, decision: "allow" }) }),
      new URL(`${origin}/oauth/authorize`),
      origin,
    )
    const code = new URL(approve!.headers.get("location")!).searchParams.get("code")!
    keptGrants.clear()
    const issued = await server.handle(
      new Request(`${origin}/oauth/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", client_id: "https://short.example/oauth/client.json", redirect_uri: "https://short.example/cb", code, code_verifier: verifier }) }),
      new URL(`${origin}/oauth/token`),
      origin,
    )
    expect(issued!.status).toBe(200)
    const body = await issued!.json() as { access_token: string; refresh_token?: string }
    expect(body.access_token).toBeString()
    expect(body.refresh_token).toBeUndefined()
    expect(keptGrants.size).toBe(0)
    const rejectedRefresh = await server.handle(
      new Request(`${origin}/oauth/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", client_id: "https://short.example/oauth/client.json", refresh_token: "sbxr1.x.y" }) }),
      new URL(`${origin}/oauth/token`),
      origin,
    )
    expect(rejectedRefresh!.status).toBe(400)
    expect((await rejectedRefresh!.json() as { error: string }).error).toBe("unauthorized_client")
  })

  test("a document that names another client, a redirect it did not list, unsupported grant_types, or an address inside is refused", async () => {
    expect((await authorize("https://liar.example/client.json", "https://liar.example/cb"))!.status).toBe(400)
    expect((await authorize("https://app.example/oauth/client.json", "https://evil.example/cb"))!.status).toBe(400)
    expect((await authorize("https://badgrants.example/oauth/client.json", "https://badgrants.example/cb"))!.status).toBe(400)
    expect((await authorize("https://internal.example/client.json", "https://internal.example/cb"))!.status).toBe(400)
    expect(privateAddress("169.254.169.254")).toBe(true)
    expect(privateAddress("10.1.2.3")).toBe(true)
    expect(privateAddress("::ffff:127.0.0.1")).toBe(true)
    expect(privateAddress("93.184.216.34")).toBe(false)
  })
})

describe("MCP: remote image build and image bake tools", () => {
  test("image_build and image_bake expose schemas, accept provider, and stream SSE progress as long operations", async () => {
    const listed = await rpc(`${LOCAL}/mcp`, "tools/list", {})
    const tools = listed.body.result.tools as Array<{ name: string; inputSchema: Record<string, any>; outputSchema: Record<string, any> }>
    const buildTool = tools.find((t) => t.name === "image_build")
    const bakeTool = tools.find((t) => t.name === "image_bake")
    expect(buildTool).toBeDefined()
    expect(bakeTool).toBeDefined()
    expect(buildTool!.inputSchema.properties).toHaveProperty("provider")
    expect(bakeTool!.inputSchema.properties).toMatchObject({
      provider: expect.objectContaining({ type: "string" }),
      repo: expect.objectContaining({ type: "array" }),
      branch: expect.objectContaining({ type: "string" }),
    })
    expect(buildTool!.outputSchema.required).toEqual(["image", "provider", "base", "layers", "seconds"])
    expect(bakeTool!.outputSchema.properties).toHaveProperty("repo")
    expect(bakeTool!.outputSchema.properties).toHaveProperty("repos")

    const built = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "image_build", arguments: { provider: "nitro" }, _meta: { progressToken: "p-build" } })
    expect(built.headers.get("content-type")).toContain("text/event-stream")
    expect(built.events.some((e) => e.method === "notifications/progress" && e.params?.message?.includes("building image"))).toBe(true)
    expect(built.body.result.structuredContent).toMatchObject({ image: "modal/aaaaaa/im-built", provider: "modal" })

    const baked = await rpc(`${LOCAL}/mcp`, "tools/call", { name: "image_bake", arguments: { repo: ["acme/web"], branch: "main", provider: "modal" }, _meta: { progressToken: "p-bake" } })
    expect(baked.headers.get("content-type")).toContain("text/event-stream")
    expect(baked.events.some((e) => e.method === "notifications/progress" && e.params?.message?.includes("baking image"))).toBe(true)
    expect(baked.body.result.structuredContent).toMatchObject({ image: "modal/aaaaaa/im-baked", repo: "https://github.com/acme/web", branch: "main" })
    expect(baked.body.result.structuredContent.said.argv).toEqual(["image", "bake", "--repo=acme/web", "--branch=main", "--provider=modal", "--json"])
  })
})
