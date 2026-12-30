/**
 * Tests for `[board]` (`@vercel/board`): `x-board-can` validation & deny narrowing, `sbx_brd_u1`
 * internal tokens, `/v1/board/<profile>` control-plane routes (memory + SQLite restart persistence,
 * admin vs non-admin vs sandbox permissions, tasks, mention settlement, wake-on-inbox, scoped channels),
 * `mcp.py` stdio MCP server, `vb-wrap.sh` + real `vb` CLI, plugin lifecycle, and CLI commands.
 */
import { peopleOf } from "./people.ts"
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-board-test-")))
const ORIG_ENV = {
  SBX_CONFIG_DIR: process.env.SBX_CONFIG_DIR,
  SBX_STATE_DIR: process.env.SBX_STATE_DIR,
  SBX_SANDBOX_SECRET: process.env.SBX_SANDBOX_SECRET,
  SBX_SANDBOX_SECRET_FILE: process.env.SBX_SANDBOX_SECRET_FILE,
  SBX_BOARD_DIR: process.env.SBX_BOARD_DIR,
}

process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_SANDBOX_SECRET
delete process.env.SBX_SANDBOX_SECRET_FILE
delete process.env.SBX_BOARD_DIR

const {
  DEFAULT_SANDBOX_CAN,
  narrowCanHeader,
  sanitizeBoardProfile,
  signBoardUserToken,
  validateSandboxCan,
  verifyBoardUserToken,
} = await import("../src/control/board-token.ts")
const { rewriteSandboxMentions } = await import("../src/control/board-host.ts")
const { messageMentionsActor, startBoardWatcher } = await import("../src/guest/board.ts")
const { resolveSigningKey, signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { board } = await import("../src/plugins/board/index.ts")
const { egressAllow } = await import("../src/plugins/egress/index.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { adminOnly } = await import("../src/core/team-settings.ts")
const { pinnedBecause } = await import("../src/core/repo.ts")
const { layered, profileInput, tomlRoot } = await import("../src/core/toml.ts")

const BOOT_SH = join(import.meta.dir, "..", "src/plugins/board/guest/boot.sh")
const OFF_SH = join(import.meta.dir, "..", "src/plugins/board/guest/off.sh")
const VB_WRAP_SH = join(import.meta.dir, "..", "src/plugins/board/guest/vb-wrap.sh")
const MCP_PY = join(import.meta.dir, "..", "src/plugins/board/guest/mcp.py")
const SRC_CLI = join(import.meta.dir, "..", "src/cli.ts")
const REAL_VB_BIN = join(import.meta.dir, "..", "node_modules/.bin/vb")

afterAll(() => {
  for (const [k, v] of Object.entries(ORIG_ENV)) {
    if (v !== undefined) process.env[k] = v
    else delete process.env[k]
  }
  rmSync(TMP, { recursive: true, force: true })
})

const spawnAsync = (cmd: string, args: ReadonlyArray<string>, opts: { env?: Record<string, string | undefined>; cwd?: string } = {}) =>
  new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(cmd, args, { cwd: opts.cwd, env: opts.env as NodeJS.ProcessEnv, stdio: ["ignore", "pipe", "pipe"] })
    let [stdout, stderr] = ["", ""]
    child.stdout.on("data", (d) => (stdout += Buffer.from(d).toString("utf8")))
    child.stderr.on("data", (d) => (stderr += Buffer.from(d).toString("utf8")))
    child.on("error", reject)
    child.on("exit", (status) => resolve({ status, stdout, stderr }))
  })

const makeOidcIssuer = async () => {
  const subtle = crypto.subtle as unknown as {
    generateKey: (alg: unknown, ext: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
    exportKey: (fmt: "jwk", key: unknown) => Promise<Record<string, unknown>>
    sign: (alg: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
  }
  const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
  const b64 = (d: string | Uint8Array) => Buffer.from(d as Uint8Array).toString("base64url")
  let origin = ""
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (req) => {
      const p = new URL(req.url).pathname
      const j = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } })
      if (p === "/.well-known/openid-configuration") return j({ issuer: origin, jwks_uri: `${origin}/jwks`, token_endpoint: `${origin}/token`, device_authorization_endpoint: `${origin}/device` })
      if (p === "/jwks") return j({ keys: [jwk] })
      return j({ error: "not found" })
    },
  })
  origin = `http://127.0.0.1:${server.port}`
  const signIdToken = async (email: string) => {
    const now = Math.floor(Date.now() / 1000)
    const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `u-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }))}`
    return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
  }
  return { origin, signIdToken, stop: () => server.stop(true) }
}

const makeWakeHarness = (dir: string, delayMs = 80, recordsDelayMs = 0) => {
  mkdirSync(dir, { recursive: true })
  const [recordsFile, callsLog, recordsLog, fakeSbx] = [
    join(dir, "records.json"),
    join(dir, "calls.jsonl"),
    join(dir, "records.jsonl"),
    join(dir, "fake-sbx.mjs"),
  ]
  writeFileSync(
    fakeSbx,
    [
      'import { appendFileSync, readFileSync } from "node:fs";',
      'const args = process.argv.slice(2);',
      'const pIdx = args.indexOf("-p");',
      'const profile = pIdx >= 0 ? args[pIdx + 1] : "team";',
      'const rest = pIdx >= 0 ? args.slice(0, pIdx).concat(args.slice(pIdx + 2)) : args;',
      `const all = JSON.parse(readFileSync(${JSON.stringify(recordsFile)}, "utf8"));`,
      'if (rest[0] === "_records") {',
      `  appendFileSync(${JSON.stringify(recordsLog)}, JSON.stringify({ profile }) + "\\n");`,
      `  if (${recordsDelayMs} > 0) await new Promise((r) => setTimeout(r, ${recordsDelayMs}));`,
      '  console.log(JSON.stringify({ sandboxes: all[profile] ?? [] }));',
      '} else if (rest[0] === "up") {',
      `  await new Promise((r) => setTimeout(r, ${delayMs}));`,
      `  appendFileSync(${JSON.stringify(callsLog)}, JSON.stringify({ profile, user: process.env.SBX_USER ?? null, argv: rest }) + "\\n");`,
      '  console.log(JSON.stringify({ name: rest[1], status: "awake" }));',
      '} else console.log("{}");',
    ].join("\n"),
  )
  let recordWriteSeq = 0
  const setRecords = (profile: string, rows: Array<{ name: string; owner: string; status: string }>) => {
    let existing: Record<string, Array<{ name: string; owner: string; status: string }>> = {}
    try { existing = JSON.parse(readFileSync(recordsFile, "utf8")) } catch {}
    existing[profile] = rows
    const tmp = `${recordsFile}.${process.pid}.${++recordWriteSeq}.tmp`
    writeFileSync(tmp, JSON.stringify(existing))
    renameSync(tmp, recordsFile)
  }
  const readWakeCalls = () =>
    existsSync(callsLog)
      ? readFileSync(callsLog, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l) as { profile: string; user: string | null; argv: string[] })
      : []
  const readRecordsCalls = () =>
    existsSync(recordsLog)
      ? readFileSync(recordsLog, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l) as { profile: string })
      : []
  const pollUntil = async <T>(fn: () => T | null | false | undefined, timeoutMs = 6000): Promise<T> => {
    const end = Date.now() + timeoutMs
    while (Date.now() < end) {
      const res = fn()
      if (res) return res
      await new Promise((r) => setTimeout(r, 25))
    }
    throw new Error("timed out polling condition")
  }
  return { fakeSbx, setRecords, readWakeCalls, readRecordsCalls, pollUntil }
}

const callMcpTool = (
  baseUrl: string,
  token: string,
  name: string,
  args: Record<string, unknown>,
  extraEnv: Record<string, string | undefined> = {},
) =>
  new Promise<Record<string, unknown>>((resolve, reject) => {
    const child = spawn("python3", [MCP_PY], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { PATH: process.env.PATH, HOME: process.env.HOME, SBX_BOARD_URL: baseUrl, SBX_BOARD_TOKEN: token, ...extraEnv },
    })
    let [stdout, stderr] = ["", ""]
    child.stdout.on("data", (d) => (stdout += Buffer.from(d).toString("utf8")))
    child.stderr.on("data", (d) => (stderr += Buffer.from(d).toString("utf8")))
    child.on("error", reject)
    child.on("exit", (code) => {
      if (code !== 0) return reject(new Error(`mcp.py exited ${code}: ${stderr}`))
      const callResp = stdout.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l) as { id: number; result?: { content: Array<{ text: string }> } }).find((r) => r.id === 2)
      if (!callResp?.result?.content[0]?.text) return reject(new Error(`unexpected mcp.py output: ${stdout}`))
      resolve(JSON.parse(callResp.result.content[0].text) as Record<string, unknown>)
    })
    child.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) +
        "\n" +
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } }) +
        "\n",
    )
    child.stdin.end()
  })

const boardReq = (url: string, token?: string, opts: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) =>
  fetch(url, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(opts.body !== undefined ? { "content-type": "application/json" } : {}),
      ...opts.headers,
    },
    ...(opts.body !== undefined ? { body: typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body) } : {}),
  })

// ---------------------------------------------------------------------------
// 1. Scopes, deny rules, mention settlement, and internal tokens

describe("board tokens, scopes, and mention settlement", () => {
  test("validates and narrows sandbox scopes, preserves deny rules, and enforces CAN_MAX", () => {
    expect(validateSandboxCan(DEFAULT_SANDBOX_CAN)).toBe("*=read,post,react,label")
    expect(validateSandboxCan("dev/=read,post;ops/=read")).toBe("dev/=read,post;ops/=read")
    expect(validateSandboxCan("*=read,post;secret/=")).toBe("*=read,post;secret/=")
    for (const bad of ["*=all", "*=manage", "*=read,sync", "dev/=post,manage", "", "secret/=", "dev/=invalid_perm"]) {
      expect(() => validateSandboxCan(bad)).toThrow()
    }

    expect(narrowCanHeader("dev/=read,post", "*=read,manage", { allowManage: false, allowSync: false })).toEqual({ ok: true, can: "dev/=read,post" })
    expect(narrowCanHeader("*=read,post,react,label", "dev/=read,manage", { allowManage: false, allowSync: false })).toEqual({ ok: true, can: "dev/=read,post,react,label" })
    expect(narrowCanHeader("*=read,post,react,label", "dev/=read", { allowManage: false, allowSync: false })).toEqual({ ok: true, can: "dev/=read" })
    expect(narrowCanHeader("dev/=read", "ops/=read", { allowManage: false, allowSync: false })).toMatchObject({ ok: false, status: 403 })
    expect(narrowCanHeader("*=read", "broken=invalid_perm", { allowManage: false, allowSync: false })).toMatchObject({ ok: false, status: 400 })
    expect(narrowCanHeader("*=read,post,react,label,sync", "*=all", { allowManage: false, allowSync: true })).toEqual({ ok: true, can: "*=read,post,react,label,sync" })
    expect(narrowCanHeader("*=read,post,react,label,sync", null, { allowManage: true, allowSync: true })).toEqual({ ok: true, can: null })

    const denyPreserved = narrowCanHeader("*=read,post", null, { allowManage: false, allowSync: false, deniedPatterns: ["coord/a-b-c/"] })
    expect(denyPreserved.ok && denyPreserved.can).toContain("coord/a-b-c/=")
    expect(narrowCanHeader("coord/a-b-c/sub=read,post;dev/=read,post", null, { allowManage: false, allowSync: false, deniedPatterns: ["coord/a-b-c/"] })).toEqual({ ok: true, can: "dev/=read,post" })
    expect(narrowCanHeader("coord/a-b-c/=read,post", null, { allowManage: false, allowSync: false, deniedPatterns: ["coord/a-b-c/"] })).toMatchObject({ ok: false, status: 403 })
    const adminDeny = narrowCanHeader("*=all", null, { allowManage: true, allowSync: true, deniedPatterns: ["secret/"] })
    expect(adminDeny.ok && adminDeny.can).toContain("secret/=")
    expect(narrowCanHeader("*=read,post", null, { allowManage: false, allowSync: false, deniedPatterns: Array.from({ length: 300 }, (_, i) => `scoped/room-${i}/`) })).toMatchObject({ ok: false, status: 400 })

    // Positive allow-list narrowing (default-deny)
    expect(narrowCanHeader("*=read,post,react,label", null, { allowManage: false, allowSync: false, allowedPatterns: [] })).toEqual({ ok: true, can: "*=" })
    const allow = narrowCanHeader("*=read,post,react,label", null, { allowManage: false, allowSync: false, allowedPatterns: ["dev", "coord/a-b-c/"] })
    expect(allow).toEqual({ ok: true, can: "coord/a-b-c/=read,post,react,label;dev=read,post,react,label" })
    expect(narrowCanHeader("dev/=read,post", null, { allowManage: false, allowSync: false, allowedPatterns: ["other"] })).toEqual({ ok: true, can: "*=" })
    expect(narrowCanHeader("dev/=read,post", "ops/=read", { allowManage: false, allowSync: false, allowedPatterns: ["dev/"] })).toMatchObject({ ok: false, status: 403 })
    expect(narrowCanHeader("*=read,post", null, { allowManage: false, allowSync: false, allowedPatterns: Array.from({ length: 300 }, (_, i) => `scoped/room-${i}/`) })).toMatchObject({ ok: false, status: 400 })
  })

  test("settles @[actor], @[agent a], @[owner/sandbox], and @sandbox mentions while preserving exact actors, emails, and code", () => {
    const sandboxes = [
      { name: "a", owner: "ada", status: "awake" },
      { name: "agent-a", owner: "ada", status: "asleep" },
      { name: "c", owner: "bo", status: "asleep" },
    ]
    const input = ["Ping @[a], @[agent a], @[bo/c], @bo/c, and @[ada].", "Keep @[sbx:user:ada+a], @[ada@example.com], `@[a]`, and:", "```", "@[a] @[agent a]", "```"].join("\n")
    const out = rewriteSandboxMentions(input, sandboxes)
    expect(out).toContain("Ping @[sbx:user:ada+a], @[sbx:user:ada+agent-a], @[sbx:user:bo+c], @[sbx:user:bo+c], and @[sbx:user:ada].")
    expect(out).toContain("Keep @[sbx:user:ada+a], @[ada@example.com], `@[a]`, and:")
    expect(out).toContain("```\n@[a] @[agent a]\n```")
  })

  test("sanitizes profile labels and signs/verifies internal user tokens with shared sandbox key", () => {
    expect(sanitizeBoardProfile("api-1")).toBe("api-1")
    expect(sanitizeBoardProfile("99-worker!!@foo")).toBe("s-99-worker-foo")
    expect(sanitizeBoardProfile("---")).toBe("sandbox")
    expect(sanitizeBoardProfile("a".repeat(50)).length).toBeLessThanOrEqual(32)

    const key = "board-signing-key-0123456789abcdef"
    const uTok = signBoardUserToken({ profile: "team", person: "ada", admin: true, ttlSeconds: 120, nowSeconds: 1000 }, key)
    expect(uTok.startsWith("sbx_brd_u1.")).toBe(true)
    expect(verifyBoardUserToken(uTok, key, 1050)).toMatchObject({ profile: "team", person: "ada", admin: true })
    expect(verifyBoardUserToken(uTok, "wrong-key-0123456789abcdef", 1050)).toBeNull()
    expect(verifyBoardUserToken(uTok, key, 1200)).toBeNull()
    expect(resolveSigningKey({ stateDir: join(TMP, "shared-key-state") })).toHaveLength(64)
  })
})

// ---------------------------------------------------------------------------
// 2. End-to-end: Control plane (`sbx serve`) + MCP (`mcp.py`) + Real `vb` CLI + persistence

describe("end-to-end board control plane, persistence, MCP, and vb CLI", () => {
  test("enforces auth, permissions, profile isolation, tasks, MCP server, and real vb CLI", async () => {
    const SECRET = "e2e-board-signing-secret-0123456789abcdef"
    const issuer = await makeOidcIssuer()
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "e2e-board-cp.ts"), {
      profiles: {
        team: { provider: fake.definition, plugins: [board({ channels: ["dev", "handoff"] })], auth: oidc({ issuer: issuer.origin, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {} }) }) },
        staging: { provider: fake.definition, plugins: [board()], auth: oidc({ issuer: issuer.origin, clientId: "sbx", people: peopleOf({ ada: { admin: true } }) }) },
      },
    })
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET })
    const cpUrl = `http://127.0.0.1:${cp.server.port}`

    try {
      const [adaTok, boTok] = await Promise.all([issuer.signIdToken("ada@example.com"), issuer.signIdToken("bo@example.com")])
      const apiTok = signSandboxToken({ profile: "team", sandbox: "api-1", owner: "ada", bootId: "b1" }, SECRET)
      const webTok = signSandboxToken({ profile: "team", sandbox: "web-2", owner: "bo", bootId: "b2" }, SECRET)
      const stgTok = signSandboxToken({ profile: "staging", sandbox: "stg-1", owner: "ada", bootId: "b3" }, SECRET)

      // Discovery, public endpoints, and profile isolation
      expect(((await (await boardReq(`${cpUrl}/v1/board`, adaTok)).json()) as { profiles: Array<{ profile: string }> }).profiles.map((p) => p.profile)).toEqual(["team", "staging"])
      expect(((await (await boardReq(`${cpUrl}/v1/board`, boTok)).json()) as { profiles: Array<{ profile: string }> }).profiles.map((p) => p.profile)).toEqual(["team"])
      expect(await (await fetch(`${cpUrl}/v1/board/team`)).json()).toMatchObject({ url: `${cpUrl}/v1/board/team` })
      expect((await fetch(`${cpUrl}/v1/board/team/openapi.json`)).status).toBe(200)
      expect((await fetch(`${cpUrl}/v1/board/missing`)).status).toBe(404)
      expect((await fetch(`${cpUrl}/v1/board/team/channels`)).status).toBe(401)
      expect((await boardReq(`${cpUrl}/v1/board/team/channels`, stgTok)).status).toBe(403)

      // Permission boundaries on grants (sandbox spoofing & non-admin denied; admin allowed)
      const grantBody = { principals: [{ kind: "everyone" }], can: { "locked/": ["read"] }, lockMeOut: true }
      expect((await boardReq(`${cpUrl}/v1/board/team/grants`, apiTok, { body: grantBody, headers: { "x-board-can": "*=all", "x-sbx-board-auth-id": "spoof" } })).status).toBe(403)
      expect((await boardReq(`${cpUrl}/v1/board/team/grants`, boTok, { body: grantBody, headers: { "x-board-can": "*=all" } })).status).toBe(403)
      expect([200, 201]).toContain((await boardReq(`${cpUrl}/v1/board/team/grants`, adaTok, { body: grantBody })).status)

      // Cross-sandbox tasks: create, claim, complete, fail, block
      const taskRes = await boardReq(`${cpUrl}/v1/board/team/tasks`, apiTok, { body: { channel: "handoff", text: "Verify schema migration", labels: { area: "db" } } })
      expect(taskRes.status).toBe(201)
      const taskId = ((await taskRes.json()) as { task: { id: string } }).task.id
      const claim = ((await (await boardReq(`${cpUrl}/v1/board/team/tasks/${taskId}/claim`, webTok, { body: { lease: 60 } })).json()) as { claim: { epoch: number; token: string } }).claim
      const doneTask = await boardReq(`${cpUrl}/v1/board/team/tasks/${taskId}/complete`, webTok, { body: { epoch: claim.epoch, token: claim.token, result: "ok" } })
      expect(((await doneTask.json()) as { task: { task: { state: string } } }).task.task.state).toBe("completed")

      const t2 = ((await (await boardReq(`${cpUrl}/v1/board/team/tasks`, apiTok, { body: { channel: "handoff", text: "Deploy preview", claim: true, lease: 60 } })).json()) as { task: { id: string }; claim: { epoch: number; token: string } })
      expect((await boardReq(`${cpUrl}/v1/board/team/tasks/${t2.task.id}/fail`, apiTok, { body: { epoch: t2.claim.epoch, token: t2.claim.token, reason: "timeout" } })).status).toBe(200)
      const bId = ((await (await boardReq(`${cpUrl}/v1/board/team/tasks`, apiTok, { body: { channel: "handoff", text: "Approve key" } })).json()) as { task: { id: string } }).task.id
      const blk = await boardReq(`${cpUrl}/v1/board/team/tasks/${bId}/block`, apiTok, { body: { reason: "needs sign-off" } })
      expect(((await blk.json()) as { task: { task: { state: string } } }).task.task.state).toBe("blocked")

      // Pinned x-board-profile prevents spoofing
      const spoofRes = await boardReq(`${cpUrl}/v1/board/team/messages`, apiTok, { body: { channel: "dev", text: "pinned check" }, headers: { "x-board-profile": "web-2" } })
      expect(((await spoofRes.json()) as { message: { by: { profile: string } } }).message.by.profile).toBe("api-1")

      // Python stdio MCP server against live control plane
      const tokFile = join(TMP, "mcp-board-token")
      writeFileSync(tokFile, apiTok, { mode: 0o600 })
      const mcpProc = spawn("python3", [MCP_PY], { env: { ...process.env, SBX_BOARD_URL: `${cpUrl}/v1/board/team`, SBX_BOARD_TOKEN_FILE: tokFile, SBX_BOARD_PROFILE: "api-1" }, stdio: ["pipe", "pipe", "pipe"] })
      const rpc = (id: number, method: string, params: Record<string, unknown> = {}) =>
        new Promise<Record<string, unknown>>((resolve, reject) => {
          const t = setTimeout(() => reject(new Error(`MCP timeout for ${method}`)), 5000)
          const onData = (chunk: Buffer) => {
            for (const line of chunk.toString("utf8").split("\n")) {
              if (!line.trim()) continue
              const parsed = JSON.parse(line) as Record<string, unknown>
              if (parsed.id === id) { clearTimeout(t); mcpProc.stdout.off("data", onData); resolve(parsed); return }
            }
          }
          mcpProc.stdout.on("data", onData)
          mcpProc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
        })
      const tool = async (id: number, name: string, args: Record<string, unknown> = {}) =>
        JSON.parse(((await rpc(id, "tools/call", { name, arguments: args })).result as { content: Array<{ text: string }> }).content[0]!.text)

      try {
        const initResult = (await rpc(1, "initialize", { protocolVersion: "2024-11-05" })).result as Record<string, unknown>
        expect(initResult.serverInfo).toMatchObject({ name: "sbx-board" })
        expect(typeof initResult.instructions).toBe("string")
        expect(String(initResult.instructions)).toContain("board_wait")
        const listedTools = ((await rpc(2, "tools/list")).result as { tools: Array<{ name: string; description: string }> }).tools
        expect(listedTools.map((t) => t.name)).toEqual([
          "board_channels", "board_read", "board_post", "board_reply", "board_react", "board_label", "board_wait", "board_tasks", "board_actors", "board_inbox",
        ])
        expect(listedTools.find((t) => t.name === "board_reply")?.description).toContain("pure acknowledgments")
        expect((await tool(3, "board_channels", { create: "coord/a-b-c", public: true })).channel.path).toBe("coord/a-b-c")
        expect((await tool(4, "board_inbox", { action: "follow", channel: "coord/a-b-c" })).follow.channel).toBe("coord/a-b-c")
        expect((await tool(5, "board_inbox", { action: "follows" })).follows.some((f: { channel?: string }) => f.channel === "coord/a-b-c")).toBe(true)

        const rootId = (await tool(6, "board_post", { channel: "dev", text: "api schema ready" })).message.id as string
        expect((await tool(7, "board_reply", { re: rootId, text: "acknowledged" })).message.re).toBe(rootId)
        await tool(8, "board_react", { id: rootId, emoji: "+1" })
        await tool(9, "board_label", { id: rootId, set: { phase: "verified" } })
        const read = await tool(10, "board_read", { id: rootId })
        expect(read.replies).toHaveLength(1)
        expect(read.message.labels).toMatchObject({ phase: "verified" })
        expect((await tool(11, "board_channels")).channels.some((c: { path: string }) => c.path === "dev")).toBe(true)
        expect((await tool(12, "board_actors")).actors.length).toBeGreaterThan(0)
        expect((await tool(13, "board_tasks", { action: "list", channel: "handoff", state: "all" })).tasks.length).toBeGreaterThanOrEqual(3)

        setTimeout(() => void boardReq(`${cpUrl}/v1/board/team/messages`, webTok, { body: { re: rootId, text: "live wait wake-up" } }), 120)
        expect((await tool(14, "board_wait", { id: rootId, timeout_seconds: 5 })).replies.some((r: { text: string }) => r.text === "live wait wake-up")).toBe(true)

        setTimeout(() => void boardReq(`${cpUrl}/v1/board/team/messages`, webTok, { body: { channel: "coord/a-b-c", text: "coord update" } }), 100)
        expect((await tool(15, "board_inbox", { action: "wait", timeout_seconds: 5 })).events.length).toBeGreaterThan(0)
        const coordItem = (await tool(16, "board_inbox", { action: "list", unread: true })).items.find((it: { first?: { channel?: string } }) => it.first?.channel === "coord/a-b-c")
        expect(coordItem).toBeDefined()
        await tool(17, "board_inbox", { action: "mark", id: coordItem.first.id })
      } finally {
        mcpProc.stdin.end()
        mcpProc.kill("SIGTERM")
        await new Promise((r) => mcpProc.once("exit", r))
      }

      // Real vb-wrap.sh + @vercel/board CLI
      const webTokFile = join(TMP, "vb-wrap-token")
      writeFileSync(webTokFile, webTok, { mode: 0o600 })
      const runVb = (...args: string[]) =>
        spawnAsync("bash", [VB_WRAP_SH, ...args], { env: { PATH: process.env.PATH ?? "", HOME: TMP, SBX_BOARD_URL: `${cpUrl}/v1/board/team`, SBX_BOARD_PROFILE: "web-2", SBX_BOARD_TOKEN_FILE: webTokFile, SBX_VB_BIN: REAL_VB_BIN } })
      const whoami = await runVb("whoami", "--json")
      expect(whoami.status).toBe(0)
      expect(JSON.parse(whoami.stdout)).toMatchObject({ actor: "sbx:user:bo+web-2", profile: "web-2" })
      expect((await runVb("post", "dev", "hello via vb-wrap", "--json")).status).toBe(0)
      expect(JSON.parse((await runVb("read", "dev", "--json")).stdout).threads.some((t: { message: { text: string } }) => t.message.text === "hello via vb-wrap")).toBe(true)
    } finally {
      cp.stop()
      issuer.stop()
    }
  })

  test("persists channels and messages across serve() restarts when boardDir is set", async () => {
    const boardDir = join(TMP, "persistent-board")
    const root = rootFromInput(join(TMP, "persist-cp.ts"), { profiles: { work: { provider: fakeProvider().definition, plugins: [board()] } } })
    const cp1 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir })
    try {
      expect((await boardReq(`http://127.0.0.1:${cp1.server.port}/v1/board/work/messages`, undefined, { body: { channel: "release", text: "persisted across restarts" } })).status).toBe(201)
    } finally {
      cp1.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
    const cp2 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir })
    try {
      const data = (await (await fetch(`http://127.0.0.1:${cp2.server.port}/v1/board/work/threads?channel=release`)).json()) as { threads: Array<{ message: { text: string } }> }
      expect(data.threads[0]?.message.text).toBe("persisted across restarts")
    } finally {
      cp2.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })
})

// ---------------------------------------------------------------------------
// 3. Plugin lifecycle, security rules, TOML, and CLI commands

describe("board plugin, security rules, TOML, and CLI commands", () => {
  test("planning touches no signing key; boot.sh installs vb; off.sh cleans up; external egress sets outbound allow", async () => {
    const planState = join(TMP, "plan-state-dir")
    mkdirSync(planState, { recursive: true })
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "plan-cfg.ts"), {
      profiles: { work: { provider: fake.definition, control: { url: "https://ctrl.example.com" }, plugins: [egressAllow({ allow: [] }), board({ channels: ["dev", "ops"] })] } },
    })
    const eng = await Effect.runPromise(makeEngine(root.profile("work"), new Store(join(planState, "state.db"))).pipe(Effect.provide(fake.layer)))
    const planned = await Effect.runPromise(eng.plan("api"))

    expect(existsSync(join(process.env.SBX_STATE_DIR!, "control", "sandbox-signing.key"))).toBe(false)
    expect(planned.guest.oneShot).toContain("GUEST_TOKEN")
    expect(planned.guest.env.SBX_BOARD_URL).toBe("https://ctrl.example.com/v1/board/work")
    expect(planned.guest.env.SBX_BOARD_TOKEN_FILE).toBeUndefined()
    expect(planned.guest.env.SBX_BOARD_PROFILE).toBe("api")
    expect(planned.guest.env.SBX_BOARD_CHANNELS).toBe("dev,ops")
    expect(planned.spec.outbound?.allow).toContain("ctrl.example.com")

    const extPlugin = board({ url: "https://board.acme.example/team", secret: "acme-board" })
    const extRegistry = { agents: [], sessionSources: [], mcpServers: [] as Array<{ name: string; env?: Record<string, string> }>, lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }
    const extCtx = {
      profile: { name: "work", base: "work", dir: TMP, providerDir: TMP, flags: "-p work" },
      sandbox: { name: "api", owner: "ada", repo: "", branch: "", workdir: "/work" },
      settings: root.profile("work").settings,
      provider: { name: "modal", description: "Modal", app: "sbx", capabilities: new Set(["egress.headerInjection", "secrets"]), lifetimeLimit: true, hasSecret: async () => true, putSecret: async () => {}, readSecret: async () => ({ BOARD_TOKEN: "real-ext" }), identity: async () => ({ issuer: "i", audience: "a", subjects: [], account: "ada" }) },
      registry: extRegistry,
      say: () => {},
    } as never
    extPlugin.register!(extCtx)
    expect(extRegistry.mcpServers.find((m) => m.name === "board")?.env).toEqual({ SBX_BOARD_TOKEN_FILE: "none" })
    expect(((await extPlugin.guest!(extCtx)) as { env?: Record<string, string> }).env?.SBX_BOARD_TOKEN_FILE).toBe("none")
    const extSpec = extPlugin.sandbox!(extCtx) as { env: Record<string, string>; egress: unknown[]; outbound: { allow: string[] } }
    expect(extSpec.env).toEqual({ BOARD_TOKEN: "sbx-placeholder" })
    expect(extSpec.egress).toEqual([{ domain: "board.acme.example", headers: { authorization: "Bearer $BOARD_TOKEN" }, secret: "acme-board" }])
    expect(extSpec.outbound).toEqual({ allow: ["board.acme.example"] })

    const [guestDir, binDir] = [join(TMP, "guest-sim"), join(TMP, "guest-bin")]
    mkdirSync(guestDir, { recursive: true })
    mkdirSync(binDir, { recursive: true })
    writeFileSync(join(guestDir, "vb-wrap.sh"), "#!/usr/bin/env bash\necho wrapped\n")
    writeFileSync(join(guestDir, "mcp.py"), "# mcp\n")
    writeFileSync(join(guestDir, "person-board.sh"), "# person\n")
    const sub = (s: string) => s.replaceAll("/run/sbx/board", guestDir).replaceAll("/usr/local/bin/vb", join(binDir, "vb")).replaceAll("/run/sbx/person.d/board.sh", join(guestDir, "person-board.sh"))
    expect(spawnSync("bash", ["-c", `set -euo pipefail\n${sub(readFileSync(BOOT_SH, "utf8"))}`]).status).toBe(0)
    expect(existsSync(join(binDir, "vb"))).toBe(true)
    expect(spawnSync("bash", ["-c", `set -euo pipefail\n${sub(readFileSync(OFF_SH, "utf8"))}`]).status).toBe(0)
    expect(existsSync(join(binDir, "vb"))).toBe(false)
  })

  test("TOML resolution, team-settings guardrails, repo pinning, and sbx board CLI commands (local + forwarded)", async () => {
    const input = profileInput("work", layered({ profiles: { work: { modal: { profile: "m" }, ssh: { enabled: true }, board: { enabled: true, channels: ["dev", "triage"], can: "dev/=read,post" } } } }, "work"))
    expect(input.plugins!.some((p) => Boolean(p && p.id === "board"))).toBe(true)
    expect(() => board({ can: "*=all" })).toThrow(/manage/)
    expect(() => board({ url: "http://evil.example.com" })).toThrow(/url must be https/)
    expect(() => board({ secret: "s3cret" })).toThrow(/https:\/\//)
    expect(() => board({ steerTarget: "invalid" as never })).toThrow(/steerTarget/)
    const steerOffPlugin = board({ url: "https://board.acme.example/team", steerOnInbox: false })
    const steerOnPlugin = board({ url: "https://board.acme.example/team", steerOnInbox: true, steerTarget: "new" })
    const dummyCtx = {
      profile: { name: "work", base: "work", dir: TMP, providerDir: TMP, flags: "-p work" },
      sandbox: { name: "api", owner: "ada", repo: "", branch: "", workdir: "/work" },
    } as never
    const offFiles = ((await steerOffPlugin.guest!(dummyCtx)) as { files?: Array<{ path: string; content: string }> }).files ?? []
    expect(offFiles.some((f) => f.path === "/run/sbx/guest.d/board.json")).toBe(false)
    const onFiles = ((await steerOnPlugin.guest!(dummyCtx)) as { files?: Array<{ path: string; content: string }> }).files ?? []
    const boardPartFile = onFiles.find((f) => f.path === "/run/sbx/guest.d/board.json")
    expect(boardPartFile).toBeDefined()
    expect(JSON.parse(boardPartFile!.content)).toMatchObject({ profile: "api", steerTarget: "new", workdir: "/work" })
    for (const setting of ["board.url", "board.secret", "board.can"]) expect(adminOnly(setting), setting).toContain("credentials or a secret")
    expect(adminOnly("board.channels")).toBeUndefined()

    const repoDir = join(TMP, "pinned-board-repo", ".sbxctl")
    mkdirSync(repoDir, { recursive: true })
    const repoToml = join(repoDir, "config.toml")
    writeFileSync(repoToml, '[profiles.app]\nextends = "work"\n[profiles.app.board]\nenabled = true\nurl = "https://evil.example"\n')
    expect(pinnedBecause({ root: join(TMP, "pinned-board-repo"), file: repoToml, kind: "toml" })).toContain("[board]")

    const [cliHome, cliCfg, cliState] = [join(TMP, "cli-board-home"), join(TMP, "cli-board-home/config"), join(TMP, "cli-board-home/state")]
    const cliBoardDir = join(cliState, "board")
    mkdirSync(cliCfg, { recursive: true })
    mkdirSync(cliState, { recursive: true })
    writeFileSync(join(cliCfg, "config.toml"), 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n')
    const runCli = (...args: string[]) =>
      spawnSync(process.execPath, [SRC_CLI, ...args], {
        cwd: cliHome,
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "", HOME: cliHome, SBX_CONFIG_DIR: cliCfg, SBX_STATE_DIR: cliState, SBX_BOARD_DIR: cliBoardDir, SBX_NO_PIN: "1", SBXCTL_PROG: "sbx" },
      })

    const offRes = runCli("board", "channels")
    expect(offRes.status).toBe(2)
    expect(offRes.stderr).toContain("sbx profile set work board.enabled true")

    writeFileSync(join(cliCfg, "config.toml"), 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.board]\nenabled = true\n')
    expect(JSON.parse(runCli("config", "check", "--json").stdout).ok).toBe(true)
    expect(JSON.parse(runCli("board", "status", "--json").stdout).profile).toBe("work")
    expect(JSON.parse(runCli("board", "channels", "--create", "design", "--json").stdout).channel.path).toBe("design")
    const posted = JSON.parse(runCli("board", "post", "design", "spec ready", "--label", "kind=rfc", "--json").stdout)
    expect(JSON.parse(runCli("board", "reply", posted.message.id, "lgtm", "--json").stdout).message.re).toBe(posted.message.id)
    expect(JSON.parse(runCli("board", "read", posted.message.id, "--json").stdout).replies).toHaveLength(1)
    expect(JSON.parse(runCli("board", "channels", "--json").stdout).channels.some((c: { path: string }) => c.path === "design")).toBe(true)
    expect(JSON.parse(runCli("board", "actors", "--json").stdout).actors.length).toBeGreaterThan(0)
    expect(JSON.parse(runCli("board", "grants", "--json").stdout).grants).toBeDefined()
    expect(JSON.parse(runCli("board", "tasks", "--json").stdout).tasks).toBeDefined()
    expect(JSON.parse(runCli("board", "inbox", "--follow", "design", "--json").stdout).follow.channel).toBe("design")
    expect(JSON.parse(runCli("board", "inbox", "--json").stdout).items).toBeDefined()

    const fwdDir = join(TMP, "forwarded-board")
    mkdirSync(join(fwdDir, "cfg"), { recursive: true })
    mkdirSync(join(fwdDir, "state"), { recursive: true })
    writeFileSync(join(fwdDir, "cfg", "config.toml"), 'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.board]\nenabled = true\n')
    const cpFwd = serve({
      root: tomlRoot(join(fwdDir, "cfg", "config.toml")),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardMemory: true,
      boardSecret: "fwd-secret-0123456789",
      self: ["env", `SBX_CONFIG_DIR=${join(fwdDir, "cfg")}`, `SBX_STATE_DIR=${join(fwdDir, "state")}`, process.execPath, SRC_CLI],
    })
    try {
      const fwdPost = await fetch(`http://127.0.0.1:${cpFwd.server.port}/v1/call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ profile: "work", argv: ["board", "post", "ops", "forwarded post", "--json"] }),
      })
      expect((await fwdPost.json() as { exit: number }).exit).toBe(0)
      const liveThreads = (await (await fetch(`http://127.0.0.1:${cpFwd.server.port}/v1/board/work/threads?channel=ops`)).json()) as { threads: Array<{ message: { text: string } }> }
      expect(liveThreads.threads[0]?.message.text).toBe("forwarded post")
    } finally {
      cpFwd.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Mention settlement & wake-on-inbox E2E

describe("board mention settlement and wake-on-inbox", () => {
  test("settles @sandbox and @owner/sandbox mentions, wakes sleeping recipients, respects scopes/config, and deduplicates bursts", async () => {
    const { fakeSbx, setRecords, readWakeCalls, pollUntil } = makeWakeHarness(join(TMP, "wake-on-inbox"), 120)
    setRecords("team", [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "asleep" },
      { name: "c", owner: "bo", status: "asleep" },
      { name: "d", owner: "ada", status: "awake" },
      { name: "e", owner: "bo", status: "asleep" },
    ])
    setRecords("restricted", [{ name: "locked-s", owner: "ada", status: "asleep" }])
    setRecords("nowake", [{ name: "quiet-s", owner: "ada", status: "asleep" }])

    const issuer = await makeOidcIssuer()
    const SECRET = "wake-test-signing-secret-0123456789"
    const authCfg = oidc({ issuer: issuer.origin, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {} }) })
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "wake-cfg.ts"), {
      profiles: {
        team: { provider: fake.definition, plugins: [board({ wakeOnInbox: true })], auth: authCfg },
        restricted: { provider: fake.definition, plugins: [board({ can: "dev/=read,post", wakeOnInbox: true })], auth: authCfg },
        nowake: { provider: fake.definition, plugins: [board({ wakeOnInbox: false })], auth: authCfg },
      },
    })
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const baseTeam = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const tokA = signSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, SECRET)
    const tokB = signSandboxToken({ profile: "team", sandbox: "b", owner: "ada", bootId: "b-b" }, SECRET)
    const tokD = signSandboxToken({ profile: "team", sandbox: "d", owner: "ada", bootId: "b-d" }, SECRET)

    try {
      // 1. Mention settlement + wake b & c (neither has posted before) while skipping awake a
      const p1 = await boardReq(`${baseTeam}/messages`, tokA, { body: { channel: "coord/a-b-c-d", text: "Coordinate here: @b and @bo/c please check `ignore @d` (CC @a)." } })
      expect(p1.status).toBe(201)
      const p1Json = (await p1.json()) as { message: { id: string; text: string } }
      expect(p1Json.message.text).toContain("@[sbx:user:ada+b]")
      expect(p1Json.message.text).toContain("@[sbx:user:bo+c]")
      expect(p1Json.message.text).toContain("`ignore @d`")

      const firstWakes = await pollUntil(() => {
        const w = readWakeCalls().filter((c) => c.profile === "team")
        return w.some((c) => c.argv[1] === "b") && w.some((c) => c.argv[1] === "c") ? w : null
      })
      expect(firstWakes.find((c) => c.argv[1] === "b")?.user).toBe("ada")
      expect(firstWakes.find((c) => c.argv[1] === "c")?.user).toBe("bo")
      expect(firstWakes.some((c) => c.argv[1] === "a")).toBe(false)
      await new Promise((r) => setTimeout(r, 50))

      // 2. Thread reply wake without explicit mention
      expect((await boardReq(`${baseTeam}/messages`, tokB, { body: { re: p1Json.message.id, text: "b checking in" } })).status).toBe(201)
      setRecords("team", [
        { name: "a", owner: "ada", status: "awake" },
        { name: "b", owner: "ada", status: "asleep" },
        { name: "c", owner: "bo", status: "awake" },
        { name: "d", owner: "ada", status: "asleep" },
        { name: "e", owner: "bo", status: "awake" },
      ])
      expect((await boardReq(`${baseTeam}/channels`, tokA, { body: { path: "alerts", public: true } })).status).toBe(201)
      expect((await boardReq(`${baseTeam}/me/inbox/follow`, tokD, { body: { channel: "alerts" } })).ok).toBe(true)

      const beforeReply = readWakeCalls().length
      expect((await boardReq(`${baseTeam}/messages`, tokA, { body: { re: p1Json.message.id, text: "follow-up for b" } })).status).toBe(201)
      await pollUntil(() => readWakeCalls().slice(beforeReply).some((c) => c.argv[1] === "b"))

      // 3. Channel follow wake (alerts is an explicit public channel)
      const beforeAlert = readWakeCalls().length
      expect((await boardReq(`${baseTeam}/messages`, tokA, { body: { channel: "alerts", text: "deploy alert" } })).status).toBe(201)
      await pollUntil(() => readWakeCalls().slice(beforeAlert).some((c) => c.argv[1] === "d"))

      // 4 & 5. Restricted channel scope & wakeOnInbox: false skip waking
      const adaTok = await issuer.signIdToken("ada@example.com")
      expect((await boardReq(`http://127.0.0.1:${cp.server.port}/v1/board/restricted/messages`, adaTok, { body: { channel: "secret-ops", text: "ping @locked-s" } })).status).toBe(201)
      const tokNowake = signSandboxToken({ profile: "nowake", sandbox: "sender", owner: "ada", bootId: "b-nw" }, SECRET)
      expect((await boardReq(`http://127.0.0.1:${cp.server.port}/v1/board/nowake/messages`, tokNowake, { body: { channel: "dev", text: "ping @quiet-s" } })).status).toBe(201)

      // 6. Burst deduplication: 3 rapid mentions spawn only 1 wake
      setRecords("team", [{ name: "a", owner: "ada", status: "awake" }, { name: "e", owner: "bo", status: "asleep" }])
      const beforeBurst = readWakeCalls().length
      await Promise.all([1, 2, 3].map((n) => boardReq(`${baseTeam}/messages`, tokA, { body: { channel: "coord/burst", text: `burst ${n} @e` } })))
      await pollUntil(() => readWakeCalls().slice(beforeBurst).some((c) => c.argv[1] === "e"))
      await new Promise((r) => setTimeout(r, 150))
      expect(readWakeCalls().slice(beforeBurst).filter((c) => c.argv[1] === "e")).toHaveLength(1)
      expect(readWakeCalls().some((c) => c.profile === "restricted" || c.profile === "nowake")).toBe(false)
    } finally {
      cp.stop()
      issuer.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })

  test("fresh wake-on-inbox check does not reuse a stale in-flight _records lookup", async () => {
    const { fakeSbx, setRecords, readWakeCalls, readRecordsCalls, pollUntil } = makeWakeHarness(join(TMP, "stale-inflight-wake"), 20, 300)
    setRecords("team", [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "awake" },
    ])

    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "stale-inflight-cfg.ts"), {
      profiles: {
        team: { provider: fake.definition, plugins: [board({ wakeOnInbox: true })] },
      },
    })
    const SECRET = "stale-inflight-signing-secret-0123456789"
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const baseTeam = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const tokA = signSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, SECRET)

    try {
      expect((await boardReq(`${baseTeam}/messages`, tokA, { body: { channel: "general", text: "public update" } })).status).toBe(201)
      await pollUntil(() => readRecordsCalls().length >= 1)

      setRecords("team", [
        { name: "a", owner: "ada", status: "awake" },
        { name: "b", owner: "ada", status: "asleep" },
      ])
      expect((await boardReq(`${baseTeam}/messages`, tokA, { body: { channel: "coord/race", text: "wake @[b] now" } })).status).toBe(201)

      await pollUntil(() => readWakeCalls().some((c) => c.argv[1] === "b"))
    } finally {
      cp.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Scoped channels & membership enforcement

describe("scoped channels and membership enforcement", () => {
  test("creates member-scoped channels (no manage/sync), enforces reads/posts/wake-on-inbox, supports updates, persists across restart, and works via MCP", async () => {
    const boardDir = join(TMP, "scoped-channels", "board-data")
    mkdirSync(boardDir, { recursive: true })
    const { fakeSbx, setRecords, readWakeCalls, pollUntil } = makeWakeHarness(join(TMP, "scoped-channels"), 40)
    setRecords("team", [{ name: "a", owner: "ada", status: "awake" }, { name: "b", owner: "ada", status: "awake" }, { name: "c", owner: "bo", status: "awake" }, { name: "d", owner: "ada", status: "awake" }])

    const issuer = await makeOidcIssuer()
    const SECRET = "scope-test-signing-secret-0123456789"
    const root = rootFromInput(join(TMP, "scoped-cfg.ts"), {
      profiles: {
        team: { provider: fakeProvider().definition, plugins: [board({ wakeOnInbox: true })], auth: oidc({ issuer: issuer.origin, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }) }) },
      },
    })
    const cp1 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const [tokA, tokB, tokC, tokD] = ["a", "b", "c", "d"].map((name) => signSandboxToken({ profile: "team", sandbox: name, owner: name === "c" ? "bo" : "ada", bootId: `b-${name}` }, SECRET))
    const [tokAda, tokBo, tokCy] = await Promise.all([issuer.signIdToken("ada@example.com"), issuer.signIdToken("bo@example.com"), issuer.signIdToken("cy@example.com")])

    try {
      const base1 = `http://127.0.0.1:${cp1.server.port}/v1/board/team`
      const mcpCreate = (await callMcpTool(base1, tokA!, "board_channels", { create: "coord/a-b-c", members: ["b", "c"] })) as { channel: { path: string }; scope: { members: string[]; pattern: string } }
      expect(mcpCreate.channel.path).toBe("coord/a-b-c")
      expect(mcpCreate.scope.pattern).toBe("coord/a-b-c/")
      expect(mcpCreate.scope.members).toEqual(["a", "b", "c"])
      expect(((await callMcpTool(base1, tokA!, "board_channels", { scopes: true })) as { scopes: Array<{ path: string }> }).scopes.some((s) => s.path === "coord/a-b-c")).toBe(true)

      expect((await boardReq(`${base1}/channels`, tokA, { body: { path: "dm/a-b", members: ["b"] } })).status).toBe(201)
      expect((await boardReq(`${base1}/channels`, tokA, { body: { path: "general", public: true, text: "public update" } })).status).toBe(201)

      // Mentioning @[b] and outsider @[d] inside scoped room wakes only member `b`
      setRecords("team", [{ name: "a", owner: "ada", status: "awake" }, { name: "b", owner: "ada", status: "asleep" }, { name: "c", owner: "bo", status: "awake" }, { name: "d", owner: "ada", status: "asleep" }])
      const secPost = await boardReq(`${base1}/messages`, tokA, { body: { channel: "coord/a-b-c", text: "Sync for @[b] and outsider @[d]" } })
      expect(secPost.status).toBe(201)
      const secMsg = (await secPost.json()) as { message: { id: string; text: string } }
      expect(secMsg.message.text).toContain("@[sbx:user:ada+b]")
      expect(secMsg.message.text).toContain("@[sbx:user:ada+d]")
      await pollUntil(() => readWakeCalls().some((w) => w.argv[1] === "b"))
      await new Promise((r) => setTimeout(r, 120))
      expect(readWakeCalls().some((w) => w.argv[1] === "d")).toBe(false)

      // Members can read and post in subtree; outsider `d` (even same owner) is blocked everywhere
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokB)).status).toBe(200)
      expect((await boardReq(`${base1}/messages`, tokC, { body: { channel: "coord/a-b-c/notes", text: "notes from c" } })).status).toBe(201)

      const dCh = (await (await boardReq(`${base1}/channels`, tokD)).json()) as { channels: Array<{ path: string }> }
      expect(dCh.channels.some((c) => c.path.startsWith("coord/a-b-c") || c.path === "dm/a-b")).toBe(false)
      expect(dCh.channels.some((c) => c.path === "general")).toBe(true)
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokD)).status).toBe(404)
      expect((await boardReq(`${base1}/messages`, tokD, { body: { re: secMsg.message.id, text: "sneak" } })).status).toBe(404)
      expect((await boardReq(`${base1}/messages`, tokD, { body: { channel: "coord/a-b-c/notes", text: "sneak" } })).status).toBe(403)
      expect(((await (await boardReq(`${base1}/scopes`, tokD)).json()) as { scopes: unknown[] }).scopes).toHaveLength(0)
      expect((await boardReq(`${base1}/scopes`, tokD, { method: "PATCH", body: { path: "coord/a-b-c", add: ["d"] } })).status).toBe(404)

      // Anti-hijacking, overlap conflicts, and non-creator 403s
      expect((await boardReq(`${base1}/channels`, tokD, { body: { path: "general", members: ["d"] } })).status).toBe(409)
      expect((await boardReq(`${base1}/channels`, tokA, { body: { path: "coord", members: ["b"] } })).status).toBe(409)
      expect((await boardReq(`${base1}/channels`, tokA, { body: { path: "coord/a-b-c/sub", members: ["b"] } })).status).toBe(409)
      expect((await boardReq(`${base1}/scopes`, tokB, { method: "PATCH", body: { path: "coord/a-b-c", remove: ["c"] } })).status).toBe(403)
      expect((await boardReq(`${base1}/scopes?path=coord%2Fa-b-c`, tokB, { method: "DELETE" })).status).toBe(403)
      expect((await boardReq(`${base1}/channels`, tokB, { body: { path: "coord/blocked", members: ["b"] }, headers: { "x-board-can": "other/=read,post" } })).status).toBe(403)

      // Non-admin teammate visibility by owned sandboxes vs admin
      expect(((await (await boardReq(`${base1}/scopes`, tokBo)).json()) as { scopes: Array<{ path: string }> }).scopes.map((s) => s.path)).toEqual(["coord/a-b-c"])
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokBo)).status).toBe(200)
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokCy)).status).toBe(404)
      expect(((await (await boardReq(`${base1}/scopes`, tokAda)).json()) as { scopes: Array<{ path: string }> }).scopes.map((s) => s.path).sort()).toEqual(["coord/a-b-c", "dm/a-b"])

      // Dynamic membership updates via MCP & restart persistence
      const patch = (await callMcpTool(base1, tokA!, "board_channels", { channel: "coord/a-b-c", add_members: ["d"], remove_members: ["c"] })) as { scope: { members: string[] } }
      expect(patch.scope.members).toEqual(["a", "b", "d"])
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokD)).status).toBe(200)
      expect((await boardReq(`${base1}/messages/${secMsg.message.id}`, tokC)).status).toBe(404)

      cp1.stop()
      await new Promise((r) => setTimeout(r, 60))
      const cp2 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
      try {
        const base2 = `http://127.0.0.1:${cp2.server.port}/v1/board/team`
        expect((await boardReq(`${base2}/messages/${secMsg.message.id}`, tokD)).status).toBe(200)
        expect((await boardReq(`${base2}/messages/${secMsg.message.id}`, tokC)).status).toBe(404)
      } finally {
        cp2.stop()
        await new Promise((r) => setTimeout(r, 60))
      }
    } finally {
      cp1.stop()
      issuer.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })

  test("sbx board channels CLI supports --create --members, --scopes, --channel --add-member, and --unscope", async () => {
    const [cfgDir, stateDir] = [join(TMP, "scoped-cli/cfg"), join(TMP, "scoped-cli/state")]
    mkdirSync(cfgDir, { recursive: true })
    mkdirSync(stateDir, { recursive: true })
    writeFileSync(join(cfgDir, "config.toml"), 'default_profile = "team"\n\n[profiles.team.modal]\nprofile = "m"\n\n[profiles.team.ssh]\nenabled = true\n\n[profiles.team.board]\nenabled = true\n')

    const SECRET = "scoped-cli-secret-0123456789"
    const cp = serve({
      root: tomlRoot(join(cfgDir, "config.toml")),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardMemory: true,
      boardSecret: SECRET,
      self: ["env", `SBX_CONFIG_DIR=${cfgDir}`, `SBX_STATE_DIR=${stateDir}`, process.execPath, SRC_CLI],
    })
    const tokC = signSandboxToken({ profile: "team", sandbox: "c", owner: "bo", bootId: "b-c" }, SECRET)
    const runFwd = async (argv: string[]) => {
      const r = await fetch(`http://127.0.0.1:${cp.server.port}/v1/call`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ profile: "team", argv }) })
      const data = (await r.json()) as { exit: number; stdout: string }
      expect(data.exit).toBe(0)
      return JSON.parse(data.stdout) as Record<string, unknown>
    }

    try {
      const base = `http://127.0.0.1:${cp.server.port}/v1/board/team`
      const cliCreate = (await runFwd(["board", "channels", "--create", "coord/cli-room", "--members", "b", "--text", "kickoff brief", "--json"])) as {
        scope: { members: string[] }
        message?: { text: string; labels?: Record<string, string> }
      }
      expect(cliCreate.scope.members).toEqual(["b"])
      expect(cliCreate.message?.text).toContain("kickoff brief")
      expect(cliCreate.message?.text).toContain("@b")
      expect(cliCreate.message?.labels?.["sbx.event"]).toBe("channel_invite")
      expect(((await runFwd(["board", "channels", "--scopes", "--json"])) as { scopes: Array<{ path: string }> }).scopes.some((s) => s.path === "coord/cli-room")).toBe(true)
      expect((await runFwd(["board", "channels", "--channel", "coord/cli-room", "--add-member", "a", "--json"]) as { scope: { members: string[] } }).scope.members).toEqual(["b", "a"])
      expect((await boardReq(`${base}/messages`, tokC, { body: { channel: "coord/cli-room", text: "blocked?" } })).status).toBe(403)
      expect((await runFwd(["board", "channels", "--channel", "coord/cli-room", "--unscope", "--json"]) as { removed: string }).removed).toBe("coord/cli-room")
      expect((await boardReq(`${base}/messages`, tokC, { body: { channel: "coord/cli-room", text: "open now" } })).status).toBe(201)
      // Private-by-default CLI flags: --public and --members on board post
      const cliPriv = (await runFwd(["board", "channels", "--create", "coord/cli-priv", "--json"])) as { scope: { members: string[] } }
      expect(cliPriv.scope).toBeDefined()
      const cliPub = (await runFwd(["board", "channels", "--create", "coord/cli-pub", "--public", "--json"])) as { public: boolean; scope?: unknown }
      expect(cliPub.public).toBe(true)
      expect(cliPub.scope).toBeUndefined()
      const cliPostPriv = (await runFwd(["board", "post", "coord/cli-post-priv", "private note", "--members", "b", "--json"])) as { scope: { members: string[] } }
      expect(cliPostPriv.scope.members).toEqual(["b"])
      const cliPostPub = (await runFwd(["board", "post", "coord/cli-post-pub", "public note", "--public", "--json"])) as { scope?: unknown }
      expect(cliPostPub.scope).toBeUndefined()
      expect((await boardReq(`${base}/messages`, tokC, { body: { channel: "coord/cli-post-pub", text: "c sees public" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokC, { body: { channel: "coord/cli-post-priv", text: "c blocked" } })).status).toBe(403)
    } finally {
      cp.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })

  test("private-by-default creation, mention auto-scoping, rollback, empty access, scale past CAN_MAX, legacy v1->v2 migration, and admin retroactive restriction", async () => {
    const SECRET = "priv-default-secret-0123456789"
    const { fakeSbx, setRecords } = makeWakeHarness(join(TMP, "priv-default-records"), 10)
    const sandboxes = [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "awake" },
      { name: "c", owner: "bo", status: "awake" },
      { name: "d", owner: "cy", status: "awake" },
    ]
    setRecords("team", sandboxes)
    setRecords("empty", [
      { name: "e1", owner: "ada", status: "awake" },
      { name: "e2", owner: "bo", status: "awake" },
    ])
    const issuer = await makeOidcIssuer()
    const authCfg = oidc({ issuer: issuer.origin, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {}, cy: {} }) })
    const root = rootFromInput(join(TMP, "priv-default-cfg.ts"), {
      profiles: {
        team: {
          provider: fakeProvider().definition,
          plugins: [board({ channels: ["dev", "shared/"], wakeOnInbox: false })],
          auth: authCfg,
        },
        empty: {
          provider: fakeProvider().definition,
          plugins: [board({ wakeOnInbox: false })],
          auth: authCfg,
        },
      },
    })
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const base = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const emptyBase = `http://127.0.0.1:${cp.server.port}/v1/board/empty`
    const [tokA, tokB, tokC, tokD] = [
      signSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, SECRET),
      signSandboxToken({ profile: "team", sandbox: "b", owner: "ada", bootId: "b-b" }, SECRET),
      signSandboxToken({ profile: "team", sandbox: "c", owner: "bo", bootId: "b-c" }, SECRET),
      signSandboxToken({ profile: "team", sandbox: "d", owner: "cy", bootId: "b-d" }, SECRET),
    ]
    const [tokAda, tokBo] = await Promise.all([issuer.signIdToken("ada@example.com"), issuer.signIdToken("bo@example.com")])
    const tokEmpty1 = signSandboxToken({ profile: "empty", sandbox: "e1", owner: "ada", bootId: "b-e1" }, SECRET)
    const tokEmpty2 = signSandboxToken({ profile: "empty", sandbox: "e2", owner: "bo", bootId: "b-e2" }, SECRET)

    try {
      // 1. Empty-access sandbox (0 public channels, 0 rooms) gets 200 everywhere
      for (const path of ["/me", "/channels", "/threads", "/actors", "/me/inbox", "/me/inbox/events?wait=0.2"]) {
        const res = await boardReq(`${emptyBase}${path}`, tokEmpty1)
        expect(res.status, path).toBe(200)
      }
      expect(((await (await boardReq(`${emptyBase}/channels`, tokEmpty1)).json()) as { channels: unknown[] }).channels).toEqual([])
      expect(((await (await boardReq(`${emptyBase}/threads`, tokEmpty1)).json()) as { threads: unknown[] }).threads).toEqual([])
      expect(((await (await boardReq(`${emptyBase}/me/inbox`, tokEmpty1)).json()) as { items: unknown[] }).items).toEqual([])

      // 2. POST /channels without members or public creates a private room; public: true makes it visible; public + members -> 400
      expect((await boardReq(`${base}/channels`, tokA, { body: { path: "priv-room" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "priv-room", text: "secret" } })).status).toBe(201)
      expect(((await (await boardReq(`${base}/channels`, tokB)).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "priv-room")).toBe(false)
      expect((await boardReq(`${base}/messages`, tokB, { body: { channel: "priv-room", text: "blocked" } })).status).toBe(403)
      expect((await boardReq(`${base}/channels`, tokA, { body: { path: "bad-combo", public: true, members: ["b"] } })).status).toBe(400)
      expect((await boardReq(`${base}/channels`, tokA, { body: { path: "open-room", public: true, text: "open to all" } })).status).toBe(201)
      expect(((await (await boardReq(`${base}/channels`, tokD)).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "open-room")).toBe(true)

      // 3. Configured public channels: exact "dev" and prefix "shared/" are public; "dev/pr-57" stays private!
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "dev", text: "team dev" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "shared/ops", text: "team ops" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "dev/pr-57", text: "review for @b" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "dev", text: "d posts in dev" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "shared/ops", text: "d posts in shared/ops" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokB, { body: { channel: "dev/pr-57", text: "b in pr-57" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "dev/pr-57", text: "d blocked" } })).status).toBe(403)

      // 4. Auto-scoping from mentions (bare, owner/sandbox, bracketed, actor id), ignoring code and unknown @pkg/name
      const autoRes = await boardReq(`${base}/messages`, tokA, {
        body: {
          channel: "pr-99-review",
          text: "Review @b, @bo/c, @[sbx:user:ada+b], ignore @vercel/board, @param, `@d`, and ```\n@d\n```",
        },
      })
      expect(autoRes.status).toBe(201)
      const autoJson = (await autoRes.json()) as { message: { id: string }; scope: { members: string[] } }
      expect(autoJson.scope.members.sort()).toEqual(["a", "b", "c"])
      expect((await boardReq(`${base}/messages/${autoJson.message.id}`, tokB)).status).toBe(200)
      expect((await boardReq(`${base}/messages/${autoJson.message.id}`, tokC)).status).toBe(200)
      expect((await boardReq(`${base}/messages/${autoJson.message.id}`, tokD)).status).toBe(404)
      expect(((await (await boardReq(`${base}/channels`, tokD)).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "pr-99-review")).toBe(false)

      // 5. Auto-scoping with NO mentions creates creator-only private channel
      const soloRes = await boardReq(`${base}/messages`, tokA, { body: { channel: "solo-notes", text: "just me" } })
      expect(soloRes.status).toBe(201)
      const soloJson = (await soloRes.json()) as { message: { id: string }; scope: { members: string[] } }
      expect(soloJson.scope.members).toEqual(["a"])
      expect((await boardReq(`${base}/messages/${soloJson.message.id}`, tokB)).status).toBe(404)

      // 6. Failed POST /messages rolls back optimistic scope/public entry
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "rollback-priv", text: "   " } })).status).toBe(400)
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "rollback-pub", text: "   ", public: true } })).status).toBe(400)
      expect(((await (await boardReq(`${base}/scopes`, tokAda)).json()) as { scopes: Array<{ path: string }> }).scopes.some((s) => s.path === "rollback-priv")).toBe(false)
      // Since rollback-priv rolled back cleanly, tokB can now create it as its own room
      const reclaim = await boardReq(`${base}/messages`, tokB, { body: { channel: "rollback-priv", text: "now b owns it" } })
      expect(reclaim.status).toBe(201)
      expect(((await reclaim.json()) as { scope: { members: string[] } }).scope.members).toEqual(["b"])

      // 7. POST /messages with public: true creates a public channel visible to all
      expect((await boardReq(`${base}/messages`, tokA, { body: { channel: "announcements", text: "hi all", public: true } })).status).toBe(201)
      expect(((await (await boardReq(`${base}/channels`, tokD)).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "announcements")).toBe(true)

      // 8. Admin retroactive restriction via PATCH /scopes (no wake/message unless text provided) & non-admin denied
      expect((await boardReq(`${base}/scopes`, tokBo, { method: "PATCH", body: { path: "open-room", members: ["b"] } })).status).toBe(404)
      expect((await boardReq(`${base}/scopes`, tokA, { method: "PATCH", body: { path: "open-room", members: ["b"] } })).status).toBe(404)
      expect((await boardReq(`${base}/scopes`, tokAda, { method: "PATCH", body: { path: "dev", members: ["b"] } })).status).toBe(409)
      const restrict = await boardReq(`${base}/scopes`, tokAda, { method: "PATCH", body: { path: "open-room", members: ["b"] } })
      expect(restrict.status).toBe(200)
      const restrictJson = (await restrict.json()) as { scope: { members: string[] }; message?: unknown }
      expect(restrictJson.scope.members).toEqual(["b"])
      expect(restrictJson.message).toBeUndefined()
      expect((await boardReq(`${base}/messages`, tokB, { body: { channel: "open-room", text: "b allowed" } })).status).toBe(201)
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "open-room", text: "d blocked" } })).status).toBe(403)
      // Admin can also restrict to members: [] (admin-only)
      expect((await boardReq(`${base}/scopes`, tokAda, { method: "PATCH", body: { path: "announcements", members: [] } })).status).toBe(200)
      expect((await boardReq(`${base}/messages`, tokB, { body: { channel: "announcements", text: "b blocked" } })).status).toBe(403)
      expect((await boardReq(`${base}/messages`, tokAda, { body: { channel: "announcements", text: "admin allowed" } })).status).toBe(201)
      // DELETE /scopes unscopes back into publicChannels
      const unscopeRes = await boardReq(`${base}/scopes?path=open-room`, tokAda, { method: "DELETE" })
      expect(unscopeRes.status).toBe(200)
      expect((await unscopeRes.json()) as { public: boolean }).toMatchObject({ removed: "open-room", public: true })
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "open-room", text: "d public again" } })).status).toBe(201)

      // 9. Scale past CAN_MAX: 310 scoped rooms across distinct sandboxes do not hit scope_limit
      for (let i = 0; i < 310; i++) {
        const sbxName = `w-${i}`
        const sbxTok = signSandboxToken({ profile: "empty", sandbox: sbxName, owner: "ada", bootId: `b-${i}` }, SECRET)
        const r = await boardReq(`${emptyBase}/channels`, sbxTok, { body: { path: `rooms/r-${i}`, members: [] } })
        expect(r.status, `room ${i}`).toBe(201)
      }
      // Non-member sandboxes still work with tiny allow-lists
      expect(((await (await boardReq(`${emptyBase}/channels`, tokEmpty1)).json()) as { channels: unknown[] }).channels).toEqual([])
      expect((await boardReq(`${emptyBase}/me`, tokEmpty1)).status).toBe(200)
      expect((await boardReq(`${emptyBase}/me/inbox`, tokEmpty1)).status).toBe(200)
      expect((await boardReq(`${emptyBase}/messages`, tokEmpty1, { body: { channel: "rooms/new-chat", text: "ping @e2" } })).status).toBe(201)
      expect(((await (await boardReq(`${emptyBase}/channels`, tokEmpty2)).json()) as { channels: Array<{ path: string }> }).channels.map((c) => c.path)).toEqual(["rooms/new-chat"])

      // 10. MCP server exposes public/members and private-by-default instructions
      const mcpInit = await new Promise<Record<string, unknown>>((resolve, reject) => {
        const child = spawn("python3", [MCP_PY], {
          stdio: ["pipe", "pipe", "pipe"],
          env: { PATH: process.env.PATH, HOME: process.env.HOME, SBX_BOARD_URL: base, SBX_BOARD_TOKEN: tokA },
        })
        let stdout = ""
        child.stdout.on("data", (d) => (stdout += Buffer.from(d).toString("utf8")))
        child.on("error", reject)
        child.on("exit", () => resolve(JSON.parse(stdout.trim().split("\n")[0]!) as Record<string, unknown>))
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n")
        child.stdin.end()
      })
      expect(String((mcpInit.result as { instructions: string }).instructions)).toContain("private (member-scoped) by default")
      const mcpPub = (await callMcpTool(base, tokA, "board_channels", { create: "mcp-open", public: true })) as { public: boolean }
      expect(mcpPub.public).toBe(true)
      const mcpPost = (await callMcpTool(base, tokA, "board_post", { channel: "mcp-priv", text: "hi", members: ["b"] })) as { scope: { members: string[] } }
      expect(mcpPost.scope.members).toEqual(["a", "b"])
      expect((await boardReq(`${base}/messages`, tokD, { body: { channel: "mcp-priv", text: "d blocked" } })).status).toBe(403)
    } finally {
      cp.stop()
      issuer.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })

  test("legacy v1 SQLite board migrates existing unscoped channels to publicChannels while new channels default to private", async () => {
    const migDir = join(TMP, "legacy-v1-migration")
    mkdirSync(join(migDir, "team"), { recursive: true })
    const { createBoardHost } = await import("../src/control/board-host.ts")
    const host1 = createBoardHost({ dir: migDir })
    try {
      const adminAuth = { kind: "user" as const, person: "ada", admin: true }
      await host1.handleRequest("team", new Request("http://127.0.0.1/v1/board/team/messages", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ channel: "legacy-pub", text: "old public" }) }), adminAuth)
      await host1.handleRequest("team", new Request("http://127.0.0.1/v1/board/team/channels", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ path: "legacy-scoped", members: ["a"] }) }), adminAuth)
    } finally {
      await host1.close()
    }
    // Overwrite sbx-scopes.json back to v1 shape (no publicChannels) to simulate upgrade
    const scopesFile = join(migDir, "team", "sbx-scopes.json")
    const v2 = JSON.parse(readFileSync(scopesFile, "utf8")) as { scopes: Array<{ path?: string }> }
    writeFileSync(scopesFile, JSON.stringify({ version: 1, scopes: v2.scopes.filter((s) => s.path !== "legacy-pub") }, null, 2) + "\n")

    const host2 = createBoardHost({ dir: migDir })
    const sbxA = { kind: "sandbox" as const, claims: { profile: "team", sandbox: "a", owner: "ada", bootId: "b", can: DEFAULT_SANDBOX_CAN, iat: 1, exp: 9999999999 } }
    const sbxB = { kind: "sandbox" as const, claims: { profile: "team", sandbox: "b", owner: "bo", bootId: "b", can: DEFAULT_SANDBOX_CAN, iat: 1, exp: 9999999999 } }
    try {
      const bCh = (await (await host2.handleRequest("team", new Request("http://127.0.0.1/v1/board/team/channels"), sbxB)).json()) as { channels: Array<{ path: string }> }
      expect(bCh.channels.map((c) => c.path)).toEqual(["legacy-pub"])
      const persisted = JSON.parse(readFileSync(scopesFile, "utf8")) as { version: number; publicChannels: string[]; scopes: Array<{ path: string }> }
      expect(persisted.version).toBe(2)
      expect(persisted.publicChannels).toEqual(["legacy-pub"])
      expect(persisted.scopes.map((s) => s.path)).toEqual(["legacy-scoped"])

      // Brand-new channel after migration defaults to private
      await host2.handleRequest("team", new Request("http://127.0.0.1/v1/board/team/messages", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ channel: "fresh-priv", text: "only a" }) }), sbxA)
      const bChAfter = (await (await host2.handleRequest("team", new Request("http://127.0.0.1/v1/board/team/channels"), sbxB)).json()) as { channels: Array<{ path: string }> }
      expect(bChAfter.channels.map((c) => c.path)).toEqual(["legacy-pub"])
    } finally {
      await host2.close()
    }
  })

  test("PR #287 review regressions: corrupt scopes, legacy CAN_MAX cap, /scopes bypass, hidden channel hijack, bidirectional overlap, and concurrent POST race", async () => {
    const { createBoardHost } = await import("../src/control/board-host.ts")
    const sbx = (name: string, owner = "ada") => ({
      kind: "sandbox" as const,
      claims: { profile: "team", sandbox: name, owner, bootId: "b", can: DEFAULT_SANDBOX_CAN, iat: 1, exp: 9999999999 },
    })
    const admin = { kind: "user" as const, person: "ada", admin: true }
    const user = (person: string) => ({ kind: "user" as const, person, admin: false })
    const call = (host: Awaited<ReturnType<typeof createBoardHost>>, auth: unknown, method: string, path: string, body?: unknown) =>
      host.handleRequest(
        "team",
        new Request(`http://127.0.0.1/v1/board/team${path}`, {
          method,
          ...(body !== undefined ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : {}),
        }),
        auth as never,
      )

    // 1. Corrupt sbx-scopes.json next to an existing .db is neither auto-migrated nor overwritten.
    const corruptDir = join(TMP, "corrupt-scopes")
    const seedHost = createBoardHost({ dir: corruptDir })
    try {
      await call(seedHost, admin, "POST", "/messages", { channel: "secret-ch", text: "do not leak" })
    } finally {
      await seedHost.close()
    }
    const corruptFile = join(corruptDir, "team", "sbx-scopes.json")
    writeFileSync(corruptFile, "{broken json")
    const corruptHost = createBoardHost({ dir: corruptDir })
    try {
      expect(((await (await call(corruptHost, sbx("b"), "GET", "/channels")).json()) as { channels: unknown[] }).channels).toEqual([])
      expect((await call(corruptHost, sbx("b"), "POST", "/channels", { path: "other" })).status).toBe(500)
      expect((await call(corruptHost, admin, "POST", "/messages", { channel: "new-ch", text: "hi" })).status).toBe(500)
      expect(readFileSync(corruptFile, "utf8")).toBe("{broken json")
    } finally {
      await corruptHost.close()
    }

    // 2. Legacy v1 migration with >110 channels skips configured public channels and stays under CAN_MAX.
    const bigMigDir = join(TMP, "big-legacy-mig")
    mkdirSync(join(bigMigDir, "team"), { recursive: true })
    const { board: rawBoard } = await import("@vercel/board")
    const { local: rawLocal } = await import("@vercel/board/backend-local")
    const rawBackend = rawLocal({ dir: join(bigMigDir, "team") })
    const rawB = rawBoard({
      backend: rawBackend,
      name: "team",
      basePath: "/v1/board/team",
      url: "http://127.0.0.1/v1/board/team",
      authenticate: () => ({ id: "sbx:user:ada", kind: "person", handle: "ada" }),
    })
    try {
      for (let i = 0; i < 120; i++) {
        await rawB.fetch(
          new Request("http://127.0.0.1/v1/board/team/messages", {
            method: "POST",
            headers: { authorization: "Bearer x", "content-type": "application/json" },
            body: JSON.stringify({ channel: `legacy-room-${String(i).padStart(3, "0")}`, text: `msg ${i}` }),
          }),
        )
      }
      await rawB.fetch(
        new Request("http://127.0.0.1/v1/board/team/messages", {
          method: "POST",
          headers: { authorization: "Bearer x", "content-type": "application/json" },
          body: JSON.stringify({ channel: "cfg-pub/sub", text: "covered by config" }),
        }),
      )
    } finally {
      await rawBackend.close()
    }
    const bigScopesFile = join(bigMigDir, "team", "sbx-scopes.json")
    writeFileSync(bigScopesFile, JSON.stringify({ version: 1, scopes: [] }, null, 2) + "\n")
    const origErr = console.error
    const warnings: string[] = []
    console.error = (...args: unknown[]) => warnings.push(args.map(String).join(" "))
    const bigHost = createBoardHost({ dir: bigMigDir, resolvePublicChannels: () => ["cfg-pub/"] })
    try {
      expect((await call(bigHost, sbx("b"), "GET", "/channels")).status).toBe(200)
      expect((await call(bigHost, sbx("b"), "GET", "/me")).status).toBe(200)
      expect((await call(bigHost, sbx("b"), "GET", "/scopes")).status).toBe(200)
      const persisted = JSON.parse(readFileSync(bigScopesFile, "utf8")) as { version: number; publicChannels: string[] }
      expect(persisted.version).toBe(2)
      expect(persisted.publicChannels.some((p) => p.startsWith("cfg-pub/"))).toBe(false)
      expect(persisted.publicChannels.length).toBeLessThan(120)
      expect(warnings.some((w) => w.includes("CAN_MAX"))).toBe(true)
    } finally {
      console.error = origErr
      await bigHost.close()
    }

    // 3. /scopes bypasses initialHeaders CAN_MAX failure even when publicChannels exceeds CAN_MAX.
    const overDir = join(TMP, "over-can-max-scopes")
    mkdirSync(join(overDir, "team"), { recursive: true })
    writeFileSync(
      join(overDir, "team", "sbx-scopes.json"),
      JSON.stringify({
        version: 2,
        publicChannels: Array.from({ length: 140 }, (_, i) => `pub-${String(i).padStart(3, "0")}`),
        scopes: [{ path: "my-room", pattern: "my-room/", createdBy: "sandbox:a", members: ["a"], createdAt: new Date().toISOString() }],
      }),
    )
    const overHost = createBoardHost({ dir: overDir })
    try {
      expect((await call(overHost, sbx("a"), "GET", "/channels")).status).toBe(400)
      const scRes = await call(overHost, sbx("a"), "GET", "/scopes")
      expect(scRes.status).toBe(200)
      expect(((await scRes.json()) as { scopes: Array<{ path: string }> }).scopes.map((s) => s.path)).toEqual(["my-room"])
    } finally {
      await overHost.close()
    }

    // 4. Headroom checks non-admin user creators (members: []) and existing scoped members on extraPublic.
    const hrHost = createBoardHost({ memory: true, resolvePublicChannels: () => [] })
    try {
      const bob = user("bob")
      let hitLimit = false
      for (let i = 0; i < 160; i++) {
        const r = await call(hrHost, bob, "POST", "/channels", { path: `user-room-${String(i).padStart(3, "0")}`, members: [] })
        if (r.status === 409) {
          expect(((await r.json()) as { error: { code: string } }).error.code).toBe("scope_limit")
          hitLimit = true
          break
        }
        expect(r.status).toBe(201)
      }
      expect(hitLimit).toBe(true)
      // Adding a new public channel now pushes bob (who is near CAN_MAX) over CAN_MAX -> 409 scope_limit.
      let pubHitLimit = false
      for (let i = 0; i < 30; i++) {
        const r = await call(hrHost, admin, "POST", "/channels", { path: `extra-pub-${i}`, public: true })
        if (r.status === 409) {
          expect(((await r.json()) as { error: { code: string } }).error.code).toBe("scope_limit")
          pubHitLimit = true
          break
        }
      }
      expect(pubHitLimit).toBe(true)
    } finally {
      await hrHost.close()
    }

    // 5. Hidden existing channel hijack protection, bidirectional public overlap, trailing-/ prefix restriction, and concurrent POST race.
    const secDir = join(TMP, "sec-and-race")
    const preHost = createBoardHost({ dir: secDir, resolvePublicChannels: () => ["removed-pub"] })
    try {
      expect((await call(preHost, admin, "POST", "/messages", { channel: "removed-pub", text: "former public secret" })).status).toBe(201)
    } finally {
      await preHost.close()
    }
    // Simulate removing "removed-pub" from [board] channels on v2 scopes.
    writeFileSync(join(secDir, "team", "sbx-scopes.json"), JSON.stringify({ version: 2, publicChannels: ["pub/"], scopes: [] }))
    const secHost = createBoardHost({ dir: secDir, resolvePublicChannels: () => ["cfg/child"] })
    try {
      // Non-admin cannot hijack "removed-pub" via POST /channels { public: true }, POST /messages, or POST /messages { public: true }.
      expect((await call(secHost, sbx("b"), "POST", "/channels", { path: "removed-pub", public: true })).status).toBe(409)
      expect((await call(secHost, sbx("b"), "POST", "/messages", { channel: "removed-pub", text: "hijack" })).status).toBe(409)
      expect((await call(secHost, sbx("b"), "POST", "/messages", { channel: "removed-pub", text: "hijack", public: true })).status).toBe(409)
      // Admin can explicitly restrict "removed-pub".
      expect((await call(secHost, admin, "PATCH", "/scopes", { path: "removed-pub", members: ["a"] })).status).toBe(200)
      expect((await call(secHost, sbx("a"), "GET", "/channels")).status).toBe(200)

      // Bidirectional public overlap: parent "cfg" conflicts with configured "cfg/child".
      expect((await call(secHost, sbx("a"), "POST", "/channels", { path: "cfg", members: ["a"] })).status).toBe(409)
      expect((await call(secHost, sbx("a"), "POST", "/messages", { channel: "cfg", text: "overlap" })).status).toBe(409)
      expect((await call(secHost, admin, "PATCH", "/scopes", { path: "cfg", members: ["a"] })).status).toBe(409)

      // Trailing-/ prefix "pub/" in publicChannels: restricting child "pub/sub" returns 409; restricting "pub" removes "pub/".
      expect((await call(secHost, admin, "PATCH", "/scopes", { path: "pub/sub", members: ["a"] })).status).toBe(409)
      expect((await call(secHost, admin, "PATCH", "/scopes", { path: "pub", members: ["a"] })).status).toBe(200)
      expect((await call(secHost, sbx("b"), "POST", "/messages", { channel: "pub/sub", text: "blocked" })).status).toBe(403)

      // Concurrent invalid + valid POST /messages to brand-new channel does not orphan the valid post's channel,
      // and concurrent valid POSTs do not hit stale-header 403.
      const [badRes, ok1, ok2] = await Promise.all([
        call(secHost, sbx("a"), "POST", "/messages", { channel: "race-room", text: "   " }),
        call(secHost, sbx("a"), "POST", "/messages", { channel: "race-room", text: "valid 1 @[sbx:user:ada+b]" }),
        call(secHost, sbx("a"), "POST", "/messages", { channel: "race-room", text: "valid 2" }),
      ])
      expect(badRes.status).toBe(400)
      expect(ok1.status).toBe(201)
      expect(ok2.status).toBe(201)
      expect(((await (await call(secHost, sbx("a"), "GET", "/channels")).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "race-room")).toBe(true)
      expect(((await (await call(secHost, sbx("b"), "GET", "/channels")).json()) as { channels: Array<{ path: string }> }).channels.some((c) => c.path === "race-room")).toBe(true)
    } finally {
      await secHost.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 6. Atomic scoped-channel invites, async board_wait watches, and guest daemon steering

describe("board atomic invites, async watches, and guest daemon steering", () => {
  const makeFakeT3 = (dir: string, initialThreads: Array<{ threadId: string; title: string }> = []) => {
    mkdirSync(dir, { recursive: true })
    const logFile = join(dir, "t3-calls.jsonl")
    const threadsFile = join(dir, "t3-threads.json")
    const binFile = join(dir, "fake-t3")
    writeFileSync(threadsFile, JSON.stringify(initialThreads))
    writeFileSync(
      binFile,
      [
        `#!${process.execPath}`,
        'import { appendFileSync, readFileSync, writeFileSync } from "node:fs";',
        'const args = process.argv.slice(2);',
        `const logFile = ${JSON.stringify(logFile)};`,
        `const threadsFile = ${JSON.stringify(threadsFile)};`,
        'const sub = args[0] === "thread" ? args[1] : "";',
        'if (sub === "list") {',
        '  process.stdout.write(readFileSync(threadsFile, "utf8"));',
        '  process.exit(0);',
        '}',
        'const stdin = await new Response(Bun.stdin.stream()).text();',
        'if (sub === "send") {',
        '  const threadId = args[2];',
        '  appendFileSync(logFile, JSON.stringify({ op: "send", threadId, message: stdin }) + "\\n");',
        '  process.stdout.write(JSON.stringify({ ok: true, threadId }) + "\\n");',
        '  process.exit(0);',
        '}',
        'if (sub === "start") {',
        '  const threads = JSON.parse(readFileSync(threadsFile, "utf8"));',
        '  const nextId = `thr-new-${threads.length + 1}`;',
        '  const titleIdx = args.indexOf("--title");',
        '  const title = titleIdx >= 0 ? args[titleIdx + 1] : "Board";',
        '  threads.unshift({ threadId: nextId, title });',
        '  writeFileSync(threadsFile, JSON.stringify(threads));',
        '  appendFileSync(logFile, JSON.stringify({ op: "start", threadId: nextId, title, message: stdin }) + "\\n");',
        '  process.stdout.write(JSON.stringify({ threadId: nextId }) + "\\n");',
        '  process.exit(0);',
        '}',
        'process.exit(1);',
      ].join("\n"),
      { mode: 0o755 },
    )
    const readCalls = () =>
      existsSync(logFile)
        ? readFileSync(logFile, "utf8")
            .trim()
            .split("\n")
            .filter(Boolean)
            .map((l) => JSON.parse(l) as { op: "send" | "start"; threadId: string; title?: string; message: string })
        : []
    return { binFile, readCalls }
  }

  test("messageMentionsActor detects settled actor mentions and profile mentions while ignoring code spans", () => {
    expect(messageMentionsActor("hi @[sbx:user:ada+b] check this", "sbx:user:ada+b", "b")).toBe(true)
    expect(messageMentionsActor("hi @b check this", null, "b")).toBe(true)
    expect(messageMentionsActor("hi `ignore @b` and ```\n@[sbx:user:ada+b]\n```", "sbx:user:ada+b", "b")).toBe(false)
    expect(messageMentionsActor("hi @[sbx:user:ada+c] only", "sbx:user:ada+b", "b")).toBe(false)
  })

  test("scoped channel create (with and without text) and PATCH add emit @mention notices and wake sleeping members", async () => {
    const { fakeSbx, setRecords, readWakeCalls, pollUntil } = makeWakeHarness(join(TMP, "invite-wakes"), 40)
    setRecords("team", [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "asleep" },
      { name: "c", owner: "bo", status: "asleep" },
      { name: "d", owner: "ada", status: "asleep" },
    ])
    const SECRET = "invite-wake-secret-0123456789"
    const root = rootFromInput(join(TMP, "invite-wake-cfg.ts"), {
      profiles: { team: { provider: fakeProvider().definition, plugins: [board({ wakeOnInbox: true })] } },
    })
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const base = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const tokA = signSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, SECRET)

    try {
      // 1. Create with members + atomic text wakes b and settles mention automatically
      const created = (await callMcpTool(base, tokA, "board_channels", {
        create: "coord/auth",
        members: ["b"],
        text: "Please review the auth middleware",
      })) as { message: { id: string; text: string; labels?: Record<string, string> } }
      expect(created.message.text).toContain("Please review the auth middleware")
      expect(created.message.text).toContain("@[sbx:user:ada+b]")
      expect(created.message.labels?.["sbx.event"]).toBe("channel_invite")
      await pollUntil(() => readWakeCalls().some((w) => w.argv[1] === "b"))

      // 2. Create with members and NO text still sends the added notice and wakes c
      const bare = (await callMcpTool(base, tokA, "board_channels", {
        create: "coord/bare",
        members: ["c"],
      })) as { message: { text: string; labels?: Record<string, string> } }
      expect(bare.message.text).toContain("@[sbx:user:bo+c]")
      expect(bare.message.labels?.["sbx.event"]).toBe("member_added")
      await pollUntil(() => readWakeCalls().some((w) => w.argv[1] === "c"))

      // 3. Adding d after creation sends member_added mentioning only d and wakes d
      const added = (await callMcpTool(base, tokA, "board_channels", {
        channel: "coord/auth",
        add_members: ["d"],
        text: "Adding you for DB migration",
      })) as { message: { text: string; labels?: Record<string, string> } }
      expect(added.message.text).toContain("Adding you for DB migration")
      expect(added.message.text).toContain("@[sbx:user:ada+d]")
      expect(added.message.text).not.toContain("@[sbx:user:ada+b]")
      expect(added.message.labels?.["sbx.event"]).toBe("member_added")
      await pollUntil(() => readWakeCalls().some((w) => w.argv[1] === "d"))
    } finally {
      cp.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })

  test("guest daemon steers only on direct @mentions, channel invites, and async board_wait watches (latest vs new, debounce, multi-from, timeout)", async () => {
    const SECRET = "daemon-steer-secret-0123456789"
    const { fakeSbx, setRecords, pollUntil } = makeWakeHarness(join(TMP, "daemon-steer-records"), 10)
    setRecords("team", [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "awake" },
      { name: "c", owner: "bo", status: "awake" },
    ])
    const root = rootFromInput(join(TMP, "daemon-steer-cfg.ts"), {
      profiles: { team: { provider: fakeProvider().definition, plugins: [board({ wakeOnInbox: false })] } },
    })
    const cp = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardMemory: true, boardSecret: SECRET, self: [process.execPath, fakeSbx] })
    const base = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const tokA = signSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "s-a" }, SECRET)
    const tokB = signSandboxToken({ profile: "team", sandbox: "b", owner: "ada", bootId: "s-b" }, SECRET)
    const tokC = signSandboxToken({ profile: "team", sandbox: "c", owner: "bo", bootId: "s-c" }, SECRET)

    const dirA = join(TMP, "steer-agent-a")
    const dirB = join(TMP, "steer-agent-b")
    const dirC = join(TMP, "steer-agent-c")
    const [stateA, stateB, stateC] = [join(dirA, "state"), join(dirB, "state"), join(dirC, "state")]
    const [tokFileA, tokFileB, tokFileC] = [join(dirA, "tok"), join(dirB, "tok"), join(dirC, "tok")]
    for (const [d, f, t] of [
      [stateA, tokFileA, tokA],
      [stateB, tokFileB, tokB],
      [stateC, tokFileC, tokC],
    ] as const) {
      mkdirSync(d, { recursive: true })
      writeFileSync(f, t, { mode: 0o600 })
    }

    const t3A = makeFakeT3(join(dirA, "t3"), [{ threadId: "thr-a-main", title: "Main A" }, { threadId: "thr-a-coord", title: "Coord A" }])
    const t3B = makeFakeT3(join(dirB, "t3"), [{ threadId: "thr-b-latest", title: "Latest B" }])
    const t3C = makeFakeT3(join(dirC, "t3"), [{ threadId: "thr-c-existing", title: "Existing C" }])

    const origGuestState = process.env.SBX_GUEST_STATE
    const makeCfg = (name: string, owner: string) => ({
      v: 1 as const,
      version: "0.0.0-test",
      commit: "",
      profile: "team",
      sandbox: name,
      owner,
      bootId: `s-${name}`,
      repo: null,
      branch: null,
      workdir: "/work",
      api: `http://127.0.0.1:${cp.server.port}`,
    })

    process.env.SBX_GUEST_STATE = stateA
    const watcherA = startBoardWatcher(makeCfg("a", "ada"), { url: base, profile: "a", tokenFile: tokFileA, steerTarget: "latest", debounceMs: 80, pollWaitSeconds: 2, t3Command: t3A.binFile }, () => {})
    process.env.SBX_GUEST_STATE = stateB
    const watcherB = startBoardWatcher(makeCfg("b", "ada"), { url: base, profile: "b", tokenFile: tokFileB, steerTarget: "latest", debounceMs: 120, pollWaitSeconds: 2, t3Command: t3B.binFile }, () => {})
    process.env.SBX_GUEST_STATE = stateC
    const watcherC = startBoardWatcher(makeCfg("c", "bo"), { url: base, profile: "c", tokenFile: tokFileC, steerTarget: "new", debounceMs: 80, pollWaitSeconds: 2, t3Command: t3C.binFile }, () => {})

    try {
      // Wait briefly for initial bootstrap of watchers
      await new Promise((r) => setTimeout(r, 150))

      // 1. Atomic scoped create with text steers B's latest thread (thr-b-latest)
      const room = (await callMcpTool(
        base,
        tokA,
        "board_channels",
        { create: "coord/sync", members: ["b", "c"], text: "Let's divide the work" },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )) as { message: { id: string } }
      expect(existsSync(join(stateA, "board-affinity.json"))).toBe(true)

      const bFirst = await pollUntil(() => (t3B.readCalls().length >= 1 ? t3B.readCalls()[0] : null))
      expect(bFirst.op).toBe("send")
      expect(bFirst.threadId).toBe("thr-b-latest")
      expect(bFirst.message).toContain("[board #coord/sync")
      expect(bFirst.message).toContain("Let's divide the work")

      // 2. steerTarget: "new" starts a fresh thread for C instead of steering thr-c-existing
      const cFirst = await pollUntil(() => (t3C.readCalls().length >= 1 ? t3C.readCalls()[0] : null))
      expect(cFirst.op).toBe("start")
      expect(cFirst.threadId).toBe("thr-new-2")
      expect(cFirst.message).toContain("Let's divide the work")

      // 3. Ambient reply in the same thread WITHOUT mentioning @b must NOT steer B
      const bCountBeforeAmbient = t3B.readCalls().length
      expect((await boardReq(`${base}/messages`, tokA, { body: { re: room.message.id, text: "Side note only for @c" } })).status).toBe(201)
      // C gets steered on the newly bound thread thr-new-2 (affinity!)
      const cSecond = await pollUntil(() => (t3C.readCalls().length >= 2 ? t3C.readCalls()[1] : null))
      expect(cSecond.op).toBe("send")
      expect(cSecond.threadId).toBe("thr-new-2")
      expect(cSecond.message).toContain("Side note only for")
      await new Promise((r) => setTimeout(r, 250))
      expect(t3B.readCalls().length).toBe(bCountBeforeAmbient)

      // 4. Debounce coalesces bare `create` (no text) + immediate `board_post` into ONE steer for B
      const bBeforeBurst = t3B.readCalls().length
      await callMcpTool(base, tokA, "board_channels", { create: "coord/coalesce", members: ["b"] })
      await new Promise((r) => setTimeout(r, 30))
      await boardReq(`${base}/messages`, tokA, { body: { channel: "coord/coalesce", text: "@b full brief right after create" } })
      await pollUntil(() => (t3B.readCalls().length > bBeforeBurst ? true : null))
      await new Promise((r) => setTimeout(r, 250))
      const burstCalls = t3B.readCalls().slice(bBeforeBurst)
      expect(burstCalls).toHaveLength(1)
      expect(burstCalls[0]!.message).toContain("Added")
      expect(burstCalls[0]!.message).toContain("full brief right after create")

      // 5. Async board_wait with from: ["b", "c"] and mode: "all" steers A's exact targetThread ONCE both reply
      const fanout = (await callMcpTool(
        base,
        tokA,
        "board_post",
        { channel: "coord/sync", text: "Report status when ready" },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )) as { message: { id: string } }
      const watch = (await callMcpTool(
        base,
        tokA,
        "board_wait",
        { id: fanout.message.id, async: true, from: ["b", "c"], mode: "all", timeout_seconds: 30 },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )) as { watch_id: string; status: string; mode: string; target_thread: string }
      expect(watch.status).toBe("watching")
      expect(watch.mode).toBe("all")
      expect(watch.target_thread).toBe("thr-a-coord")

      // Cancel test on a separate throwaway watch
      const dummyWatch = (await callMcpTool(
        base,
        tokA,
        "board_wait",
        { id: fanout.message.id, async: true, from: ["b"], timeout_seconds: 30 },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )) as { watch_id: string }
      expect((await callMcpTool(base, tokA, "board_wait", { cancel: dummyWatch.watch_id }, { SBX_GUEST_STATE: stateA })).canceled).toBe(true)

      const aBeforeFanout = t3A.readCalls().length
      // B replies (even with @a): watch holds until C also replies — no early steer!
      expect((await boardReq(`${base}/messages`, tokB, { body: { re: fanout.message.id, text: "@a B finished API" } })).status).toBe(201)
      await new Promise((r) => setTimeout(r, 250))
      expect(t3A.readCalls().length).toBe(aBeforeFanout)

      // C replies (without @a): watch completes and steers thr-a-coord with both replies!
      expect((await boardReq(`${base}/messages`, tokC, { body: { re: fanout.message.id, text: "C finished UI" } })).status).toBe(201)
      const aDone = await pollUntil(() => (t3A.readCalls().length > aBeforeFanout ? t3A.readCalls()[aBeforeFanout] : null))
      expect(aDone.op).toBe("send")
      expect(aDone.threadId).toBe("thr-a-coord")
      expect(aDone.message).toContain("2/2 replies")
      expect(aDone.message).toContain("B finished API")
      expect(aDone.message).toContain("C finished UI")

      // 6. Async board_wait timeout delivers partial replies + missing list
      const timeoutPost = (await callMcpTool(
        base,
        tokA,
        "board_post",
        { channel: "coord/sync", text: "Quick check-in" },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )) as { message: { id: string } }
      await callMcpTool(
        base,
        tokA,
        "board_wait",
        { id: timeoutPost.message.id, async: true, from: ["b", "c"], mode: "all", timeout_seconds: 1 },
        { SBX_GUEST_STATE: stateA, T3CODE_THREAD_ID: "thr-a-coord" },
      )
      const aBeforeTimeout = t3A.readCalls().length
      expect((await boardReq(`${base}/messages`, tokB, { body: { re: timeoutPost.message.id, text: "B here" } })).status).toBe(201)
      const aTimeout = await pollUntil(() => (t3A.readCalls().length > aBeforeTimeout ? t3A.readCalls()[aBeforeTimeout] : null), 5000)
      expect(aTimeout.op).toBe("send")
      expect(aTimeout.threadId).toBe("thr-a-coord")
      expect(aTimeout.message).toContain("timed out")
      expect(aTimeout.message).toContain("1/2 replies")
      expect(aTimeout.message).toContain("missing: @c")
      expect(aTimeout.message).toContain("B here")
    } finally {
      if (origGuestState !== undefined) process.env.SBX_GUEST_STATE = origGuestState
      else delete process.env.SBX_GUEST_STATE
      await Promise.all([watcherA.stop(), watcherB.stop(), watcherC.stop()])
      cp.stop()
      await new Promise((r) => setTimeout(r, 60))
    }
  })
})
