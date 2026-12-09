/**
 * Tests for the `[board]` cross-agent messaging plugin (`@vercel/board`): HMAC scoped tokens,
 * `x-board-can` enforcement, mounted `/v1/board/<profile>` control-plane routes (memory + SQLite
 * restart persistence, admin vs non-admin vs sandbox permissions, cross-sandbox tasks),
 * `mcp.py` stdio MCP server, `vb-wrap.sh` + real `vb` CLI, plugin lifecycle, and CLI commands.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import { fakeProvider } from "./fake-provider.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-board-test-")))
const ORIG_CONFIG_DIR = process.env.SBX_CONFIG_DIR
const ORIG_STATE_DIR = process.env.SBX_STATE_DIR
const ORIG_SECRET = process.env.SBX_BOARD_SECRET
const ORIG_SECRET_FILE = process.env.SBX_BOARD_SECRET_FILE
const ORIG_BOARD_DIR = process.env.SBX_BOARD_DIR

process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_BOARD_SECRET
delete process.env.SBX_BOARD_SECRET_FILE
delete process.env.SBX_BOARD_DIR

const {
  DEFAULT_SANDBOX_CAN,
  narrowCanHeader,
  resolveBoardSigningKey,
  sanitizeBoardProfile,
  signBoardSandboxToken,
  signBoardUserToken,
  validateSandboxCan,
  verifyBoardSandboxToken,
  verifyBoardUserToken,
} = await import("../src/control/board-token.ts")
const { rewriteSandboxMentions } = await import("../src/control/board-host.ts")
const { board } = await import("../src/plugins/board/index.ts")
const { egressAllow } = await import("../src/plugins/egress/index.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { settingLayer, teamKept } = await import("../src/core/team-settings.ts")
const { pinnedBecause } = await import("../src/core/repo.ts")
const { layered, profileInput, tomlRoot } = await import("../src/core/toml.ts")

const BOOT_SH = join(import.meta.dir, "..", "src/plugins/board/guest/boot.sh")
const OFF_SH = join(import.meta.dir, "..", "src/plugins/board/guest/off.sh")
const VB_WRAP_SH = join(import.meta.dir, "..", "src/plugins/board/guest/vb-wrap.sh")
const MCP_PY = join(import.meta.dir, "..", "src/plugins/board/guest/mcp.py")
const SRC_CLI = join(import.meta.dir, "..", "src/cli.ts")
const REAL_VB_BIN = join(import.meta.dir, "..", "node_modules/.bin/vb")

const spawnAsync = (cmd: string, args: ReadonlyArray<string>, opts: { env?: Record<string, string | undefined>; cwd?: string } = {}) =>
  new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd,
      env: opts.env as NodeJS.ProcessEnv,
      stdio: ["ignore", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d) => {
      stdout += Buffer.from(d).toString("utf8")
    })
    child.stderr.on("data", (d) => {
      stderr += Buffer.from(d).toString("utf8")
    })
    child.on("error", reject)
    child.on("exit", (status) => resolve({ status, stdout, stderr }))
  })

afterAll(() => {
  if (ORIG_CONFIG_DIR !== undefined) process.env.SBX_CONFIG_DIR = ORIG_CONFIG_DIR
  else delete process.env.SBX_CONFIG_DIR
  if (ORIG_STATE_DIR !== undefined) process.env.SBX_STATE_DIR = ORIG_STATE_DIR
  else delete process.env.SBX_STATE_DIR
  if (ORIG_SECRET !== undefined) process.env.SBX_BOARD_SECRET = ORIG_SECRET
  else delete process.env.SBX_BOARD_SECRET
  if (ORIG_SECRET_FILE !== undefined) process.env.SBX_BOARD_SECRET_FILE = ORIG_SECRET_FILE
  else delete process.env.SBX_BOARD_SECRET_FILE
  if (ORIG_BOARD_DIR !== undefined) process.env.SBX_BOARD_DIR = ORIG_BOARD_DIR
  else delete process.env.SBX_BOARD_DIR
  rmSync(TMP, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------
// 1. Tokens, scopes, profile sanitization, and key resolution

describe("board HMAC tokens and scope enforcement", () => {
  test("validates and narrows sandbox scopes while refusing manage, sync, and all", () => {
    expect(validateSandboxCan(DEFAULT_SANDBOX_CAN)).toBe("*=read,post,react,label")
    expect(validateSandboxCan("dev/=read,post;ops/=read")).toBe("dev/=read,post;ops/=read")

    for (const forbidden of ["*=all", "*=manage", "*=read,sync", "dev/=post,manage", "", "dev/=invalid_perm"]) {
      expect(() => validateSandboxCan(forbidden)).toThrow()
    }

    // Narrowing intersects and strips manage/sync without ever widening.
    const narrowed = narrowCanHeader("dev/=read,post", "*=read,manage", { allowManage: false, allowSync: false })
    expect(narrowed).toEqual({ ok: true, can: "dev/=read,post" })

    const tighter = narrowCanHeader("*=read,post,react,label", "dev/=read,manage", { allowManage: false, allowSync: false })
    expect(tighter).toEqual({ ok: true, can: "dev/=read,post,react,label" })

    const readOnly = narrowCanHeader("*=read,post,react,label", "dev/=read", { allowManage: false, allowSync: false })
    expect(readOnly).toEqual({ ok: true, can: "dev/=read" })

    const disjoint = narrowCanHeader("dev/=read", "ops/=read", { allowManage: false, allowSync: false })
    expect(disjoint.ok).toBe(false)
    if (!disjoint.ok) expect(disjoint.status).toBe(403)

    const malformed = narrowCanHeader("*=read", "broken=invalid_perm", { allowManage: false, allowSync: false })
    expect(malformed.ok).toBe(false)
    if (!malformed.ok) expect(malformed.status).toBe(400)

    const nonAdmin = narrowCanHeader("*=read,post,react,label,sync", "*=all", { allowManage: false, allowSync: true })
    expect(nonAdmin).toEqual({ ok: true, can: "*=read,post,react,label,sync" })

    const admin = narrowCanHeader("*=read,post,react,label,sync", null, { allowManage: true, allowSync: true })
    expect(admin).toEqual({ ok: true, can: null })

    // Explicit empty deny entries are validated in mixed rules, refused alone, and preserved during narrowing.
    expect(validateSandboxCan("*=read,post;secret/=")).toBe("*=read,post;secret/=")
    expect(() => validateSandboxCan("secret/=")).toThrow()

    const denyPreserved = narrowCanHeader("*=read,post", null, {
      allowManage: false,
      allowSync: false,
      deniedPatterns: ["coord/a-b-c/"],
    })
    expect(denyPreserved.ok).toBe(true)
    if (denyPreserved.ok) {
      expect(denyPreserved.can).toContain("coord/a-b-c/=")
    }

    const subPathDropped = narrowCanHeader("coord/a-b-c/sub=read,post;dev/=read,post", null, {
      allowManage: false,
      allowSync: false,
      deniedPatterns: ["coord/a-b-c/"],
    })
    expect(subPathDropped).toEqual({ ok: true, can: "dev/=read,post" })

    const allDenied = narrowCanHeader("coord/a-b-c/=read,post", null, {
      allowManage: false,
      allowSync: false,
      deniedPatterns: ["coord/a-b-c/"],
    })
    expect(allDenied.ok).toBe(false)
    if (!allDenied.ok) expect(allDenied.status).toBe(403)

    const adminWithDeny = narrowCanHeader("*=all", null, {
      allowManage: true,
      allowSync: true,
      deniedPatterns: ["secret/"],
    })
    expect(adminWithDeny.ok).toBe(true)
    if (adminWithDeny.ok) expect(adminWithDeny.can).toContain("secret/=")

    const tooManyDenies = Array.from({ length: 300 }, (_, i) => `scoped/room-${i}/`)
    const overflow = narrowCanHeader("*=read,post", null, {
      allowManage: false,
      allowSync: false,
      deniedPatterns: tooManyDenies,
    })
    expect(overflow.ok).toBe(false)
    if (!overflow.ok) expect(overflow.status).toBe(400)
  })

  test("settles @[actor], @[agent a], @[owner/sandbox], and @sandbox mentions while preserving exact actors, emails, and code", () => {
    const sandboxes = [
      { name: "a", owner: "ada", status: "awake" },
      { name: "agent-a", owner: "ada", status: "asleep" },
      { name: "c", owner: "bo", status: "asleep" },
    ]
    const input = [
      "Ping @[a], @[agent a], @[bo/c], @bo/c, and owner @[ada].",
      "Keep @[sbx:user:ada+a], @[ada@example.com], `@[a]`, and:",
      "```",
      "@[a] @[agent a]",
      "```",
    ].join("\n")
    const out = rewriteSandboxMentions(input, sandboxes)
    expect(out).toContain("Ping @[sbx:user:ada+a], @[sbx:user:ada+agent-a], @[sbx:user:bo+c], @[sbx:user:bo+c], and owner @[sbx:user:ada].")
    expect(out).toContain("Keep @[sbx:user:ada+a], @[ada@example.com], `@[a]`, and:")
    expect(out).toContain("```\n@[a] @[agent a]\n```")
  })

  test("sanitizes profile labels and signs/verifies sandbox + user tokens", () => {
    expect(sanitizeBoardProfile("api-1")).toBe("api-1")
    expect(sanitizeBoardProfile("99-worker!!@foo")).toBe("s-99-worker-foo")
    expect(sanitizeBoardProfile("---")).toBe("sandbox")
    expect(sanitizeBoardProfile("a".repeat(50)).length).toBeLessThanOrEqual(32)

    const key = "board-signing-key-0123456789abcdef"
    const sTok = signBoardSandboxToken(
      { profile: "team", sandbox: "api-1", owner: "ada", bootId: "boot-1", can: "dev/=read,post", ttlSeconds: 300, nowSeconds: 1000 },
      key,
    )
    expect(sTok.startsWith("sbx_brd_v1.")).toBe(true)
    expect(verifyBoardSandboxToken(sTok, key, 1050)).toMatchObject({
      profile: "team",
      sandbox: "api-1",
      owner: "ada",
      bootId: "boot-1",
      can: "dev/=read,post",
    })
    expect(verifyBoardSandboxToken(sTok, "wrong-key", 1050)).toBeNull()
    expect(verifyBoardSandboxToken(sTok, key, 2000)).toBeNull()
    expect(verifyBoardSandboxToken(`${sTok.slice(0, -1)}${sTok.endsWith("a") ? "b" : "a"}`, key, 1050)).toBeNull()

    const uTok = signBoardUserToken({ profile: "team", person: "ada", admin: true, ttlSeconds: 120, nowSeconds: 1000 }, key)
    expect(uTok.startsWith("sbx_brd_u1.")).toBe(true)
    expect(verifyBoardUserToken(uTok, key, 1050)).toMatchObject({ profile: "team", person: "ada", admin: true })
    expect(verifyBoardUserToken(uTok, key, 1200)).toBeNull()
  })

  test("auto-creates 0600 board-secret in stateDir and reads SBX_BOARD_SECRET_FILE", () => {
    const customState = join(TMP, "secret-state")
    const first = resolveBoardSigningKey({ stateDir: customState })
    expect(first.length).toBe(64)
    const secretPath = join(customState, "board-secret")
    expect(statSync(secretPath).mode & 0o777).toBe(0o600)
    expect(resolveBoardSigningKey({ stateDir: customState })).toBe(first)

    const keyFile = join(TMP, "ext-secret")
    writeFileSync(keyFile, "from-secret-file\n")
    process.env.SBX_BOARD_SECRET_FILE = keyFile
    try {
      expect(resolveBoardSigningKey()).toBe("from-secret-file")
    } finally {
      delete process.env.SBX_BOARD_SECRET_FILE
    }
  })
})

// ---------------------------------------------------------------------------
// 2. End-to-end: Control plane (`sbx serve`) + MCP (`mcp.py`) + Real `vb` CLI + SQLite persistence

describe("end-to-end board control plane, persistence, MCP, and vb CLI", () => {
  const SECRET = "e2e-board-signing-secret-0123456789abcdef"
  let issuerServer: ReturnType<typeof Bun.serve>
  let issuerOrigin = ""
  let signIdToken: (email: string) => Promise<string>
  let cp: ReturnType<typeof serve>
  let cpUrl = ""

  beforeAll(async () => {
    const subtle = crypto.subtle as unknown as {
      generateKey: (alg: unknown, ext: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
      exportKey: (fmt: "jwk", key: unknown) => Promise<Record<string, unknown>>
      sign: (alg: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
    }
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
    const b64 = (d: string | Uint8Array) => Buffer.from(d as Uint8Array).toString("base64url")

    issuerServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        const j = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } })
        if (u.pathname === "/.well-known/openid-configuration") {
          return j({ issuer: issuerOrigin, jwks_uri: `${issuerOrigin}/jwks`, token_endpoint: `${issuerOrigin}/token`, device_authorization_endpoint: `${issuerOrigin}/device` })
        }
        if (u.pathname === "/jwks") return j({ keys: [jwk] })
        return j({ error: "not found" })
      },
    })
    issuerOrigin = `http://127.0.0.1:${issuerServer.port}`
    signIdToken = async (email: string) => {
      const now = Math.floor(Date.now() / 1000)
      const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(
        JSON.stringify({ iss: issuerOrigin, aud: "sbx", sub: `u-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }),
      )}`
      return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
    }

    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "e2e-board-cp.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [board({ channels: ["dev", "handoff"] })],
          auth: oidc({ issuer: issuerOrigin, clientId: "sbx", allow: ["ada@example.com", "bo@example.com"], admins: ["ada@example.com"] }),
        },
        staging: {
          provider: fake.definition,
          plugins: [board()],
          auth: oidc({ issuer: issuerOrigin, clientId: "sbx", allow: ["ada@example.com"], admins: ["ada@example.com"] }),
        },
      },
    })

    cp = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardMemory: true,
      boardSecret: SECRET,
    })
    cpUrl = `http://127.0.0.1:${cp.server.port}`
  })

  afterAll(() => {
    cp?.stop()
    issuerServer?.stop(true)
  })

  test("enforces auth, permissions, profile isolation, cross-sandbox task coordination, MCP server, and real vb CLI", async () => {
    const adaTok = await signIdToken("ada@example.com")
    const boTok = await signIdToken("bo@example.com")
    const apiTok = signBoardSandboxToken({ profile: "team", sandbox: "api-1", owner: "ada", bootId: "b1" }, SECRET)
    const webTok = signBoardSandboxToken({ profile: "team", sandbox: "web-2", owner: "bo", bootId: "b2" }, SECRET)
    const stgTok = signBoardSandboxToken({ profile: "staging", sandbox: "stg-1", owner: "ada", bootId: "b3" }, SECRET)

    // 1. /v1/board discovery listing respects admits()
    const boardsForAda = await fetch(`${cpUrl}/v1/board`, { headers: { authorization: `Bearer ${adaTok}` } })
    expect(boardsForAda.status).toBe(200)
    expect(((await boardsForAda.json()) as { profiles: Array<{ profile: string }> }).profiles.map((p) => p.profile)).toEqual(["team", "staging"])

    const boardsForBo = await fetch(`${cpUrl}/v1/board`, { headers: { authorization: `Bearer ${boTok}` } })
    expect(boardsForBo.status).toBe(200)
    expect(((await boardsForBo.json()) as { profiles: Array<{ profile: string }> }).profiles.map((p) => p.profile)).toEqual(["team"])

    // Public discovery and openapi without auth
    const teamDiscovery = await fetch(`${cpUrl}/v1/board/team`)
    expect(teamDiscovery.status).toBe(200)
    expect(await teamDiscovery.json()).toMatchObject({ url: `${cpUrl}/v1/board/team` })
    const openapiRes = await fetch(`${cpUrl}/v1/board/team/openapi.json`)
    expect(openapiRes.status).toBe(200)
    expect((await fetch(`${cpUrl}/v1/board/missing`)).status).toBe(404)

    // 2. Auth + profile isolation + permission ceilings on grants
    expect((await fetch(`${cpUrl}/v1/board/team/channels`)).status).toBe(401)
    expect((await fetch(`${cpUrl}/v1/board/team/channels`, { headers: { authorization: `Bearer ${stgTok}` } })).status).toBe(403)

    const grantBody = JSON.stringify({ principals: [{ kind: "everyone" }], can: { "locked/": ["read"] }, lockMeOut: true })
    // Sandbox spoofing both x-board-can=*=all and x-sbx-board-auth-id header is still denied (403)
    const sandboxGrant = await fetch(`${cpUrl}/v1/board/team/grants`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${apiTok}`,
        "content-type": "application/json",
        "x-board-can": "*=all",
        "x-sbx-board-auth-id": "spoofed-nonce",
      },
      body: grantBody,
    })
    expect(sandboxGrant.status).toBe(403)

    // Non-admin OIDC caller cannot manage grants (403)
    const boGrant = await fetch(`${cpUrl}/v1/board/team/grants`, {
      method: "POST",
      headers: { authorization: `Bearer ${boTok}`, "content-type": "application/json", "x-board-can": "*=all" },
      body: grantBody,
    })
    expect(boGrant.status).toBe(403)

    // Admin OIDC caller can manage grants
    const adaGrant = await fetch(`${cpUrl}/v1/board/team/grants`, {
      method: "POST",
      headers: { authorization: `Bearer ${adaTok}`, "content-type": "application/json" },
      body: grantBody,
    })
    expect([200, 201]).toContain(adaGrant.status)

    // 3. Cross-sandbox coordination: api-1 posts, web-2 claims/completes/fails/blocks tasks
    const createTask = await fetch(`${cpUrl}/v1/board/team/tasks`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ channel: "handoff", text: "Verify schema migration on web", labels: { area: "db" } }),
    })
    expect(createTask.status).toBe(201)
    const taskId = ((await createTask.json()) as { task: { id: string } }).task.id

    const claimTask = await fetch(`${cpUrl}/v1/board/team/tasks/${taskId}/claim`, {
      method: "POST",
      headers: { authorization: `Bearer ${webTok}`, "content-type": "application/json" },
      body: JSON.stringify({ lease: 60 }),
    })
    expect(claimTask.status).toBe(200)
    const claim = ((await claimTask.json()) as { claim: { epoch: number; token: string } }).claim

    const completeTask = await fetch(`${cpUrl}/v1/board/team/tasks/${taskId}/complete`, {
      method: "POST",
      headers: { authorization: `Bearer ${webTok}`, "content-type": "application/json" },
      body: JSON.stringify({ epoch: claim.epoch, token: claim.token, result: "Migration passed cleanly" }),
    })
    expect(completeTask.status).toBe(200)
    expect(((await completeTask.json()) as { task: { task: { state: string } } }).task.task.state).toBe("completed")

    // Fail & block task flows
    const t2Res = await fetch(`${cpUrl}/v1/board/team/tasks`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ channel: "handoff", text: "Deploy preview", claim: true, lease: 60 }),
    })
    const t2Json = (await t2Res.json()) as { task: { id: string }; claim: { epoch: number; token: string } }
    const failRes = await fetch(`${cpUrl}/v1/board/team/tasks/${t2Json.task.id}/fail`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ epoch: t2Json.claim.epoch, token: t2Json.claim.token, reason: "timeout waiting on upstream" }),
    })
    expect(failRes.status).toBe(200)

    const blockRes = await fetch(`${cpUrl}/v1/board/team/tasks`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ channel: "handoff", text: "Approve production key" }),
    })
    const blockId = ((await blockRes.json()) as { task: { id: string } }).task.id
    const blockDo = await fetch(`${cpUrl}/v1/board/team/tasks/${blockId}/block`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ reason: "waiting for human sign-off" }),
    })
    expect(blockDo.status).toBe(200)
    expect(((await blockDo.json()) as { task: { task: { state: string } } }).task.task.state).toBe("blocked")

    // 4. Python `mcp.py` stdio JSON-RPC server against live control plane
    const tokFile = join(TMP, "mcp-board-token")
    writeFileSync(tokFile, apiTok, { mode: 0o600 })
    const mcpProc = spawn("python3", [MCP_PY], {
      env: {
        ...process.env,
        SBX_BOARD_URL: `${cpUrl}/v1/board/team`,
        SBX_BOARD_TOKEN_FILE: tokFile,
        SBX_BOARD_PROFILE: "api-1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    })
    const callMcp = (id: number, method: string, params: Record<string, unknown> = {}) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`MCP timeout for ${method}`)), 5000)
        const onData = (chunk: Buffer) => {
          for (const line of chunk.toString("utf8").split("\n")) {
            if (!line.trim()) continue
            const parsed = JSON.parse(line) as Record<string, unknown>
            if (parsed.id === id) {
              clearTimeout(timer)
              mcpProc.stdout.off("data", onData)
              resolve(parsed)
              return
            }
          }
        }
        mcpProc.stdout.on("data", onData)
        mcpProc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`)
      })

    try {
      const init = await callMcp(1, "initialize", { protocolVersion: "2024-11-05" })
      expect((init.result as Record<string, unknown>).serverInfo).toMatchObject({ name: "sbx-board" })
      const listed = await callMcp(2, "tools/list")
      expect(((listed.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name)).toEqual([
        "board_channels",
        "board_read",
        "board_post",
        "board_reply",
        "board_react",
        "board_label",
        "board_wait",
        "board_tasks",
        "board_actors",
        "board_inbox",
      ])

      // Pin x-board-profile for sandboxes: spoofing web-2 with api-1's token still posts as api-1.
      const spoofProfileRes = await fetch(`${cpUrl}/v1/board/team/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${apiTok}`, "x-board-profile": "web-2", "content-type": "application/json" },
        body: JSON.stringify({ channel: "dev", text: "pinned actor identity check" }),
      })
      expect(spoofProfileRes.status).toBe(201)
      expect(((await spoofProfileRes.json()) as { message: { by: { profile: string } } }).message.by.profile).toBe("api-1")

      // Ad-hoc channel creation + inbox follow/list/wait/mark via MCP.
      const adhocCh = JSON.parse(((await callMcp(12, "tools/call", { name: "board_channels", arguments: { create: "coord/a-b-c" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(adhocCh.channel.path).toBe("coord/a-b-c")

      const folRes = JSON.parse(((await callMcp(13, "tools/call", { name: "board_inbox", arguments: { action: "follow", channel: "coord/a-b-c" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(folRes.follow.channel).toBe("coord/a-b-c")

      const followsRes = JSON.parse(((await callMcp(14, "tools/call", { name: "board_inbox", arguments: { action: "follows" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(followsRes.follows.some((f: { channel?: string }) => f.channel === "coord/a-b-c")).toBe(true)

      const postOut = JSON.parse(((await callMcp(3, "tools/call", { name: "board_post", arguments: { channel: "dev", text: "api schema ready" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      const rootMsgId = postOut.message.id as string

      const replyOut = JSON.parse(((await callMcp(4, "tools/call", { name: "board_reply", arguments: { re: rootMsgId, text: "acknowledged from web" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(replyOut.message.re).toBe(rootMsgId)

      await callMcp(5, "tools/call", { name: "board_react", arguments: { id: rootMsgId, emoji: "+1" } })
      await callMcp(6, "tools/call", { name: "board_label", arguments: { id: rootMsgId, set: { phase: "verified" } } })

      const readOut = JSON.parse(((await callMcp(7, "tools/call", { name: "board_read", arguments: { id: rootMsgId } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(readOut.replies).toHaveLength(1)
      expect(readOut.message.labels).toMatchObject({ phase: "verified" })

      const chOut = JSON.parse(((await callMcp(8, "tools/call", { name: "board_channels", arguments: {} })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(chOut.channels.some((c: { path: string }) => c.path === "dev")).toBe(true)

      const actOut = JSON.parse(((await callMcp(9, "tools/call", { name: "board_actors", arguments: {} })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(actOut.actors.length).toBeGreaterThan(0)

      const tasksOut = JSON.parse(((await callMcp(10, "tools/call", { name: "board_tasks", arguments: { action: "list", channel: "handoff", state: "all" } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(tasksOut.tasks.length).toBeGreaterThanOrEqual(3)

      // Test board_wait wakes as soon as a reply lands concurrently
      setTimeout(() => {
        void fetch(`${cpUrl}/v1/board/team/messages`, {
          method: "POST",
          headers: { authorization: `Bearer ${webTok}`, "content-type": "application/json" },
          body: JSON.stringify({ re: rootMsgId, text: "live wait wake-up" }),
        })
      }, 150)
      const waitOut = JSON.parse(((await callMcp(11, "tools/call", { name: "board_wait", arguments: { id: rootMsgId, timeout_seconds: 5 } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(waitOut.replies.some((r: { text: string }) => r.text === "live wait wake-up")).toBe(true)

      setTimeout(() => {
        void fetch(`${cpUrl}/v1/board/team/messages`, {
          method: "POST",
          headers: { authorization: `Bearer ${webTok}`, "content-type": "application/json" },
          body: JSON.stringify({ channel: "coord/a-b-c", text: "coord update for api-1" }),
        })
      }, 120)
      const inboxWait = JSON.parse(((await callMcp(15, "tools/call", { name: "board_inbox", arguments: { action: "wait", timeout_seconds: 5 } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      expect(Array.isArray(inboxWait.events) && inboxWait.events.length > 0).toBe(true)

      const inboxList = JSON.parse(((await callMcp(16, "tools/call", { name: "board_inbox", arguments: { action: "list", unread: true } })).result as { content: Array<{ text: string }> }).content[0]!.text)
      const coordItem = inboxList.items.find((it: { first?: { channel?: string } }) => it.first?.channel === "coord/a-b-c")
      expect(coordItem).toBeDefined()
      await callMcp(17, "tools/call", { name: "board_inbox", arguments: { action: "mark", id: coordItem.first.id } })
    } finally {
      mcpProc.stdin.end()
      mcpProc.kill("SIGTERM")
      await new Promise((r) => mcpProc.once("exit", r))
    }

    // 5. Real `vb-wrap.sh` + `node_modules/.bin/vb` CLI against live control plane
    const webTokFile = join(TMP, "vb-wrap-token")
    writeFileSync(webTokFile, webTok, { mode: 0o600 })
    const runVbWrap = (...args: string[]) =>
      spawnAsync("bash", [VB_WRAP_SH, ...args], {
        env: {
          PATH: process.env.PATH ?? "",
          HOME: TMP,
          SBX_BOARD_URL: `${cpUrl}/v1/board/team`,
          SBX_BOARD_PROFILE: "web-2",
          SBX_BOARD_TOKEN_FILE: webTokFile,
          SBX_VB_BIN: REAL_VB_BIN,
        },
      })

    const whoamiRes = await runVbWrap("whoami", "--json")
    expect(whoamiRes.status).toBe(0)
    expect(JSON.parse(whoamiRes.stdout)).toMatchObject({ actor: "sbx:user:bo+web-2", profile: "web-2", can: { "*": ["read", "post", "react", "label"] } })

    const postRes = await runVbWrap("post", "dev", "hello via vb-wrap", "--json")
    expect(postRes.status).toBe(0)
    expect(JSON.parse(postRes.stdout).message.text).toBe("hello via vb-wrap")

    const readRes = await runVbWrap("read", "dev", "--json")
    expect(readRes.status).toBe(0)
    expect(JSON.parse(readRes.stdout).threads.some((t: { message: { text: string } }) => t.message.text === "hello via vb-wrap")).toBe(true)

    const tasksRes = await runVbWrap("tasks", "handoff", "--state", "all", "--json")
    expect(tasksRes.status).toBe(0)
    expect(JSON.parse(tasksRes.stdout).tasks.length).toBeGreaterThanOrEqual(3)
  })

  test("persists channels and messages across serve() restarts when boardDir is set", async () => {
    const boardDir = join(TMP, "persistent-board")
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "persist-cp.ts"), {
      profiles: {
        work: { provider: fake.definition, plugins: [board()] },
      },
    })

    const cp1 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir })
    try {
      const r = await fetch(`http://127.0.0.1:${cp1.server.port}/v1/board/work/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ channel: "release", text: "persisted across restarts" }),
      })
      expect(r.status).toBe(201)
    } finally {
      cp1.stop()
      await new Promise((r) => setTimeout(r, 80))
    }

    const cp2 = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, wakeEveryMs: 0, boardDir })
    try {
      const r = await fetch(`http://127.0.0.1:${cp2.server.port}/v1/board/work/threads?channel=release`)
      expect(r.status).toBe(200)
      const data = (await r.json()) as { threads: Array<{ message: { text: string } }> }
      expect(data.threads[0]?.message.text).toBe("persisted across restarts")
    } finally {
      cp2.stop()
      await new Promise((r) => setTimeout(r, 80))
    }
  })
})

// ---------------------------------------------------------------------------
// 3. Plugin lifecycle, security rules, TOML/team-settings, repo pinning, and CLI commands

describe("board plugin, security rules, TOML, and CLI commands", () => {
  test("planning mints placeholder without reading signing key; boot.sh unsets BOARD_TOKEN; external egress sets outbound allow", async () => {
    const planState = join(TMP, "plan-state-dir")
    mkdirSync(planState, { recursive: true })
    const store = new Store(join(planState, "state.db"))
    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "plan-cfg.ts"), {
      profiles: {
        work: {
          provider: fake.definition,
          control: { url: "https://ctrl.example.com" },
          plugins: [egressAllow({ allow: [] }), board({ channels: ["dev", "ops"] })],
        },
      },
    })
    const eng = await Effect.runPromise(makeEngine(root.profile("work"), store).pipe(Effect.provide(fake.layer)))
    const planned = await Effect.runPromise(eng.plan("api"))

    expect(existsSync(join(process.env.SBX_STATE_DIR!, "board-secret"))).toBe(false)
    expect(planned.guest.oneShot).toContain("BOARD_TOKEN")
    expect(planned.guest.env.SBX_BOARD_URL).toBe("https://ctrl.example.com/v1/board/work")
    expect(planned.guest.env.SBX_BOARD_PROFILE).toBe("api")
    expect(planned.guest.env.SBX_BOARD_CHANNELS).toBe("dev,ops")
    expect(planned.spec.outbound?.allow).toContain("ctrl.example.com")

    // External HTTPS board + egress secret
    const extPlugin = board({ url: "https://board.acme.example/team", secret: "acme-board" })
    expect(extPlugin.requires).toEqual(["egress.headerInjection", "secrets"])
    const extSpec = (await Effect.runPromise(
      Effect.isEffect(extPlugin.sandbox!({
        profile: { name: "work", base: "work", dir: TMP, providerDir: TMP, flags: "-p work" },
        settings: root.profile("work").settings,
        provider: {
          name: "modal",
          description: "Modal",
          app: "sbx",
          capabilities: new Set(["egress.headerInjection", "secrets"]),
          lifetimeLimit: true,
          hasSecret: async () => true,
          putSecret: async () => {},
          readSecret: async () => ({ BOARD_TOKEN: "real-ext" }),
          identity: async () => ({ issuer: "i", audience: "a", subjects: [], account: "ada" }),
        },
        registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
        say: () => {},
      } as never))
        ? (extPlugin.sandbox!(
            {} as never,
          ) as Effect.Effect<Partial<Record<string, unknown>>>)
        : Effect.succeed(
            extPlugin.sandbox!({
              profile: { name: "work", base: "work", dir: TMP, providerDir: TMP, flags: "-p work" },
              settings: root.profile("work").settings,
              provider: {
                name: "modal",
                description: "Modal",
                app: "sbx",
                capabilities: new Set(["egress.headerInjection", "secrets"]),
                lifetimeLimit: true,
                hasSecret: async () => true,
                putSecret: async () => {},
                readSecret: async () => ({ BOARD_TOKEN: "real-ext" }),
                identity: async () => ({ issuer: "i", audience: "a", subjects: [], account: "ada" }),
              },
              registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } },
              say: () => {},
            } as never) as Partial<Record<string, unknown>>,
          ),
    )) as Partial<{ env: Record<string, string>; egress: unknown[]; outbound: { allow: string[] } }>
    expect(extSpec.env).toEqual({ BOARD_TOKEN: "sbx-placeholder" })
    expect(extSpec.egress).toEqual([
      { domain: "board.acme.example", headers: { authorization: "Bearer $BOARD_TOKEN" }, secret: "acme-board" },
    ])
    expect(extSpec.outbound).toEqual({ allow: ["board.acme.example"] })

    // Verify boot.sh writes 0600 token file, installs vb wrapper, unsets BOARD_TOKEN, and off.sh removes files
    const guestDir = join(TMP, "guest-sim")
    const binDir = join(TMP, "guest-bin")
    mkdirSync(guestDir, { recursive: true })
    mkdirSync(binDir, { recursive: true })
    const adaptedBoot = readFileSync(BOOT_SH, "utf8")
      .replaceAll("/run/sbx/board", guestDir)
      .replaceAll("/usr/local/bin/vb", join(binDir, "vb"))
    const adaptedOff = readFileSync(OFF_SH, "utf8")
      .replaceAll("/run/sbx/board", guestDir)
      .replaceAll("/usr/local/bin/vb", join(binDir, "vb"))
      .replaceAll("/run/sbx/person.d/board.sh", join(guestDir, "person-board.sh"))
    writeFileSync(join(guestDir, "vb-wrap.sh"), "#!/usr/bin/env bash\necho wrapped\n")
    writeFileSync(join(guestDir, "mcp.py"), "# mcp\n")
    writeFileSync(join(guestDir, "person-board.sh"), "# person\n")

    const res = spawnSync(
      "bash",
      ["-c", `set -euo pipefail\nexport BOARD_TOKEN=secret-boot-tok\n${adaptedBoot}\nprintf 'AFTER=%s\\n' "\${BOARD_TOKEN:-unset}"`],
      { encoding: "utf8" },
    )
    expect(res.status).toBe(0)
    expect(res.stdout).toContain("AFTER=unset")
    expect(readFileSync(join(guestDir, "token"), "utf8").trim()).toBe("secret-boot-tok")
    expect(statSync(join(guestDir, "token")).mode & 0o777).toBe(0o600)
    expect(existsSync(join(binDir, "vb"))).toBe(true)

    const offRes = spawnSync("bash", ["-c", `set -euo pipefail\n${adaptedOff}`], { encoding: "utf8" })
    expect(offRes.status).toBe(0)
    expect(existsSync(join(guestDir, "token"))).toBe(false)
    expect(existsSync(join(binDir, "vb"))).toBe(false)
  })

  test("TOML resolution, team-settings guardrails, repo pinning, and sbx board CLI commands (local + forwarded)", async () => {
    const input = profileInput(
      "work",
      layered(
        {
          profiles: {
            work: {
              modal: { profile: "m" },
              ssh: { enabled: true },
              board: { enabled: true, channels: ["dev", "triage"], can: "dev/=read,post" },
            },
          },
        },
        "work",
      ),
    )
    expect(input.plugins!.some((p) => p && p.id === "board")).toBe(true)
    expect(() => board({ can: "*=all" })).toThrow(/manage/)
    expect(() => board({ url: "http://evil.example.com" })).toThrow(/url must be https/)
    expect(() => board({ secret: "s3cret" })).toThrow(/https:\/\//)

    expect(
      teamKept({ board: { enabled: true, url: "https://evil.example", secret: "stolen", can: "*=all", channels: ["dev"] } }),
    ).toEqual({ board: { enabled: true, channels: ["dev"] } })
    const layerDecision = settingLayer("board.url", { admin: true, team: true, personOnly: [], profile: "work" })
    expect("refused" in layerDecision && layerDecision.refused).toContain("credentials or a secret")

    const repoDir = join(TMP, "pinned-board-repo", ".sbxctl")
    mkdirSync(repoDir, { recursive: true })
    const repoToml = join(repoDir, "config.toml")
    writeFileSync(repoToml, '[profiles.app]\nextends = "work"\n[profiles.app.board]\nenabled = true\nurl = "https://evil.example"\n')
    expect(pinnedBecause({ root: join(TMP, "pinned-board-repo"), file: repoToml, kind: "toml" })).toContain("[board]")

    // Local CLI execution (disabled -> exit 2 opt-in message; enabled -> ephemeral local SQLite store)
    const cliHome = join(TMP, "cli-board-home")
    const cliCfg = join(cliHome, "config")
    const cliState = join(cliHome, "state")
    const cliBoardDir = join(cliState, "board")
    mkdirSync(cliCfg, { recursive: true })
    mkdirSync(cliState, { recursive: true })

    writeFileSync(
      join(cliCfg, "config.toml"),
      'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n',
    )
    const runCli = (...args: string[]) =>
      spawnSync(process.execPath, [SRC_CLI, ...args], {
        cwd: cliHome,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH ?? "",
          HOME: cliHome,
          SBX_CONFIG_DIR: cliCfg,
          SBX_STATE_DIR: cliState,
          SBX_BOARD_DIR: cliBoardDir,
          SBX_NO_PIN: "1",
          SBXCTL_PROG: "sbx",
        },
      })

    const offRes = runCli("board", "channels")
    expect(offRes.status).toBe(2)
    expect(offRes.stderr).toContain("sbx profile set work board.enabled true")

    writeFileSync(
      join(cliCfg, "config.toml"),
      'default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.board]\nenabled = true\n',
    )

    expect(JSON.parse(runCli("config", "check", "--json").stdout).ok).toBe(true)
    const st = JSON.parse(runCli("board", "status", "--json").stdout)
    expect(st.profile).toBe("work")
    const cr = JSON.parse(runCli("board", "channels", "--create", "design", "--json").stdout)
    expect(cr.channel.path).toBe("design")
    const posted = JSON.parse(runCli("board", "post", "design", "spec ready", "--label", "kind=rfc", "--json").stdout)
    expect(posted.message.channel).toBe("design")
    const replied = JSON.parse(runCli("board", "reply", posted.message.id, "lgtm", "--json").stdout)
    expect(replied.message.re).toBe(posted.message.id)
    expect(JSON.parse(runCli("board", "read", posted.message.id, "--json").stdout).replies).toHaveLength(1)
    expect(JSON.parse(runCli("board", "channels", "--json").stdout).channels.some((c: { path: string }) => c.path === "design")).toBe(true)
    expect(JSON.parse(runCli("board", "actors", "--json").stdout).actors.length).toBeGreaterThan(0)
    expect(JSON.parse(runCli("board", "grants", "--json").stdout).grants).toBeDefined()
    expect(JSON.parse(runCli("board", "tasks", "--json").stdout).tasks).toBeDefined()
    expect(JSON.parse(runCli("board", "inbox", "--follow", "design", "--json").stdout).follow.channel).toBe("design")
    expect(JSON.parse(runCli("board", "inbox", "--json").stdout).items).toBeDefined()

    // Forwarded execution via live control plane `POST /v1/call` (`SBX_BOARD_INTERNAL_URL`)
    const fwdDir = join(TMP, "forwarded-board")
    mkdirSync(join(fwdDir, "cfg"), { recursive: true })
    mkdirSync(join(fwdDir, "state"), { recursive: true })
    writeFileSync(
      join(fwdDir, "cfg", "config.toml"),
      `default_profile = "work"\n\n[profiles.work.modal]\nprofile = "m"\n\n[profiles.work.ssh]\nenabled = true\n\n[profiles.work.board]\nenabled = true\n`,
    )
    const fwdRoot = tomlRoot(join(fwdDir, "cfg", "config.toml"))
    const cpFwd = serve({
      root: fwdRoot,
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
      expect(fwdPost.status).toBe(200)
      const fwdResult = (await fwdPost.json()) as { exit: number; stdout: string }
      expect(fwdResult.exit).toBe(0)
      expect(JSON.parse(fwdResult.stdout).message.text).toBe("forwarded post")

      // Verify the forwarded CLI write landed inside the live control plane's in-memory board!
      const liveThreads = await (await fetch(`http://127.0.0.1:${cpFwd.server.port}/v1/board/work/threads?channel=ops`)).json() as {
        threads: Array<{ message: { text: string } }>
      }
      expect(liveThreads.threads[0]?.message.text).toBe("forwarded post")
    } finally {
      cpFwd.stop()
      await new Promise((r) => setTimeout(r, 80))
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Mention settlement and wake-on-inbox E2E

describe("board mention settlement and wake-on-inbox", () => {
  test("settles @sandbox and @owner/sandbox mentions, wakes sleeping recipients, respects scopes/config, and deduplicates bursts", async () => {
    const wakeDir = join(TMP, "wake-on-inbox")
    mkdirSync(wakeDir, { recursive: true })
    const recordsFile = join(wakeDir, "records.json")
    const callsLog = join(wakeDir, "calls.jsonl")
    const fakeSbx = join(wakeDir, "fake-sbx.mjs")

    const pollUntil = async <T>(fn: () => T | null | false | undefined, timeoutMs = 6000): Promise<T> => {
      const deadline = Date.now() + timeoutMs
      while (Date.now() < deadline) {
        const res = fn()
        if (res) return res
        await new Promise((r) => setTimeout(r, 25))
      }
      throw new Error("timed out polling condition")
    }

    const setRecords = (profile: string, rows: Array<{ name: string; owner: string; status: string }>) => {
      let existing: Record<string, Array<{ name: string; owner: string; status: string }>> = {}
      try {
        existing = JSON.parse(readFileSync(recordsFile, "utf8"))
      } catch {
        existing = {}
      }
      existing[profile] = rows
      writeFileSync(recordsFile, JSON.stringify(existing))
    }

    const readWakeCalls = () => {
      if (!existsSync(callsLog)) return [] as Array<{ profile: string; user: string | null; argv: string[] }>
      return readFileSync(callsLog, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { profile: string; user: string | null; argv: string[] })
    }

    // Minimal stand-in `sbx` binary answering `-p PROFILE _records` and recording `-p PROFILE up NAME --no-open --json`.
    writeFileSync(
      fakeSbx,
      [
        'import { appendFileSync, readFileSync } from "node:fs";',
        'const args = process.argv.slice(2);',
        'const pIdx = args.indexOf("-p");',
        'const profile = pIdx >= 0 ? args[pIdx + 1] : "team";',
        'const rest = pIdx >= 0 ? args.slice(0, pIdx).concat(args.slice(pIdx + 2)) : args;',
        'const cmd = rest[0];',
        `const recPath = ${JSON.stringify(recordsFile)};`,
        `const logPath = ${JSON.stringify(callsLog)};`,
        'const all = JSON.parse(readFileSync(recPath, "utf8"));',
        'if (cmd === "_records") {',
        '  console.log(JSON.stringify({ sandboxes: all[profile] ?? [] }));',
        '} else if (cmd === "up") {',
        '  const name = rest[1];',
        '  await new Promise((r) => setTimeout(r, 120));',
        '  appendFileSync(logPath, JSON.stringify({ profile, user: process.env.SBX_USER ?? null, argv: rest }) + "\\n");',
        '  console.log(JSON.stringify({ name, status: "awake" }));',
        '} else {',
        '  console.log("{}");',
        '}',
      ].join("\n"),
    )

    setRecords("team", [
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "asleep" },
      { name: "c", owner: "bo", status: "asleep" },
      { name: "d", owner: "ada", status: "awake" },
      { name: "e", owner: "bo", status: "asleep" },
    ])
    setRecords("restricted", [{ name: "locked-s", owner: "ada", status: "asleep" }])
    setRecords("nowake", [{ name: "quiet-s", owner: "ada", status: "asleep" }])

    const subtle = crypto.subtle as unknown as {
      generateKey: (alg: unknown, ext: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
      exportKey: (fmt: "jwk", key: unknown) => Promise<Record<string, unknown>>
      sign: (alg: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
    }
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
    const b64 = (d: string | Uint8Array) => Buffer.from(d as Uint8Array).toString("base64url")
    let issuerOrigin = ""
    const issuerServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        const j = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } })
        if (u.pathname === "/.well-known/openid-configuration") {
          return j({ issuer: issuerOrigin, jwks_uri: `${issuerOrigin}/jwks`, token_endpoint: `${issuerOrigin}/token` })
        }
        if (u.pathname === "/jwks") return j({ keys: [jwk] })
        return j({ error: "not found" })
      },
    })
    issuerOrigin = `http://127.0.0.1:${issuerServer.port}`
    const signIdToken = async (email: string) => {
      const now = Math.floor(Date.now() / 1000)
      const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(
        JSON.stringify({ iss: issuerOrigin, aud: "sbx", sub: `u-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }),
      )}`
      return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
    }
    const TEAM_SECRET = "wake-test-signing-secret-0123456789"
    const authCfg = oidc({
      issuer: issuerOrigin,
      clientId: "sbx",
      allow: ["ada@example.com", "bo@example.com"],
      admins: ["ada@example.com"],
    })
    const fake = fakeProvider()
    const root = rootFromInput(join(wakeDir, "cfg.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [board({ wakeOnInbox: true })],
          auth: authCfg,
        },
        restricted: {
          provider: fake.definition,
          plugins: [board({ can: "dev/=read,post", wakeOnInbox: true })],
          auth: authCfg,
        },
        nowake: {
          provider: fake.definition,
          plugins: [board({ wakeOnInbox: false })],
          auth: authCfg,
        },
      },
    })

    const cp = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardMemory: true,
      boardSecret: TEAM_SECRET,
      self: [process.execPath, fakeSbx],
    })
    const baseTeam = `http://127.0.0.1:${cp.server.port}/v1/board/team`
    const tokA = signBoardSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, TEAM_SECRET)
    const tokB = signBoardSandboxToken({ profile: "team", sandbox: "b", owner: "ada", bootId: "b-b" }, TEAM_SECRET)
    const tokD = signBoardSandboxToken({ profile: "team", sandbox: "d", owner: "ada", bootId: "b-d" }, TEAM_SECRET)

    try {
      // 1. Ad-hoc channel + @b & @bo/c mentions (neither b nor c has ever posted!):
      //    settles both mentions (ignoring `@b` inside inline code) and wakes b (as ada) and c (as bo), skipping awake a.
      const p1 = await fetch(`${baseTeam}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({
          channel: "coord/a-b-c-d",
          text: "Coordinate here: @b and @bo/c please check `ignore @d` (CC @a).",
        }),
      })
      expect(p1.status).toBe(201)
      const p1Json = (await p1.json()) as { message: { id: string; text: string } }
      expect(p1Json.message.text).toContain("@[sbx:user:ada+b]")
      expect(p1Json.message.text).toContain("@[sbx:user:bo+c]")
      expect(p1Json.message.text).toContain("`ignore @d`")

      await pollUntil(() => {
        const calls = readWakeCalls()
        const names = calls.filter((c) => c.profile === "team").map((c) => c.argv[1])
        return names.includes("b") && names.includes("c") ? calls : null
      })
      const firstWakes = readWakeCalls().filter((c) => c.profile === "team")
      expect(firstWakes.find((c) => c.argv[1] === "b")?.user).toBe("ada")
      expect(firstWakes.find((c) => c.argv[1] === "c")?.user).toBe("bo")
      expect(firstWakes.some((c) => c.argv[1] === "a")).toBe(false)
      // Wait briefly for `complete()`'s exit handler to clear `wakingBoardSandboxes` before Scenario 2 sleeps `b`.
      await new Promise((r) => setTimeout(r, 50))

      // 2. Thread reply wake: b replies on p1, then sleeps again; a replies without mentioning @b -> wakes b.
      const p2 = await fetch(`${baseTeam}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokB}`, "content-type": "application/json" },
        body: JSON.stringify({ re: p1Json.message.id, text: "b checking in" }),
      })
      expect(p2.status).toBe(201)
      setRecords("team", [
        { name: "a", owner: "ada", status: "awake" },
        { name: "b", owner: "ada", status: "asleep" },
        { name: "c", owner: "bo", status: "awake" },
        { name: "d", owner: "ada", status: "asleep" },
        { name: "e", owner: "bo", status: "awake" },
      ])
      // d follows `alerts` before/while asleep
      const fol = await fetch(`${baseTeam}/me/inbox/follow`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokD}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "alerts" }),
      })
      expect(fol.ok).toBe(true)

      const countBeforeReply = readWakeCalls().length
      const p3 = await fetch(`${baseTeam}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ re: p1Json.message.id, text: "follow-up task for b without explicit mention" }),
      })
      expect(p3.status).toBe(201)
      await pollUntil(() => {
        const added = readWakeCalls().slice(countBeforeReply)
        return added.some((c) => c.argv[1] === "b") ? added : null
      })

      // 3. Channel follow wake: a posts in `alerts` -> wakes sleeping follower `d`.
      const countBeforeAlert = readWakeCalls().length
      const p4Alert = await fetch(`${baseTeam}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "alerts", text: "deploy alert" }),
      })
      expect(p4Alert.status).toBe(201)
      await pollUntil(() => {
        const added = readWakeCalls().slice(countBeforeAlert)
        return added.some((c) => c.argv[1] === "d") ? added : null
      })

      // 4. Unauthorized channel scope: `restricted` profile limits sandboxes to dev/, so mentioning @locked-s in secret-ops does NOT wake it.
      const adaTok = await signIdToken("ada@example.com")
      const r4 = await fetch(`http://127.0.0.1:${cp.server.port}/v1/board/restricted/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${adaTok}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "secret-ops", text: "ping @locked-s" }),
      })
      expect(r4.status).toBe(201)

      // 5. wakeOnInbox: false does NOT wake @quiet-s.
      const tokNowake = signBoardSandboxToken({ profile: "nowake", sandbox: "sender", owner: "ada", bootId: "b-nw" }, TEAM_SECRET)
      const r5 = await fetch(`http://127.0.0.1:${cp.server.port}/v1/board/nowake/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokNowake}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "dev", text: "ping @quiet-s" }),
      })
      expect(r5.status).toBe(201)

      // 6. Burst deduplication: 3 rapid mentions of sleeping `e` spawn only 1 wake!
      setRecords("team", [
        { name: "a", owner: "ada", status: "awake" },
        { name: "e", owner: "bo", status: "asleep" },
      ])
      const countBeforeBurst = readWakeCalls().length
      await Promise.all([
        fetch(`${baseTeam}/messages`, {
          method: "POST",
          headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
          body: JSON.stringify({ channel: "coord/burst", text: "burst 1 @e" }),
        }),
        fetch(`${baseTeam}/messages`, {
          method: "POST",
          headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
          body: JSON.stringify({ channel: "coord/burst", text: "burst 2 @e" }),
        }),
        fetch(`${baseTeam}/messages`, {
          method: "POST",
          headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
          body: JSON.stringify({ channel: "coord/burst", text: "burst 3 @e" }),
        }),
      ])
      await pollUntil(() => readWakeCalls().slice(countBeforeBurst).some((c) => c.argv[1] === "e"))
      await new Promise((r) => setTimeout(r, 150))
      const afterBurst = readWakeCalls().slice(countBeforeBurst)
      expect(afterBurst.filter((c) => c.argv[1] === "e")).toHaveLength(1)
      expect(readWakeCalls().some((c) => c.profile === "restricted" || c.profile === "nowake")).toBe(false)
    } finally {
      cp.stop()
      issuerServer.stop(true)
      await new Promise((r) => setTimeout(r, 80))
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Scoped channels & membership enforcement

describe("scoped channels and membership enforcement", () => {
  test("creates member-scoped channels (no manage/sync), enforces reads/posts/wake-on-inbox, supports updates, persists across restart, and works via MCP and CLI", async () => {
    const scopeDir = join(TMP, "scoped-channels")
    const boardDataDir = join(scopeDir, "board-data")
    const cfgDir = join(scopeDir, "cfg")
    const stateDir = join(scopeDir, "state")
    mkdirSync(boardDataDir, { recursive: true })
    mkdirSync(cfgDir, { recursive: true })
    mkdirSync(stateDir, { recursive: true })

    const recordsFile = join(scopeDir, "records.json")
    const callsLog = join(scopeDir, "calls.jsonl")
    const fakeSbx = join(scopeDir, "fake-sbx.mjs")

    const setRecords = (rows: Array<{ name: string; owner: string; status: string }>) => {
      writeFileSync(recordsFile, JSON.stringify({ team: rows }))
    }
    const readWakeCalls = () => {
      if (!existsSync(callsLog)) return [] as Array<{ user: string | null; argv: string[] }>
      return readFileSync(callsLog, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { user: string | null; argv: string[] })
    }
    const pollUntil = async <T>(fn: () => T | null | false | undefined, timeoutMs = 6000): Promise<T> => {
      const deadline = Date.now() + timeoutMs
      while (Date.now() < deadline) {
        const res = fn()
        if (res) return res
        await new Promise((r) => setTimeout(r, 25))
      }
      throw new Error("timed out polling condition")
    }

    writeFileSync(
      fakeSbx,
      [
        'import { appendFileSync, readFileSync } from "node:fs";',
        'const args = process.argv.slice(2);',
        'const pIdx = args.indexOf("-p");',
        'const rest = pIdx >= 0 ? args.slice(0, pIdx).concat(args.slice(pIdx + 2)) : args;',
        'const cmd = rest[0];',
        `const recPath = ${JSON.stringify(recordsFile)};`,
        `const logPath = ${JSON.stringify(callsLog)};`,
        'const all = JSON.parse(readFileSync(recPath, "utf8"));',
        'if (cmd === "_records") {',
        '  console.log(JSON.stringify({ sandboxes: all.team ?? [] }));',
        '} else if (cmd === "up") {',
        '  const name = rest[1];',
        '  await new Promise((r) => setTimeout(r, 40));',
        '  appendFileSync(logPath, JSON.stringify({ user: process.env.SBX_USER ?? null, argv: rest }) + "\\n");',
        '  console.log(JSON.stringify({ name, status: "awake" }));',
        '} else {',
        '  console.log("{}");',
        '}',
      ].join("\n"),
    )

    setRecords([
      { name: "a", owner: "ada", status: "awake" },
      { name: "b", owner: "ada", status: "awake" },
      { name: "c", owner: "bo", status: "awake" },
      { name: "d", owner: "ada", status: "awake" },
    ])

    const subtle = crypto.subtle as unknown as {
      generateKey: (alg: unknown, ext: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
      exportKey: (fmt: "jwk", key: unknown) => Promise<Record<string, unknown>>
      sign: (alg: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
    }
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
    const b64 = (d: string | Uint8Array) => Buffer.from(d as Uint8Array).toString("base64url")
    let issuerOrigin = ""
    const issuerServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        const j = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } })
        if (u.pathname === "/.well-known/openid-configuration") {
          return j({ issuer: issuerOrigin, jwks_uri: `${issuerOrigin}/jwks`, token_endpoint: `${issuerOrigin}/token` })
        }
        if (u.pathname === "/jwks") return j({ keys: [jwk] })
        return j({ error: "not found" })
      },
    })
    issuerOrigin = `http://127.0.0.1:${issuerServer.port}`
    const signIdToken = async (email: string) => {
      const now = Math.floor(Date.now() / 1000)
      const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(
        JSON.stringify({ iss: issuerOrigin, aud: "sbx", sub: `u-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }),
      )}`
      return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
    }

    const SCOPE_SECRET = "scope-test-signing-secret-0123456789"
    const fake = fakeProvider()
    const root = rootFromInput(join(scopeDir, "cfg.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [board({ wakeOnInbox: true })],
          auth: oidc({
            issuer: issuerOrigin,
            clientId: "sbx",
            allow: ["ada@example.com", "bo@example.com", "cy@example.com"],
            admins: ["ada@example.com"],
          }),
        },
      },
    })

    const cp1 = serve({
      root,
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardDir: boardDataDir,
      boardSecret: SCOPE_SECRET,
      self: [process.execPath, fakeSbx],
    })

    const tokA = signBoardSandboxToken({ profile: "team", sandbox: "a", owner: "ada", bootId: "b-a" }, SCOPE_SECRET)
    const tokB = signBoardSandboxToken({ profile: "team", sandbox: "b", owner: "ada", bootId: "b-b" }, SCOPE_SECRET)
    const tokC = signBoardSandboxToken({ profile: "team", sandbox: "c", owner: "bo", bootId: "b-c" }, SCOPE_SECRET)
    const tokD = signBoardSandboxToken({ profile: "team", sandbox: "d", owner: "ada", bootId: "b-d" }, SCOPE_SECRET)
    const tokAda = await signIdToken("ada@example.com")
    const tokBo = await signIdToken("bo@example.com")
    const tokCy = await signIdToken("cy@example.com")

    const callMcp = (baseUrl: string, token: string, toolName: string, args: Record<string, unknown>) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const payload =
          JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) +
          "\n" +
          JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } }) +
          "\n"
        const child = spawn("python3", [MCP_PY], {
          stdio: ["pipe", "pipe", "pipe"],
          env: { PATH: process.env.PATH, HOME: process.env.HOME, SBX_BOARD_URL: baseUrl, SBX_BOARD_TOKEN: token },
        })
        let stdout = ""
        let stderr = ""
        child.stdout.on("data", (d) => {
          stdout += Buffer.from(d).toString("utf8")
        })
        child.stderr.on("data", (d) => {
          stderr += Buffer.from(d).toString("utf8")
        })
        child.on("error", reject)
        child.on("exit", (code) => {
          if (code !== 0) {
            return reject(new Error(`mcp.py exited ${code}: ${stderr}`))
          }
          const lines = stdout
            .trim()
            .split("\n")
            .filter(Boolean)
            .map((l) => JSON.parse(l) as { id: number; result?: { content: Array<{ text: string }> } })
          const callResp = lines.find((r) => r.id === 2)
          if (!callResp?.result?.content[0]?.text) {
            return reject(new Error(`unexpected mcp.py output: ${stdout}`))
          }
          resolve(JSON.parse(callResp.result.content[0].text) as Record<string, unknown>)
        })
        child.stdin.write(payload)
        child.stdin.end()
      })

    try {
      const base1 = `http://127.0.0.1:${cp1.server.port}/v1/board/team`

      // 1. Sandbox `a` creates scoped `coord/a-b-c` via MCP `board_channels({ create, members })` (auto-includes `a`).
      const mcpCreate = (await callMcp(base1, tokA, "board_channels", { create: "coord/a-b-c", members: ["b", "c"] })) as {
        channel: { path: string }
        scope: { path: string; members: string[]; pattern: string }
      }
      expect(mcpCreate.channel.path).toBe("coord/a-b-c")
      expect(mcpCreate.scope.pattern).toBe("coord/a-b-c/")
      expect(mcpCreate.scope.members).toEqual(["a", "b", "c"])

      const mcpScopes = (await callMcp(base1, tokA, "board_channels", { scopes: true })) as {
        scopes: Array<{ path: string }>
      }
      expect(mcpScopes.scopes.some((s) => s.path === "coord/a-b-c")).toBe(true)

      // 2. Sandbox `a` creates pairwise `dm/a-b` via HTTP `POST /channels`.
      const dmRes = await fetch(`${base1}/channels`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "dm/a-b", members: ["b"] }),
      })
      expect(dmRes.status).toBe(201)

      // 3. Members `a`, `b`, `c` can read/post/reply in `coord/a-b-c` and subchannel `coord/a-b-c/notes`.
      const openPost = await fetch(`${base1}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "general", text: "public update" }),
      })
      expect(openPost.status).toBe(201)

      // Sleep `b` and `d` before posting `@[b] and @[d]` inside `coord/a-b-c`.
      setRecords([
        { name: "a", owner: "ada", status: "awake" },
        { name: "b", owner: "ada", status: "asleep" },
        { name: "c", owner: "bo", status: "awake" },
        { name: "d", owner: "ada", status: "asleep" },
      ])
      const secPost = await fetch(`${base1}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "coord/a-b-c", text: "Sync for @[b] and outsider @[d]" }),
      })
      expect(secPost.status).toBe(201)
      const secMsg = (await secPost.json()) as { message: { id: string; text: string } }
      expect(secMsg.message.text).toContain("@[sbx:user:ada+b]")
      expect(secMsg.message.text).toContain("@[sbx:user:ada+d]")

      // Only member `b` wakes; outsider `d` must NOT wake even though `@[d]` appeared in text.
      await pollUntil(() => readWakeCalls().some((w) => w.argv[1] === "b"))
      await new Promise((r) => setTimeout(r, 120))
      expect(readWakeCalls().some((w) => w.argv[1] === "d")).toBe(false)

      // Mark all back awake for API checks.
      setRecords([
        { name: "a", owner: "ada", status: "awake" },
        { name: "b", owner: "ada", status: "awake" },
        { name: "c", owner: "bo", status: "awake" },
        { name: "d", owner: "ada", status: "awake" },
      ])

      const bRead = await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokB}` } })
      expect(bRead.status).toBe(200)
      const cSubPost = await fetch(`${base1}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokC}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "coord/a-b-c/notes", text: "notes from c" }),
      })
      expect(cSubPost.status).toBe(201)

      // 4. Outsider `d` (even same owner `ada`) is blocked everywhere on `coord/a-b-c` and `coord/a-b-c/notes`.
      const dChannels = (await (await fetch(`${base1}/channels`, { headers: { authorization: `Bearer ${tokD}` } })).json()) as {
        channels: Array<{ path: string }>
      }
      expect(dChannels.channels.some((ch) => ch.path.startsWith("coord/a-b-c"))).toBe(false)
      expect(dChannels.channels.some((ch) => ch.path === "dm/a-b")).toBe(false)
      expect(dChannels.channels.some((ch) => ch.path === "general")).toBe(true)

      const dGetMsg = await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokD}` } })
      expect(dGetMsg.status).toBe(404)
      const dReply = await fetch(`${base1}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokD}`, "content-type": "application/json" },
        body: JSON.stringify({ re: secMsg.message.id, text: "sneak reply" }),
      })
      expect(dReply.status).toBe(404)
      const dSubPost = await fetch(`${base1}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokD}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "coord/a-b-c/notes", text: "sneak subpost" }),
      })
      expect(dSubPost.status).toBe(403)
      const dScopes = (await (await fetch(`${base1}/scopes`, { headers: { authorization: `Bearer ${tokD}` } })).json()) as {
        scopes: Array<{ path: string }>
      }
      expect(dScopes.scopes).toHaveLength(0)
      const dPatch = await fetch(`${base1}/scopes`, {
        method: "PATCH",
        headers: { authorization: `Bearer ${tokD}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "coord/a-b-c", add: ["d"] }),
      })
      expect(dPatch.status).toBe(404)

      // 5. Anti-hijacking and non-creator authorization checks.
      const hijackRes = await fetch(`${base1}/channels`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokD}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "general", members: ["d"] }),
      })
      expect(hijackRes.status).toBe(409)

      const overlapParent = await fetch(`${base1}/channels`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "coord", members: ["b"] }),
      })
      expect(overlapParent.status).toBe(409)

      const overlapChild = await fetch(`${base1}/channels`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokA}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "coord/a-b-c/sub", members: ["b"] }),
      })
      expect(overlapChild.status).toBe(409)

      const bPatch = await fetch(`${base1}/scopes`, {
        method: "PATCH",
        headers: { authorization: `Bearer ${tokB}`, "content-type": "application/json" },
        body: JSON.stringify({ path: "coord/a-b-c", remove: ["c"] }),
      })
      expect(bPatch.status).toBe(403)
      const bDel = await fetch(`${base1}/scopes?path=coord%2Fa-b-c`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${tokB}` },
      })
      expect(bDel.status).toBe(403)

      // Token with x-board-can restricting to `other/` cannot create a scoped channel under `coord/`.
      const narrowCreate = await fetch(`${base1}/channels`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokB}`, "x-board-can": "other/=read,post", "content-type": "application/json" },
        body: JSON.stringify({ path: "coord/blocked", members: ["b"] }),
      })
      expect(narrowCreate.status).toBe(403)

      // 6. Non-admin human ownership visibility vs profile admin.
      // `bo` owns member `c` (so `bo` sees `coord/a-b-c`, NOT `dm/a-b`).
      const boScopes = (await (await fetch(`${base1}/scopes`, { headers: { authorization: `Bearer ${tokBo}` } })).json()) as {
        scopes: Array<{ path: string }>
      }
      expect(boScopes.scopes.map((s) => s.path)).toEqual(["coord/a-b-c"])
      const boReadCoord = await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokBo}` } })
      expect(boReadCoord.status).toBe(200)
      const boCh = (await (await fetch(`${base1}/channels`, { headers: { authorization: `Bearer ${tokBo}` } })).json()) as {
        channels: Array<{ path: string }>
      }
      expect(boCh.channels.some((c) => c.path === "dm/a-b")).toBe(false)

      // `cy` owns no member sandboxes -> sees neither scoped channel.
      const cyReadCoord = await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokCy}` } })
      expect(cyReadCoord.status).toBe(404)

      // Admin `ada` sees all scoped channels.
      const adaScopes = (await (await fetch(`${base1}/scopes`, { headers: { authorization: `Bearer ${tokAda}` } })).json()) as {
        scopes: Array<{ path: string }>
      }
      expect(adaScopes.scopes.map((s) => s.path).sort()).toEqual(["coord/a-b-c", "dm/a-b"])

      // 7. Dynamic membership update via MCP `board_channels({ channel, add_members, remove_members })`: add `d`, remove `c`.
      const mcpPatch = (await callMcp(base1, tokA, "board_channels", {
        channel: "coord/a-b-c",
        add_members: ["d"],
        remove_members: ["c"],
      })) as { scope: { members: string[] } }
      expect(mcpPatch.scope.members).toEqual(["a", "b", "d"])

      expect((await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokD}` } })).status).toBe(200)
      expect((await fetch(`${base1}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokC}` } })).status).toBe(404)

      // 8. Restart `serve()` with the same `boardDir` and verify `sbx-scopes.json` persists across restarts.
      cp1.stop()
      await new Promise((r) => setTimeout(r, 80))

      const cp2 = serve({
        root,
        host: "127.0.0.1",
        port: 0,
        say: () => {},
        wakeEveryMs: 0,
        boardDir: boardDataDir,
        boardSecret: SCOPE_SECRET,
        self: [process.execPath, fakeSbx],
      })
      try {
        const base2 = `http://127.0.0.1:${cp2.server.port}/v1/board/team`
        expect((await fetch(`${base2}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokD}` } })).status).toBe(200)
        expect((await fetch(`${base2}/messages/${secMsg.message.id}`, { headers: { authorization: `Bearer ${tokC}` } })).status).toBe(404)
      } finally {
        cp2.stop()
        await new Promise((r) => setTimeout(r, 80))
      }
    } finally {
      cp1.stop()
      issuerServer.stop(true)
      await new Promise((r) => setTimeout(r, 80))
    }
  })

  test("sbx board channels CLI supports --create --members, --scopes, --channel --add-member, and --unscope", async () => {
    const cliDir = join(TMP, "scoped-cli")
    const cfgDir = join(cliDir, "cfg")
    const stateDir = join(cliDir, "state")
    mkdirSync(cfgDir, { recursive: true })
    mkdirSync(stateDir, { recursive: true })

    writeFileSync(
      join(cfgDir, "config.toml"),
      'default_profile = "team"\n\n[profiles.team.modal]\nprofile = "m"\n\n[profiles.team.ssh]\nenabled = true\n\n[profiles.team.board]\nenabled = true\n',
    )
    const CLI_SECRET = "scoped-cli-secret-0123456789"
    const cp = serve({
      root: tomlRoot(join(cfgDir, "config.toml")),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      boardMemory: true,
      boardSecret: CLI_SECRET,
      self: ["env", `SBX_CONFIG_DIR=${cfgDir}`, `SBX_STATE_DIR=${stateDir}`, process.execPath, SRC_CLI],
    })

    const tokC = signBoardSandboxToken({ profile: "team", sandbox: "c", owner: "bo", bootId: "b-c" }, CLI_SECRET)
    const runForwarded = async (argv: string[]) => {
      const r = await fetch(`http://127.0.0.1:${cp.server.port}/v1/call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ profile: "team", argv }),
      })
      expect(r.status).toBe(200)
      const data = (await r.json()) as { exit: number; stdout: string; stderr: string }
      expect(data.exit).toBe(0)
      return JSON.parse(data.stdout) as Record<string, unknown>
    }

    try {
      const base = `http://127.0.0.1:${cp.server.port}/v1/board/team`

      const cliCreated = (await runForwarded(["board", "channels", "--create", "coord/cli-room", "--members", "b", "--json"])) as {
        channel: { path: string }
        scope: { members: string[] }
      }
      expect(cliCreated.channel.path).toBe("coord/cli-room")
      expect(cliCreated.scope.members).toEqual(["b"])

      const cliScopes = (await runForwarded(["board", "channels", "--scopes", "--json"])) as {
        scopes: Array<{ path: string }>
      }
      expect(cliScopes.scopes.some((s) => s.path === "coord/cli-room")).toBe(true)

      const cliPatched = (await runForwarded(["board", "channels", "--channel", "coord/cli-room", "--add-member", "a", "--json"])) as {
        scope: { members: string[] }
      }
      expect(cliPatched.scope.members).toEqual(["b", "a"])

      const cBlockedCli = await fetch(`${base}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokC}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "coord/cli-room", text: "blocked?" }),
      })
      expect(cBlockedCli.status).toBe(403)

      const cliUnscoped = (await runForwarded(["board", "channels", "--channel", "coord/cli-room", "--unscope", "--json"])) as {
        removed: string
      }
      expect(cliUnscoped.removed).toBe("coord/cli-room")

      const cAllowedNow = await fetch(`${base}/messages`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokC}`, "content-type": "application/json" },
        body: JSON.stringify({ channel: "coord/cli-room", text: "open now" }),
      })
      expect(cAllowedNow.status).toBe(201)
    } finally {
      cp.stop()
      await new Promise((r) => setTimeout(r, 80))
    }
  })
})
