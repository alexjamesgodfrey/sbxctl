/**
 * Tests for the Session Search API: dual-dialect PostgreSQL/SQLite store (`src/sessions/sql.ts`),
 * FTS5 ranking and sanitization, SHA-256 dedup, chunked offset reads, in-process `/v1/call`
 * control-plane execution + concurrent isolation + auth, host CLI (`sessions setup|rm|ls|search|show`
 * & `doctor`), and guest CLI / MCP server (`search_sessions`, `list_sessions`, `read_session`).
 */
import { peopleOf } from "./people.ts"
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { SqlClient } from "../src/control/telemetry-db.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-session-search-test-")))
const ORIG_CONFIG_DIR = process.env.SBX_CONFIG_DIR
const ORIG_STATE_DIR = process.env.SBX_STATE_DIR
const ORIG_SECRET = process.env.SBX_SANDBOX_SECRET
const ORIG_SECRET_FILE = process.env.SBX_SANDBOX_SECRET_FILE
const ORIG_DB_URL = process.env.SBX_TELEMETRY_DATABASE_URL
const ORIG_SESS_DB_URL = process.env.SBX_SESSIONS_DATABASE_URL

process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_SANDBOX_SECRET
delete process.env.SBX_SANDBOX_SECRET_FILE
delete process.env.SBX_TELEMETRY_DATABASE_URL
delete process.env.SBX_SESSIONS_DATABASE_URL

const {
  buildFts5Query,
  makeSnippet,
  openSessionSearchStore,
  postgresSessionSearchSchemaSql,
  sqliteSessionSearchSchemaSql,
  validateSessionIngestPayload,
} = await import("../src/sessions/sql.ts")
const { signSandboxToken } = await import("../src/control/sandbox-token.ts")
const { serve } = await import("../src/control/server.ts")
const { NO_REPO } = await import("../src/core/knowledge.ts")
const { tomlRoot } = await import("../src/core/toml.ts")

const GUEST_MAIN = join(import.meta.dir, "..", "src/guest/main.ts")
const SRC_CLI = join(import.meta.dir, "..", "src/cli.ts")

afterAll(() => {
  if (ORIG_CONFIG_DIR !== undefined) process.env.SBX_CONFIG_DIR = ORIG_CONFIG_DIR
  else delete process.env.SBX_CONFIG_DIR
  if (ORIG_STATE_DIR !== undefined) process.env.SBX_STATE_DIR = ORIG_STATE_DIR
  else delete process.env.SBX_STATE_DIR
  if (ORIG_SECRET !== undefined) process.env.SBX_SANDBOX_SECRET = ORIG_SECRET
  else delete process.env.SBX_SANDBOX_SECRET
  if (ORIG_SECRET_FILE !== undefined) process.env.SBX_SANDBOX_SECRET_FILE = ORIG_SECRET_FILE
  else delete process.env.SBX_SANDBOX_SECRET_FILE
  if (ORIG_DB_URL !== undefined) process.env.SBX_TELEMETRY_DATABASE_URL = ORIG_DB_URL
  else delete process.env.SBX_TELEMETRY_DATABASE_URL
  if (ORIG_SESS_DB_URL !== undefined) process.env.SBX_SESSIONS_DATABASE_URL = ORIG_SESS_DB_URL
  else delete process.env.SBX_SESSIONS_DATABASE_URL
  rmSync(TMP, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------
// 1. Dual-dialect DDL + PostgreSQL mock query/fallback behavior

describe("session search schema and PostgreSQL query builder", () => {
  test("PostgreSQL & SQLite DDL define expected full-text tables and indexes", () => {
    const pg = postgresSessionSearchSchemaSql().join("\n")
    expect(pg).toContain("CREATE TABLE IF NOT EXISTS sandbox_session_transcripts")
    expect(pg).toContain("search_tsv TSVECTOR GENERATED ALWAYS AS")
    expect(pg).toContain("USING GIN (search_tsv)")
    expect(pg).toContain("PRIMARY KEY (profile, sandbox, harness, session_id)")

    const sq = sqliteSessionSearchSchemaSql().join("\n")
    expect(sq).toContain("CREATE TABLE IF NOT EXISTS sandbox_session_transcripts")
    expect(sq).toContain("CREATE VIRTUAL TABLE IF NOT EXISTS sandbox_session_transcripts_fts USING fts5")
    expect(sq).toContain("tokenize='porter unicode61'")
  })

  test("PostgreSQL mock verifies ingest/search/list/get bindings and ILIKE fallback only when offset === 0", async () => {
    const calls: Array<{ sql: string; params: unknown[] }> = []
    let ftsRows: Record<string, unknown>[] = [
      {
        profile: "team",
        sandbox: "api",
        owner: "ada",
        repo: "acme/app",
        branch: "main",
        commit_sha: "a".repeat(40),
        harness: "claude",
        session_id: "sess-pg-1",
        title: "Debug connection pool",
        cwd: "/work",
        transcript_chars: 120,
        created_at: new Date("2026-06-01T10:00:00Z"),
        updated_at: new Date("2026-06-01T10:30:00Z"),
        indexed_at: new Date("2026-06-01T10:31:00Z"),
        score: 0.75321,
        snippet: "Fixed <<connection>> <<pool>> exhaustion under burst traffic",
        total_count: 1,
      },
    ]
    let ilikeRows: Record<string, unknown>[] = []

    const mockSql = (sqlText: string, params: unknown[] = []): Promise<unknown[]> => {
      calls.push({ sql: sqlText, params })
      if (sqlText.includes("SELECT content_sha256 FROM sandbox_session_transcripts")) return Promise.resolve([])
      if (sqlText.includes("websearch_to_tsquery")) return Promise.resolve(ftsRows)
      if (sqlText.includes("ILIKE")) return Promise.resolve(ilikeRows)
      if (sqlText.includes("SELECT COUNT(*) AS total FROM sandbox_session_transcripts")) return Promise.resolve([{ total: 1 }])
      if (sqlText.includes("FROM sandbox_session_transcripts") && sqlText.includes("ORDER BY updated_at DESC")) {
        return Promise.resolve(ftsRows)
      }
      return Promise.resolve([])
    }

    const fakeClient: SqlClient = {
      unsafe: (sqlText, params) => mockSql(sqlText, params),
      begin: async (fn) => fn({ unsafe: (sqlText, params) => mockSql(sqlText, params) }),
      close: async () => {},
    }

    const store = openSessionSearchStore({
      url: "postgres://user:supersecret@db.internal:5432/sbx?sslmode=require",
      client: fakeClient,
    })
    expect(store.dialect).toBe("postgres")
    expect(store.description).not.toContain("supersecret")

    const ing = await store.ingest(
      { profile: "team", sandbox: "api", owner: "ada" },
      validateSessionIngestPayload({
        repo: "https://github.com/acme/app.git",
        branch: "main",
        commit: "a".repeat(40),
        sessions: [
          {
            harness: "Claude",
            id: "sess-pg-1",
            title: "Debug connection pool",
            transcript: "Fixed connection pool exhaustion under burst traffic",
            updatedAt: "2026-06-01T10:30:00.000Z",
          },
        ],
      }),
    )
    expect(ing.ingested).toBe(1)
    const insertCall = calls.find((c) => c.sql.includes("INSERT INTO sandbox_session_transcripts"))!
    expect(insertCall.sql).toContain("::timestamptz")
    expect(insertCall.params[3]).toBe("acme/app")

    const hitRes = await store.search({
      profile: "team",
      q: "connection pool",
      repo: "acme/app",
      since: "2026-05-01T00:00:00.000Z",
    })
    expect(hitRes.total).toBe(1)
    expect(hitRes.results[0]?.score).toBe(0.7532)
    const searchCall = calls.find((c) => c.sql.includes("websearch_to_tsquery"))!
    expect(searchCall.sql).toMatch(/ts_rank_cd\(.*,\s*1\)/)
    expect(searchCall.sql).toContain("WITH page AS")
    expect(searchCall.sql).toContain("ts_headline")
    expect(searchCall.sql.indexOf("ts_headline")).toBeGreaterThan(searchCall.sql.indexOf("LIMIT "))
    expect(searchCall.sql).toContain("::timestamptz")

    // When FTS returns 0 rows on page 0, ILIKE fallback runs.
    ftsRows = []
    ilikeRows = [
      {
        profile: "team",
        sandbox: "api",
        owner: "ada",
        repo: "acme/app",
        branch: "main",
        commit_sha: null,
        harness: "claude",
        session_id: "sess-pg-2",
        title: "Investigate TypeError: foo/bar",
        cwd: null,
        transcript: "Saw TypeError: foo/bar inside worker startup.",
        transcript_chars: 44,
        created_at: null,
        updated_at: "2026-06-02T00:00:00Z",
        indexed_at: "2026-06-02T00:01:00Z",
        total_count: 1,
      },
    ]
    const callsBeforeOffset = calls.length
    const pagedEmpty = await store.search({ profile: "team", q: "connection", offset: 20 })
    expect(pagedEmpty.results).toEqual([])
    expect(calls.slice(callsBeforeOffset).some((c) => c.sql.includes("ILIKE"))).toBe(false)

    const fallbackHit = await store.search({ profile: "team", q: "foo/bar", offset: 0 })
    expect(fallbackHit.total).toBe(1)
    expect(fallbackHit.results[0]?.snippet).toContain("<<foo/bar>>")
    expect(calls.some((c) => c.sql.includes("ILIKE"))).toBe(true)

    await store.close()
  })
})

// ---------------------------------------------------------------------------
// 2. SQLite FTS5 store behavior

describe("SQLite FTS5 session search store", () => {
  test("handles Porter stemming, phrase matching, BM25 title weighting, special chars, dedup, chunked offset, and delete", async () => {
    const store = openSessionSearchStore({ url: "sqlite://:memory:" })
    expect(store.dialect).toBe("sqlite")
    await store.setup()

    expect(buildFts5Query(`TypeError: foo/bar "exact phrase" NOT a:b`)).toBe(`"TypeError:" "foo/bar" "exact phrase" "NOT" "a:b"`)
    expect(buildFts5Query("--- ::: ???")).toBeNull()
    expect(makeSnippet("Empty", "Prefix context oauth token refresh failure suffix context", "oauth")).toContain("<<oauth>>")

    const t1 = "2026-06-01T10:00:00.000Z"
    const t2 = "2026-06-02T10:00:00.000Z"
    const t3 = "2026-06-03T10:00:00.000Z"

    const firstIngest = await store.ingest(
      { profile: "work", sandbox: "api", owner: "ada" },
      validateSessionIngestPayload({
        repo: "https://github.com/acme/web.git",
        branch: "feat/auth",
        commit: "1".repeat(40),
        sessions: [
          {
            harness: "claude",
            id: "sess-title-match",
            title: "Authentication middleware overhaul",
            transcript: "Refactored session cookies and PKCE verifier checks. Error --- occurred once.",
            cwd: "/work",
            createdAt: t1,
            updatedAt: t2,
          },
          {
            harness: "codex",
            id: "sess-body-match",
            title: "Misc cleanup",
            transcript: 'Mentioned authenticating once, plus "rate limit exceeded" on callback.',
            updatedAt: t1,
          },
        ],
      }),
    )
    expect(firstIngest).toMatchObject({ ingested: 2, skipped: 0 })

    // Duplicate ingest with identical content must skip both sessions.
    const dupIngest = await store.ingest(
      { profile: "work", sandbox: "api", owner: "ada" },
      validateSessionIngestPayload({
        repo: "acme/web",
        branch: "feat/auth",
        commit: "1".repeat(40),
        sessions: [
          {
            harness: "claude",
            id: "sess-title-match",
            title: "Authentication middleware overhaul",
            transcript: "Refactored session cookies and PKCE verifier checks. Error --- occurred once.",
            updatedAt: t2,
          },
          {
            harness: "codex",
            id: "sess-body-match",
            title: "Misc cleanup",
            transcript: 'Mentioned authenticating once, plus "rate limit exceeded" on callback.',
            updatedAt: t1,
          },
        ],
      }),
    )
    expect(dupIngest).toMatchObject({ ingested: 0, skipped: 2 })

    // Stemming + title weight ranking: "authenticating" matches both, but title match ranks first.
    const stemmed = await store.search({ profile: "work", q: "authenticating" })
    expect(stemmed.total).toBe(2)
    expect(stemmed.results[0]?.id).toBe("sess-title-match")
    expect(stemmed.results[0]!.score).toBeGreaterThanOrEqual(stemmed.results[1]!.score)

    // Phrase query
    const phrase = await store.search({ profile: "work", q: '"rate limit exceeded"' })
    expect(phrase.total).toBe(1)
    expect(phrase.results[0]?.id).toBe("sess-body-match")

    // Punctuation/special characters never throw FTS syntax errors; pure punctuation falls back to LIKE.
    const weird = await store.search({ profile: "work", q: `TypeError: foo/bar "unbalanced` })
    expect(weird.total).toBe(0)
    const purePunct = await store.search({ profile: "work", q: "---" })
    expect(purePunct.total).toBe(1)
    expect(purePunct.results[0]?.id).toBe("sess-title-match")

    // Re-ingest updates FTS row without leaving duplicate FTS rows.
    await store.ingest(
      { profile: "work", sandbox: "api", owner: "ada" },
      validateSessionIngestPayload({
        repo: "acme/web",
        sessions: [
          {
            harness: "codex",
            id: "sess-body-match",
            title: "Rate limiter fix",
            transcript: "Resolved authenticating regression and TypeError: foo/bar in worker.",
            updatedAt: t3,
          },
        ],
      }),
    )
    const afterUpdate = await store.search({ profile: "work", q: "authenticating" })
    expect(afterUpdate.total).toBe(2)
    const punctIdent = await store.search({ profile: "work", q: "TypeError: foo/bar" })
    expect(punctIdent.total).toBe(1)
    expect(punctIdent.results[0]?.id).toBe("sess-body-match")

    // Default NO_REPO when repo is empty, unique prefix vs ambiguous lookup, maxChars + offset chunking.
    const body200 = `${"A".repeat(40)}${"B".repeat(40)}${"C".repeat(40)}`
    await store.ingest(
      { profile: "work", sandbox: "web", owner: "bo" },
      validateSessionIngestPayload({
        repo: "",
        sessions: [
          {
            harness: "opencode",
            id: "sess-prefix-alpha",
            title: "Frontend bundling",
            transcript: body200,
            updatedAt: t3,
          },
        ],
      }),
    )
    const listNoRepo = await store.list({ profile: "work", sandbox: "web" })
    expect(listNoRepo.sessions[0]?.repo).toBe(NO_REPO)

    const ambiguous = await store.get("work", "sess-")
    expect(ambiguous.kind).toBe("ambiguous")
    const chunk1 = await store.get("work", "sess-prefix-a", { maxChars: 40, offset: 0 })
    expect(chunk1.kind).toBe("found")
    if (chunk1.kind === "found") {
      expect(chunk1.session.transcript).toBe("A".repeat(40))
      expect(chunk1.session.truncated).toBe(true)
      expect(chunk1.session.transcriptChars).toBe(120)
    }
    const chunk2 = await store.get("work", "sess-prefix-a", { maxChars: 40, offset: 40 })
    expect(chunk2.kind === "found" && chunk2.session.transcript === "B".repeat(40) && chunk2.session.truncated).toBe(true)
    const chunk3 = await store.get("work", "sess-prefix-a", { maxChars: 40, offset: 80 })
    expect(chunk3.kind === "found" && chunk3.session.transcript === "C".repeat(40) && !chunk3.session.truncated).toBe(true)

    // Delete cleans both primary table and FTS5 table.
    const removed = await store.deleteSession("work", "sess-body-match", { sandbox: "api" })
    expect(removed).toBe(1)
    expect((await store.search({ profile: "work", q: "worker" })).total).toBe(0)
    expect(await store.deleteBySandbox("work", "api")).toBe(1)
    expect((await store.list({ profile: "work" })).total).toBe(1)

    await store.close()
  })
})

// ---------------------------------------------------------------------------
// 3. Control plane E2E: in-process POST /v1/call + guest MCP + host CLI

describe("end-to-end session search via in-process /v1/call, MCP, and CLI", () => {
  const SECRET = "e2e-session-search-signing-secret-0123456789"
  let issuerServer: ReturnType<typeof Bun.serve>
  let issuerOrigin = ""
  let signIdToken: (email: string) => Promise<string>
  let cp: ReturnType<typeof serve>
  let cpUrl = ""
  const cfgDir = join(TMP, "e2e-config")
  const knowledgeDir = join(TMP, "e2e-knowledge")
  const sessionsDbPath = join(TMP, "e2e-sessions.db")
  const telemetryDbPath = join(TMP, "e2e-telemetry-unused.db")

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

    mkdirSync(cfgDir, { recursive: true })
    const configFile = join(cfgDir, "config.toml")
    const profileBlock = (name: string, open: string) => `[profiles.${name}.access]
people = ${open}
[profiles.${name}.modal]
profile = "m"
[profiles.${name}.ssh]
enabled = true
[profiles.${name}.auth]
provider = "oidc"
issuer = "${issuerOrigin}"
client_id = "sbx"
[profiles.${name}.knowledge]
path = "${knowledgeDir}"
person = "ana"
[profiles.${name}.sessions]
enabled = true
stores = ["knowledge", "sql"]
`
    writeFileSync(
      configFile,
      `default_profile = "team"\n${profileBlock("team", '["ada", "bo"]')}${profileBlock("staging", '["ada"]')}`,
    )

    // No `self` passed: exercises the real default in-process `/v1/call` path.
    cp = serve({
      root: tomlRoot(configFile, { profiles: {}, people: peopleOf({ ada: { admin: true }, bo: {} }) }),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      wakeEveryMs: 0,
      telemetryDb: `sqlite://${telemetryDbPath}`,
      sessionsDb: `sqlite://${sessionsDbPath}`,
      telemetrySecret: SECRET,
    })
    cpUrl = `http://127.0.0.1:${cp.server.port}`
  })

  afterAll(() => {
    cp?.stop()
    issuerServer?.stop(true)
  })

  test("runs /v1/call in-process (0 spawns), enforces auth & concurrent isolation, and works via guest MCP and CLI", async () => {
    const adaTok = await signIdToken("ada@example.com")
    const boTok = await signIdToken("bo@example.com")
    const boSandboxTok = signSandboxToken({ profile: "team", sandbox: "worker-bo", owner: "bo", bootId: "boot-1" }, SECRET)
    const adaSandboxTok = signSandboxToken({ profile: "team", sandbox: "api-ada", owner: "ada", bootId: "boot-2" }, SECRET)
    const stagingSandboxTok = signSandboxToken({ profile: "staging", sandbox: "stg-1", owner: "ada", bootId: "boot-3" }, SECRET)

    const call = async (token: string | null, body: object) => {
      const response = await fetch(`${cpUrl}/v1/call`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
      })
      return { status: response.status, body: (await response.json()) as Record<string, any> }
    }

    // No extra `/v1/sessions/*` REST routes exist; `/v1/call` handles all commands.
    expect((await fetch(`${cpUrl}/v1/sessions/search?q=x`, { headers: { authorization: `Bearer ${adaTok}` } })).status).toBe(404)

    const spawnSpy = spyOn(Bun, "spawn")
    try {
      // 1. Auth & sandbox-capability guards on `/v1/call`
      expect((await call(null, { argv: ["sessions", "ls", "--json"] })).status).toBe(401)
      expect((await call("v1.invalid.sig", { argv: ["sessions", "ls", "--json"] })).status).toBe(401)
      expect((await call(boSandboxTok, { argv: ["ls", "--json"] })).status).toBe(403)
      expect((await call(boSandboxTok, { profile: "staging", argv: ["sessions", "ls", "--json"] })).status).toBe(403)
      expect((await call(boSandboxTok, { argv: ["sessions", "rm", "bo-sess-001", "--json"] })).status).toBe(403)
      expect((await call(boSandboxTok, { argv: ["sessions", "setup", "--json"] })).status).toBe(403)

      // 2. `sessions setup` via OIDC through `/v1/call`
      const setupCall = await call(adaTok, { argv: ["sessions", "setup", "--json"] })
      expect(setupCall.status).toBe(200)
      expect(setupCall.body.exit).toBe(0)
      expect(setupCall.body.document).toMatchObject({ profile: "team", ok: true, stores: [{ name: "sql", dialect: "sqlite" }] })

      // 3. Sandbox token ingest binds profile/sandbox/owner from signed claims
      const spoofedIngest = await call(boSandboxTok, {
        command: "sessions ingest",
        options: { json: true },
        stdin: JSON.stringify({
          repo: "https://github.com/acme/billing.git",
          branch: "fix/retry-backoff",
          sessions: [
            {
              harness: "codex",
              id: "bo-sess-001",
              title: "Webhook retry jitter",
              transcript: "Added exponential retry backoff for webhook delivery failures in worker-bo.",
              updatedAt: "2026-06-05T12:00:00.000Z",
            },
          ],
        }),
      })
      expect(spoofedIngest.status).toBe(200)
      expect(spoofedIngest.body.exit).toBe(0)
      expect(spoofedIngest.body.document).toMatchObject({
        sandbox: "worker-bo",
        received: 1,
        stored: { sql: 1, knowledge: 1 },
      })

      // Re-ingesting identical session skips it in both stores.
      const dupIngest = await call(boSandboxTok, {
        command: "sessions ingest",
        options: { json: true },
        stdin: JSON.stringify({
          repo: "acme/billing",
          branch: "fix/retry-backoff",
          sessions: [
            {
              harness: "codex",
              id: "bo-sess-001",
              title: "Webhook retry jitter",
              transcript: "Added exponential retry backoff for webhook delivery failures in worker-bo.",
              updatedAt: "2026-06-05T12:00:00.000Z",
            },
          ],
        }),
      })
      expect(dupIngest.body.document).toMatchObject({ skipped: { sql: 1, knowledge: 1 } })

      // Seed staging profile + Ada's sandbox session (`t3` + second `bo` session)
      expect(
        (
          await call(stagingSandboxTok, {
            command: "sessions ingest",
            options: { json: true },
            stdin: JSON.stringify({
              repo: "acme/billing",
              sessions: [
                {
                  harness: "claude",
                  id: "stg-only-001",
                  title: "Staging canary check",
                  transcript: "Added exponential retry backoff secret canary in staging.",
                  updatedAt: "2026-06-05T13:00:00.000Z",
                },
              ],
            }),
          })
        ).body.exit,
      ).toBe(0)

      expect(
        (
          await call(adaSandboxTok, {
            command: "sessions ingest",
            options: { json: true },
            stdin: JSON.stringify({
              repo: "acme/web",
              branch: "main",
              sessions: [
                {
                  harness: "t3",
                  id: "ada-t3-thread-999",
                  title: "Fix postgres lock contention",
                  transcript: "Resolved advisory lock deadlock in migration runner during boot. Extra tail details.",
                  updatedAt: "2026-06-06T09:00:00.000Z",
                },
              ],
            }),
          })
        ).body.exit,
      ).toBe(0)

      expect(
        (
          await call(boSandboxTok, {
            command: "sessions ingest",
            options: { json: true },
            stdin: JSON.stringify({
              repo: "acme/billing",
              sessions: [{ harness: "codex", id: "bo-sess-002", title: "Secondary session", transcript: "Quick check", updatedAt: "2026-06-05T12:05:00.000Z" }],
            }),
          })
        ).body.exit,
      ).toBe(0)

      // 4. Concurrent multi-caller isolation: simultaneous OIDC (Ada admin, Bo non-admin) and two sandboxes
      const [adaSearch, boList, boChunked, stgSearch, adaSettings, boSettings] = await Promise.all([
        call(adaTok, { argv: ["sessions", "search", "backoff", "--repo", "acme/billing", "--harness", "codex", "--branch", "fix/retry-backoff", "--until", "2026-06-06T00:00:00Z", "--json"] }),
        call(boTok, { argv: ["sessions", "ls", "--since", "2026-06-06T00:00:00Z", "--person", "ada", "--json"] }),
        call(boSandboxTok, { argv: ["sessions", "show", "ada-t3-thread-999", "--max-chars", "25", "--offset", "9", "--json"] }),
        call(stagingSandboxTok, { argv: ["sessions", "search", "deadlock", "--json"] }),
        call(adaTok, { argv: ["profile", "settings", "team", "--json"] }),
        call(boTok, { argv: ["profile", "settings", "team", "--json"] }),
      ])

      expect(adaSearch.body.exit).toBe(0)
      expect(adaSearch.body.document).toMatchObject({ store: "sql", total: 1 })
      expect(adaSearch.body.document.results[0]).toMatchObject({ id: "bo-sess-001", person: "bo", sandbox: "worker-bo" })

      expect(boList.body.exit).toBe(0)
      expect(boList.body.document.sessions.map((s: { id: string }) => s.id)).toEqual(["ada-t3-thread-999"])

      expect(boChunked.body.exit).toBe(0)
      expect(boChunked.body.document.session).toMatchObject({
        id: "ada-t3-thread-999",
        transcript: "advisory lock deadlock in",
        truncated: true,
      })

      expect(stgSearch.body.exit).toBe(0)
      expect(stgSearch.body.document.results).toEqual([])

      // Verify per-request admin/identity context stayed strictly isolated across concurrent calls
      expect(adaSettings.body.exit).toBe(0)
      expect(adaSettings.body.document.admin).toBe(true)
      expect(boSettings.body.exit).toBe(0)
      expect(boSettings.body.document.admin).toBe(false)

      // Ambiguous prefix & missing session handling through `/v1/call`
      const ambig = await call(adaTok, { argv: ["sessions", "show", "bo-sess", "--json"] })
      expect(ambig.body.exit).toBe(1)
      expect(ambig.body.stderr).toContain("names 2 sessions")
      const missing = await call(adaTok, { argv: ["sessions", "show", "does-not-exist", "--json"] })
      expect(missing.body.exit).toBe(1)
      expect(missing.body.stderr).toContain("no stored session does-not-exist")

      // 5. `sessions rm` permissions through `/v1/call`: non-owner refused, owner & admin allowed
      const rmForeign = await call(boTok, { argv: ["sessions", "rm", "ada-t3-thread-999", "--json"] })
      expect(rmForeign.body.exit).toBe(1)
      expect(rmForeign.body.stderr).toContain("only an admin or ada")

      const rmOwn = await call(boTok, { argv: ["sessions", "rm", "bo-sess-001", "--json"] })
      expect(rmOwn.body.exit).toBe(0)
      expect(rmOwn.body.document).toMatchObject({ deleted: 1, id: "bo-sess-001" })

      // Zero Bun subprocesses were spawned for any `/v1/call` request
      expect(spawnSpy).not.toHaveBeenCalled()
    } finally {
      spawnSpy.mockRestore()
    }

    // 6. Guest `sbx mcp` (`search_sessions`, `list_sessions`, `read_session`) against live in-process control plane
    const guestDir = join(TMP, "guest-e2e")
    mkdirSync(join(guestDir, "parts"), { recursive: true })
    writeFileSync(
      join(guestDir, "guest.json"),
      JSON.stringify({ v: 1, version: "test", commit: "", profile: "team", sandbox: "worker-bo", owner: "bo", bootId: "boot-1", repo: "acme/billing", branch: "main", workdir: TMP, api: cpUrl }),
    )
    writeFileSync(join(guestDir, "token"), `${boSandboxTok}\n`)

    const mcpProc = spawn(process.execPath, [GUEST_MAIN, "mcp"], {
      env: {
        PATH: process.env.PATH ?? "",
        HOME: TMP,
        SBX_CONFIG_DIR: cfgDir,
        SBX_GUEST_CONFIG: join(guestDir, "guest.json"),
        SBX_GUEST_PARTS: join(guestDir, "parts"),
        SBX_GUEST_TOKEN_FILE: join(guestDir, "token"),
        SBX_GUEST_STATE: join(guestDir, "state"),
      },
      stdio: ["pipe", "pipe", "pipe"],
    })
    const callMcp = (id: number, method: string, params?: unknown) =>
      new Promise<Record<string, unknown>>((resolve) => {
        let buf = ""
        const onData = (chunk: Buffer) => {
          buf += chunk.toString("utf8")
          for (const line of buf.split("\n")) {
            if (!line.trim()) continue
            const parsed = JSON.parse(line) as Record<string, unknown>
            if (parsed.id === id) {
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
      const listed = await callMcp(1, "tools/list")
      expect(((listed.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name)).toEqual([
        "search_sessions",
        "list_sessions",
        "read_session",
      ])
      const mcpRead = await callMcp(2, "tools/call", {
        name: "read_session",
        arguments: { id: "ada-t3-thread", max_chars: 25, offset: 9 },
      })
      const sessionDoc = JSON.parse(((mcpRead.result as { content: Array<{ text: string }> }).content[0]!).text)
      expect(sessionDoc).toMatchObject({
        source: "control plane",
        session: { id: "ada-t3-thread-999", harness: "t3", transcript: "advisory lock deadlock in", truncated: true },
      })
    } finally {
      mcpProc.stdin.end()
      mcpProc.kill("SIGTERM")
      await new Promise((r) => mcpProc.once("exit", r))
    }

    // 7. Real `sbx sessions setup|search|ls|show|rm` and `doctor` host CLI against seeded sessionsDbPath
    const cliEnv = {
      PATH: process.env.PATH ?? "",
      HOME: TMP,
      SBX_CONFIG_DIR: cfgDir,
      SBX_STATE_DIR: join(TMP, "cli-state"),
      SBX_NO_PIN: "1",
      SBXCTL_PROG: "sbx",
      SBX_REPO: "off",
      SBX_SESSIONS_DATABASE_URL: `sqlite://${sessionsDbPath}`,
    }
    const runCli = (...args: string[]) => spawnSync(process.execPath, [SRC_CLI, ...args], { cwd: TMP, encoding: "utf8", env: cliEnv })

    const cliSearch = runCli("sessions", "search", "deadlock", "--until", "2026-06-07T00:00:00Z", "--json")
    expect(cliSearch.status).toBe(0)
    expect(JSON.parse(cliSearch.stdout).results[0].id).toBe("ada-t3-thread-999")

    const cliLs = runCli("sessions", "ls", "--limit", "1", "--offset", "1", "--json")
    expect(cliLs.status).toBe(0)
    expect(JSON.parse(cliLs.stdout).sessions.map((s: { id: string }) => s.id)).toEqual(["bo-sess-002"])

    const cliShow = runCli("sessions", "show", "ada-t3-thread-999", "--max-chars", "12", "--offset", "9", "--json")
    expect(cliShow.status).toBe(0)
    expect(JSON.parse(cliShow.stdout).session).toMatchObject({ id: "ada-t3-thread-999", transcript: "advisory loc", truncated: true })

    const doctorRes = runCli("doctor", "--json")
    const docFindings = JSON.parse(doctorRes.stdout).findings as Array<{ level: string; label: string }>
    expect(docFindings.some((f) => f.level === "ok" && f.label.includes("session search store (sqlite)"))).toBe(true)

    const rmBySandboxAsAdmin = await call(adaTok, { argv: ["sessions", "rm", "--sandbox", "api-ada", "--json"] })
    expect(rmBySandboxAsAdmin.body.exit).toBe(0)
    expect(rmBySandboxAsAdmin.body.document).toMatchObject({ deleted: 1, sandbox: "api-ada" })
  })
})
