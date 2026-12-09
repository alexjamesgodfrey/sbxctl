/**
 * Tests for the Session Search API: dual-dialect PostgreSQL/SQLite store, FTS5 ranking and
 * sanitization, SHA-256 dedup, control-plane HTTP auth and routes, Python daemon session sync,
 * session-mcp.py stdio MCP server, and `sbx telemetry sessions` CLI commands.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { SqlClient } from "../src/control/telemetry-db.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-session-search-test-")))
const ORIG_CONFIG_DIR = process.env.SBX_CONFIG_DIR
const ORIG_STATE_DIR = process.env.SBX_STATE_DIR
const ORIG_SECRET = process.env.SBX_TELEMETRY_SECRET
const ORIG_SECRET_FILE = process.env.SBX_TELEMETRY_SECRET_FILE
const ORIG_DB_URL = process.env.SBX_TELEMETRY_DATABASE_URL
const ORIG_SESS_DB_URL = process.env.SBX_SESSIONS_DATABASE_URL

process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_TELEMETRY_SECRET
delete process.env.SBX_TELEMETRY_SECRET_FILE
delete process.env.SBX_TELEMETRY_DATABASE_URL
delete process.env.SBX_SESSIONS_DATABASE_URL

const {
  buildFts5Query,
  makeSnippet,
  openSessionSearchStore,
  postgresSessionSearchSchemaSql,
  sqliteSessionSearchSchemaSql,
  validateSessionIngestPayload,
} = await import("../src/control/session-search-db.ts")
const { signTelemetryToken } = await import("../src/control/telemetry-token.ts")
const { telemetry } = await import("../src/plugins/telemetry/index.ts")
const { oidc } = await import("../src/auth/oidc.ts")
const { serve } = await import("../src/control/server.ts")
const { rootFromInput } = await import("../src/core/config.ts")
const { NO_REPO } = await import("../src/core/knowledge.ts")
const { fakeProvider } = await import("./fake-provider.ts")

const DAEMON_PY = join(import.meta.dir, "..", "src/plugins/telemetry/guest/daemon.py")
const SESSION_MCP_PY = join(import.meta.dir, "..", "src/plugins/telemetry/guest/session-mcp.py")
const SRC_CLI = join(import.meta.dir, "..", "src/cli.ts")

afterAll(() => {
  if (ORIG_CONFIG_DIR !== undefined) process.env.SBX_CONFIG_DIR = ORIG_CONFIG_DIR
  else delete process.env.SBX_CONFIG_DIR
  if (ORIG_STATE_DIR !== undefined) process.env.SBX_STATE_DIR = ORIG_STATE_DIR
  else delete process.env.SBX_STATE_DIR
  if (ORIG_SECRET !== undefined) process.env.SBX_TELEMETRY_SECRET = ORIG_SECRET
  else delete process.env.SBX_TELEMETRY_SECRET
  if (ORIG_SECRET_FILE !== undefined) process.env.SBX_TELEMETRY_SECRET_FILE = ORIG_SECRET_FILE
  else delete process.env.SBX_TELEMETRY_SECRET_FILE
  if (ORIG_DB_URL !== undefined) process.env.SBX_TELEMETRY_DATABASE_URL = ORIG_DB_URL
  else delete process.env.SBX_TELEMETRY_DATABASE_URL
  if (ORIG_SESS_DB_URL !== undefined) process.env.SBX_SESSIONS_DATABASE_URL = ORIG_SESS_DB_URL
  else delete process.env.SBX_SESSIONS_DATABASE_URL
  rmSync(TMP, { recursive: true, force: true })
})

// ---------------------------------------------------------------------------
// 1. Dual-dialect DDL + Postgres mock query/fallback behavior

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
    expect(searchCall.sql).toContain("ts_rank_cd")
    expect(searchCall.sql).toContain("ts_headline")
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
  test("handles Porter stemming, phrase matching, BM25 title weighting, special chars, dedup, updates, and delete", async () => {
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

    // Default NO_REPO when repo is empty, unique prefix vs ambiguous lookup, maxChars truncation.
    await store.ingest(
      { profile: "work", sandbox: "web", owner: "bo" },
      validateSessionIngestPayload({
        repo: "",
        sessions: [
          {
            harness: "opencode",
            id: "sess-prefix-alpha",
            title: "Frontend bundling",
            transcript: "A".repeat(200),
            updatedAt: t3,
          },
        ],
      }),
    )
    const listNoRepo = await store.list({ profile: "work", sandbox: "web" })
    expect(listNoRepo.sessions[0]?.repo).toBe(NO_REPO)

    const ambiguous = await store.get("work", "sess-")
    expect(ambiguous.kind).toBe("ambiguous")
    const exactTrunc = await store.get("work", "sess-prefix-a", { maxChars: 50 })
    expect(exactTrunc.kind).toBe("found")
    if (exactTrunc.kind === "found") {
      expect(exactTrunc.session.transcript.length).toBe(50)
      expect(exactTrunc.session.truncated).toBe(true)
    }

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
// 3. Control plane E2E: HTTP API + Daemon sync + session-mcp.py + CLI

describe("end-to-end session search control plane, daemon, MCP, and CLI", () => {
  const SECRET = "e2e-session-search-signing-secret-0123456789"
  let issuerServer: ReturnType<typeof Bun.serve>
  let issuerOrigin = ""
  let signIdToken: (email: string) => Promise<string>
  let cp: ReturnType<typeof serve>
  let cpUrl = ""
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

    const fake = fakeProvider()
    const root = rootFromInput(join(TMP, "e2e-cp-config.ts"), {
      profiles: {
        team: {
          provider: fake.definition,
          plugins: [telemetry()],
          auth: oidc({ issuer: issuerOrigin, clientId: "sbx", allow: ["ada@example.com", "bo@example.com"], admins: ["ada@example.com"] }),
        },
        staging: {
          provider: fake.definition,
          plugins: [telemetry()],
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

  test("enforces auth, claim integrity, search/list/get/delete, profile isolation, daemon sync, MCP server, and CLI", async () => {
    const adaTok = await signIdToken("ada@example.com")
    const boTok = await signIdToken("bo@example.com")
    const boSandboxTok = signTelemetryToken({ profile: "team", sandbox: "worker-bo", owner: "bo", bootId: "boot-1" }, SECRET)
    const adaSandboxTok = signTelemetryToken({ profile: "team", sandbox: "api-ada", owner: "ada", bootId: "boot-2" }, SECRET)
    const stagingSandboxTok = signTelemetryToken({ profile: "staging", sandbox: "stg-1", owner: "ada", bootId: "boot-3" }, SECRET)

    // 1. Auth & payload guards on /v1/sessions/ingest
    const noAuth = await fetch(`${cpUrl}/v1/sessions/ingest`, { method: "POST", body: "{}" })
    expect(noAuth.status).toBe(401)

    const badToken = await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: "Bearer v1.invalid.sig" },
      body: "{}",
    })
    expect(badToken.status).toBe(401)

    const tooBig = await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${adaSandboxTok}`, "content-type": "application/json" },
      body: "x".repeat(4 * 1024 * 1024 + 32),
    })
    expect(tooBig.status).toBe(413)

    const badPayload = await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${adaSandboxTok}`, "content-type": "application/json" },
      body: JSON.stringify({ repo: "acme/app", sessions: [] }),
    })
    expect(badPayload.status).toBe(400)

    // 2. Sandbox token overrides spoofed profile/sandbox/owner in body
    const spoofedIngest = await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${boSandboxTok}`, "content-type": "application/json" },
      body: JSON.stringify({
        profile: "staging",
        sandbox: "evil-spoof",
        owner: "ada",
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
    const spoofedJson = (await spoofedIngest.json()) as Record<string, unknown>
    expect(spoofedJson).toMatchObject({ ok: true, profile: "team", sandbox: "worker-bo", ingested: 1, skipped: 0 })

    // Re-ingesting identical session skips it.
    const dupIngest = await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${boSandboxTok}`, "content-type": "application/json" },
      body: JSON.stringify({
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
    expect(await dupIngest.json()).toMatchObject({ ok: true, ingested: 0, skipped: 1 })

    // Seed staging profile with a distinct session to verify cross-profile isolation.
    await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${stagingSandboxTok}`, "content-type": "application/json" },
      body: JSON.stringify({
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

    // 3. Python daemon `--sync-sessions-once --dump-json` end-to-end against live control plane
    const syncWorkdir = join(TMP, "daemon-sync")
    const fakeRepoDir = join(syncWorkdir, "repo")
    mkdirSync(fakeRepoDir, { recursive: true })
    spawnSync("git", ["init"], { cwd: fakeRepoDir, encoding: "utf8" })
    spawnSync("git", ["-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "--allow-empty", "-m", "init"], {
      cwd: fakeRepoDir,
      encoding: "utf8",
    })
    const currentBranch = spawnSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: fakeRepoDir, encoding: "utf8" }).stdout.trim()

    const exporterPy = join(syncWorkdir, "fake_exporter.py")
    writeFileSync(
      exporterPy,
      [
        "import json, sys",
        "known = json.load(sys.stdin)",
        'sessions = [{"id": "ada-daemon-999", "title": "Fix postgres lock contention", "updatedAt": "2026-06-06T09:00:00Z", "cwd": "/work", "transcript": "Resolved advisory lock deadlock in migration runner during boot."}]',
        "for s in sessions:",
        "    if known.get(s['id']) != s['updatedAt']:",
        "        print(json.dumps(s))",
      ].join("\n"),
    )
    const tokenFile = join(syncWorkdir, "token")
    writeFileSync(tokenFile, adaSandboxTok, { mode: 0o600 })
    const sourcesFile = join(syncWorkdir, "session-sources.json")
    writeFileSync(
      sourcesFile,
      JSON.stringify({
        repo: "acme/web",
        branch: "fallback-branch",
        workdir: fakeRepoDir,
        sources: [{ harness: "claude", command: `python3 ${exporterPy}` }],
      }),
    )
    const syncStateFile = join(syncWorkdir, "sync-state.json")

    const runSyncOnce = () =>
      new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn("python3", [
          DAEMON_PY,
          "--sync-sessions-once",
          "--dump-json",
          "--sessions-url",
          `${cpUrl}/v1/sessions/ingest`,
          "--token-file",
          tokenFile,
          "--session-sources",
          sourcesFile,
          "--session-state-file",
          syncStateFile,
        ])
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

    const sync1 = await runSyncOnce()
    expect(sync1.status).toBe(0)
    expect(JSON.parse(sync1.stdout)).toMatchObject({ ok: true, ingested: 1, skipped: 0, sent: 1, sources: 1 })

    // Second run reads syncStateFile, exports 0 changed sessions, sends nothing.
    const sync2 = await runSyncOnce()
    expect(sync2.status).toBe(0)
    expect(JSON.parse(sync2.stdout)).toMatchObject({ ok: true, ingested: 0, skipped: 0, sent: 0, sources: 1 })

    // 4. Search/list/get over HTTP with sandbox token (locked to profile) and OIDC token + filters + cross-profile isolation
    const teamSearchAsStgTok = await fetch(`${cpUrl}/v1/sessions/search?q=deadlock&profile=team`, {
      headers: { authorization: `Bearer ${stagingSandboxTok}` },
    })
    const stgSearchJson = (await teamSearchAsStgTok.json()) as { results: unknown[]; profile: string }
    // Staging sandbox token stays locked to "staging" even when ?profile=team is passed!
    expect(stgSearchJson.profile).toBe("staging")
    expect(stgSearchJson.results).toEqual([])

    const teamSearch = await fetch(`${cpUrl}/v1/sessions/search?q=backoff&repo=acme/billing&harness=codex&branch=fix/retry-backoff`, {
      headers: { authorization: `Bearer ${adaTok}` },
    })
    expect(teamSearch.status).toBe(200)
    const teamSearchJson = (await teamSearch.json()) as { profile: string; total: number; results: Array<Record<string, unknown>> }
    expect(teamSearchJson.profile).toBe("team")
    expect(teamSearchJson.total).toBe(1)
    expect(teamSearchJson.results[0]).toMatchObject({ id: "bo-sess-001", owner: "bo", sandbox: "worker-bo" })

    const daemonHit = await fetch(`${cpUrl}/v1/sessions/search?q=deadlock`, {
      headers: { authorization: `Bearer ${boSandboxTok}` },
    })
    const daemonHitJson = (await daemonHit.json()) as { results: Array<Record<string, unknown>> }
    expect(daemonHitJson.results[0]).toMatchObject({
      id: "ada-daemon-999",
      branch: currentBranch === "HEAD" ? "fallback-branch" : currentBranch,
    })

    // Seed second bo session sharing prefix "bo-" to test 409 ambiguous vs 404 missing
    await fetch(`${cpUrl}/v1/sessions/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${boSandboxTok}`, "content-type": "application/json" },
      body: JSON.stringify({
        repo: "acme/billing",
        sessions: [
          { harness: "codex", id: "bo-sess-002", title: "Secondary session", transcript: "Quick check", updatedAt: "2026-06-05T12:05:00.000Z" },
        ],
      }),
    })
    const ambigGet = await fetch(`${cpUrl}/v1/sessions/bo-sess`, { headers: { authorization: `Bearer ${adaTok}` } })
    expect(ambigGet.status).toBe(409)
    expect(((await ambigGet.json()) as { matches: unknown[] }).matches.length).toBe(2)
    const missingGet = await fetch(`${cpUrl}/v1/sessions/does-not-exist`, { headers: { authorization: `Bearer ${adaTok}` } })
    expect(missingGet.status).toBe(404)

    // 5. Python `session-mcp.py` stdio JSON-RPC server against live control plane
    const mcpProc = spawn("python3", [SESSION_MCP_PY], {
      env: {
        ...process.env,
        SBX_SESSION_SEARCH_URL: cpUrl,
        SBX_TELEMETRY_TOKEN_FILE: tokenFile,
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
      expect((init.result as Record<string, unknown>).serverInfo).toMatchObject({ name: "sbx-session-search" })

      const listed = await callMcp(2, "tools/list")
      const toolNames = ((listed.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name)
      expect(toolNames).toEqual(["search_sessions", "list_sessions", "read_session"])

      const mcpSearch = await callMcp(3, "tools/call", { name: "search_sessions", arguments: { query: "webhook backoff", harness: "codex" } })
      const mcpSearchText = ((mcpSearch.result as { content: Array<{ text: string }> }).content[0]!).text
      expect(JSON.parse(mcpSearchText).results[0].id).toBe("bo-sess-001")

      const mcpList = await callMcp(4, "tools/call", { name: "list_sessions", arguments: { person: "ada" } })
      const mcpListText = ((mcpList.result as { content: Array<{ text: string }> }).content[0]!).text
      expect(JSON.parse(mcpListText).sessions[0].id).toBe("ada-daemon-999")

      const mcpRead = await callMcp(5, "tools/call", { name: "read_session", arguments: { id: "bo-sess-001", max_chars: 25 } })
      const mcpReadText = ((mcpRead.result as { content: Array<{ text: string }> }).content[0]!).text
      expect(JSON.parse(mcpReadText).session).toMatchObject({ id: "bo-sess-001", truncated: true })
    } finally {
      mcpProc.stdin.end()
      mcpProc.kill("SIGTERM")
      await new Promise((r) => mcpProc.once("exit", r))
    }

    // 6. Real `sbx telemetry sessions ...` CLI against seeded sessionsDbPath
    const cliHome = join(TMP, "cli-home")
    const cliCfg = join(cliHome, "config")
    const cliState = join(cliHome, "state")
    mkdirSync(cliCfg, { recursive: true })
    mkdirSync(cliState, { recursive: true })
    writeFileSync(
      join(cliCfg, "config.toml"),
      'default_profile = "team"\n\n[profiles.team.modal]\nprofile = "m"\n\n[profiles.team.ssh]\nenabled = true\n\n[profiles.team.telemetry]\nenabled = true\n',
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
          SBX_NO_PIN: "1",
          SBXCTL_PROG: "sbx",
          SBX_TELEMETRY_DATABASE_URL: `sqlite://${telemetryDbPath}`,
          SBX_SESSIONS_DATABASE_URL: `sqlite://${sessionsDbPath}`,
        },
      })

    const setupRes = runCli("telemetry", "setup", "--json")
    expect(setupRes.status).toBe(0)
    expect(JSON.parse(setupRes.stdout)).toMatchObject({ ok: true, dialect: "sqlite", sessionSearch: { dialect: "sqlite" } })

    const cliSearch = runCli("telemetry", "sessions", "search", "deadlock", "--json")
    expect(cliSearch.status).toBe(0)
    expect(JSON.parse(cliSearch.stdout).results[0].id).toBe("ada-daemon-999")

    const cliLs = runCli("telemetry", "sessions", "ls", "--person", "bo", "--json")
    expect(cliLs.status).toBe(0)
    expect(JSON.parse(cliLs.stdout).sessions.map((s: { id: string }) => s.id)).toEqual(["bo-sess-002", "bo-sess-001"])

    const cliShow = runCli("telemetry", "sessions", "show", "ada-daemon-999", "--max-chars", "20", "--json")
    expect(cliShow.status).toBe(0)
    expect(JSON.parse(cliShow.stdout).session).toMatchObject({ id: "ada-daemon-999", truncated: true })

    // 7. Deletion auth: sandbox token 403, non-owner 403, owner/admin allowed
    const delAsSandbox = await fetch(`${cpUrl}/v1/sessions/bo-sess-001`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${boSandboxTok}` },
    })
    expect(delAsSandbox.status).toBe(403)

    const delAdaAsBo = await fetch(`${cpUrl}/v1/sessions/ada-daemon-999`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${boTok}` },
    })
    expect(delAdaAsBo.status).toBe(403)

    const delBoAsBo = await fetch(`${cpUrl}/v1/sessions/bo-sess-001`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${boTok}` },
    })
    expect(delBoAsBo.status).toBe(200)
    expect(await delBoAsBo.json()).toMatchObject({ deleted: 1, id: "bo-sess-001" })

    const delBySandboxAsAdmin = await fetch(`${cpUrl}/v1/sessions?sandbox=api-ada`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${adaTok}` },
    })
    expect(delBySandboxAsAdmin.status).toBe(200)
    expect(await delBySandboxAsAdmin.json()).toMatchObject({ deleted: 1, sandbox: "api-ada" })
  })
})
