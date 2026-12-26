/**
 * A session store that is a database with a full-text index: PostgreSQL (a GIN index over a
 * tsvector, websearch queries) or SQLite (FTS5 with the porter stemmer, BM25), through `Bun.SQL`.
 * One of the stores `[sessions] stores` can name ("sql"); src/sessions/stores.ts wraps it.
 *
 * Where it is: SBX_SESSIONS_DATABASE_URL (or a file holding it, SBX_SESSIONS_DATABASE_URL_FILE)
 * on the machine that stores and searches sessions (the control plane, for a shared profile),
 * never in a config file and never in a sandbox. Without one: a SQLite file in sbx's state
 * directory (sessions.db).
 */
import { SQL } from "bun"
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { withDatabaseSecret } from "../control/database-secret.ts"
import { envOf } from "../core/context.ts"
import { STATE_DIR } from "../core/host.ts"
import { NO_REPO, repoKey } from "../core/knowledge.ts"
import {
  detectDialect,
  redactDatabaseUrl,
  type SqlClient,
  type SqlExecutor,
} from "../control/telemetry-db.ts"
import { gramsReady, keepGramsFilled, mayHoldSql } from "./sql-grams.ts"

const MAX_SESSIONS_PER_INGEST = 100
const MAX_TRANSCRIPT_CHARS = 2_000_000
const MAX_QUERY_CHARS = 500
const MAX_ID_CHARS = 200
const MAX_TITLE_CHARS = 300
const MAX_CWD_CHARS = 500
const MAX_BRANCH_CHARS = 200
const HARNESS_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/i
const COMMIT_RE = /^[0-9a-f]{40}$/i
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/
const NORMALIZED_REPO_RE = /^[A-Za-z0-9._@:+-]+\/[A-Za-z0-9._@:+-]+$/

export interface SessionTranscriptInput {
  readonly harness: string
  readonly id: string
  readonly title: string
  readonly transcript: string
  readonly cwd: string | null
  readonly createdAt: string | null
  readonly updatedAt: string
  readonly branch: string | null
  readonly commit: string | null
}

export interface SessionIngestPayload {
  readonly repo: string
  readonly branch: string | null
  readonly commit: string | null
  readonly sessions: ReadonlyArray<SessionTranscriptInput>
}

export interface SessionSummary {
  readonly profile: string
  readonly sandbox: string
  readonly owner: string
  readonly repo: string
  readonly branch: string | null
  readonly commit: string | null
  readonly harness: string
  readonly id: string
  readonly title: string
  readonly cwd: string | null
  readonly createdAt: string | null
  readonly updatedAt: string
  readonly indexedAt: string
  readonly transcriptChars: number
}

export interface SessionSearchHit extends SessionSummary {
  readonly score: number
  readonly snippet: string
}

export interface SessionRecord extends SessionSummary {
  readonly transcript: string
  readonly truncated: boolean
}

export interface SessionFilter {
  readonly profile: string
  readonly repo?: string
  readonly person?: string
  readonly sandbox?: string
  readonly harness?: string
  readonly branch?: string
  readonly since?: string
  readonly until?: string
  readonly limit?: number
  readonly offset?: number
}

export interface SessionSearchQuery extends SessionFilter {
  readonly q: string
}

export interface SessionSearchResult {
  readonly total: number
  readonly limit: number
  readonly offset: number
  readonly results: SessionSearchHit[]
}

export interface SessionListResult {
  readonly total: number
  readonly limit: number
  readonly offset: number
  readonly sessions: SessionSummary[]
}

export type SessionGetResult =
  | { readonly kind: "found"; readonly session: SessionRecord }
  | { readonly kind: "not_found" }
  | { readonly kind: "ambiguous"; readonly matches: SessionSummary[] }

export interface SessionSearchStore {
  readonly dialect: "postgres" | "sqlite"
  readonly description: string
  readonly setup: () => Promise<void>
  /** Keep what makes searches for file names fast (src/sessions/sql-grams.ts), after `setup`, until the store is closed. Only a PostgreSQL store has it. */
  readonly keepIndexed?: (say: (line: string) => void) => void
  readonly ingest: (
    target: { readonly profile: string; readonly sandbox: string; readonly owner: string },
    payload: SessionIngestPayload,
    indexedAt?: Date,
  ) => Promise<{ readonly ingested: number; readonly skipped: number; readonly indexedAt: string }>
  /** What is stored of one sandbox: harness -> session id -> updatedAt. */
  readonly known: (profile: string, sandbox: string) => Promise<Record<string, Record<string, string>>>
  readonly search: (query: SessionSearchQuery) => Promise<SessionSearchResult>
  readonly list: (query: SessionFilter) => Promise<SessionListResult>
  readonly get: (
    profile: string,
    id: string,
    options?: { readonly sandbox?: string; readonly harness?: string; readonly maxChars?: number; readonly offset?: number },
  ) => Promise<SessionGetResult>
  readonly deleteSession: (
    profile: string,
    id: string,
    options?: { readonly sandbox?: string; readonly harness?: string },
  ) => Promise<number>
  readonly deleteBySandbox: (profile: string, sandbox: string) => Promise<number>
  /**
   * Give one person's sessions of a profile to another (`sbx team merge`): every row whose owner is
   * one of `from` gets `to` as its owner, and nothing else changes. How many rows that is (with
   * `dryRun`, how many it would be, and nothing is written). Ingesting them again would not do it:
   * the owner is not part of what tells a session that changed from one that did not.
   */
  readonly reown: (profile: string, from: ReadonlyArray<string>, to: string, options?: { readonly dryRun?: boolean }) => Promise<number>
  readonly close: () => Promise<void>
}

export const resolveSessionSearchDbUrl = (override?: string, stateDir?: string): string => {
  const direct = override?.trim()
  if (direct) return direct
  const envUrl = envOf("SBX_SESSIONS_DATABASE_URL")?.trim()
  // Its sign-in kept in Secrets Manager (SBX_SESSIONS_DATABASE_SECRET), filled in here (control/database-secret.ts).
  const signedIn = withDatabaseSecret("SBX_SESSIONS_DATABASE", envUrl)
  if (signedIn) return signedIn
  const envFile = envOf("SBX_SESSIONS_DATABASE_URL_FILE")?.trim()
  if (envFile) {
    const fromFile = readFileSync(envFile, "utf8").trim()
    if (!fromFile) throw new Error(`SBX_SESSIONS_DATABASE_URL_FILE (${envFile}) is empty`)
    return fromFile
  }
  return `sqlite://${join(stateDir ?? STATE_DIR, "sessions.db")}`
}

export const normalizeRepoKey = (raw: unknown): string => {
  if (typeof raw !== "string") return NO_REPO
  const trimmed = raw.trim()
  if (!trimmed) return NO_REPO
  if (NORMALIZED_REPO_RE.test(trimmed)) return trimmed
  return repoKey(trimmed)
}

export const postgresSessionSearchSchemaSql = (): string[] => [
  `CREATE TABLE IF NOT EXISTS sandbox_session_transcripts (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL,
    branch TEXT,
    commit_sha TEXT,
    harness TEXT NOT NULL,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    cwd TEXT,
    transcript TEXT NOT NULL,
    transcript_chars INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL,
    indexed_at TIMESTAMPTZ NOT NULL,
    search_tsv TSVECTOR GENERATED ALWAYS AS (
      setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
      setweight(to_tsvector('english', coalesce(transcript, '')), 'B')
    ) STORED,
    PRIMARY KEY (profile, sandbox, harness, session_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_fts ON sandbox_session_transcripts USING GIN (search_tsv)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_updated ON sandbox_session_transcripts (profile, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_repo ON sandbox_session_transcripts (profile, repo, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_owner ON sandbox_session_transcripts (profile, owner, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_harness ON sandbox_session_transcripts (profile, harness, updated_at DESC)`,
]

export const sqliteSessionSearchSchemaSql = (): string[] => [
  `CREATE TABLE IF NOT EXISTS sandbox_session_transcripts (
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo TEXT NOT NULL,
    branch TEXT,
    commit_sha TEXT,
    harness TEXT NOT NULL,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    cwd TEXT,
    transcript TEXT NOT NULL,
    transcript_chars INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at TEXT,
    updated_at TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    PRIMARY KEY (profile, sandbox, harness, session_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_updated ON sandbox_session_transcripts (profile, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_repo ON sandbox_session_transcripts (profile, repo, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_owner ON sandbox_session_transcripts (profile, owner, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_session_transcripts_harness ON sandbox_session_transcripts (profile, harness, updated_at DESC)`,
  `CREATE VIRTUAL TABLE IF NOT EXISTS sandbox_session_transcripts_fts USING fts5(
    title,
    transcript,
    profile UNINDEXED,
    sandbox UNINDEXED,
    harness UNINDEXED,
    session_id UNINDEXED,
    tokenize='porter unicode61'
  )`,
]

/**
 * FTS5 finds rows by their words or their rowid, by nothing else: removing one session's row by its
 * profile and id reads every transcript there is. The rows themselves are in an ordinary table FTS5
 * keeps (`_content`: `id` is the rowid, `c0`... the columns in their order above, so `c2` is the
 * profile and `c5` the session's id), and an index on that one finds them. SQLite keeps the index
 * right whoever writes, an older sbx too, and VACUUM does not renumber `id`.
 */
export const SQLITE_FTS_ROWS_INDEX_SQL = `CREATE INDEX IF NOT EXISTS idx_session_transcripts_fts_rows ON sandbox_session_transcripts_fts_content (c2, c3, c4, c5)`

/** Remove from SQLite's full-text table a sandbox's rows, or those of one session of it. */
const dropSqliteFtsRows = async (
  tx: SqlExecutor,
  profile: string,
  sandbox: string,
  session?: { readonly harness: string; readonly id: string },
): Promise<void> => {
  await tx.unsafe(
    `DELETE FROM sandbox_session_transcripts_fts WHERE rowid IN (
      SELECT id FROM sandbox_session_transcripts_fts_content WHERE c2 = $1 AND c3 = $2${session ? " AND c4 = $3 AND c5 = $4" : ""}
    )`,
    session ? [profile, sandbox, session.harness, session.id] : [profile, sandbox],
  )
}

const parseOptionalIso = (value: unknown, field: string): string | null => {
  if (value === undefined || value === null) return null
  if (typeof value !== "string") throw new Error(`${field} must be an ISO 8601 timestamp`)
  const trimmed = value.trim()
  if (!trimmed) return null
  const ms = Date.parse(trimmed)
  if (!Number.isFinite(ms)) throw new Error(`${field} must be an ISO 8601 timestamp`)
  return new Date(ms).toISOString()
}

const optionalBranch = (value: unknown): string | null => {
  if (value === undefined || value === null) return null
  if (typeof value !== "string") throw new Error("branch must be a string")
  const trimmed = value.trim()
  return trimmed ? trimmed.slice(0, MAX_BRANCH_CHARS) : null
}

const optionalCommit = (value: unknown): string | null => {
  if (value === undefined || value === null) return null
  if (typeof value !== "string") throw new Error("commit must be a string")
  const trimmed = value.trim()
  if (!trimmed) return null
  if (!COMMIT_RE.test(trimmed)) throw new Error("commit must be a 40-character hex SHA")
  return trimmed.toLowerCase()
}

export const validateSessionIngestPayload = (raw: unknown): SessionIngestPayload => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("session ingest payload must be a JSON object")
  }
  const obj = raw as Record<string, unknown>
  if (!Array.isArray(obj.sessions)) {
    throw new Error("sessions must be an array")
  }
  if (obj.sessions.length < 1 || obj.sessions.length > MAX_SESSIONS_PER_INGEST) {
    throw new Error(`sessions must contain between 1 and ${MAX_SESSIONS_PER_INGEST} entries`)
  }

  const repo = normalizeRepoKey(obj.repo)
  const payloadBranch = optionalBranch(obj.branch)
  const payloadCommit = optionalCommit(obj.commit)
  const nowIso = new Date().toISOString()

  const deduped = new Map<string, SessionTranscriptInput>()
  for (let i = 0; i < obj.sessions.length; i++) {
    const item = obj.sessions[i]
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new Error(`sessions[${i}] must be a JSON object`)
    }
    const s = item as Record<string, unknown>
    if (typeof s.harness !== "string" || !HARNESS_RE.test(s.harness.trim())) {
      throw new Error(`sessions[${i}].harness must be a valid harness name`)
    }
    const harness = s.harness.trim().toLowerCase()

    if (typeof s.id !== "string") {
      throw new Error(`sessions[${i}].id must be a non-empty string`)
    }
    const id = s.id.trim()
    if (!id || id.length > MAX_ID_CHARS || CONTROL_CHAR_RE.test(id)) {
      throw new Error(`sessions[${i}].id must be 1-${MAX_ID_CHARS} printable characters`)
    }

    if (typeof s.transcript !== "string" || !s.transcript.trim()) {
      throw new Error(`sessions[${i}].transcript must be a non-empty string`)
    }
    const transcript = s.transcript.slice(0, MAX_TRANSCRIPT_CHARS)

    const rawTitle = typeof s.title === "string" ? s.title.replace(/\s+/g, " ").trim() : ""
    const title = (rawTitle || id).slice(0, MAX_TITLE_CHARS)

    let cwd: string | null = null
    if (s.cwd !== undefined && s.cwd !== null) {
      if (typeof s.cwd !== "string") throw new Error(`sessions[${i}].cwd must be a string`)
      const cleanCwd = s.cwd.trim()
      if (cleanCwd) cwd = cleanCwd.slice(0, MAX_CWD_CHARS)
    }

    const createdAt = parseOptionalIso(s.createdAt, `sessions[${i}].createdAt`)
    const updatedAt = parseOptionalIso(s.updatedAt, `sessions[${i}].updatedAt`) ?? nowIso
    const branch = optionalBranch(s.branch) ?? payloadBranch
    const commit = optionalCommit(s.commit) ?? payloadCommit

    deduped.set(`${harness}\0${id}`, {
      harness,
      id,
      title,
      transcript,
      cwd,
      createdAt,
      updatedAt,
      branch,
      commit,
    })
  }

  return {
    repo,
    branch: payloadBranch,
    commit: payloadCommit,
    sessions: [...deduped.values()],
  }
}

/**
 * Parse a user search string into a safe SQLite FTS5 `MATCH` expression.
 * Preserves double-quoted phrases, quotes every token containing letters or digits, and avoids
 * passing unescaped punctuation or FTS5 syntax operators (`:`, `-`, `/`, `*`, `NOT`, etc.).
 */
export const buildFts5Query = (raw: string): string | null => {
  const parts: string[] = []
  const re = /"([^"]*)"|(\S+)/g
  for (const match of raw.matchAll(re)) {
    const token = (match[1] ?? match[2] ?? "").trim()
    if (!token) continue
    if (!/[\p{L}\p{N}]/u.test(token)) continue
    parts.push(`"${token.replaceAll('"', '""')}"`)
  }
  return parts.length ? parts.join(" ") : null
}

const searchTerms = (raw: string): string[] => {
  const terms: string[] = []
  const re = /"([^"]*)"|(\S+)/g
  for (const match of raw.matchAll(re)) {
    const token = (match[1] ?? match[2] ?? "").trim().toLowerCase()
    if (token) terms.push(token)
  }
  return terms
}

const escapeLike = (value: string): string => value.replace(/[\\%_]/g, "\\$&")

export const makeSnippet = (title: string, transcript: string, query: string): string => {
  const terms = searchTerms(query)
  const lower = transcript.toLowerCase()
  let hit = -1
  let hitTerm = ""
  for (const term of terms) {
    const idx = lower.indexOf(term)
    if (idx >= 0 && (hit < 0 || idx < hit)) {
      hit = idx
      hitTerm = term
    }
  }
  if (hit < 0) {
    const lead = transcript.replace(/\s+/g, " ").trim().slice(0, 180)
    return lead || title
  }
  const start = Math.max(0, hit - 70)
  const end = Math.min(transcript.length, hit + hitTerm.length + 140)
  const before = transcript.slice(start, hit).replace(/\s+/g, " ")
  const matched = transcript.slice(hit, hit + hitTerm.length).replace(/\s+/g, " ")
  const after = transcript.slice(hit + hitTerm.length, end).replace(/\s+/g, " ")
  return `${start > 0 ? "..." : ""}${before}<<${matched}>>${after}${end < transcript.length ? "..." : ""}`.trim()
}

const num = (v: unknown): number => {
  if (typeof v === "bigint") return Number(v)
  if (typeof v === "number" && Number.isFinite(v)) return v
  if (typeof v === "string" && v.trim()) {
    const parsed = Number(v)
    return Number.isFinite(parsed) ? parsed : 0
  }
  return 0
}

const isoString = (v: unknown): string => {
  if (v instanceof Date) return v.toISOString()
  if (typeof v === "string") {
    const t = Date.parse(v)
    return Number.isFinite(t) ? new Date(t).toISOString() : v
  }
  return new Date(0).toISOString()
}

const optIsoString = (v: unknown): string | null => {
  if (v === null || v === undefined || v === "") return null
  return isoString(v)
}

const optStr = (v: unknown): string | null => (v === null || v === undefined || v === "" ? null : String(v))

const rowToSummary = (row: Record<string, unknown>): SessionSummary => ({
  profile: String(row.profile),
  sandbox: String(row.sandbox),
  owner: String(row.owner ?? ""),
  repo: String(row.repo ?? NO_REPO),
  branch: optStr(row.branch),
  commit: optStr(row.commit_sha),
  harness: String(row.harness),
  id: String(row.session_id),
  title: String(row.title ?? row.session_id),
  cwd: optStr(row.cwd),
  createdAt: optIsoString(row.created_at),
  updatedAt: isoString(row.updated_at),
  indexedAt: isoString(row.indexed_at),
  transcriptChars: num(row.transcript_chars),
})

const rowToRecord = (row: Record<string, unknown>, maxChars?: number, offset?: number): SessionRecord => {
  const full = String(row.transcript ?? "")
  const start = offset !== undefined && offset > 0 ? Math.min(Math.floor(offset), full.length) : 0
  const cap = maxChars !== undefined && maxChars > 0 ? Math.floor(maxChars) : full.length - start
  const slice = full.slice(start, start + cap)
  const truncated = start + slice.length < full.length
  return {
    ...rowToSummary(row),
    transcript: slice,
    truncated,
  }
}

const sqliteFilePath = (url: string): string | null => {
  if (url === ":memory:" || url === "sqlite://:memory:") return null
  if (url.startsWith("sqlite://")) return url.slice("sqlite://".length)
  return url
}

const clampLimit = (value: number | undefined, fallback = 20): number => {
  if (value === undefined || !Number.isFinite(value)) return fallback
  return Math.max(1, Math.min(100, Math.floor(value)))
}

const clampOffset = (value: number | undefined): number => {
  if (value === undefined || !Number.isFinite(value)) return 0
  return Math.max(0, Math.min(10_000, Math.floor(value)))
}

export const openSessionSearchStore = (options: {
  readonly url?: string
  readonly stateDir?: string
  readonly client?: SqlClient
} = {}): SessionSearchStore => {
  const url = resolveSessionSearchDbUrl(options.url, options.stateDir)
  const dialect = detectDialect(url)
  const description = redactDatabaseUrl(url)

  let client: SqlClient | undefined = options.client
  let schemaDone: Promise<void> | undefined

  const db = (): SqlClient => {
    if (client) return client
    if (dialect === "sqlite") {
      const file = sqliteFilePath(url)
      if (file) mkdirSync(dirname(file), { recursive: true })
    }
    client = new SQL(url) as unknown as SqlClient
    return client
  }

  /** Whether the tables of sql-grams.ts are there: asked until they are, or when they stop answering. */
  let grams = false
  let stopFilling: (() => void) | undefined

  const tsCast = (idx: number) => (dialect === "postgres" ? `$${idx}::timestamptz` : `$${idx}`)

  const setup = (): Promise<void> => {
    if (schemaDone) return schemaDone
    schemaDone = (async () => {
      const sql = db()
      if (dialect === "sqlite") {
        await sql.unsafe("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 15000;")
      }
      const statements = dialect === "postgres" ? postgresSessionSearchSchemaSql() : sqliteSessionSearchSchemaSql()
      for (const stmt of statements) {
        await sql.unsafe(stmt)
      }
      if (dialect === "sqlite") {
        // Only speed: without it (a file that can't be written, another sbx that holds it) all is still right.
        await sql.unsafe(SQLITE_FTS_ROWS_INDEX_SQL).catch(() => {})
      }
    })().catch((cause) => {
      schemaDone = undefined
      throw cause
    })
    return schemaDone
  }

  const buildFilterClauses = (filter: SessionFilter, alias = "") => {
    const col = (name: string) => (alias ? `${alias}.${name}` : name)
    const where: string[] = []
    const params: unknown[] = []
    const push = (expr: (idx: number) => string, val: unknown) => {
      params.push(val)
      where.push(expr(params.length))
    }
    push((i) => `${col("profile")} = $${i}`, filter.profile)
    if (filter.repo) push((i) => `${col("repo")} = $${i}`, normalizeRepoKey(filter.repo))
    if (filter.person) push((i) => `${col("owner")} = $${i}`, filter.person)
    if (filter.sandbox) push((i) => `${col("sandbox")} = $${i}`, filter.sandbox)
    if (filter.harness) push((i) => `${col("harness")} = $${i}`, filter.harness.toLowerCase())
    if (filter.branch) push((i) => `${col("branch")} = $${i}`, filter.branch)
    if (filter.since) push((i) => `${col("updated_at")} >= ${tsCast(i)}`, filter.since)
    if (filter.until) push((i) => `${col("updated_at")} <= ${tsCast(i)}`, filter.until)
    return { where, params }
  }

  return {
    dialect,
    description,
    setup,
    ...(dialect === "postgres"
      ? {
          keepIndexed: (say: (line: string) => void) => {
            stopFilling ??= keepGramsFilled(db, say)
          },
        }
      : {}),

    known: async (profile, sandbox) => {
      await setup()
      const rows = (await db().unsafe(`SELECT harness, session_id, updated_at FROM sandbox_session_transcripts WHERE profile = $1 AND sandbox = $2`, [profile, sandbox])) as Record<string, unknown>[]
      const out: Record<string, Record<string, string>> = {}
      for (const row of rows) (out[String(row.harness)] ??= {})[String(row.session_id)] = isoString(row.updated_at)
      return out
    },

    ingest: async (target, payload, indexedAt = new Date()) => {
      await setup()
      const indexedIso = indexedAt.toISOString()
      let ingested = 0
      let skipped = 0

      await db().begin(async (tx) => {
        for (const s of payload.sessions) {
          const digestInput = `${s.title}\0${s.transcript}\0${s.updatedAt}\0${payload.repo}\0${s.branch ?? ""}\0${s.commit ?? ""}`
          const sha = createHash("sha256").update(digestInput).digest("hex")
          const existing = await tx.unsafe(
            `SELECT content_sha256 FROM sandbox_session_transcripts WHERE profile = $1 AND sandbox = $2 AND harness = $3 AND session_id = $4`,
            [target.profile, target.sandbox, s.harness, s.id],
          )
          if (existing[0] && String((existing[0] as Record<string, unknown>).content_sha256) === sha) {
            skipped++
            continue
          }

          await tx.unsafe(
            `INSERT INTO sandbox_session_transcripts (
              profile, sandbox, owner, repo, branch, commit_sha,
              harness, session_id, title, cwd, transcript, transcript_chars,
              content_sha256, created_at, updated_at, indexed_at
            ) VALUES (
              $1, $2, $3, $4, $5, $6,
              $7, $8, $9, $10, $11, $12,
              $13, ${tsCast(14)}, ${tsCast(15)}, ${tsCast(16)}
            )
            ON CONFLICT (profile, sandbox, harness, session_id) DO UPDATE SET
              owner = excluded.owner,
              repo = excluded.repo,
              branch = excluded.branch,
              commit_sha = excluded.commit_sha,
              title = excluded.title,
              cwd = excluded.cwd,
              transcript = excluded.transcript,
              transcript_chars = excluded.transcript_chars,
              content_sha256 = excluded.content_sha256,
              created_at = COALESCE(excluded.created_at, sandbox_session_transcripts.created_at),
              updated_at = excluded.updated_at,
              indexed_at = excluded.indexed_at`,
            [
              target.profile, target.sandbox, target.owner, payload.repo, s.branch, s.commit,
              s.harness, s.id, s.title, s.cwd, s.transcript, s.transcript.length,
              sha, s.createdAt, s.updatedAt, indexedIso,
            ],
          )

          if (dialect === "sqlite") {
            await dropSqliteFtsRows(tx, target.profile, target.sandbox, s)
            await tx.unsafe(
              `INSERT INTO sandbox_session_transcripts_fts (title, transcript, profile, sandbox, harness, session_id)
               VALUES ($1, $2, $3, $4, $5, $6)`,
              [s.title, s.transcript, target.profile, target.sandbox, s.harness, s.id],
            )
          }

          ingested++
        }
      })

      return { ingested, skipped, indexedAt: indexedIso }
    },

    search: async (query) => {
      await setup()
      const rawQ = query.q.trim()
      if (!rawQ || rawQ.length > MAX_QUERY_CHARS) {
        throw new Error(`query must be between 1 and ${MAX_QUERY_CHARS} characters`)
      }
      const limit = clampLimit(query.limit, 20)
      const offset = clampOffset(query.offset)

      if (dialect === "postgres") {
        const { where, params } = buildFilterClauses(query, "t")
        const qIdx = params.length + 1
        params.push(rawQ)
        const whereSql = `${where.join(" AND ")} AND t.search_tsv @@ websearch_to_tsquery('english', $${qIdx})`
        const limitIdx = params.length + 1
        const offsetIdx = params.length + 2
        const rows = (await db().unsafe(
          `WITH page AS (
            SELECT
              t.profile, t.sandbox, t.owner, t.repo, t.branch, t.commit_sha,
              t.harness, t.session_id, t.title, t.cwd, t.transcript, t.transcript_chars,
              t.created_at, t.updated_at, t.indexed_at,
              ts_rank_cd(t.search_tsv, websearch_to_tsquery('english', $${qIdx}), 1) AS score,
              COUNT(*) OVER() AS total_count
            FROM sandbox_session_transcripts t
            WHERE ${whereSql}
            ORDER BY score DESC, t.updated_at DESC
            LIMIT $${limitIdx} OFFSET $${offsetIdx}
          )
          SELECT
            p.profile, p.sandbox, p.owner, p.repo, p.branch, p.commit_sha,
            p.harness, p.session_id, p.title, p.cwd, p.transcript_chars,
            p.created_at, p.updated_at, p.indexed_at,
            p.score,
            ts_headline('english', p.transcript, websearch_to_tsquery('english', $${qIdx}), 'MaxWords=35, MinWords=15, StartSel=<<, StopSel=>>') AS snippet,
            p.total_count
          FROM page p
          ORDER BY p.score DESC, p.updated_at DESC`,
          [...params, limit, offset],
        )) as Record<string, unknown>[]

        if (rows.length > 0) {
          const total = num(rows[0]!.total_count)
          return {
            total,
            limit,
            offset,
            results: rows.map((r) => ({
              ...rowToSummary(r),
              score: Math.round(num(r.score) * 10_000) / 10_000,
              snippet: String(r.snippet ?? "").replace(/\s+/g, " ").trim(),
            })),
          }
        }

        if (offset > 0) {
          return { total: 0, limit, offset, results: [] }
        }

        // Exact-substring ILIKE fallback on page 0 when websearch_to_tsquery drops stopwords or punctuation identifiers.
        const terms = searchTerms(rawQ)
        if (!terms.length) return { total: 0, limit, offset, results: [] }
        /** `narrow`: read only the transcripts that can hold the terms. The answer is the same. */
        const readFor = async (narrow: boolean): Promise<Record<string, unknown>[] | undefined> => {
          const fb = buildFilterClauses(query, "t")
          if (narrow) {
            const among = mayHoldSql(terms, fb.where.join(" AND "), (value) => fb.params.push(value))
            if (!among) return undefined
            fb.where.push(`t.ctid = ANY(ARRAY(${among}))`)
          }
          for (const term of terms) {
            fb.params.push(`%${escapeLike(term)}%`)
            const idx = fb.params.length
            fb.where.push(`(t.title ILIKE $${idx} ESCAPE '\\' OR t.transcript ILIKE $${idx} ESCAPE '\\')`)
          }
          const fbLimitIdx = fb.params.length + 1
          const fbOffsetIdx = fb.params.length + 2
          return (await db().unsafe(
            `SELECT
              t.profile, t.sandbox, t.owner, t.repo, t.branch, t.commit_sha,
              t.harness, t.session_id, t.title, t.cwd, t.transcript, t.transcript_chars,
              t.created_at, t.updated_at, t.indexed_at,
              COUNT(*) OVER() AS total_count
            FROM sandbox_session_transcripts t
            WHERE ${fb.where.join(" AND ")}
            ORDER BY t.updated_at DESC
            LIMIT $${fbLimitIdx} OFFSET $${fbOffsetIdx}`,
            [...fb.params, limit, offset],
          )) as Record<string, unknown>[]
        }
        let fbRows: Record<string, unknown>[] | undefined
        try {
          if ((grams ||= await gramsReady(db()))) fbRows = await readFor(true)
        } catch {
          grams = false
        }
        fbRows ??= (await readFor(false))!
        const total = fbRows.length ? num(fbRows[0]!.total_count) : 0
        return {
          total,
          limit,
          offset,
          results: fbRows.map((r) => ({
            ...rowToSummary(r),
            score: 0.1,
            snippet: makeSnippet(String(r.title ?? ""), String(r.transcript ?? ""), rawQ),
          })),
        }
      }

      // SQLite FTS5 + BM25 path
      const ftsQuery = buildFts5Query(rawQ)
      if (ftsQuery) {
        const { where, params } = buildFilterClauses(query, "t")
        const matchIdx = params.length + 1
        params.push(ftsQuery)
        // Place $1..$n filter bindings before MATCH $matchIdx so Bun.SQL's positional SQLite binding aligns.
        const joinSql = `
          FROM sandbox_session_transcripts_fts f
          JOIN sandbox_session_transcripts t
            ON t.profile = f.profile
           AND t.sandbox = f.sandbox
           AND t.harness = f.harness
           AND t.session_id = f.session_id
          WHERE ${where.join(" AND ")}
            AND sandbox_session_transcripts_fts MATCH $${matchIdx}
        `
        const countRows = (await db().unsafe(`SELECT COUNT(*) AS total ${joinSql}`, params)) as Record<string, unknown>[]
        const total = countRows[0] ? num(countRows[0].total) : 0
        if (total > 0) {
          const limitIdx = params.length + 1
          const offsetIdx = params.length + 2
          const rows = (await db().unsafe(
            `SELECT
              t.profile, t.sandbox, t.owner, t.repo, t.branch, t.commit_sha,
              t.harness, t.session_id, t.title, t.cwd, t.transcript, t.transcript_chars,
              t.created_at, t.updated_at, t.indexed_at,
              -bm25(sandbox_session_transcripts_fts, 4.0, 1.0) AS score,
              snippet(sandbox_session_transcripts_fts, 1, '<<', '>>', '...', 24) AS snippet
            ${joinSql}
            ORDER BY bm25(sandbox_session_transcripts_fts, 4.0, 1.0) ASC, t.updated_at DESC
            LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
            [...params, limit, offset],
          )) as Record<string, unknown>[]

          return {
            total,
            limit,
            offset,
            results: rows.map((r) => {
              const rawSnippet = String(r.snippet ?? "").replace(/\s+/g, " ").trim()
              const snippet = rawSnippet.includes("<<")
                ? rawSnippet
                : makeSnippet(String(r.title ?? ""), String(r.transcript ?? ""), rawQ)
              return {
                ...rowToSummary(r),
                score: Math.round(Math.max(0.0001, num(r.score)) * 10_000) / 10_000,
                snippet,
              }
            }),
          }
        }
      }

      // SQLite LIKE fallback when query has no alphanumeric tokens or identifier punctuation missed FTS5 tokens.
      if (!ftsQuery || /[/:._@-]/.test(rawQ)) {
        const terms = searchTerms(rawQ)
        if (!terms.length) return { total: 0, limit, offset, results: [] }
        const fb = buildFilterClauses(query, "t")
        for (const term of terms) {
          fb.params.push(`%${escapeLike(term)}%`)
          const idx = fb.params.length
          fb.where.push(`lower(t.title || char(10) || t.transcript) LIKE $${idx} ESCAPE '\\'`)
        }
        const whereSql = fb.where.join(" AND ")
        const countRows = (await db().unsafe(
          `SELECT COUNT(*) AS total FROM sandbox_session_transcripts t WHERE ${whereSql}`,
          fb.params,
        )) as Record<string, unknown>[]
        const total = countRows[0] ? num(countRows[0].total) : 0
        if (total === 0) return { total: 0, limit, offset, results: [] }
        const limitIdx = fb.params.length + 1
        const offsetIdx = fb.params.length + 2
        const rows = (await db().unsafe(
          `SELECT
            t.profile, t.sandbox, t.owner, t.repo, t.branch, t.commit_sha,
            t.harness, t.session_id, t.title, t.cwd, t.transcript, t.transcript_chars,
            t.created_at, t.updated_at, t.indexed_at
          FROM sandbox_session_transcripts t
          WHERE ${whereSql}
          ORDER BY t.updated_at DESC, t.indexed_at DESC
          LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
          [...fb.params, limit, offset],
        )) as Record<string, unknown>[]
        return {
          total,
          limit,
          offset,
          results: rows.map((r) => ({
            ...rowToSummary(r),
            score: 0.1,
            snippet: makeSnippet(String(r.title ?? ""), String(r.transcript ?? ""), rawQ),
          })),
        }
      }

      return { total: 0, limit, offset, results: [] }
    },

    list: async (filter) => {
      await setup()
      const limit = clampLimit(filter.limit, 20)
      const offset = clampOffset(filter.offset)
      const { where, params } = buildFilterClauses(filter)
      const whereSql = where.join(" AND ")
      const countRows = (await db().unsafe(
        `SELECT COUNT(*) AS total FROM sandbox_session_transcripts WHERE ${whereSql}`,
        params,
      )) as Record<string, unknown>[]
      const total = countRows[0] ? num(countRows[0].total) : 0
      if (total === 0) return { total: 0, limit, offset, sessions: [] }
      const limitIdx = params.length + 1
      const offsetIdx = params.length + 2
      const rows = (await db().unsafe(
        `SELECT
          profile, sandbox, owner, repo, branch, commit_sha,
          harness, session_id, title, cwd, transcript_chars,
          created_at, updated_at, indexed_at
        FROM sandbox_session_transcripts
        WHERE ${whereSql}
        ORDER BY updated_at DESC, indexed_at DESC
        LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
        [...params, limit, offset],
      )) as Record<string, unknown>[]
      return {
        total,
        limit,
        offset,
        sessions: rows.map(rowToSummary),
      }
    },

    get: async (profile, id, opts = {}) => {
      await setup()
      const cleanId = id.trim()
      if (!cleanId) return { kind: "not_found" }
      const extraWhere: string[] = []
      const baseParams: unknown[] = [profile]
      const addExtra = (sandbox?: string, harness?: string) => {
        if (sandbox) {
          baseParams.push(sandbox)
          extraWhere.push(`sandbox = $${baseParams.length}`)
        }
        if (harness) {
          baseParams.push(harness.toLowerCase())
          extraWhere.push(`harness = $${baseParams.length}`)
        }
      }
      addExtra(opts.sandbox, opts.harness)
      const suffix = extraWhere.length ? ` AND ${extraWhere.join(" AND ")}` : ""

      const exactParams = [...baseParams, cleanId]
      const exactRows = (await db().unsafe(
        `SELECT * FROM sandbox_session_transcripts
         WHERE profile = $1${suffix} AND session_id = $${exactParams.length}
         ORDER BY updated_at DESC, indexed_at DESC LIMIT 11`,
        exactParams,
      )) as Record<string, unknown>[]
      if (exactRows.length === 1) return { kind: "found", session: rowToRecord(exactRows[0]!, opts.maxChars, opts.offset) }
      if (exactRows.length > 1) return { kind: "ambiguous", matches: exactRows.slice(0, 10).map(rowToSummary) }

      const prefixParams = [...baseParams, `${escapeLike(cleanId)}%`]
      const prefixRows = (await db().unsafe(
        `SELECT * FROM sandbox_session_transcripts
         WHERE profile = $1${suffix} AND session_id LIKE $${prefixParams.length} ESCAPE '\\'
         ORDER BY updated_at DESC, indexed_at DESC LIMIT 11`,
        prefixParams,
      )) as Record<string, unknown>[]
      if (prefixRows.length === 0) return { kind: "not_found" }
      if (prefixRows.length === 1) return { kind: "found", session: rowToRecord(prefixRows[0]!, opts.maxChars, opts.offset) }
      return { kind: "ambiguous", matches: prefixRows.slice(0, 10).map(rowToSummary) }
    },

    deleteSession: async (profile, id, opts = {}) => {
      await setup()
      const cleanId = id.trim()
      if (!cleanId) return 0
      const where: string[] = ["profile = $1", "session_id = $2"]
      const params: unknown[] = [profile, cleanId]
      if (opts.sandbox) {
        params.push(opts.sandbox)
        where.push(`sandbox = $${params.length}`)
      }
      if (opts.harness) {
        params.push(opts.harness.toLowerCase())
        where.push(`harness = $${params.length}`)
      }
      const whereSql = where.join(" AND ")
      let deleted = 0
      await db().begin(async (tx) => {
        const rows = (await tx.unsafe(
          `SELECT sandbox, harness FROM sandbox_session_transcripts WHERE ${whereSql}`,
          params,
        )) as Record<string, unknown>[]
        deleted = rows.length
        if (!deleted) return
        await tx.unsafe(`DELETE FROM sandbox_session_transcripts WHERE ${whereSql}`, params)
        if (dialect === "sqlite") {
          for (const row of rows) {
            await dropSqliteFtsRows(tx, profile, String(row.sandbox), { harness: String(row.harness), id: cleanId })
          }
        }
      })
      return deleted
    },

    deleteBySandbox: async (profile, sandbox) => {
      await setup()
      let deleted = 0
      await db().begin(async (tx) => {
        const rows = (await tx.unsafe(
          `SELECT session_id FROM sandbox_session_transcripts WHERE profile = $1 AND sandbox = $2`,
          [profile, sandbox],
        )) as Record<string, unknown>[]
        deleted = rows.length
        if (!deleted) return
        await tx.unsafe(`DELETE FROM sandbox_session_transcripts WHERE profile = $1 AND sandbox = $2`, [profile, sandbox])
        if (dialect === "sqlite") {
          await dropSqliteFtsRows(tx, profile, sandbox)
        }
      })
      return deleted
    },

    reown: async (profile, from, to, opts = {}) => {
      const owners = [...new Set(from)].filter((one) => one && one !== to)
      if (!owners.length) return 0
      await setup()
      // Numbered in the order they stand in the statement: SQLite's binding goes by that order.
      const where = (first: number) => `profile = $${first} AND owner IN (${owners.map((_, i) => `$${first + 1 + i}`).join(", ")})`
      let count = 0
      await db().begin(async (tx) => {
        const rows = (await tx.unsafe(`SELECT COUNT(*) AS total FROM sandbox_session_transcripts WHERE ${where(1)}`, [profile, ...owners])) as Record<string, unknown>[]
        count = rows[0] ? num(rows[0].total) : 0
        if (!count || opts.dryRun) return
        await tx.unsafe(`UPDATE sandbox_session_transcripts SET owner = $1 WHERE ${where(2)}`, [to, profile, ...owners])
      })
      return count
    },

    close: async () => {
      stopFilling?.()
      stopFilling = undefined
      if (client) {
        const c = client
        client = undefined
        schemaDone = undefined
        await c.close()
      }
    },
  }
}
