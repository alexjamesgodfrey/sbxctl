/**
 * Which transcripts can hold a text, for a session search in PostgreSQL that the full-text index has
 * nothing for: a file name, part of a word, a word nobody wrote (src/sessions/sql.ts).
 *
 * Two tables beside the transcripts keep, for each stretch of 8,000 characters, which runs of five
 * characters are in it, as numbers. A stretch without every run of a term cannot hold the term, so only
 * the transcripts that are left are read, and what is found is what reading all of them would find.
 *
 * `sbx serve` fills the tables after the sessions are stored, and nothing depends on it. A session counts
 * as filled only while its `content_sha256` is the one that was filled: one that is new, or was changed
 * by an older sbx, is read as before. The table of transcripts is only read here, never changed. To be
 * rid of all this: `DROP TABLE sandbox_session_grams, sandbox_session_grams_done`.
 */
import type { SqlClient, SqlExecutor } from "../control/telemetry-db.ts"

const SESSIONS = "sandbox_session_transcripts"
/** Another way to count runs needs other table names: the numbers of the two would not match. */
const GRAMS = "sandbox_session_grams"
const DONE = "sandbox_session_grams_done"

const RUN = 5
const STRETCH = 8_000
/** Stretches go on into the next one by the longest text that can be looked for. */
const OVERLAP = 500

/**
 * The runs of five in a text, each as one of 65,536 numbers. Only of printable ASCII, letters as small
 * ones: how PostgreSQL folds other letters depends on its locale. The two that some locales fold to
 * ASCII (the dotted capital I, the Kelvin sign) are taken as that.
 *
 * Runs share numbers, so a term of just five characters, which is one run, is read for in vain more
 * often. Numbers enough for each run to have its own made the index three times as big.
 */
export const gramsOf = (text: string, from = 0, to = text.length): number[] => {
  const found = new Set<number>()
  const last = new Int32Array(RUN)
  let run = 0
  for (let i = from; i < to; i++) {
    let c = text.charCodeAt(i)
    if (c >= 65 && c <= 90) c += 32
    else if (c === 0x130) c = 105
    else if (c === 0x212a) c = 107
    if (c <= 32 || c >= 127) {
      run = 0
      continue
    }
    last[run++ % RUN] = c
    if (run < RUN) continue
    let hash = 0
    for (let k = 0; k < RUN; k++) hash = (Math.imul(hash ^ last[(run + k) % RUN]!, 0x01000193) + 0x9e37) | 0
    found.add(Math.imul(hash, 0x9e3779b1) >> 16)
  }
  return [...found].sort((a, b) => a - b)
}

/** What is kept of a session, stretch by stretch. The title goes with the first. */
export const stretchesOf = (title: string, transcript: string): number[][] => {
  const out: number[][] = []
  for (let at = 0; at === 0 || at < transcript.length; at += STRETCH) {
    const grams = gramsOf(transcript, at, Math.min(transcript.length, at + STRETCH + OVERLAP))
    out.push(at === 0 ? [...new Set([...gramsOf(title), ...grams])].sort((a, b) => a - b) : grams)
  }
  return out
}

const arrayOf = (numbers: ReadonlyArray<number>) => `{${numbers.join(",")}}`

export const gramsReady = async (sql: SqlExecutor): Promise<boolean> =>
  ((await sql.unsafe(`SELECT to_regclass('${DONE}') IS NOT NULL AS ready`)) as { ready?: boolean }[])[0]?.ready === true

/**
 * The rows (`ctid`) that may hold every term, among those that `where` (over `t`) lets through: the ones
 * the tables do not rule out, and every one that is not filled as it is now. Undefined when no term is
 * long enough to say anything.
 */
export const mayHoldSql = (terms: ReadonlyArray<string>, where: string, param: (value: unknown) => number): string | undefined => {
  const runs = terms.map((term) => gramsOf(term)).filter((grams) => grams.length)
  if (!runs.length) return undefined
  const ids = runs.map((grams) => `SELECT session FROM ${GRAMS} WHERE grams @> $${param(arrayOf(grams))}::text::smallint[]`)
  return `SELECT t.ctid FROM ${SESSIONS} t
    LEFT JOIN ${DONE} d ON d.profile = t.profile AND d.sandbox = t.sandbox AND d.harness = t.harness AND d.session_id = t.session_id
    WHERE ${where} AND (d.content_sha256 IS DISTINCT FROM t.content_sha256 OR d.session = ANY(ARRAY(${ids.join(" INTERSECT ")})))`
}

/**
 * A session is filled when nothing was stored of it for this long. One that an agent is at changes every
 * few minutes, and reading those few at a search is less work than filling them again each time.
 */
const QUIET_MINUTES = 10

/** Any two numbers, the same in every sbx: who holds this lock fills. It goes with its transaction. */
const LOCK = "pg_try_advisory_xact_lock(1935832692, 1735549300)"
const locked = async (tx: SqlExecutor) => ((await tx.unsafe(`SELECT ${LOCK} AS locked`)) as { locked: boolean }[])[0]?.locked === true

const tables = [
  `CREATE TABLE IF NOT EXISTS ${GRAMS} (
    session BIGINT NOT NULL,
    stretch INTEGER NOT NULL,
    grams SMALLINT[] NOT NULL,
    PRIMARY KEY (session, stretch)
  )`,
  // No search uses numbers about them, and ANALYZE would read them all.
  `ALTER TABLE ${GRAMS} ALTER COLUMN grams SET STATISTICS 0`,
  `CREATE INDEX IF NOT EXISTS idx_session_grams ON ${GRAMS} USING GIN (grams) WITH (gin_pending_list_limit = 32768)`,
  `CREATE TABLE IF NOT EXISTS ${DONE} (
    session BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    profile TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    harness TEXT NOT NULL,
    session_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    UNIQUE (profile, sandbox, harness, session_id)
  )`,
]

type Key = [profile: string, sandbox: string, harness: string, id: string]
const same = (a: string, b: string) => ["profile", "sandbox", "harness", "session_id"].map((column) => `${a}.${column} = ${b}.${column}`).join(" AND ")

/** Fill one session, in a transaction of its own. False when another process is filling. */
const fillOne = (db: SqlClient, key: Key): Promise<boolean> =>
  db.begin(async (tx) => {
    if (!(await locked(tx))) return false
    // New entries wait in a list of the index (32 MB), and are worked in together: with less memory, bit by bit, for several times the work.
    await tx.unsafe("SET LOCAL work_mem = '64MB'")
    // The text and its hash come from one row, so what is kept is of exactly that text.
    const [row] = (await tx.unsafe(
      `SELECT title, transcript, content_sha256 FROM ${SESSIONS} WHERE profile = $1 AND sandbox = $2 AND harness = $3 AND session_id = $4`,
      key,
    )) as { title: string; transcript: string; content_sha256: string }[]
    if (!row) return true
    const [done] = (await tx.unsafe(
      `INSERT INTO ${DONE} (profile, sandbox, harness, session_id, content_sha256) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (profile, sandbox, harness, session_id) DO UPDATE SET content_sha256 = excluded.content_sha256 RETURNING session::text`,
      [...key, row.content_sha256],
    )) as { session: string }[]
    const session = done!.session
    const before = new Map(
      ((await tx.unsafe(`SELECT stretch, md5(grams::text) AS sum FROM ${GRAMS} WHERE session = $1::text::bigint`, [session])) as { stretch: number; sum: string }[]).map((one) => [one.stretch, one.sum]),
    )
    // A session that goes on changes at its end: the stretches before it are left as they are.
    const stretches = stretchesOf(row.title, row.transcript).map(arrayOf)
    for (const [stretch, grams] of stretches.entries()) {
      if (before.get(stretch) === new Bun.CryptoHasher("md5").update(grams).digest("hex")) continue
      await tx.unsafe(
        `INSERT INTO ${GRAMS} (session, stretch, grams) VALUES ($1::text::bigint, $2, $3::text::smallint[])
         ON CONFLICT (session, stretch) DO UPDATE SET grams = excluded.grams`,
        [session, stretch, grams],
      )
    }
    if (before.size > stretches.length) await tx.unsafe(`DELETE FROM ${GRAMS} WHERE session = $1::text::bigint AND stretch >= $2`, [session, stretches.length])
    return true
  })

/** Forget the sessions that are not stored any more, and work in the entries PostgreSQL put off, which every search would read through. */
const tidy = (db: SqlClient): Promise<void> =>
  db.begin(async (tx) => {
    if (!(await locked(tx))) return
    await tx.unsafe(
      `WITH gone AS (DELETE FROM ${DONE} d WHERE NOT EXISTS (SELECT 1 FROM ${SESSIONS} t WHERE ${same("t", "d")}) RETURNING d.session)
       DELETE FROM ${GRAMS} g USING gone WHERE g.session = gone.session`,
    )
    await tx.unsafe(`SELECT gin_clean_pending_list('idx_session_grams')`)
  })

/**
 * Fill what is not filled, the newest first, one session at a time. `pause` is asked after each with how
 * long it took, and false from it ends the round. A session that cannot be filled is named and passed over.
 */
export const fillGrams = async (
  db: SqlClient,
  options: { readonly quietMinutes?: number; readonly pause?: (ms: number) => Promise<boolean>; readonly failed?: (key: string, cause: unknown) => void; readonly skip?: Set<string> } = {},
): Promise<number> => {
  const skip = options.skip ?? new Set<string>()
  if (!(await gramsReady(db))) {
    const made = await db.begin(async (tx) => {
      if (!(await locked(tx))) return false
      for (const statement of tables) await tx.unsafe(statement)
      return true
    })
    if (!made) return 0
  }
  let filled = 0
  for (;;) {
    const rows = (await db.unsafe(
      `SELECT t.profile, t.sandbox, t.harness, t.session_id, t.content_sha256 FROM ${SESSIONS} t
       LEFT JOIN ${DONE} d ON ${same("d", "t")}
       WHERE d.content_sha256 IS DISTINCT FROM t.content_sha256 AND t.indexed_at <= now() - $1 * INTERVAL '1 minute'
       ORDER BY t.updated_at DESC LIMIT $2`,
      [options.quietMinutes ?? QUIET_MINUTES, 200 + skip.size],
    )) as Record<string, string>[]
    const left = rows.filter((row) => !skip.has(row.content_sha256!))
    if (!left.length) break
    for (const row of left) {
      const started = performance.now()
      const key: Key = [row.profile!, row.sandbox!, row.harness!, row.session_id!]
      try {
        if (!(await fillOne(db, key))) return filled
        filled++
      } catch (cause) {
        // A database that is away is not the session's fault: this throws, and the round ends.
        await db.unsafe("SELECT 1")
        skip.add(row.content_sha256!)
        options.failed?.(key.join("/"), cause)
      }
      if (options.pause && !(await options.pause(performance.now() - started))) return filled
    }
  }
  await tidy(db)
  return filled
}

/** Keep them filled until the function it answers is called: a round a minute, and never more than half the time at work. */
export const keepGramsFilled = (db: () => SqlClient, say: (line: string) => void, everyMs = 60_000): (() => void) => {
  let stopped = false
  let timer: ReturnType<typeof setTimeout> | undefined
  let told = ""
  const skip = new Set<string>()
  const pause = async (ms: number) => {
    await Bun.sleep(Math.min(ms, 5_000))
    return !stopped
  }
  const round = async () => {
    try {
      const filled = await fillGrams(db(), { pause, skip, failed: (key, cause) => say(`warning: session ${key} is not indexed for searches of file names, which read it instead: ${String(cause)}`) })
      if (filled > 100) say(`${filled} sessions indexed for searches of file names`)
      told = ""
    } catch (cause) {
      if (!stopped && told !== String(cause)) say(`warning: sessions are not indexed for searches of file names, which read them instead: ${(told = String(cause))}`)
    }
    if (stopped) return
    timer = setTimeout(() => void round(), everyMs)
    timer.unref?.()
  }
  void round()
  return () => {
    stopped = true
    clearTimeout(timer)
  }
}
