import type { Database } from "bun:sqlite"

/**
 * Put a database file in WAL mode, waiting for others that do so at the same moment. SQLite refuses
 * that one change at once with "database is locked", whatever `busy_timeout` says, so several sbx
 * that were the first to use a new file failed. On a file that is in WAL mode it changes nothing.
 */
export const useWal = (db: Database, waitMs = 10_000): void => {
  const end = Date.now() + waitMs
  for (;;) {
    try {
      db.run("PRAGMA journal_mode = WAL")
      return
    } catch (error) {
      if (!String((error as { code?: string }).code).startsWith("SQLITE_BUSY") || Date.now() >= end) throw error
      Bun.sleepSync(5 + Math.random() * 20)
    }
  }
}
