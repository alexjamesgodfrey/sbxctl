/**
 * A SQLite file as a profile's state provider (see core/state-provider.ts): for people who share
 * one machine, such as a control plane's own or two config directories trying out a shared
 * profile on local Docker, and for tests. A file on a network share is not one: SQLite's locks
 * don't hold there. `[state] provider = "file"` with `path`, or `state: fileState({ path })`.
 */
import { Database } from "bun:sqlite"
import { mkdirSync } from "node:fs"
import { dirname } from "node:path"
import type { StateProvider } from "../core/state-provider.ts"

export interface FileStateOptions {
  /** The SQLite file, made when it is first used. */
  readonly path: string
}

export const fileState = (options: FileStateOptions): StateProvider => {
  if (!options.path) throw new Error("file: needs the path of its SQLite file")
  let db: Database | undefined
  const open = () => {
    if (db) return db
    mkdirSync(dirname(options.path), { recursive: true })
    db = new Database(options.path, { create: true })
    db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 15000; CREATE TABLE IF NOT EXISTS sbx_state (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    return db
  }
  return {
    kind: "state",
    name: "file",
    description: `the file ${options.path}`,
    list: async (prefix) =>
      open()
        .query<{ k: string; v: string }, [number, string]>("SELECT k, v FROM sbx_state WHERE substr(k, 1, ?) = ? ORDER BY k")
        .all(prefix.length, prefix)
        .map((row) => ({ key: row.k, value: row.v })),
    get: async (key) => open().query<{ v: string }, [string]>("SELECT v FROM sbx_state WHERE k = ?").get(key)?.v ?? null,
    put: async (key, value, opts) => {
      if (opts?.ifAbsent) return open().query("INSERT INTO sbx_state (k, v) VALUES (?, ?) ON CONFLICT(k) DO NOTHING").run(key, value).changes > 0
      open().query("INSERT INTO sbx_state (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(key, value)
      return true
    },
    delete: async (key) => void open().query("DELETE FROM sbx_state WHERE k = ?").run(key),
    setup: async () => (open(), { made: false, said: `the file ${options.path} is made when it is first used` }),
  }
}
