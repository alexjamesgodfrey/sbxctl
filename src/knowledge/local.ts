/** A knowledge store that is a directory on this machine: the layout as plain files. */
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join, relative, sep } from "node:path"
import { expandHome, STATE_DIR } from "../core/host.ts"
import type { KnowledgeStore } from "../core/knowledge.ts"

export interface LocalStoreOptions {
  /** The directory. Default: `knowledge` in sbx's state directory. */
  readonly path?: string
}

export const localStore = (options: LocalStoreOptions = {}): KnowledgeStore => {
  const root = options.path ? expandHome(options.path) : join(STATE_DIR, "knowledge")
  /** A key is a relative path of plain names: nothing absolute, nothing that climbs. */
  const at = (key: string) => {
    if (!key || key.startsWith("/") || key.split("/").some((name) => name === "" || name === "." || name === "..")) throw new Error(`not a key: ${JSON.stringify(key)}`)
    return join(root, ...key.split("/"))
  }
  const walk = (dir: string): string[] =>
    existsSync(dir) ? readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : e.isFile() && !e.name.endsWith(".sbx-tmp") ? [join(dir, e.name)] : [])) : []
  return {
    kind: "knowledge",
    name: "local",
    description: `a directory on this machine (${root})`,
    list: async (prefix) => {
      // Only the directory the prefix names is walked, not the whole store.
      const dir = prefix.endsWith("/") ? prefix.slice(0, -1) : dirname(prefix)
      return walk(dir === "." || dir === "" ? root : at(dir)).map((file) => relative(root, file).split(sep).join("/")).filter((key) => key.startsWith(prefix))
    },
    get: async (key) => (existsSync(at(key)) ? readFileSync(at(key), "utf8") : null),
    // Written beside and moved into place, so a reader never sees half a file.
    put: async (key, body) => {
      const file = at(key)
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
      writeFileSync(`${file}.sbx-tmp`, body, { mode: 0o600 })
      renameSync(`${file}.sbx-tmp`, file)
    },
  }
}
