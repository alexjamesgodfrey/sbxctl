/**
 * The knowledge store: where a profile keeps what should outlast its sandboxes, in a layout any
 * backend can hold. Sessions are its first folder (plugins/sessions); notes or memories can be
 * others, each added by a plugin, without this file or the store knowing them.
 *
 * Like a secret provider, a profile has one or none, and it is not a sandbox plugin: plugins
 * are handed it. Anything that can answer `list`, `get` and `put` for keys of text can be one.
 * Built in: a directory on this machine (knowledge/local.ts), an S3 bucket (knowledge/s3.ts) and
 * a Modal Volume v2 (knowledge/modal.ts).
 *
 * The layout, with its version first so it can change. A repo is on top, because what is known
 * is mostly known about a codebase; under it each person, by their GitHub name; under that the
 * folders:
 *
 *   v1/repos/<owner>/<name>/people/<person>/<folder>/_index/<source>.jsonl   one line per item: an Entry
 *   v1/repos/<owner>/<name>/people/<person>/<folder>/items/<source>/...       what the entries point at
 *
 * `source` is where it came from (a sandbox's name). A writer only ever writes under its own
 * person and source, so several machines and sandboxes writing at once never touch the same
 * key, and a backend keeps people from changing each other's with one rule over
 * every repo's `people/<person>/`. Search reads the index files, not the items.
 */

export interface KnowledgeStore {
  readonly kind: "knowledge"
  /** "local", "s3", "modal". */
  readonly name: string
  /** For people, without connecting: "S3 bucket acme-sbx-knowledge (us-west-2)". */
  readonly description: string
  /** Every key that starts with `prefix`, in any order. */
  readonly list: (prefix: string) => Promise<ReadonlyArray<string>>
  /** The text at `key`, or null when there is none. */
  readonly get: (key: string) => Promise<string | null>
  readonly put: (key: string, body: string) => Promise<void>
}

/** One item of a folder, as its index holds it. `bodyKey` is the text to read and search. */
export interface Entry {
  readonly v: 1
  readonly folder: string
  readonly id: string
  /** "owner/name", or "_none/_none" for what belongs to no repo. */
  readonly repo: string
  readonly person: string
  readonly source: string
  readonly title: string
  readonly createdAt?: string
  readonly updatedAt: string
  readonly bodyKey: string
  /** What the folder's own plugin adds (for sessions: harness, branch, cwd, nativeKey). */
  readonly extra?: Readonly<Record<string, string>>
}

/** A key's parts may not climb out of it or hide a separator. */
export const part = (value: string) => value.replace(/[^A-Za-z0-9._@:+-]/g, "_").replace(/^\.+/, "_") || "_"

export const NO_REPO = "_none/_none"
/**
 * A repo as the layout names it, "owner/name": GitHub's own for a GitHub repo, and for another
 * host the host goes before the owner ("gitlab.com_acme/app"). No repo: "_none/_none".
 */
export const repoKey = (repo: string | null | undefined): string => {
  if (!repo) return NO_REPO
  const found = /^(?:[a-z+]+:\/\/)?(?:[^@/]+@)?([^/:]+)[/:](.+?)(?:\.git)?\/*$/i.exec(repo.trim())
  if (!found) return NO_REPO
  const names = found[2]!.split("/").filter(Boolean)
  if (names.length < 2) return NO_REPO
  const name = names.pop()!
  const owner = (found[1]!.toLowerCase() === "github.com" ? "" : `${found[1]}_`) + names.join("_")
  return `${part(owner)}/${part(name)}`
}

const root = (repo: string, person: string, folder: string) => `v1/repos/${repo.split("/").map(part).join("/")}/people/${part(person)}/${part(folder)}`
export const indexKey = (repo: string, person: string, folder: string, source: string) => `${root(repo, person, folder)}/_index/${part(source)}.jsonl`
export const itemPrefix = (repo: string, person: string, folder: string, source: string) => `${root(repo, person, folder)}/items/${part(source)}/`

const parse = (text: string | null): Entry[] =>
  (text ?? "").split("\n").flatMap((line) => {
    try {
      const entry = JSON.parse(line) as Entry
      return entry && entry.v === 1 && typeof entry.id === "string" && typeof entry.bodyKey === "string" ? [entry] : []
    } catch {
      return []
    }
  })

/** The entries one writer has in a folder. */
export const readIndex = async (store: KnowledgeStore, repo: string, person: string, folder: string, source: string) => parse(await store.get(indexKey(repo, person, folder, source)))

/** Replace one writer's entries in a folder. */
export const writeIndex = (store: KnowledgeStore, repo: string, person: string, folder: string, source: string, entries: ReadonlyArray<Entry>) =>
  store.put(indexKey(repo, person, folder, source), entries.map((e) => JSON.stringify(e)).join("\n") + (entries.length ? "\n" : ""))

/** Everyone's entries in a folder that this store lets us read, newest first; of one repo, or of all. */
export const allEntries = async (store: KnowledgeStore, folder: string, repo?: string): Promise<Entry[]> => {
  const prefix = repo ? `v1/repos/${repo.split("/").map(part).join("/")}/people/` : "v1/repos/"
  // v1/repos/<owner>/<name>/people/<person>/<folder>/_index/<source>.jsonl
  const keys = (await store.list(prefix)).filter((key) => {
    const names = key.split("/")
    return names.length === 9 && names[4] === "people" && names[6] === part(folder) && names[7] === "_index" && key.endsWith(".jsonl")
  })
  const lists = await Promise.all(keys.map(async (key) => parse(await store.get(key))))
  return lists.flat().sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
}

/**
 * Where a harness keeps its sessions, said by the harness's own plugin (`registry.sessionSources`).
 *
 * `command` runs inside the sandbox as root. It reads one JSON object on stdin, `{ "<id>":
 * "<updatedAt>", ... }` for the sessions already stored, and prints one JSON object per line
 * for each session that is new or has changed since:
 *   { "id", "title", "updatedAt", "transcript", "createdAt"?, "cwd"?, "native"? }
 * `transcript` is plain text or Markdown, what a person or a search would read. `native` is the
 * harness's own record of the session, as text, for a harness that can take one back.
 *
 * `restore`, for such a harness: a command that reads `{ "id", "cwd", "native" }` on stdin, puts
 * the session where the harness finds it, and prints how to go on with it (one line).
 */
export interface SessionSource {
  readonly harness: string
  readonly command: string
  readonly restore?: string
}
