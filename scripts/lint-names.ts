/**
 * sbx is for anyone, so no organization that uses it is named in it: not in its code, its
 * commands, its guide, its tests or its CI. What one organization needs (its services, its
 * credentials, its commands) lives in its own plugin and its own infra repo, which sbx loads
 * from configuration; a test or an example uses a neutral name ("acme", example.com).
 *
 * `bun run lint` fails on any file that names one. To keep a name out of sbx, add it here.
 */
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import { join, relative } from "node:path"

/** Names, matched case-insensitively anywhere in a file's path or text. */
export const ORGANIZATION_NAMES: ReadonlyArray<string> = ["spandrel"]

/** This file names them, to refuse them. */
const SELF = relative(join(import.meta.dir, ".."), import.meta.path)

export const findOrganizationNames = (root: string, names: ReadonlyArray<string> = ORGANIZATION_NAMES): string[] => {
  const files = spawnSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], { cwd: root, encoding: "utf8" })
  if (files.status !== 0) throw new Error(`lint: could not list the repo's files: ${files.stderr.trim()}`)
  const pattern = new RegExp(names.map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "i")
  const found: string[] = []
  for (const file of files.stdout.split("\0").filter(Boolean)) {
    if (file === SELF) continue
    if (pattern.test(file)) {
      found.push(`${file}: its path names an organization`)
      continue
    }
    let text: string
    try {
      text = readFileSync(join(root, file), "utf8")
    } catch {
      continue // deleted in the working tree, or not a file
    }
    if (text.includes("\0")) continue // binary
    text.split("\n").forEach((line, i) => {
      const hit = pattern.exec(line)
      if (hit) found.push(`${file}:${i + 1}: names an organization (${JSON.stringify(hit[0])}): use a neutral name, or put it in that organization's own plugin or repo`)
    })
  }
  return found
}
