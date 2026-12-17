import { expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { findOrganizationNames } from "../scripts/lint-names.ts"

test("sbx names no organization that uses it", () => {
  expect(findOrganizationNames(join(import.meta.dir, ".."))).toEqual([])
})

test("a file or path that names one is refused, wherever it is", () => {
  const dir = mkdtempSync(join(tmpdir(), "sbx-names-"))
  spawnSync("git", ["init", "-q"], { cwd: dir })
  mkdirSync(join(dir, "src"))
  writeFileSync(join(dir, "src", "ok.ts"), "export const host = \"api.acme.example\"\n")
  writeFileSync(join(dir, "src", "bad.ts"), "// fine\nconst org = \"Globex\"\n")
  writeFileSync(join(dir, "globex-plugin.md"), "nothing here\n")
  expect(findOrganizationNames(dir, ["globex"])).toEqual([
    "globex-plugin.md: its path names an organization",
    "src/bad.ts:2: names an organization (\"Globex\"): use a neutral name, or put it in that organization's own plugin or repo",
  ])
})
