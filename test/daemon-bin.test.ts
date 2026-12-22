/** Where the tests build the Nitro guest's binaries (helpers/daemon-bin.ts): a directory for each source, however many worktrees there are. */
import { expect, test } from "bun:test"
import { cpSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { sourceKey } from "./helpers/daemon-bin.ts"

test("the same source is one directory wherever it is, and any other source is another", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sbx-crate-"))
  try {
    const crate = resolve(import.meta.dir, "../src/providers/nitro/guest/nfs")
    const [a, b] = [join(tmp, "a"), join(tmp, "b")]
    for (const copy of [a, b]) cpSync(crate, copy, { recursive: true })
    expect(sourceKey(a)).toBe(sourceKey(crate))
    // By what is in the files: not by when they were written, which is what cargo goes by.
    utimesSync(join(b, "src", "main.rs"), 1, 1)
    expect(sourceKey(b)).toBe(sourceKey(a))
    writeFileSync(join(b, "src", "main.rs"), "fn main() {}\n")
    utimesSync(join(b, "src", "main.rs"), 1, 1)
    expect(sourceKey(b)).not.toBe(sourceKey(a))
    writeFileSync(join(a, "Cargo.lock"), "")
    expect(sourceKey(a)).not.toBe(sourceKey(crate))
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})
