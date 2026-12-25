import { afterAll } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const root = mkdtempSync(join(tmpdir(), "sbxctl-test-"))
// Everything a test or an sbx it starts puts in the temp directory goes in here, and with it at the end:
// each scratch HOME gets Bun's compile cache (7 MB), and a machine that runs the suite all day kept them all.
process.env.TMPDIR = root
afterAll(() => {
  try {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 })
  } catch {
    // Something a test left running still writes there: what is left is the system's to clear.
  }
})
process.env.SBX_CONFIG_DIR ??= join(root, "config")
process.env.SBX_STATE_DIR ??= join(root, "state")
// Some files put HOME in a directory of their own. cargo finds its toolchain by the real one (helpers/daemon-bin.ts).
process.env.SBX_TEST_REAL_HOME ??= process.env.HOME ?? ""
