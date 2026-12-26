import { afterAll } from "bun:test"
import { chmodSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// A short path: a socket's has 104 bytes on a Mac, whose own temp directory takes 49 of them, too many for
// the socket of a shared ssh connection.
const root = mkdtempSync(join(process.platform === "darwin" ? "/tmp" : tmpdir(), "sbxt-"))
// Run as root, some tests go on as another user, who has to get to their files in it.
chmodSync(root, 0o711)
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
