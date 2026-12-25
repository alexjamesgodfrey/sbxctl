import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const root = mkdtempSync(join(tmpdir(), "sbxctl-test-"))
process.env.SBX_CONFIG_DIR ??= join(root, "config")
process.env.SBX_STATE_DIR ??= join(root, "state")
// Some files put HOME in a directory of their own. cargo finds its toolchain by the real one (helpers/daemon-bin.ts).
process.env.SBX_TEST_REAL_HOME ??= process.env.HOME ?? ""
