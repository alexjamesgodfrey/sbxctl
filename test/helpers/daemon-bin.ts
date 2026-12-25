import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, readdirSync, readFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"

const REPO_ROOT = resolve(import.meta.dir, "..", "..")
const CACHE = new Map<string, string | null>()

/**
 * What a crate is built from, as a few characters: its manifest, its lock file and its sources. Its
 * build directory is called by it. Cargo goes by the times of files, so that in a directory two
 * worktrees share it can take the binary of one for the other's.
 */
export const sourceKey = (crate: string): string => {
  const hash = createHash("sha256")
  const files = ["Cargo.toml", "Cargo.lock", ...readdirSync(join(crate, "src"), { recursive: true, withFileTypes: true }).filter((one) => one.isFile()).map((one) => join(one.parentPath, one.name).slice(crate.length + 1))]
  for (const file of files.sort()) hash.update(`${file}\0`).update(createHash("sha256").update(readFileSync(join(crate, file))).digest())
  return hash.digest("hex").slice(0, 12)
}

function ensureRustBin(manifestRel: string, targetBase: string, binName: string, envVars: ReadonlyArray<string>): string | null {
  if (CACHE.has(binName)) return CACHE.get(binName)!
  const manifestPath = join(REPO_ROOT, manifestRel)
  if (!existsSync(manifestPath)) {
    CACHE.set(binName, null)
    return null
  }
  for (const envVar of envVars) {
    const p = process.env[envVar]?.trim()
    if (p && existsSync(p)) {
      CACHE.set(binName, p)
      return p
    }
  }
  const targetDir = `${targetBase}-${sourceKey(dirname(manifestPath))}`
  const releaseBin = join(targetDir, "release", binName)
  // The directory is called by the source, so a binary in it is that source's: cargo has nothing to do.
  if (!existsSync(releaseBin) && spawnSync("cargo", ["--version"], { stdio: "ignore" }).status === 0) {
    const build = spawnSync("cargo", ["build", "--release", "--locked", "--manifest-path", manifestPath], {
      env: { ...process.env, CARGO_TARGET_DIR: targetDir },
      encoding: "utf8",
    })
    if (build.status !== 0) {
      throw new Error(`cargo build failed (${build.status ?? "unknown"}): ${build.stderr || build.stdout}`)
    }
  }
  const found = existsSync(releaseBin) ? releaseBin : null
  CACHE.set(binName, found)
  return found
}

export const ensureNodeDaemonBin = (): string | null =>
  ensureRustBin("src/providers/nitro/guest/daemons/Cargo.toml", "/tmp/sbx-daemons-verify", "sbx-node-daemon", ["SBX_NODE_DAEMON_BIN", "SBX_NODE_PROXY_BIN", "SBX_BLOB_CACHE_BIN"])

export const ensureSbxNfsBin = (): string | null =>
  ensureRustBin("src/providers/nitro/guest/nfs/Cargo.toml", "/tmp/sbx-nfs-verify", "sbx-nfs", ["SBX_NFS_BIN"])
