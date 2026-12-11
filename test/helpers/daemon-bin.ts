import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { join, resolve } from "node:path"

const REPO_ROOT = resolve(import.meta.dir, "..", "..")
const CACHE = new Map<string, string | null>()

function ensureRustBin(manifestRel: string, targetDir: string, binName: string, envVars: ReadonlyArray<string>): string | null {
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
  const releaseBin = join(targetDir, "release", binName)
  if (spawnSync("cargo", ["--version"], { stdio: "ignore" }).status === 0) {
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
