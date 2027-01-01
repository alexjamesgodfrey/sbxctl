/**
 * A cache that outlives sandboxes: a volume of the provider's, mounted into every sandbox of the
 * profile, that keeps what package managers downloaded and bare mirrors of the repos. A new
 * sandbox then installs and clones mostly from what an earlier one already fetched.
 *
 * - Package managers are pointed at it through their own settings: uv, pip, npm, pnpm, bun and
 *   Go's module cache. Not Go's build cache, which holds compiled output.
 * - Mirrors: after a boot, each of the sandbox's repos is mirrored into it in the background (a
 *   bare clone, fetched and repacked when needed on later boots). A new sandbox's repo that has a
 *   mirror is cloned by `/run/sbx/cache-clone.sh` inside the repos step (`# sbx-parallel: boot`),
 *   so cloning runs concurrently with t3/docker/other boot steps and borrows objects from the mirror
 *   while still asking the real remote what is current. The repos step finds the checkout there and
 *   leaves it.
 *
 * Each person gets a part of the volume of their own, `users/<account>`: a sandbox mounts only the
 * part of whoever made it. In a profile a team shares, one sandbox can therefore not change what
 * a teammate's sandboxes install or clone from. That is the whole of what it keeps apart: who
 * someone is comes from their own machine (`SBX_USER`, else their user name there), and anyone
 * with the provider's credentials can read and write the whole volume.
 *
 * Nothing in it is ever run from it. No programs are unpacked from the volume, because a sandbox
 * that can write it could then plant what every later sandbox runs as root.
 */
import type { Finding, SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import cacheClone from "./guest/cache-clone.sh" with { type: "text" }
import mirror from "./guest/post-mirror.sh" with { type: "text" }
import person from "./guest/person.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface CacheOptions {
  /** The volume's name at the provider. Made the first time a sandbox asks for it. */
  readonly volume?: string
  /** Where it is mounted in a sandbox. */
  readonly mountPath?: string
  /** Keep bare mirrors of the sandbox's repos, for later sandboxes to clone with. Default true. */
  readonly gitMirrors?: boolean
  /** Point the package managers' caches at it. Default true. */
  readonly pkgCaches?: boolean
}

export const CACHE_VOLUME = "sbx-cache"
export const CACHE_MOUNT_PATH = "/mnt/sbx-cache"

/** Each package manager's own setting for where its cache is. */
export const pkgCacheEnv = (dir: string): Record<string, string> => ({
  UV_CACHE_DIR: `${dir}/pkg/uv`,
  // The cache is on another filesystem than a project: uv can only copy from it, and says so on
  // every install unless told that this is meant.
  UV_LINK_MODE: "copy",
  PIP_CACHE_DIR: `${dir}/pkg/pip`,
  npm_config_cache: `${dir}/pkg/npm`,
  // pnpm reads its settings from pnpm_config_* (npm would complain about one it doesn't know).
  pnpm_config_store_dir: `${dir}/pkg/pnpm`,
  BUN_INSTALL_CACHE_DIR: `${dir}/pkg/bun`,
  GOMODCACHE: `${dir}/pkg/go/mod`,
})

/** The part of the volume a sandbox mounts: its maker's own. */
export const cacheSubPath = (owner: string) => `users/${account(owner || undefined)}`

export const cache = (options: CacheOptions = {}): SandboxPlugin => {
  const volume = options.volume?.trim() || CACHE_VOLUME
  const mountPath = (options.mountPath?.trim() || CACHE_MOUNT_PATH).replace(/\/+$/, "")
  if (!mountPath.startsWith("/") || mountPath === "") throw new Error(`cache: mount_path is an absolute path in the sandbox, not ${JSON.stringify(options.mountPath)}`)
  const gitMirrors = options.gitMirrors ?? true
  const pkgCaches = options.pkgCaches ?? true

  return {
    id: "cache",
    kind: "tool",
    requires: ["volumes", "volumes.subPath"],
    doctor: (): Finding[] => [
      {
        level: "info",
        label: `cache: volume ${volume} at ${mountPath}, each person's sandboxes in a part of their own (yours: ${cacheSubPath("")}); ${[pkgCaches && "package managers", gitMirrors && "git mirrors"].filter(Boolean).join(" and ") || "nothing kept in it"}`,
      },
    ],
    sandbox: (ctx) => ({
      volumes: [{ name: volume, mountPath, subPath: cacheSubPath(ctx.sandbox.owner) }],
      // In the sandbox's own environment, so that everything started in it has them: agents,
      // terminals, setup scripts. People's own accounts get theirs from guest/person.sh.
      env: { SBX_CACHE_DIR: mountPath, ...(pkgCaches ? pkgCacheEnv(mountPath) : {}) },
    }),
    guest: () => ({
      env: { SBX_CACHE_PKG: pkgCaches ? "1" : "0", SBX_CACHE_GIT_MIRRORS: gitMirrors ? "1" : "0", ...(gitMirrors ? { SBX_GIT_MIRROR_DIR: `${mountPath}/git` } : {}) },
      files: [
        ...(pkgCaches ? [{ path: "/run/sbx/person.d/cache.sh", content: person }] : []),
        ...(gitMirrors ? [{ path: "/run/sbx/cache-clone.sh", content: cacheClone, mode: "600" }] : []),
      ],
      steps: [
        // After ssh (21), which makes the group people's accounts are in; creates pkg/git dirs quickly
        // while /run/sbx/cache-clone.sh runs mirror clones inside 60-repos.sh (`# sbx-parallel: boot`).
        { kind: "boot", order: 22, name: "cache", script: boot },
        // Before the setup scripts (10), and in the background: it must not make them wait.
        ...(gitMirrors ? [{ kind: "post" as const, order: 7, name: "cache-mirror", script: mirror }] : []),
        { kind: "stop", order: 45, name: "cache", script: stop },
      ],
    }),
    // Also before a removal, which runs no stop steps: what was written is handed to the volume
    // before the instance is stopped.
    beforeSleep: async (_ctx, instance) => {
      await instance.exec(`sync -f ${mountPath} 2>/dev/null || sync`, { timeoutSeconds: 120 })
    },
  }
}
