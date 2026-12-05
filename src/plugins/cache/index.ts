/**
 * Shared volume caches for fast sandbox startup:
 * - compressed T3 binary cache (`$SBX_CACHE_DIR/.t3-runtime/.../t3.zst`)
 * - package manager caches (`UV_CACHE_DIR`, `NPM_CONFIG_CACHE`, `PNPM_STORE_DIR`, `BUN_INSTALL_CACHE_DIR`, ...)
 * - optional compressed binary bundles in `$SBX_CACHE_DIR/bins/*.tar.zst`
 * - bare git object mirrors populated asynchronously after boot so fresh branch sandboxes clone in milliseconds
 */
import type { Finding, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import postMirror from "./guest/post-mirror.sh" with { type: "text" }

export interface CacheOptions {
  readonly volume?: string
  readonly mountPath?: string
  readonly gitMirrors?: boolean
  readonly pkgCaches?: boolean
}

const DEFAULT_VOLUME = "sbx-cache"
const DEFAULT_MOUNT_PATH = "/mnt/sbx-cache"

export const cache = (options: CacheOptions = {}): SandboxPlugin => {
  const volume = options.volume?.trim() || DEFAULT_VOLUME
  const mountPath = options.mountPath?.trim() || DEFAULT_MOUNT_PATH
  const gitMirrors = options.gitMirrors ?? true
  const pkgCaches = options.pkgCaches ?? true

  return {
    id: "cache",
    kind: "feature",
    requires: ["volumes"],
    // Late order (after built-in plugins, before profile layers at 90) so enabling cache reuses all prior image layers.
    image: () => [
      {
        id: "cache-zstd",
        order: 88,
        commands: [
          "RUN command -v zstd >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends zstd && rm -rf /var/lib/apt/lists/*)",
        ],
      },
    ],
    sandbox: () => ({
      volumes: [{ name: volume, mountPath, version: 2 }],
      env: {
        SBX_CACHE_DIR: mountPath,
        SBX_CACHE_GIT_MIRRORS: gitMirrors ? "1" : "0",
        ...(pkgCaches
          ? {
              UV_CACHE_DIR: `${mountPath}/pkg/uv`,
              PIP_CACHE_DIR: `${mountPath}/pkg/pip`,
              NPM_CONFIG_CACHE: `${mountPath}/pkg/npm`,
              PNPM_STORE_DIR: `${mountPath}/pkg/pnpm`,
              BUN_INSTALL_CACHE_DIR: `${mountPath}/pkg/bun`,
              GOMODCACHE: `${mountPath}/pkg/go/mod`,
              GOCACHE: `${mountPath}/pkg/go/build`,
            }
          : {}),
      },
    }),
    guest: () => ({
      steps: [
        { kind: "boot", order: 23, name: "cache", script: boot },
        { kind: "post", order: 15, name: "cache-git-mirror", script: postMirror },
      ],
    }),
    doctor: async (ctx): Promise<Finding[]> => {
      if (!ctx.provider.ensureVolume) {
        return [
          {
            level: "fix",
            label: `cache volume (${volume})`,
            fix: `${ctx.provider.description} does not expose ensureVolume`,
          },
        ]
      }
      try {
        await ctx.provider.ensureVolume(volume, { version: 2 })
        return [{ level: "ok", label: `cache volume ${volume} (mounted at ${mountPath})` }]
      } catch (cause) {
        return [
          {
            level: "fix",
            label: `cache volume ${volume}`,
            fix: cause instanceof Error ? cause.message : String(cause),
          },
        ]
      }
    },
    commands: [
      {
        name: "cache info",
        summary: "show shared cache volume configuration for this profile",
        options: {
          json: { type: "boolean", description: "print machine-readable JSON" },
        },
        run: async (ctx, { values }) => {
          const payload = {
            enabled: true,
            profile: ctx.profile.name,
            volume,
            mountPath,
            gitMirrors,
            pkgCaches,
          }
          if (values.json) {
            console.log(JSON.stringify(payload, null, 2))
            return
          }
          console.log(`profile:     ${payload.profile}`)
          console.log(`volume:      ${payload.volume}`)
          console.log(`mount path:  ${payload.mountPath}`)
          console.log(`git mirrors: ${payload.gitMirrors}`)
          console.log(`pkg caches:  ${payload.pkgCaches}`)
        },
      },
    ],
  }
}
