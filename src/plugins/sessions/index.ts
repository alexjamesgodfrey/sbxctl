/**
 * Shared T3 Code sessions via a persistent provider volume (Modal Volume v2).
 * Each sandbox mounts the volume at `mountPath` and sets `T3CODE_SHARED_SESSIONS_DIR` so every
 * environment writes only its own directory while reading peers' session mirrors.
 */
import { expandHome } from "../../core/host.ts"
import type { Finding, SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface SessionsOptions {
  readonly volume?: string
  readonly mountPath?: string
}

const DEFAULT_VOLUME = "sbx-t3-sessions"
const DEFAULT_MOUNT_PATH = "/mnt/t3-sessions"

export const sessions = (options: SessionsOptions = {}): SandboxPlugin => {
  const volume = options.volume?.trim() || DEFAULT_VOLUME
  const mountPath = options.mountPath?.trim() || DEFAULT_MOUNT_PATH

  return {
    id: "sessions",
    kind: "feature",
    requires: ["volumes"],
    sandbox: () => ({
      volumes: [{ name: volume, mountPath, version: 2 }],
      env: { T3CODE_SHARED_SESSIONS_DIR: mountPath },
    }),
    guest: () => ({
      steps: [
        { kind: "boot", order: 22, name: "sessions", script: boot },
        { kind: "stop", order: 20, name: "sessions", script: stop },
      ],
    }),
    doctor: async (ctx): Promise<Finding[]> => {
      if (!ctx.provider.ensureVolume) {
        return [{ level: "fix", label: `sessions volume (${volume})`, fix: `${ctx.provider.description} does not expose ensureVolume` }]
      }
      try {
        await ctx.provider.ensureVolume(volume, { version: 2 })
        return [{ level: "ok", label: `sessions volume ${volume} (mounted at ${mountPath})` }]
      } catch (cause) {
        return [{ level: "fix", label: `sessions volume ${volume}`, fix: cause instanceof Error ? cause.message : String(cause) }]
      }
    },
    commands: [
      {
        name: "sessions info",
        summary: "show shared T3 sessions volume configuration for this profile",
        options: {
          json: { type: "boolean", description: "print machine-readable JSON" },
        },
        run: async (ctx, { values }) => {
          const payload = {
            enabled: true,
            profile: ctx.profile.name,
            volume,
            mountPath,
          }
          if (values.json) {
            console.log(JSON.stringify(payload, null, 2))
            return
          }
          console.log(`profile:    ${payload.profile}`)
          console.log(`volume:     ${payload.volume}`)
          console.log(`mount path: ${payload.mountPath}`)
        },
      },
      {
        name: "sessions sync",
        summary: "sync local T3 session mirror with the profile's Modal Volume v2 and reload awake sandboxes",
        options: {
          dir: { type: "string", description: "local shared-sessions mirror directory" },
          "own-env": { type: "string", description: "this machine's environmentId (uploaded; skipped on pull)" },
          "push-only": { type: "boolean", description: "upload own environment only" },
          "pull-only": { type: "boolean", description: "download peer environments only" },
          "no-reload": { type: "boolean", description: "skip reloading volumes on awake sandboxes" },
          json: { type: "boolean", description: "print machine-readable JSON" },
        },
        run: async (ctx, { values }) => {
          if (!ctx.provider.syncVolumeDir) {
            throw new Error(`${ctx.provider.description} does not support volume syncing`)
          }
          const pushOnly = values["push-only"] === true
          const pullOnly = values["pull-only"] === true
          if (pushOnly && pullOnly) {
            throw new Error("cannot pass both --push-only and --pull-only")
          }
          const localDir = expandHome(typeof values.dir === "string" && values.dir.trim() ? values.dir.trim() : "~/.t3/shared-sessions")
          const ownEnvId = typeof values["own-env"] === "string" && values["own-env"].trim() ? values["own-env"].trim() : undefined
          const synced = await ctx.provider.syncVolumeDir({
            volume,
            version: 2,
            localDir,
            ...(ownEnvId ? { ownEnvId } : {}),
            pushOnly,
            pullOnly,
          })
          const reloaded = !pullOnly && !values["no-reload"] && ctx.reloadAwakeVolumes ? await ctx.reloadAwakeVolumes() : []
          const payload = { ok: true, volume, localDir, ...synced, reloaded }
          if (values.json) {
            console.log(JSON.stringify(payload, null, 2))
            return
          }
          console.log(
            `sessions sync (${volume}): uploaded ${synced.uploaded.length}, downloaded ${synced.downloaded.length}, reloaded ${reloaded.length}`,
          )
        },
      },
      {
        name: "sessions reload",
        summary: "reload mounted volumes on awake sandboxes so new commits are visible",
        positionals: "[SANDBOX]",
        options: {
          json: { type: "boolean", description: "print machine-readable JSON" },
        },
        run: async (ctx, { values, positionals }) => {
          const target = positionals[0]
          let reloaded: ReadonlyArray<string>
          if (target) {
            const opened = await ctx.open(target)
            if (!opened) throw new Error(`${target} is asleep`)
            if (!opened.instance.reloadVolumes) {
              throw new Error(`${ctx.provider.description} does not support live volume reloads`)
            }
            await opened.instance.reloadVolumes()
            reloaded = [target]
          } else {
            reloaded = ctx.reloadAwakeVolumes ? await ctx.reloadAwakeVolumes() : []
          }
          if (values.json) {
            console.log(JSON.stringify({ ok: true, volume, reloaded }, null, 2))
            return
          }
          console.log(reloaded.length ? `reloaded volumes on: ${reloaded.join(", ")}` : "no awake sandboxes to reload")
        },
      },
    ],
  }
}
