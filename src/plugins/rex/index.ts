/**
 * Rex: a terminal server in every sandbox, published on its tailnet name, and listed as a host
 * in Rex.app on this Mac. A new sandbox opens with a session laid out for it (the agents and
 * the editor), and the panes configured for its repos are started on every boot.
 */
import { expandHome, run, sleep } from "../../core/host.ts"
import type { GuestFile, Instance, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"

/** A repo pane as the sandbox gets it: a terminal in the repo with its command typed in. */
interface PaneInfo {
  readonly label: string
  readonly command: string
  readonly cwd: string
}
import { appHosts, rexCli, type AppHosts } from "./apphosts.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import bake from "./guest/bake.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import panesSh from "./guest/panes.sh" with { type: "text" }
import personSh from "./guest/person.sh" with { type: "text" }
import postPanes from "./guest/post-panes.sh" with { type: "text" }
import postWelcome from "./guest/post-welcome.sh" with { type: "text" }
import stopPanes from "./guest/stop-panes.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface RexOptions {
  /** The rex CLI on this host. */
  readonly cli?: string
  /** The port Rex is published on, on the sandbox's tailnet name. */
  readonly port?: number
  readonly icon?: string
  /** Release channel of the Rex server installed in the image. */
  readonly channel?: string
  /** Rex.app only rereads its host list at launch: quit and relaunch it when the list changes. */
  readonly appRelaunch?: boolean
  /** false: leave Rex.app on this machine alone (the sandbox still runs its Rex server). */
  readonly app?: boolean
}

/** Stand-ins for what the plugin does on this host (tests). */
export interface RexOverrides {
  /** Rex.app's host list. Default: the real app, with the options' cli, icon and appRelaunch. */
  readonly hosts?: AppHosts
  /** Wait until `url` answers over HTTPS. */
  readonly warmTls?: (url: string, say: (message: string) => void) => Promise<void>
}

const DEFAULT_CLI = "/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex"
/** Where the sandbox's Rex server also listens on loopback when people reach it over ssh. */
const LOOPBACK_PORT = 7297

/**
 * Tailscale Serve fetches a new node's certificate on the first HTTPS request, and handshakes fail
 * until it arrives. Wait here so the first real client (Rex.app) doesn't hit that.
 */
const warmTls = async (url: string, say: (message: string) => void, timeoutSeconds = 90) => {
  const deadline = Date.now() + timeoutSeconds * 1000
  while (Date.now() < deadline) {
    // Only a real HTTPS response counts: a new node can hang (not just fail) mid-issuance.
    if ((await run("curl", ["-s", "-o", "/dev/null", "--max-time", "10", url])).code === 0) return
    await sleep(3000)
  }
  say(`warning: ${url} still has no valid certificate; the first connection may fail`)
}

/** The panes configured for the sandbox's repos, each a shell in its repo. A preview has its
 * own where the profile says so (the app as a reviewer should see it), else the same. */
const panes = (ctx: SandboxContext): PaneInfo[] => {
  const preview = ctx.sandbox.kind === "preview" ? ctx.settings.preview.repoPanes : undefined
  return ctx.sandbox.repos.flatMap((repo) => {
    const list = preview && Object.hasOwn(preview, repo) ? preview[repo]! : Object.hasOwn(ctx.settings.repoPanes, repo) ? ctx.settings.repoPanes[repo]! : []
    return list.map((p) => ({ label: p.label, command: p.command, cwd: `/work/${repo}` }))
  })
}

export const rex = (options: RexOptions = {}, overrides: RexOverrides = {}): SandboxPlugin => {
  const port = options.port ?? 8443
  const channel = options.channel ?? "preview"
  let made: AppHosts | undefined
  // Made on first use: the CLI is looked for when it is needed, not when the profile is loaded.
  const hosts = () =>
    (made ??= overrides.hosts ?? appHosts({ cli: rexCli(expandHome(options.cli ?? DEFAULT_CLI)), icon: options.icon ?? "globe", relaunch: options.appRelaunch ?? true }))
  const warm = overrides.warmTls ?? warmTls
  /** Labels of the sandboxes removed by this command, taken out of Rex.app together in `finish`. */
  const removed: string[] = []

  /** Rex reaches the sandbox's server through Tailscale Serve, or over ssh as the person here. */
  const reach = (ctx: SandboxContext) => {
    const network = ctx.registry.network
    return network?.kind === "tailscale" || network?.ssh ? network : undefined
  }
  /** Same as the sandbox's name on its network, e.g. work-api or sbx-api. */
  const label = (ctx: SandboxContext) => reach(ctx)?.hostname(ctx.sandbox.name)
  const endpoint = async (ctx: SandboxContext, instance: Instance) => {
    const network = reach(ctx)
    if (!network) return undefined
    // The shared server's loopback listener, forwarded to this machine. (Rex.app over ssh itself
    // quits at launch with a host it reaches only that way, in the version this was made with.)
    if (network.ssh) return network.clientUrl?.(ctx.sandbox.name, "rex")
    return `${await network.url(ctx.sandbox.name, instance)}:${port}`
  }

  return {
    id: "rex",
    kind: "client",
    register: (ctx) => {
      ctx.registry.clientPorts.push({ name: "rex", port: LOOPBACK_PORT })
    },
    // The binary only; boot.sh runs it and publishes it on the tailnet.
    image: () => [{ id: "rex", order: 52, commands: [`RUN curl -fsSL https://pkgs.superlogical.com/rex/install.sh | sh -s -- --tarball --channel ${channel}`] }],
    guest: (ctx) => {
      const list = panes(ctx)
      const files: GuestFile[] = [
        ...(list.length
          ? [
              { path: "/run/sbx/panes.json", content: JSON.stringify(list) },
              { path: "/run/sbx/panes.sh", content: panesSh, mode: "700" },
            ]
          : []),
        // For people's own accounts (plugins/ssh).
        { path: "/run/sbx/person.d/rex.sh", content: personSh },
      ]
      return {
        env: {
          SBX_REX: "1",
          SBX_REX_PORT: String(port),
          SBX_REX_CHANNEL: channel,
          SBX_REX_LOOPBACK_PORT: String(LOOPBACK_PORT),
          // The editor pane of the first-boot layout, if a plugin offers an editor.
          ...(ctx.registry.editor ? { SBX_EDITOR_LABEL: ctx.registry.editor.label, SBX_EDITOR_COMMAND: ctx.registry.editor.command } : {}),
        },
        files,
        steps: [
          { kind: "boot", order: 70, name: "rex", script: boot },
          { kind: "stop", order: 30, name: "rex", script: stop },
        { kind: "bake", order: 50, name: "rex", script: bake },
          { kind: "stop", order: 20, name: "rex-panes", script: stopPanes },
          { kind: "post", order: 20, name: "rex-welcome", script: postWelcome },
          { kind: "post", order: 30, name: "rex-panes", script: postPanes },
          { kind: "activity", name: "rex", script: activity },
        ],
      }
    },
    // On every boot, not only when pairing: the app may not list the sandbox any more, or not
    // be connected to it.
    ready: async (ctx, instance, { open }) => {
      const url = await endpoint(ctx, instance)
      if (!url) return
      // Asked to leave this machine's apps alone (--no-open, or [rex] app = false): say where it is instead.
      if (!open || options.app === false) return ctx.say(`Rex host ${label(ctx)} is at ${url}; not added to Rex.app`)
      if (url.startsWith("https:")) await warm(url, ctx.say)
      await hosts().ensure(label(ctx)!, url, ctx.say)
    },
    info: async (ctx, instance) => {
      const url = await endpoint(ctx, instance)
      return url ? [`Rex host ${label(ctx)}: ${url}`] : []
    },
    removed: (ctx) => {
      if (options.app === false) return
      const name = label(ctx)
      if (name && !removed.includes(name)) removed.push(name)
    },
    // One quit and relaunch of Rex.app for all the sandboxes a command removed.
    finish: async (ctx) => {
      if (removed.length) await hosts().remove(removed.splice(0), ctx.say)
    },
  }
}
