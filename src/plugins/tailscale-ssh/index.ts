/**
 * A second tailnet (for example a company one) that the sandbox also joins, through its own
 * userspace tailscaled, used only for SSH to hosts there via Tailscale SSH. The tailnet identity
 * is the credential, so no key exists anywhere; that tailnet's policy decides which hosts and
 * users the tag may reach. Each entry of `ssh` becomes `Host <alias>` in the sandbox.
 */
import type { Finding, Instance, SandboxPlugin } from "../../core/plugin.ts"
import { checkCanMint, deleteDevice, mintAuthKey, type TailnetAccess } from "../tailscale/api.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }

export interface TailscaleSshOptions {
  /** A short name for this tailnet, used in file names and messages. */
  readonly name: string
  readonly tag: string
  readonly oauthFile: string
  readonly ssh: ReadonlyArray<{ readonly alias: string; readonly host: string; readonly user: string }>
}

export const tailscaleSsh = (options: TailscaleSshOptions): SandboxPlugin => {
  const access: TailnetAccess = { tag: options.tag, oauthFile: options.oauthFile }
  const nodeIds = new WeakMap<Instance, string>()
  return {
    id: "tailscale-ssh",
    kind: "network",
    doctor: async (): Promise<Finding[]> => {
      const label = `${options.name} tailnet OAuth client can add ${options.tag} devices`
      try {
        await checkCanMint(access)
        return [{ level: "ok", label }]
      } catch (e) {
        return [{ level: "fix", label, fix: `${options.oauthFile}: OAuth client on the ${options.name} tailnet for ${options.tag} (${(e as Error).message})` }]
      }
    },
    guest: async (ctx) => {
      let key: string | undefined
      const state = ctx.state.get()
      // With no snapshot there is no device identity to reuse (see the tailscale plugin).
      const registered = state.registered === true && !ctx.sandbox.firstBoot
      if (!registered && ctx.planning) key = "(minted at boot)"
      if (!registered && !ctx.planning) {
        if (typeof state.nodeId === "string") {
          await deleteDevice(access, state.nodeId).catch(() => {})
          ctx.state.set({ registered: false, nodeId: null })
        }
        // Optional: without it the sandbox still works, minus SSH there.
        try {
          key = await mintAuthKey(access, ctx.sandbox.name)
        } catch (e) {
          ctx.say(`skipping the ${options.name} tailnet for now (${(e as Error).message.slice(0, 160)}); its SSH targets won't work until it's set up and ${ctx.sandbox.name} is woken again`)
          return {}
        }
      }
      return {
        env: {
          SBX_TS2_NAME: options.name,
          SBX_TS2_TAG: options.tag,
          SBX_TS2_HOSTNAME: ctx.registry.network?.hostname(ctx.sandbox.name) ?? ctx.sandbox.name,
          SBX_TS2_SSH: options.ssh.map((t) => `${t.alias}=${t.host}=${t.user}`).join(" "),
        },
        ...(key ? { files: [{ path: "/run/sbx/ts2-authkey", content: key, mode: "600" }] } : {}),
        steps: [
          { kind: "boot", order: 25, name: "tailscale-ssh", script: boot },
          { kind: "off", name: "tailscale-ssh", script: off },
        ],
      }
    },
    bootEvent: (ctx, instance, event) => {
      if (!event.startsWith("ts2:node-id:")) return
      const node = event.slice("ts2:node-id:".length).trim()
      if (node) {
        nodeIds.set(instance, node)
        ctx.state.set({ registered: true, nodeId: node })
      }
    },
    afterBoot: async (ctx, instance) => {
      if (nodeIds.has(instance)) return
      const node = (await instance.exec("cat /var/lib/sbx/ts2-node-id 2>/dev/null", { timeoutSeconds: 30 })).stdout.trim()
      if (node) {
        nodeIds.set(instance, node)
        ctx.state.set({ registered: true, nodeId: node })
      }
    },
    removed: async (ctx) => {
      const node = ctx.state.get().nodeId
      if (typeof node !== "string") return
      try {
        await deleteDevice(access, node)
      } catch (e) {
        throw new Error(`remove ${ctx.sandbox.name} from the ${options.name} tailnet by hand (${(e as Error).message})`)
      }
    },
  }
}
