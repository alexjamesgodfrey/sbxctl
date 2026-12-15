/**
 * Tailscale as the network: the sandbox joins your tailnet as a tagged device, and clients reach
 * it at https://<prefix><sandbox>.<tailnet>. The tailnet policy decides what the tag may reach,
 * which is what isolates profiles from each other and from your machines.
 *
 * The profile's published ports are reached at that address too, each on its own port number,
 * by anyone the tailnet policy lets in.
 */
import { join } from "node:path"
import { CONFIG_DIR, run, sleep } from "../../core/host.ts"
import { fitName } from "../../core/names.ts"
import { publishedPorts, type Finding, type Instance, type ProfileContext, type SandboxPlugin } from "../../core/plugin.ts"
import { checkCanMint, credentials, deleteDevice, mintAuthKey, type TailnetAccess } from "./api.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import ports from "./guest/ports.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }

export interface TailscaleOptions {
  /** Your tailnet's MagicDNS suffix, e.g. "example.ts.net". */
  readonly tailnet: string
  /** The tag sandboxes join with. Default: tag:<profile>-sandbox, after the profile whose
   * accounts are used (the one a repo's profile extends). */
  readonly tag?: string
  /** Device names are <prefix><sandbox>. Default: "<profile>-", likewise. */
  readonly hostnamePrefix?: string
  readonly oauthFile?: string
}

export const tailscale = (options: TailscaleOptions): SandboxPlugin => {
  // Derived from the profile on every call, never kept: one plugin object may serve several
  // profiles (a config as code can list it under `defaults.plugins`).
  const accessOf = (ctx: ProfileContext): TailnetAccess => ({
    tag: options.tag || `tag:${ctx.profile.base}-sandbox`,
    oauthFile: options.oauthFile || join(CONFIG_DIR, "tailscale-oauth.json"),
  })
  // One DNS label: a long profile name and a long sandbox name are fitted into 63 characters.
  const hostnameOf = (ctx: ProfileContext) => (sandbox: string) => fitName(`${options.hostnamePrefix ?? `${ctx.profile.base}-`}${sandbox}`, 63)
  const nodeIds = new WeakMap<Instance, string>()
  const dnsNames = new WeakMap<Instance, string>()
  return {
    id: "tailscale",
    kind: "network",
    register: (ctx) => {
      const hostname = hostnameOf(ctx)
      const url = async (sandbox: string, instance: Instance) => {
        // The device's own record of its name: Tailscale adds a suffix when the name was taken.
        // It comes from inside the sandbox, and people follow links made from it, so it is only
        // believed as this sandbox's name on this tailnet.
        const expected = `${hostname(sandbox)}.${options.tailnet}`
        let name = dnsNames.get(instance)
        if (name === undefined) {
          name = (await instance.exec("cat /var/lib/sbx/ts-dns-name 2>/dev/null")).stdout.trim()
          if (name) dnsNames.set(instance, name)
        }
        const label = name.endsWith(`.${options.tailnet}`) ? name.slice(0, -options.tailnet.length - 1) : ""
        const own = label === hostname(sandbox) || (label.startsWith(`${hostname(sandbox)}-`) && /^[a-z0-9-]+$/.test(label))
        return `https://${own ? name : expected}`
      }
      ctx.registry.network = { kind: "tailscale", hostname, url, forwards: true, portUrl: async (sandbox, instance, port) => `${await url(sandbox, instance)}:${port.port}` }
    },
    preflight: (ctx) => void credentials(accessOf(ctx)),
    doctor: async (ctx): Promise<Finding[]> => {
      const access = accessOf(ctx)
      const label = `Tailscale OAuth client can add ${access.tag} devices`
      try {
        await checkCanMint(access)
        return [{ level: "ok", label }]
      } catch (e) {
        return [{ level: "fix", label, fix: `${access.oauthFile}: OAuth client with Auth Keys + Devices Core write for ${access.tag} (${(e as Error).message})` }]
      }
    },
    image: () => [{ id: "tailscale", order: 30, commands: ["RUN curl -fsSL https://tailscale.com/install.sh | sh && rm -rf /var/lib/apt/lists/*"] }],
    guest: async (ctx) => {
      const access = accessOf(ctx)
      const hostname = hostnameOf(ctx)
      // A device registers once; after that its identity lives in the snapshot. With no snapshot
      // (a first boot, or one that crashed before its first sleep) there is no identity to reuse.
      const state = ctx.state.get()
      const registered = state.registered === true && !ctx.sandbox.firstBoot
      if (!registered && !ctx.planning && typeof state.nodeId === "string") {
        await deleteDevice(access, state.nodeId).catch(() => {}) // the device of the instance that was lost
        ctx.state.set({ registered: false, nodeId: null })
      }
      const key = registered ? undefined : ctx.planning ? "(minted at boot)" : await mintAuthKey(access, ctx.sandbox.name)
      return {
        env: {
          SBX_NETWORK: "tailscale",
          SBX_TS_HOSTNAME: hostname(ctx.sandbox.name),
          SBX_TS_TAG: access.tag,
          SBX_TAILNET_FORWARDS: ctx.registry.forwards.join(" "),
          SBX_PORTS: publishedPorts(ctx.settings, ctx.sandbox.kind).map((p) => `${p.name}:${p.port}:${p.serve === false ? 0 : 1}:${p.local ?? p.port}`).join(" "),
        },
        ...(key ? { secretEnv: { TS_AUTHKEY: key } } : {}),
        steps: [
          { kind: "boot", order: 20, name: "tailscale", script: boot },
          { kind: "boot", order: 22, name: "tailscale-ports", script: ports },
          { kind: "stop", order: 50, name: "tailscale", script: stop },
          ...(publishedPorts(ctx.settings, ctx.sandbox.kind).length ? [{ kind: "activity" as const, name: "ports", script: activity }] : []),
        ],
      }
    },
    bootEvent: (ctx, instance, event) => {
      if (event.startsWith("ts:node-id:")) {
        const node = event.slice("ts:node-id:".length).trim()
        if (node) {
          nodeIds.set(instance, node)
          ctx.state.set({ registered: true, nodeId: node })
        }
        return
      }
      if (event.startsWith("ts:dns:")) {
        const dns = event.slice("ts:dns:".length).trim()
        if (dns) dnsNames.set(instance, dns)
      }
    },
    afterBoot: async (ctx, instance) => {
      if (nodeIds.has(instance)) return
      const node = (await instance.exec("cat /var/lib/sbx/ts-node-id 2>/dev/null", { timeoutSeconds: 30 })).stdout.trim()
      if (node) {
        nodeIds.set(instance, node)
        ctx.state.set({ registered: true, nodeId: node })
      }
    },
    // A new device's HTTPS certificate is issued on its first request and can take minutes;
    // every client fails until it arrives. Wait for it here, once, before clients are introduced.
    ready: async (ctx, instance) => {
      if (!ctx.sandbox.firstBoot) return
      const url = await ctx.registry.network!.url(ctx.sandbox.name, instance)
      const deadline = Date.now() + 6 * 60_000
      let told = false
      let waitMs = 250
      while (Date.now() < deadline) {
        // Only a real HTTPS response counts: a new device can hang (not just fail) mid-issuance.
        if ((await run("curl", ["-s", "-o", "/dev/null", "--max-time", "10", url])).code === 0) return
        if (!told) ctx.say("waiting for the new device's HTTPS certificate (this can take a few minutes)")
        told = true
        await sleep(waitMs)
        waitMs = Math.min(waitMs * 2, 3000)
      }
      ctx.say(`warning: ${url} still has no valid certificate; clients may fail to connect at first`)
    },
    info: async (ctx, instance) => {
      const url = await ctx.registry.network!.url(ctx.sandbox.name, instance)
      return [url, ...publishedPorts(ctx.settings, ctx.sandbox.kind).map((p) => `${p.name}: ${url}:${p.port}`)]
    },
    removed: async (ctx) => {
      const node = ctx.state.get().nodeId
      if (typeof node !== "string") return
      try {
        await deleteDevice(accessOf(ctx), node)
      } catch (e) {
        throw new Error(`remove ${hostnameOf(ctx)(ctx.sandbox.name)} from the tailnet by hand (${(e as Error).message})`)
      }
    },
  }
}
