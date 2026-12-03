/**
 * The provider's public HTTPS tunnel as the network, for trying sbxctl without a tailnet. The
 * workspace's T3 server is reachable from `allowCidrs` only. No private network means no Rex and
 * no model proxy over it.
 */
import { publishedPorts, type WorkspacePlugin } from "../../core/plugin.ts"

const T3_PORT = 3773

export interface TunnelOptions {
  /** Who may connect, e.g. ["203.0.113.7/32"]. Empty means anyone with the URL. */
  readonly allowCidrs?: ReadonlyArray<string>
}

export const tunnel = (options: TunnelOptions = {}): WorkspacePlugin => ({
  id: "tunnel",
  kind: "network",
  requires: ["tunnels"],
  register: (ctx) => {
    ctx.registry.network = {
      kind: "tunnel",
      hostname: (workspace) => `sbx-${workspace}`,
      url: (_workspace, sandbox) => sandbox.tunnelUrl(T3_PORT),
      portUrl: (_workspace, sandbox, port) => sandbox.tunnelUrl(port.port),
    }
  },
  // The profile's published ports get a tunnel each. Their addresses change with every wake.
  sandbox: (ctx) => ({ ports: [T3_PORT, ...publishedPorts(ctx.settings, ctx.workspace.kind).map((p) => p.port)], ...(options.allowCidrs?.length ? { inboundCidrs: options.allowCidrs } : {}) }),
  guest: () => ({ env: { SBX_NETWORK: "tunnel" } }),
  info: async (ctx, sandbox) => [
    await sandbox.tunnelUrl(T3_PORT),
    ...(await Promise.all(publishedPorts(ctx.settings, ctx.workspace.kind).map(async (p) => `${p.name}: ${await sandbox.tunnelUrl(p.port)}`))),
  ],
})
