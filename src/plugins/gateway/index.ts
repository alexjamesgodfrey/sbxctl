/**
 * The gateway's half in the sandbox ([gateway]). The control plane serves a sandbox's published
 * ports at https://<sandbox>.<domain> (control/gateway.ts) and reaches each through the provider's
 * proxy, which connects to the sandbox's own address rather than to loopback, where an app such as
 * a dev server listens. Each published port gets a port of the gateway's own (`gatewayPort`), on
 * every address (guest/forward.py), passed on to the app on loopback: nothing about the app has to
 * change, and it may still listen on every address at its own port, whenever it starts.
 */
import { publishedPorts, type Finding, type SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import forward from "./guest/forward.py" with { type: "text" }

/** Where the forwarder listens for a published port: 20000 above it, or below it for the highest. */
export const gatewayPort = (port: number): number => (port + 20000 <= 65535 ? port + 20000 : port - 20000)

/** What the forwarder is told: "listen:local" for each published port the sandbox serves itself. */
export const forwardedPorts = (ports: ReadonlyArray<{ readonly port: number; readonly local?: number; readonly serve?: boolean }>): string =>
  ports.filter((p) => p.serve !== false).map((p) => `${gatewayPort(p.port)}:${p.local ?? p.port}`).join(" ")

export const gatewayForwarder = (): SandboxPlugin => ({
  id: "gateway",
  kind: "core",
  doctor: (ctx): Finding[] => [{ level: "info", label: `gateway: published ports (${ctx.settings.ports.map((p) => p.name).join(", ") || "none yet"}) are served by the control plane to the profile's people` }],
  guest: (ctx) => ({
    env: { SBX_GATEWAY_PORTS: forwardedPorts(publishedPorts(ctx.settings, ctx.sandbox.kind)) },
    files: [{ path: "/run/sbx/gateway/forward.py", content: forward }],
    steps: [{ kind: "boot", order: 62, name: "gateway", script: boot }],
  }),
})
