/**
 * The gateway's half in the sandbox ([gateway]). The control plane serves a sandbox's published
 * ports at https://<sandbox>.<domain> (control/gateway.ts) and reaches each through the provider's
 * proxy, which connects to the sandbox's own address rather than to loopback, where an app such as
 * a dev server listens. This puts each published port on that address too (guest/forward.py),
 * passed on to the app on loopback, so that nothing about the app has to change.
 */
import { publishedPorts, type Finding, type SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import forward from "./guest/forward.py" with { type: "text" }

/** What the forwarder is told: "port:local" for each published port the sandbox serves itself. */
export const forwardedPorts = (ports: ReadonlyArray<{ readonly port: number; readonly local?: number; readonly serve?: boolean }>): string =>
  ports.filter((p) => p.serve !== false).map((p) => `${p.port}:${p.local ?? p.port}`).join(" ")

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
