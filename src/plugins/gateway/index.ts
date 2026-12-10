/**
 * The gateway's half in the sandbox ([gateway]). The control plane serves a sandbox's published
 * ports at https://<sandbox>.<domain> (control/gateway.ts) and reaches them through the provider's
 * proxy, which connects to the sandbox's own address rather than to loopback, where an app such as
 * a dev server listens. guest/forward.py takes the gateway's requests on one port of its own
 * (`GATEWAY_FORWARD_PORT`, on every address) and passes each on to the app it names, on loopback:
 * nothing about the app has to change, and it may still listen on every address at its own port.
 *
 * Whatever else shares the provider's network reaches that port too, so it takes only requests
 * that carry the sandbox's own secret, which is kept with the sandbox (its `state`), where the
 * control plane reads it back, and given to the forwarder at every boot.
 */
import { randomBytes } from "node:crypto"
import { publishedPorts, type Finding, type SandboxPlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import forward from "./guest/forward.py" with { type: "text" }

/** Where the forwarder listens: in exe.dev's directly proxied ports (3000 to 9999), so that no
 * port of the VM has to be shared, and the same in every sandbox. No app may publish it. */
export const GATEWAY_FORWARD_PORT = 9933

/** What the forwarder is told: "port:local" for each published port the sandbox serves itself. */
export const forwardedPorts = (ports: ReadonlyArray<{ readonly port: number; readonly local?: number; readonly serve?: boolean }>): string =>
  ports.filter((p) => p.serve !== false).map((p) => `${p.port}:${p.local ?? p.port}`).join(" ")

/** The sandbox's secret, as its record keeps it (`plugins.gateway.secret`); undefined before its first boot with one. */
export const forwardSecret = (plugins: Readonly<Record<string, Readonly<Record<string, unknown>> | undefined>> | undefined): string | undefined => {
  const secret = plugins?.gateway?.secret
  return typeof secret === "string" && secret.length >= 32 ? secret : undefined
}

const clash = (ports: ReadonlyArray<{ readonly name: string; readonly port: number }>) => ports.find((p) => p.port === GATEWAY_FORWARD_PORT)

/** `served`: the profile is a control plane's, where the gateway runs; elsewhere nothing serves its ports, and this does nothing. */
export const gatewayForwarder = (options: { readonly served?: boolean } = {}): SandboxPlugin => ({
  id: "gateway",
  kind: "core",
  doctor: (ctx): Finding[] => {
    const taken = clash([...ctx.settings.ports, ...(ctx.settings.preview.ports ?? [])])
    return [
      options.served === false
        ? { level: "info", label: "gateway: this profile has no control plane, so nothing serves its ports in the browser: the gateway works where a control plane serves the profile" }
        : { level: "info", label: `gateway: published ports (${ctx.settings.ports.map((p) => p.name).join(", ") || "none yet"}) are served by the control plane to the profile's people` },
      ...(taken ? [{ level: "fix" as const, label: `gateway: port ${taken.name} is ${GATEWAY_FORWARD_PORT}, the gateway's own port in the sandbox`, fix: `publish the app at another port: sbx profile set sandbox.ports ...` }] : []),
    ]
  },
  guest: (ctx) => {
    if (options.served === false) return {}
    let secret = forwardSecret({ gateway: ctx.state.get() })
    if (!secret && !ctx.planning) ctx.state.set({ secret: (secret = randomBytes(32).toString("base64url")) })
    return {
      env: { SBX_GATEWAY_PORTS: forwardedPorts(publishedPorts(ctx.settings, ctx.sandbox.kind)), SBX_GATEWAY_SECRET: secret ?? "" },
      files: [{ path: "/run/sbx/gateway/forward.py", content: forward }],
      steps: [{ kind: "boot", order: 62, name: "gateway", script: boot }],
    }
  },
})
