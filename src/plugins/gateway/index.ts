/**
 * The model gateway: where agents reach their models when a proxy on your private network holds
 * the provider keys. Sandboxes get the gateway's URL and a placeholder token; the gateway swaps
 * in the real key. This plugin tells the agent plugins about it and makes the gateway's tailnet
 * address reachable inside the sandbox.
 *
 * `sbx gateway` runs the gateway itself, next to your model proxy (see server.ts).
 */
import { expandHome } from "../../core/host.ts"
import type { Finding, WorkspacePlugin } from "../../core/plugin.ts"
import { serve } from "./server.ts"

export interface GatewayOptions {
  /** Anthropic-compatible endpoint, e.g. https://gateway-host.example.ts.net:8318 */
  readonly anthropicBaseUrl?: string
  /** OpenAI-compatible endpoint, e.g. https://gateway-host.example.ts.net:8318/v1 */
  readonly openaiBaseUrl?: string
  /** `host:port` on the tailnet to make reachable inside sandboxes, at the same name. */
  readonly forwards?: ReadonlyArray<string>
  /** Only where `sbx gateway` runs: the model proxy it forwards to, its port, and the key file. */
  readonly upstream?: string
  readonly port?: number
  readonly keyFile?: string
}

export const gateway = (options: GatewayOptions): WorkspacePlugin => ({
  id: "gateway",
  kind: "credential",
  register: (ctx) => {
    ctx.registry.models = {
      ...(options.anthropicBaseUrl ? { anthropicBaseUrl: options.anthropicBaseUrl } : {}),
      ...(options.openaiBaseUrl ? { openaiBaseUrl: options.openaiBaseUrl } : {}),
    }
    ctx.registry.forwards.push(...(options.forwards ?? []))
  },
  doctor: async (): Promise<Finding[]> => {
    const url = options.anthropicBaseUrl ?? options.openaiBaseUrl
    if (!url) return []
    try {
      // Any HTTP answer means the gateway is up; it has no health endpoint of its own.
      await fetch(url, { signal: AbortSignal.timeout(10_000) })
      return [{ level: "ok", label: `model gateway ${url}` }]
    } catch (e) {
      return [{ level: "fix", label: `model gateway ${url}`, fix: `not reachable from this host (${(e as Error).message}); is \`sbx gateway\` running there?` }]
    }
  },
  commands: [
    {
      name: "gateway",
      summary: "run the model gateway (next to your model proxy)",
      // Runs until interrupted. The defaults are those of [gateway] in config.toml.
      run: () =>
        serve({
          upstream: options.upstream ?? "http://127.0.0.1:8317",
          port: Number(options.port ?? 8318),
          keyFile: expandHome(options.keyFile ?? "~/.config/sbx/model-key"),
        }),
    },
  ],
})
