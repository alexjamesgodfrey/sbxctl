/**
 * The model proxy: where agents reach their models when a proxy on your private network holds
 * the provider keys or logins. Sandboxes get the proxy's address and a placeholder token, never a
 * key. The proxy is published on the tailnet only, and the tailnet policy decides which devices
 * reach it; it has to accept the placeholder as a client token.
 *
 * This plugin tells the agent plugins where the proxy is and makes its tailnet address reachable
 * inside the sandbox.
 */
import type { Finding, WorkspacePlugin } from "../../core/plugin.ts"

/** What agents send as their token. It identifies nothing: access is the tailnet policy's job. */
export const PLACEHOLDER_TOKEN = "sbx-placeholder"

export interface ModelsOptions {
  /** Anthropic-compatible endpoint, e.g. https://model-host.example.ts.net:8318 */
  readonly anthropicBaseUrl?: string
  /** OpenAI-compatible endpoint, e.g. https://model-host.example.ts.net:8318/v1 */
  readonly openaiBaseUrl?: string
  /** `host:port` on the tailnet to make reachable inside sandboxes, at the same name. */
  readonly forwards?: ReadonlyArray<string>
}

export const models = (options: ModelsOptions): WorkspacePlugin => ({
  id: "models",
  kind: "credential",
  register: (ctx) => {
    ctx.registry.models = {
      ...(options.anthropicBaseUrl ? { anthropicBaseUrl: options.anthropicBaseUrl } : {}),
      ...(options.openaiBaseUrl ? { openaiBaseUrl: options.openaiBaseUrl } : {}),
    }
    ctx.registry.forwards.push(...(options.forwards ?? []))
  },
  // Asks the proxy for its models the way an agent would, so this also checks that the proxy
  // accepts the token sandboxes send.
  doctor: async (): Promise<Finding[]> => {
    const url = options.openaiBaseUrl ? `${options.openaiBaseUrl.replace(/\/+$/, "")}/models` : options.anthropicBaseUrl ? `${options.anthropicBaseUrl.replace(/\/+$/, "")}/v1/models` : undefined
    if (!url) return []
    const label = `model proxy ${new URL(url).origin}`
    try {
      const response = await fetch(url, {
        headers: { Authorization: `Bearer ${PLACEHOLDER_TOKEN}`, "x-api-key": PLACEHOLDER_TOKEN, "anthropic-version": "2023-06-01" },
        signal: AbortSignal.timeout(10_000),
      })
      if (response.ok) return [{ level: "ok", label }]
      if (response.status === 401 || response.status === 403) {
        return [{ level: "fix", label, fix: `it refused the token sandboxes send (HTTP ${response.status}): add "${PLACEHOLDER_TOKEN}" to the proxy's accepted client keys` }]
      }
      return [{ level: "fix", label, fix: `GET ${url} answered HTTP ${response.status}` }]
    } catch (e) {
      return [{ level: "fix", label, fix: `not reachable from this host (${(e as Error).message}); is the proxy running and published on the tailnet?` }]
    }
  },
})
