/**
 * The model proxy: where agents reach their models when a proxy holds the provider keys or
 * logins. Sandboxes get the proxy's address and a placeholder token, never a key.
 *
 * Two ways to let sandboxes in:
 * - on a private network: the proxy is published on the tailnet only, the tailnet policy decides
 *   which devices reach it, and it accepts the placeholder as a client token. This plugin makes
 *   its tailnet address reachable inside the sandbox (`forwards`).
 * - at a public address: the proxy accepts a key of its own, which the provider adds to
 *   requests to the proxy's host as they leave the sandbox (`keySecret`, `sbx secret models`).
 *   The key never enters the sandbox.
 */
import { readStdinText } from "../../core/context.ts"
import { secretOf, type EgressRule, type Finding, type SandboxPlugin } from "../../core/plugin.ts"
import { account, makersOwn } from "../../core/shared.ts"

/** What agents send as their token. It identifies nothing: access is decided outside the sandbox. */
export const PLACEHOLDER_TOKEN = "sbx-placeholder"
/** The key in a `keySecret` secret. */
export const MODELS_KEY = "SBX_MODELS_KEY"

export interface ModelsOptions {
  /** Anthropic-compatible endpoint, e.g. https://model-host.example.ts.net:8318 */
  readonly anthropicBaseUrl?: string
  /** OpenAI-compatible endpoint, e.g. https://model-host.example.ts.net:8318/v1 */
  readonly openaiBaseUrl?: string
  /** `host:port` on the tailnet to make reachable inside sandboxes, at the same name. */
  readonly forwards?: ReadonlyArray<string>
  /** The provider secret whose SBX_MODELS_KEY the proxy accepts: added at the egress. */
  readonly keySecret?: string
}

export const models = (options: ModelsOptions): SandboxPlugin => {
  const hosts = [...new Set([options.anthropicBaseUrl, options.openaiBaseUrl].filter((u): u is string => !!u).map((u) => new URL(u).hostname))]
  const keySecret = options.keySecret
  return {
    id: "models",
    kind: "credential",
    ...(keySecret ? { requires: ["egress.headerInjection", "secrets"] as const } : {}),
    // A proxy at a tailnet address is only reached from a sandbox that is on that tailnet.
    ...(options.forwards?.length ? { needs: ["forwards"] as const } : {}),
    register: (ctx) => {
      ctx.registry.models = {
        owner: account(),
        ...(options.anthropicBaseUrl ? { anthropicBaseUrl: options.anthropicBaseUrl } : {}),
        ...(options.openaiBaseUrl ? { openaiBaseUrl: options.openaiBaseUrl } : {}),
      }
      ctx.registry.forwards.push(...(options.forwards ?? []))
    },
    commands: keySecret
      ? [
          {
            name: "secret models",
            summary: "store the key your model proxy accepts from sandboxes (on stdin)",
            run: async (ctx) => {
              const key = (await readStdinText()).trim()
              if (!key) throw new Error("no key given on stdin")
              await ctx.provider.putSecret(secretOf(keySecret, account()), { [MODELS_KEY]: key })
              ctx.say(`stored the model proxy's key as ${ctx.provider.description} secret ${keySecret}`)
            },
          },
        ]
      : [],
    // The key that is added is the one of whoever made the sandbox: yours in your own, and in a
    // teammate's theirs, kept with it. Waking a teammate's sandbox never hands it your proxy.
    sandbox: (ctx) => {
      if (keySecret && ctx.sandbox.owner && account(ctx.sandbox.owner) !== account()) {
        ctx.say(`your model proxy is not added to ${ctx.sandbox.name}: it is ${ctx.sandbox.owner}'s sandbox, and keeps theirs`)
      }
      const kept = makersOwn(ctx, "egress", keySecret && hosts.length ? { hosts, keySecret } : undefined)
      if (!kept) return {}
      return {
        egress: kept.hosts.map(
          (domain): EgressRule => ({ domain, secret: kept.keySecret, headers: { Authorization: `Bearer $${MODELS_KEY}`, "x-api-key": `$${MODELS_KEY}` } }),
        ),
      }
    },
    // Asks the proxy for its models the way an agent would. With a key added at the egress this
    // machine doesn't have the key: an answer that asks for one still says the proxy is there.
    doctor: async (ctx): Promise<Finding[]> => {
      const url = options.openaiBaseUrl ? `${options.openaiBaseUrl.replace(/\/+$/, "")}/models` : options.anthropicBaseUrl ? `${options.anthropicBaseUrl.replace(/\/+$/, "")}/v1/models` : undefined
      if (!url) return []
      const label = `model proxy ${new URL(url).origin}`
      const findings: Finding[] = []
      if (keySecret) {
        findings.push(
          (await ctx.provider.hasSecret(secretOf(keySecret, account())))
            ? { level: "ok", label: `model proxy key (${keySecret})` }
            : { level: "fix", label: "model proxy key", fix: `sbx secret models ${ctx.profile.flags} < key-file` },
        )
      }
      try {
        const response = await fetch(url, {
          headers: { Authorization: `Bearer ${PLACEHOLDER_TOKEN}`, "x-api-key": PLACEHOLDER_TOKEN, "anthropic-version": "2023-06-01" },
          signal: AbortSignal.timeout(10_000),
        })
        if (response.ok) findings.push({ level: "ok", label })
        else if ((response.status === 401 || response.status === 403) && keySecret) findings.push({ level: "ok", label: `${label} (answers; sandboxes add the key)` })
        else if (response.status === 401 || response.status === 403) {
          findings.push({ level: "fix", label, fix: `it refused the token sandboxes send (HTTP ${response.status}): add "${PLACEHOLDER_TOKEN}" to the proxy's accepted client keys` })
        } else findings.push({ level: "fix", label, fix: `GET ${url} answered HTTP ${response.status}` })
      } catch (e) {
        findings.push({ level: "fix", label, fix: `not reachable from this host (${(e as Error).message})` })
      }
      return findings
    },
  }
}
