/**
 * A custom egress rule: set headers on HTTPS requests to one domain, from a provider secret.
 * This is the mechanism the GitHub and OpenAI integrations use, for anything else that takes a
 * token in a header. `$NAME` in a header value is a key of the secret.
 */
import type { WorkspacePlugin } from "../../core/plugin.ts"

export interface EgressHeaderOptions {
  readonly domain: string
  readonly headers: Readonly<Record<string, string>>
  readonly secret?: string
}

export const egressHeader = (options: EgressHeaderOptions): WorkspacePlugin => ({
  id: `egress-${options.domain}`,
  kind: "credential",
  requires: ["egress.headerInjection"],
  doctor: async (ctx) =>
    !options.secret || (await ctx.provider.hasSecret(options.secret))
      ? [{ level: "ok", label: `egress headers for ${options.domain}` }]
      : [{ level: "fix", label: `egress headers for ${options.domain}`, fix: `create the ${ctx.provider.description} secret ${options.secret}` }],
  sandbox: () => ({ egress: [{ domain: options.domain, headers: options.headers, ...(options.secret ? { secret: options.secret } : {}) }] }),
})
