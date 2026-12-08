/**
 * A custom egress rule: set headers on HTTPS requests to one domain, from a provider secret.
 * This is the mechanism the GitHub and OpenAI integrations use, for anything else that takes a
 * token in a header. `$NAME` in a header value is a key of the secret.
 */
import { secretOf, type SandboxPlugin } from "../../core/plugin.ts"
import { account } from "../../core/shared.ts"

export interface EgressHeaderOptions {
  readonly domain: string
  readonly headers: Readonly<Record<string, string>>
  readonly secret?: string
}

export const egressHeader = (options: EgressHeaderOptions): SandboxPlugin => ({
  id: `egress-${options.domain}`,
  kind: "credential",
  requires: ["egress.headerInjection"],
  // A secret named for a person (`{person}`) is each person's own: this one's is looked for.
  doctor: async (ctx) =>
    !options.secret || (await ctx.provider.hasSecret(secretOf(options.secret, account())))
      ? [{ level: "ok", label: `egress headers for ${options.domain}` }]
      : [{ level: "fix", label: `egress headers for ${options.domain}`, fix: options.secret.includes("{person}") ? `keep yours: sbx secret set ${secretOf(options.secret, account()).split(".").slice(2).join(".") || options.secret} ${ctx.profile.flags}   (NAME=VALUE lines on stdin)` : `create the ${ctx.provider.description} secret ${options.secret}` }],
  sandbox: () => ({ egress: [{ domain: options.domain, headers: options.headers, ...(options.secret ? { secret: options.secret } : {}) }] }),
})
