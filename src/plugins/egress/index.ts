/**
 * A custom egress rule: set headers on HTTPS requests to one domain, from a provider secret.
 * This is the mechanism the GitHub and OpenAI integrations use, for anything else that takes a
 * token in a header. `$NAME` in a header value is a key of the secret.
 */
import { OUTBOUND_CIDR_RE, OUTBOUND_DOMAIN_RE, secretOf, type SandboxPlugin } from "../../core/plugin.ts"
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

export interface EgressAllowOptions {
  /** The destinations a sandbox may connect to: domains ("api.example.com", "*.example.com" for
   * its subdomains) and CIDRs ("203.0.113.0/24"). */
  readonly allow: ReadonlyArray<string>
}

/**
 * Hold a profile's sandboxes to a list of destinations: they reach these, the hosts the
 * credential plugins add headers for (GitHub, a model's key, `[[egress.header]]`), and nothing
 * else. A domain is reached as TLS on port 443, by the name the client asks for; a CIDR on any
 * port. It is enforced outside the sandbox, by the provider, so nothing running in the sandbox
 * can lift it: what an agent was told to do by a page it read cannot send what it found
 * somewhere of its choosing.
 */
export const egressAllow = (options: EgressAllowOptions): SandboxPlugin => {
  const allow = options.allow.map((entry) => String(entry).trim().toLowerCase())
  for (const entry of allow) {
    if (!OUTBOUND_DOMAIN_RE.test(entry) && !OUTBOUND_CIDR_RE.test(entry)) {
      throw new Error(`egress: allow takes domains ("api.example.com", "*.example.com") and CIDRs ("203.0.113.0/24"), not ${JSON.stringify(entry)}`)
    }
  }
  return {
    id: "egress-allow",
    // A credential plugin, so that it also holds a throwaway sandbox (a bake), which runs the
    // repo's setup scripts with the profile's credentials.
    kind: "credential",
    requires: ["egress.allowlist"],
    doctor: () => [{ level: "info", label: `egress: sandboxes reach only ${allow.join(", ") || "the hosts their credentials are for"}${allow.length ? ", and the hosts their credentials are for" : ""}` }],
    sandbox: () => ({ outbound: { only: true, allow } }),
  }
}
