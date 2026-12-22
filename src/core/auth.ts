/**
 * Auth providers: who may use a profile through a control plane (`sbx serve`), and how they say
 * who they are.
 *
 * It is the sixth kind of extension, next to the sandbox provider, the plugins, the secret
 * provider, the state provider and the cron provider, and as small as the last three: tell a
 * client how to sign in, and say who a token belongs to. A profile has at most one. Without one
 * a control plane serves the profile only on the machine it runs on, to whoever runs it.
 *
 * Built in: any OpenID Connect issuer (auth/oidc.ts): a company's own sign-in, Google, Okta. An
 * issuer says which email signed in; who that is here is the control plane's to say (core/people.ts).
 */
import { SbxError } from "./provider.ts"

/** Who a token belongs to. */
export interface Identity {
  /** The issuer's own name for them, which never changes. */
  readonly subject: string
  readonly email?: string
  /**
   * Their name in sbx, as teammates see it and as their account in a sandbox is called: what
   * `SBX_USER` is for the commands the control plane runs for them.
   */
  readonly person: string
  /** They may change what is the team's: a secret that is not their own. */
  readonly admin: boolean
  /** Name of the `[auth.delegators.<name>]` key that signed an Ed25519 caller token, if delegated. */
  readonly delegatedBy?: string
}

/** A service caller trusted by `[auth.delegators.<name>]` to assert identity and per-request context. */
export interface DelegatorConfig {
  readonly publicKey: string
  readonly profiles?: ReadonlyArray<string>
  readonly issuer?: string
}

/** What a client needs to get a token by itself. */
export interface SignIn {
  /** "oidc": an OpenID Connect issuer, signed in to with a device code (RFC 8628). */
  readonly kind: string
  readonly issuer: string
  readonly clientId: string
  readonly scopes: ReadonlyArray<string>
  /** The resource the token is asked for (RFC 8707), when the issuer wants one named. */
  readonly audience?: string
}

/** Someone of the control plane's people whom a profile is not open to (`access.people`). */
export class NotOpen extends Error {
  constructor(
    readonly person: string,
    /** An admin of the control plane: they may not use the profile, and may read and change who does. */
    readonly admin: boolean,
    readonly open: ReadonlyArray<string>,
  ) {
    super(`${person} may not use this profile: it is open to ${open.join(", ")} only (an admin changes that: \`sbx profile set NAME access.people '["..."]'\`)`)
  }
}

export interface AuthProvider {
  readonly kind: "auth"
  /** "oidc". */
  readonly name: string
  /** For people, without connecting: "OpenID Connect at https://auth.example.com". */
  readonly description: string
  /** How a client signs in. */
  readonly signIn: () => SignIn
  /**
   * Who `token` belongs to. Rejects with an Error whose message says why not, in words for the
   * person who sent it: it is what they are shown. `accessToken`: the access token of the same
   * sign-in, when the client sent it, for an issuer that says who someone is only when asked
   * with one.
   */
  readonly verify: (token: string, more?: { readonly accessToken?: string }) => Promise<Identity>
  /**
   * Who someone is among the profile's people, by the email a sign-in of this provider gave them
   * before: for a token the control plane made itself from that sign-in (its OAuth server for MCP
   * clients, control/mcp/oauth.ts), checked again on each use, so that someone taken off the
   * profile is taken off there too. Throws, saying why, like `verify`. Without it, a provider's
   * people can't use the control plane's MCP server.
   */
  readonly admit?: (who: { readonly email?: string; readonly subject: string; readonly person?: string }) => Identity
  /** Recheck a sign-in made by this server's browser client against this profile's policy. */
  readonly verifyBrowser?: (clientId: string, token: string, more: { readonly accessToken?: string }) => Promise<Identity>
  /**
   * The email addresses that are this person's: each one they sign in with. No pattern or domain.
   * For a service that trusts a sandbox's identity (control/sandbox-identity.ts, `sbx_emails`).
   */
  readonly emailsOf?: (person: string) => ReadonlyArray<string>
  /**
   * Whether someone the control plane knows only by name (an edge token's owner) may use the
   * profile now: checked on each identity token it signs, so that someone taken off the team is
   * cut off there too. Without it, any name is.
   */
  readonly knows?: (person: string) => boolean
  /**
   * Why nothing more is done for this name on the profile (a scheduled wake, a child a sandbox of
   * theirs asks for): they were taken off, or it is not open to them. Undefined for everyone else.
   */
  readonly barred?: (person: string) => string | undefined
  /** This name, when it is or was one of the people's: a delegator may not call its own caller that. */
  readonly nameOf?: (person: string) => string | undefined
  /**
   * The verified email of a sign-in, before anyone is looked up: only for the setup code of a
   * control plane that has no one yet. Rejects like `verify`, and for a program's sign-in.
   */
  readonly signsIn?: (token: string, more?: { readonly accessToken?: string }) => Promise<{ readonly email: string; readonly subject: string }>
}

/**
 * A name in sbx made from an email: what stands before the `@`, made fit for an account. Only to
 * suggest one for someone new: who an email is, the control plane's people say (core/people.ts).
 */
export const personOf = (email: string): string => {
  const name = email.split("@")[0]!.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[^a-z_]+/, "").replace(/-+$/, "").slice(0, 32)
  if (!name || name === "root" || name === "cron") throw new SbxError({ message: `${email} gives no name to use in sandboxes: give one, --name NAME` })
  return name
}
