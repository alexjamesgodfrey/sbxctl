/**
 * S3 Connect: a sandbox's T3 server is linked to its maker's S3 Connect account (S3 Code, a fork
 * of T3 Code with a relay of its own), so that it shows up on their phone and their other devices
 * with nothing paired and nothing approved.
 *
 * It links where the profile's credentials are (`admit`: on a control plane, or on the maker's
 * own machine), with a link secret the relay shares with whoever runs sbx for the team
 * (`RELAY_SERVICE_LINK_SECRET` there; here a team secret of the provider, field S3_LINK_SECRET).
 * That secret can only link and unlink environments, and only for the accounts the relay lists.
 * Nothing of it, and nothing of anyone's sign-in, enters the sandbox: the relay is asked from
 * here, and the sandbox's T3 server only signs a proof and is handed its own credential.
 *
 * Once linked, a sandbox stays linked across sleeps: what T3 keeps of the link is in its snapshot.
 * `sbx rm` unlinks it, so that removed sandboxes do not hold tunnels.
 */
import { servedEmail } from "../../core/served.ts"
import { account } from "../../core/shared.ts"
import type { Instance, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"

export interface S3ConnectOptions {
  /** The S3 Connect relay. */
  readonly relayUrl: string
  /** Each person's S3 Connect account, by their name in sandboxes, where it is not the email
   * they signed in to the control plane with. */
  readonly accounts?: Readonly<Record<string, string>>
  /** The S3 Connect account of whoever runs this, their own setting (an app they are signed in to
   * S3 Connect with keeps it for them on the control plane): over `accounts` and their sign-in. */
  readonly account?: string
  /** The team secret of the provider holding the relay's link secret, as S3_LINK_SECRET. */
  readonly secret?: string
}

/** Stand-ins for the network (tests). */
export interface S3ConnectOverrides {
  readonly fetch?: (url: string, init: RequestInit) => Promise<Response>
  /** The link secret, in place of reading the provider secret. */
  readonly linkSecret?: () => Promise<string>
}

/** The tunnel client T3's server runs for S3 Connect, at the version it asks for (2026.10.3 or
 * newer): in the image, so that a new sandbox's tunnel starts at once instead of after a download. */
const CLOUDFLARED = "2026.10.4"

/** T3's server inside a sandbox (plugins/t3). */
const T3 = "http://127.0.0.1:3773"

/**
 * Asks the sandbox's T3 server something, with a session made for it there and then. $1: state,
 * proof or config; stdin: the request.
 */
const ASK = `set -euo pipefail
tf=/run/sbx/s3-token
token=""
if [ -s "$tf" ]; then
  age=$(( $(date +%s) - $(stat -c %Y "$tf" 2>/dev/null || echo 0) ))
  [ "$age" -lt 240 ] && token=$(cat "$tf")
fi
if [ -z "$token" ]; then
  token=$(t3 auth session issue --scope relay:read --scope relay:write --scope relay:configure --ttl 5m --label sbx-s3 --token-only --base-dir /root/.t3 2>/dev/null)
  (umask 077; mkdir -p /run/sbx && printf '%s' "$token" > "$tf") 2>/dev/null || true
fi
case "$1" in
  state) path=/api/connect/link-state; method=GET ;;
  proof) path=/api/connect/link-proof; method=POST ;;
  config) path=/api/connect/relay-config; method=POST ;;
esac
if [ "$method" = GET ]; then
  curl -sS --fail-with-body -H "authorization: Bearer $token" "${T3}$path"
else
  curl -sS --fail-with-body -X POST -H "authorization: Bearer $token" -H 'content-type: application/json' --data-binary @- "${T3}$path"
fi`

export const s3Connect = (options: S3ConnectOptions, overrides: S3ConnectOverrides = {}): SandboxPlugin => {
  const relay = String(options.relayUrl ?? "").replace(/\/+$/, "")
  if (!/^https:\/\/[^\s/]+$/.test(relay)) throw new Error(`s3: relay_url is the relay's https address, not ${JSON.stringify(options.relayUrl)}`)
  const secretName = options.secret ?? "s3-connect"
  const get = overrides.fetch ?? fetch
  const secretCache = new Map<string, string>()

  const ask = async (instance: Instance, action: "state" | "proof" | "config", body?: unknown) => {
    const done = await instance.exec(`bash -c ${shellQuote(ASK)} ask ${action}`, { ...(body === undefined ? {} : { stdin: JSON.stringify(body) }), timeoutSeconds: 120 })
    if (done.code !== 0) throw new Error(`the sandbox's T3 server did not answer ${action}: ${`${done.stdout} ${done.stderr}`.trim().slice(-300)}`)
    return JSON.parse(done.stdout) as Record<string, unknown>
  }

  const readLinkSecret = async (ctx: SandboxContext): Promise<string> => {
    if (overrides.linkSecret) return overrides.linkSecret()
    const key = `${ctx.provider.name}\0${ctx.provider.app}`
    let secret = secretCache.get(key)
    if (!secret) {
      secret = (await ctx.provider.readSecret(secretName)).S3_LINK_SECRET
      if (secret) secretCache.set(key, secret)
    }
    return secret ?? ""
  }

  /** The relay, as the team's service, for `email`'s account. */
  const relayCall = async (ctx: SandboxContext, email: string, method: string, path: string, body?: unknown) => {
    const secret = await readLinkSecret(ctx)
    if (!secret) throw new Error(`the provider secret ${secretName} has no S3_LINK_SECRET`)
    const response = await get(`${relay}${path}`, {
      method,
      headers: { authorization: `Bearer ${secret}`, "x-relay-link-for": email, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(90_000),
    })
    const answer = (await response.json().catch(() => ({}))) as Record<string, unknown>
    if (!response.ok) throw new Error(`S3 Connect refused ${path} for ${email}: ${String(answer.reason ?? answer.code ?? response.status)}`)
    return answer
  }

  /** Whose S3 Connect account a sandbox is linked to: its maker's. */
  const emailOf = (ctx: SandboxContext) => {
    const maker = account(ctx.sandbox.owner || undefined)
    if (maker !== account()) return options.accounts?.[maker]
    return options.account || options.accounts?.[maker] || servedEmail()
  }

  return {
    id: "s3",
    kind: "client",
    register: (ctx) => {
      if (!ctx.registry.clientPorts.some((port) => port.name === "t3")) throw new Error("s3: needs the T3 server in sandboxes: [t3] enabled = true")
    },
    image: () => [
      {
        id: "s3",
        order: 41,
        commands: [
          `RUN arch=$(dpkg --print-architecture) && curl -fsSL -o /usr/local/bin/cloudflared "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED}/cloudflared-linux-$arch" && chmod 755 /usr/local/bin/cloudflared && cloudflared --version`,
        ],
      },
    ],
    // The sandbox's T3 server talks to the S3 relay, not T3's.
    sandbox: () => ({ env: { T3CODE_RELAY_URL: relay } }),
    admit: async (ctx, instance) => {
      // Linked to its maker's account, when the maker is the one bringing it up.
      if (account(ctx.sandbox.owner || undefined) !== account()) return
      const email = emailOf(ctx)
      if (!email) return ctx.say(`s3: no S3 Connect account for ${account()}: [s3] accounts or a sign-in to the control plane names one`)
      // Once linked, the link lives in the snapshot across sleeps; avoid a guest exec on every wake.
      const recorded = ctx.state.get() as { environmentId?: unknown; email?: unknown }
      if (!ctx.sandbox.firstBoot && typeof recorded.environmentId === "string" && recorded.environmentId && recorded.email === email) return
      const flags = { notificationsEnabled: true, liveActivitiesEnabled: true, managedTunnelsEnabled: true }
      let challenge: unknown
      if (ctx.sandbox.firstBoot) {
        // Overlap link-state verification with challenge minting on first boot.
        const [state, chal] = await Promise.all([
          ask(instance, "state"),
          relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", flags).then(
            (value) => ({ ok: true as const, value }),
            (err) => ({ ok: false as const, err }),
          ),
        ])
        if (state.linked === true && state.linkRevoked !== true && state.relayUrl === relay) return
        if (!chal.ok) throw chal.err
        challenge = chal.value.challenge
      } else {
        const state = await ask(instance, "state")
        if (state.linked === true && state.linkRevoked !== true && state.relayUrl === relay) return
        challenge = (await relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", flags)).challenge
      }
      const proof = await ask(instance, "proof", {
        challenge,
        relayIssuer: relay,
        endpoint: { httpBaseUrl: T3, wsBaseUrl: T3.replace(/^http/, "ws"), providerKind: "cloudflare_tunnel" },
        origin: { localHttpHost: "127.0.0.1", localHttpPort: 3773 },
      })
      const link = await relayCall(ctx, email, "POST", "/v1/client/environment-links", { proof, ...flags })
      // Noted first: whatever happens next, `sbx rm` takes the link away.
      ctx.state.set({ environmentId: link.environmentId, email })
      await ask(instance, "config", {
        relayUrl: relay,
        relayIssuer: link.relayIssuer,
        cloudUserId: link.cloudUserId,
        environmentCredential: link.environmentCredential,
        cloudMintPublicKey: link.cloudMintPublicKey,
        endpointRuntime: link.endpointRuntime,
      })
      ctx.say(`${ctx.sandbox.name} is in ${email}'s S3 Connect`)
    },
    // Where the credentials are: the link goes with the sandbox.
    removed: async (ctx) => {
      const { environmentId, email } = ctx.state.get() as { environmentId?: string; email?: string }
      if (!environmentId || !email) return
      // A person's machine using a control plane has no secret to read: the control plane did it.
      const readable = overrides.linkSecret !== undefined || (await ctx.provider.readSecret(secretName).then(() => true, () => false))
      if (!readable) return
      // The link goes at once. Its tunnel goes once Cloudflare has seen the sandbox's connections
      // close, which can take a minute after the sandbox stopped: the relay is asked again until then.
      const path = `/v1/client/environment-links/${encodeURIComponent(environmentId)}`
      for (let attempt = 1; ; attempt++) {
        try {
          await relayCall(ctx, email, "DELETE", path)
          return
        } catch (cause) {
          if (attempt >= 12 || !/upstream_unavailable/.test(String(cause))) throw cause
          await new Promise((done) => setTimeout(done, 10_000))
        }
      }
    },
  }
}

const shellQuote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`
