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
  /** The wait between two tries at the relay. */
  readonly pause?: (ms: number) => Promise<void>
}

/** The tunnel client T3's server runs for S3 Connect, at the version it asks for (2026.10.3 or
 * newer): in the image, so that a new sandbox's tunnel starts at once instead of after a download. */
const CLOUDFLARED = "2026.10.4"

/** T3's server inside a sandbox (plugins/t3). */
const T3 = "http://127.0.0.1:3773"

/**
 * Asks the sandbox's T3 server something, reusing a short-lived relay session token cached under
 * /run/sbx across state/proof/config so the standalone `t3` binary only boots once per link.
 * $1: state, proof or config; stdin: the request.
 */
const ASK = `set -euo pipefail
cache=/run/sbx/s3-relay.token
issue() {
  local issued
  issued=$(t3 auth session issue --scope relay:read --scope relay:write --scope relay:configure --ttl 5m --label sbx-s3 --token-only --base-dir /root/.t3 2>/dev/null)
  mkdir -p /run/sbx
  install -m 600 /dev/null "$cache"
  printf '%s\\n' "$issued" > "$cache"
  printf '%s' "$issued"
}
case "$1" in
  state) path=/api/connect/link-state; method=GET ;;
  proof) path=/api/connect/link-proof; method=POST ;;
  config) path=/api/connect/relay-config; method=POST ;;
esac
body=""
if [ "$method" != GET ]; then
  body=$(mktemp)
  trap 'rm -f "$body"' EXIT
  cat > "$body"
fi
token=""
from_cache=0
if [ -r "$cache" ]; then
  IFS= read -r token < "$cache" || token=""
  [ -n "$token" ] && from_cache=1
fi
[ -n "$token" ] || token=$(issue)
call() {
  if [ "$method" = GET ]; then
    curl -sS -w '\\n%{http_code}' -H "authorization: Bearer $1" "${T3}$path"
  else
    curl -sS -w '\\n%{http_code}' -X POST -H "authorization: Bearer $1" -H 'content-type: application/json' --data-binary "@$body" "${T3}$path"
  fi
}
out=$(call "$token")
code=\${out##*$'\\n'}
resp=\${out%$'\\n'*}
if [ "$from_cache" = 1 ] && { [ "$code" = 401 ] || [ "$code" = 403 ]; }; then
  token=$(issue)
  out=$(call "$token")
  code=\${out##*$'\\n'}
  resp=\${out%$'\\n'*}
fi
[ "$1" = config ] && rm -f "$cache"
printf '%s' "$resp"
case "$code" in 2??) exit 0 ;; *) exit 22 ;; esac`

export const s3Connect = (options: S3ConnectOptions, overrides: S3ConnectOverrides = {}): SandboxPlugin => {
  const relay = String(options.relayUrl ?? "").replace(/\/+$/, "")
  if (!/^https:\/\/[^\s/]+$/.test(relay)) throw new Error(`s3: relay_url is the relay's https address, not ${JSON.stringify(options.relayUrl)}`)
  const secretName = options.secret ?? "s3-connect"
  const get = overrides.fetch ?? fetch
  let secretPromise: Promise<string> | undefined

  const readLinkSecret = (ctx: SandboxContext): Promise<string> => {
    if (overrides.linkSecret) return overrides.linkSecret()
    if (!secretPromise) {
      const work = ctx.provider
        .readSecret(secretName)
        .then((values) => {
          const found = values.S3_LINK_SECRET
          if (!found) throw new Error(`the provider secret ${secretName} has no S3_LINK_SECRET`)
          return found
        })
        .catch((cause) => {
          if (secretPromise === work) secretPromise = undefined
          throw cause
        })
      secretPromise = work
    }
    return secretPromise
  }

  const ask = async (instance: Instance, action: "state" | "proof" | "config", body?: unknown) => {
    const done = await instance.exec(`bash -c ${shellQuote(ASK)} ask ${action}`, { ...(body === undefined ? {} : { stdin: JSON.stringify(body) }), timeoutSeconds: 120 })
    if (done.code !== 0) throw new Error(`the sandbox's T3 server did not answer ${action}: ${`${done.stdout} ${done.stderr}`.trim().slice(-300)}`)
    return JSON.parse(done.stdout) as Record<string, unknown>
  }

  /** The relay, as the team's service, for `email`'s account. */
  const relayCall = async (ctx: SandboxContext, email: string, method: string, path: string, body?: unknown) => {
    const secret = await readLinkSecret(ctx)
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

  /** A link that was a sandbox's, as it is noted with the sandbox. */
  interface Noted {
    readonly environmentId?: string
    readonly email?: string
    /** Links of T3 servers this sandbox no longer has, still to be taken away at the relay. */
    readonly stale?: ReadonlyArray<{ readonly environmentId: string; readonly email: string }>
  }

  /** Take one link away at the relay. true: gone (or it never was); false: not yet, ask again later. */
  const unlink = async (ctx: SandboxContext, environmentId: string, email: string): Promise<boolean> => {
    try {
      await relayCall(ctx, email, "DELETE", `/v1/client/environment-links/${encodeURIComponent(environmentId)}`)
      return true
    } catch (cause) {
      // Its tunnel goes once Cloudflare has seen the old server's connections close.
      if (/upstream_unavailable/.test(String(cause))) return false
      if (/not_found|404/.test(String(cause))) return true
      throw cause
    }
  }

  /** Link a running sandbox to its maker's account, when the maker is the one bringing it up and it is not linked yet. */
  const link = async (ctx: SandboxContext, instance: Instance) => {
    if (account(ctx.sandbox.owner || undefined) !== account()) return
    // A schedule's wake runs as the maker with no sign-in of theirs to read an email from: the
    // account this sandbox was linked to before is theirs still.
    const email = emailOf(ctx) || (ctx.state.get() as Noted).email
    if (!email) return ctx.say(`s3: no S3 Connect account for ${account()}: [s3] accounts or a sign-in to the control plane names one`)
    const state = await ask(instance, "state")
    if (state.linked === true && state.linkRevoked !== true && state.relayUrl === relay) return
    const flags = { notificationsEnabled: true, liveActivitiesEnabled: true, managedTunnelsEnabled: true }
    const { challenge } = await relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", flags)
    const proof = await ask(instance, "proof", {
      challenge,
      relayIssuer: relay,
      endpoint: { httpBaseUrl: T3, wsBaseUrl: T3.replace(/^http/, "ws"), providerKind: "cloudflare_tunnel" },
      origin: { localHttpHost: "127.0.0.1", localHttpPort: 3773 },
    })
    const made = await relayCall(ctx, email, "POST", "/v1/client/environment-links", { proof, ...flags })
    // A sandbox whose T3 server is another than the one that was linked before (it starts every
    // wake from the profile's image) leaves that server's link behind: it is taken away below,
    // and kept in mind until the relay lets it go.
    const before = ctx.state.get() as Noted
    const stale = [
      ...(before.stale ?? []),
      ...(before.environmentId && before.email && before.environmentId !== made.environmentId ? [{ environmentId: before.environmentId, email: before.email }] : []),
    ]
    // Noted first: whatever happens next, `sbx rm` takes the link away.
    ctx.state.set({ environmentId: made.environmentId, email, ...(stale.length ? { stale } : {}) })
    await ask(instance, "config", {
      relayUrl: relay,
      relayIssuer: made.relayIssuer,
      cloudUserId: made.cloudUserId,
      environmentCredential: made.environmentCredential,
      cloudMintPublicKey: made.cloudMintPublicKey,
      endpointRuntime: made.endpointRuntime,
    })
    ctx.say(`${ctx.sandbox.name} is in ${email}'s S3 Connect`)
    if (stale.length) {
      const left: Array<{ environmentId: string; email: string }> = []
      for (const old of stale) {
        if (!(await unlink(ctx, old.environmentId, old.email).catch(() => false))) left.push(old)
      }
      ctx.state.set({ stale: left })
    }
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
    // The sandbox's T3 server talks to the S3 relay, not T3's. Pre-warm reading the link secret
    // in the background while the sandbox boots so `admit` does not wait for provider secret lookup.
    sandbox: (ctx) => {
      if (typeof ctx?.provider?.readSecret === "function" && !ctx.planning && !ctx.profile?.controlUrl) {
        void readLinkSecret(ctx).catch(() => {})
      }
      return { env: { T3CODE_RELAY_URL: relay } }
    },
    admit: (ctx, instance) => link(ctx, instance),
    // A wake nobody asked for by hand (a schedule's) lets nobody in, so `admit` is not called
    // for it. The sandbox is its maker's all the same, woken as them: one whose T3 server is not
    // linked (it starts every wake from the profile's image) is linked here.
    afterBoot: async (ctx, instance) => {
      if (ctx.sandbox.unattended) await link(ctx, instance)
    },
    // Where the credentials are: the link goes with the sandbox.
    removed: async (ctx) => {
      const { environmentId, email, stale } = ctx.state.get() as Noted
      if (!environmentId || !email) return
      // A person's machine using a control plane has no secret to read: the control plane did it.
      const readable = overrides.linkSecret !== undefined || (await ctx.provider.readSecret(secretName).then(() => true, () => false))
      if (!readable) return
      // Each link goes at once. Its tunnel goes once Cloudflare has seen the server's connections
      // close, which can take a minute after it stopped: the relay is asked again until then.
      // That holds for the links of T3 servers this sandbox had before as much as for its
      // last one: after this, nothing remembers them.
      const pause = overrides.pause ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)))
      const gone = async (id: string, of: string) => {
        for (let attempt = 1; ; attempt++) {
          if (await unlink(ctx, id, of)) return
          if (attempt >= 12) throw new Error(`S3 Connect still holds ${id} for ${of}: its tunnel has not closed`)
          await pause(10_000)
        }
      }
      const failed: string[] = []
      for (const old of stale ?? []) await gone(old.environmentId, old.email).catch((cause) => void failed.push(String(cause instanceof Error ? cause.message : cause)))
      await gone(environmentId, email)
      if (failed.length) throw new Error(failed.join("; "))
    },
  }
}

const shellQuote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`
