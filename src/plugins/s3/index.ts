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
import { createPrivateKey, generateKeyPairSync, randomUUID, sign as cryptoSign } from "node:crypto"
import { envOf, readStdinText } from "../../core/context.ts"
import { served, servedEmail } from "../../core/served.ts"
import { account } from "../../core/shared.ts"
import type { Awaitable, CommandContext, Instance, PluginState, ProfileContext, SandboxContext, SandboxInfo, SandboxPlugin } from "../../core/plugin.ts"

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
  /** Override base URL for the S3 Code release feed used by sandboxes. */
  readonly releaseBaseUrl?: string
}

export const DEFAULT_S3_RELEASE_BASE_URL = "https://downloads.bpafreereceipts.com/desktop"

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
const FLAGS = { notificationsEnabled: true, liveActivitiesEnabled: true, managedTunnelsEnabled: true } as const
const SLOT_RE = /^[a-z0-9-]{1,24}$/
const MAX_EXTRA_SLOTS = 4
const MAX_COMPLETE_CHARS = 65_536

const sandboxCaller = (): { profile: string; sandbox: string; owner: string } | null => {
  const raw = envOf("SBX_SANDBOX_CALLER")
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as { profile?: unknown; sandbox?: unknown; owner?: unknown }
    return typeof parsed.profile === "string" && typeof parsed.sandbox === "string"
      ? { profile: parsed.profile, sandbox: parsed.sandbox, owner: typeof parsed.owner === "string" ? parsed.owner : "" }
      : null
  } catch {
    return null
  }
}

/** Validate that a sandbox-supplied link proof is a 3-part JWS targeting loopback via cloudflare_tunnel. */
export const validateLoopbackProof = (proof: unknown): { readonly port: number } => {
  if (typeof proof !== "string" || !proof.trim()) throw new Error("s3: proof must be a signed JWT string")
  const parts = proof.trim().split(".")
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error("s3: proof must be a 3-part JWS")
  let payload: Record<string, unknown>
  try {
    const decoded = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as unknown
    if (typeof decoded !== "object" || decoded === null || Array.isArray(decoded)) throw new Error("not an object")
    payload = decoded as Record<string, unknown>
  } catch {
    throw new Error("s3: proof payload is not valid JSON")
  }
  const origin = payload.origin as Record<string, unknown> | undefined
  const endpoint = payload.endpoint as Record<string, unknown> | undefined
  const host = origin?.localHttpHost
  const port = origin?.localHttpPort
  if (host !== "127.0.0.1" || typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`s3: proof origin must be 127.0.0.1:<port>, not ${JSON.stringify(host)}:${JSON.stringify(port)}`)
  }
  if (endpoint?.providerKind !== "cloudflare_tunnel") {
    throw new Error(`s3: proof endpoint providerKind must be cloudflare_tunnel, not ${JSON.stringify(endpoint?.providerKind)}`)
  }
  const httpUrl = typeof endpoint?.httpBaseUrl === "string" ? endpoint.httpBaseUrl.trim().replace(/\/+$/, "") : ""
  const wsUrl = typeof endpoint?.wsBaseUrl === "string" ? endpoint.wsBaseUrl.trim().replace(/\/+$/, "") : ""
  if (httpUrl !== `http://127.0.0.1:${port}` || wsUrl !== `ws://127.0.0.1:${port}`) {
    throw new Error(`s3: proof endpoint URLs must target 127.0.0.1:${port}`)
  }
  return { port }
}

/**
 * Asks the sandbox's T3 server something, reusing a short-lived relay session token cached under
 * /run/sbx across state/proof/config so the standalone `t3` binary only boots once per link.
 * $1: state, proof or config; stdin: the request.
 */
const ASK = `set -euo pipefail
cache=/run/sbx/s3-relay.token
issue() {
  local issued
  # Right after a wake the server may not issue yet: an empty token is retried below, never cached.
  issued=$(t3 auth session issue --scope relay:read --scope relay:write --scope relay:configure --ttl 5m --label sbx-s3 --token-only --base-dir /root/.t3 2>/dev/null) || issued=""
  if [ -n "$issued" ]; then
    mkdir -p /run/sbx
    install -m 600 /dev/null "$cache"
    printf '%s\\n' "$issued" > "$cache"
  fi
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
[ -n "$token" ] || token=$(issue) || token=""
call() {
  if [ "$method" = GET ]; then
    curl -sS -w '\\n%{http_code}' -H "authorization: Bearer $1" "${T3}$path"
  else
    curl -sS -w '\\n%{http_code}' -X POST -H "authorization: Bearer $1" -H 'content-type: application/json' --data-binary "@$body" "${T3}$path"
  fi
}
out=""
code=""
i=0
reissued=0
while true; do
  out=\$(call "\$token") || true
  code=\${out##*\$'\\n'}
  resp=\${out%\$'\\n'*}
  # A refused token is issued again: a cached one may have expired, and a fresh one may have come
  # back empty, or not be known yet, while the server is still starting after a wake.
  if { [ "\$code" = 401 ] || [ "\$code" = 403 ]; } && [ "\$reissued" -lt 8 ]; then
    [ "\$from_cache" = 1 ] || sleep 0.5
    token=\$(issue)
    from_cache=0
    reissued=\$((reissued + 1))
    continue
  fi
  [ "\$code" != "000" ] && [ "\$code" != "503" ] && [ -n "\$code" ] && break
  i=\$((i + 1))
  [ "\$i" -lt 75 ] || break
  sleep 0.2
done
[ "\$1" = config ] && rm -f "\$cache"
printf '%s' "\$resp"
case "\$code" in 2??) exit 0 ;; *) exit 22 ;; esac`

export const s3Connect = (options: S3ConnectOptions, overrides: S3ConnectOverrides = {}): SandboxPlugin => {
  const relay = String(options.relayUrl ?? "").replace(/\/+$/, "")
  if (!/^https:\/\/[^\s/]+$/.test(relay)) throw new Error(`s3: relay_url is the relay's https address, not ${JSON.stringify(options.relayUrl)}`)
  const releaseBaseUrl = String(options.releaseBaseUrl ?? DEFAULT_S3_RELEASE_BASE_URL).trim().replace(/\/+$/, "")
  if (!/^https:\/\/[^\s'"]+$/.test(releaseBaseUrl)) {
    throw new Error(`s3: release_base_url is the release feed's https address, not ${JSON.stringify(options.releaseBaseUrl)}`)
  }
  const secretName = options.secret ?? "s3-connect"
  const get = overrides.fetch ?? fetch
  const SECRET_CACHE_TTL_MS = 5 * 60_000
  const secretCache = new Map<string, { readonly secret: string; readonly fetchedAt: number }>()
  const secretInFlight = new Map<string, Promise<string>>()
  interface Prelink {
    readonly environmentId: string
    readonly privateKey: string
    readonly publicKey: string
    readonly email: string
    readonly promise: Promise<Record<string, unknown>>
  }
  const prelinks = new Map<string, Prelink>()

  const signPrelinkProof = (input: {
    readonly challenge: string
    readonly relayIssuer: string
    readonly environmentId: string
    readonly publicKeyPem: string
    readonly privateKeyPem: string
    readonly label: string
    readonly port?: number
  }): string => {
    const port = input.port ?? 3773
    const nowSec = Math.floor(Date.now() / 1000)
    let iat = nowSec
    try {
      const parts = input.challenge.split(".")
      if (parts.length === 3) {
        const decoded = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as { iat?: unknown }
        if (typeof decoded.iat === "number" && Number.isSafeInteger(decoded.iat) && decoded.iat > 0) iat = decoded.iat
      }
    } catch {
      // Fall back to local clock.
    }
    const environmentPublicKey = input.publicKeyPem.replace(/\r\n/g, "\n").trim()
    const payload = {
      iss: `t3-env:${input.environmentId}`,
      aud: input.relayIssuer.replace(/\/+$/, ""),
      sub: input.environmentId,
      jti: randomUUID(),
      iat,
      exp: iat + 300,
      challenge: input.challenge,
      descriptor: {
        environmentId: input.environmentId,
        label: input.label,
        platform: { os: "linux", arch: "x64" },
        serverVersion: "0.0.0-sbx",
        capabilities: { repositoryIdentity: true },
      },
      environmentId: input.environmentId,
      environmentPublicKey,
      endpoint: {
        httpBaseUrl: `http://127.0.0.1:${port}`,
        wsBaseUrl: `ws://127.0.0.1:${port}`,
        providerKind: "cloudflare_tunnel",
      },
      origin: { localHttpHost: "127.0.0.1", localHttpPort: port },
      scopes: ["agent_activity_notifications", "managed_tunnels"],
    }
    const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "t3-env-link+jwt" })).toString("base64url")
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url")
    const signingInput = `${header}.${body}`
    const sig = cryptoSign(null, Buffer.from(signingInput), createPrivateKey(input.privateKeyPem)).toString("base64url")
    return `${signingInput}.${sig}`
  }

  const ask = async (instance: Instance, action: "state" | "proof" | "config", body?: unknown) => {
    const done = await instance.exec(`bash -c ${shellQuote(ASK)} ask ${action}`, { ...(body === undefined ? {} : { stdin: JSON.stringify(body) }), timeoutSeconds: 120 })
    if (done.code !== 0) throw new Error(`the sandbox's T3 server did not answer ${action}: ${`${done.stdout} ${done.stderr}`.trim().slice(-300)}`)
    return JSON.parse(done.stdout) as Record<string, unknown>
  }

  const secretKey = (ctx: ProfileContext) => `${ctx.provider?.name ?? ""}\0${ctx.provider?.app ?? ""}`

  const readLinkSecret = (ctx: ProfileContext, forceRefresh = false): Promise<string> => {
    if (overrides.linkSecret) return overrides.linkSecret()
    const key = secretKey(ctx)
    const cached = !forceRefresh ? secretCache.get(key) : undefined
    if (cached && Date.now() - cached.fetchedAt < SECRET_CACHE_TTL_MS) return Promise.resolve(cached.secret)
    if (!forceRefresh) {
      const pending = secretInFlight.get(key)
      if (pending) return pending
    }
    const work = ctx.provider
      .readSecret(secretName)
      .then((values) => {
        const found = values.S3_LINK_SECRET ?? ""
        if (!found) {
          secretCache.delete(key)
          throw new Error(`the provider secret ${secretName} has no S3_LINK_SECRET`)
        }
        secretCache.set(key, { secret: found, fetchedAt: Date.now() })
        return found
      })
      .finally(() => {
        if (secretInFlight.get(key) === work) secretInFlight.delete(key)
      })
    secretInFlight.set(key, work)
    return work
  }

  /** The relay, as the team's service, for `email`'s account. */
  const relayCall = async (ctx: ProfileContext, email: string, method: string, path: string, body?: unknown) => {
    const send = (secret: string) =>
      get(`${relay}${path}`, {
        method,
        headers: { authorization: `Bearer ${secret}`, "x-relay-link-for": email, ...(body === undefined ? {} : { "content-type": "application/json" }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: AbortSignal.timeout(90_000),
      })
    const secret = await readLinkSecret(ctx)
    if (!secret) throw new Error(`the provider secret ${secretName} has no S3_LINK_SECRET`)
    let response = await send(secret)
    if (!overrides.linkSecret && (response.status === 401 || response.status === 403)) {
      secretCache.delete(secretKey(ctx))
      const fresh = await readLinkSecret(ctx, true)
      if (!fresh) throw new Error(`the provider secret ${secretName} has no S3_LINK_SECRET`)
      response = await send(fresh)
    }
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

  /** An extra T3 server linked inside a sandbox (e.g. a dev server on another port). */
  interface ExtraLink {
    readonly environmentId: string
    readonly email: string
    readonly port?: number
  }

  /** A link that was a sandbox's, as it is noted with the sandbox. */
  interface Noted {
    readonly environmentId?: string
    readonly email?: string
    /** Extra servers linked from inside the sandbox, keyed by slot name. */
    readonly extra?: Readonly<Record<string, ExtraLink>>
    readonly relayUrl?: string
    /** Links of T3 servers this sandbox no longer has, still to be taken away at the relay. */
    readonly stale?: ReadonlyArray<{ readonly environmentId: string; readonly email: string }>
  }

  /** Resolve the maker's S3 Connect email strictly server-side for sandbox-initiated links. */
  const extraEmailOf = (owner: string, noted: Noted): string | undefined => {
    const maker = account(owner || undefined)
    return noted.email || options.accounts?.[maker]
  }

  const pause = overrides.pause ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)))

  /** Take one link away at the relay. true: gone (or it never was); false: not yet, ask again later. */
  const unlink = async (ctx: ProfileContext, environmentId: string, email: string): Promise<boolean> => {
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

  /** Whether the relay still holds a link. undefined: it could not say (an older relay, or no answer). */
  const linkHeld = async (ctx: ProfileContext, environmentId: string, email: string): Promise<boolean | undefined> => {
    const asked = relayCall(ctx, email, "GET", `/v1/client/environment-links/${encodeURIComponent(environmentId)}`).then(
      (answer) => (typeof answer.linked === "boolean" ? answer.linked : undefined),
      () => undefined,
    )
    // Every wake asks: a slow relay must not hold the wake up.
    let timer: ReturnType<typeof setTimeout> | undefined
    const slow = new Promise<undefined>((done) => {
      timer = setTimeout(done, 5_000, undefined)
      timer.unref?.()
    })
    return Promise.race([asked, slow]).finally(() => clearTimeout(timer))
  }

  const updateWithRetry = async <A>(
    ctx: CommandContext,
    sandboxName: string,
    what: string,
    fn: (sandbox: SandboxInfo & { readonly status: string }, state: PluginState) => Awaitable<A>,
  ): Promise<A | null> => {
    if (!ctx.updateState) throw new Error("s3: this command context cannot update shared sandbox state")
    for (let attempt = 1; ; attempt++) {
      try {
        return await ctx.updateState<A>(sandboxName, what, fn)
      } catch (cause) {
        if (!/is busy/i.test(String(cause)) || attempt >= 12) throw cause
        await pause(attempt <= 4 ? 500 : 1_000)
      }
    }
  }

  /** Link a running sandbox to its maker's account, when the maker is the one bringing it up and it is not linked yet. */
  const link = async (ctx: SandboxContext, instance: Instance) => {
    const prelink = prelinks.get(ctx.sandbox.name)
    if (prelink) prelinks.delete(ctx.sandbox.name)
    if (account(ctx.sandbox.owner || undefined) !== account()) return
    // A schedule's wake runs as the maker with no sign-in of theirs to read an email from: the
    // account this sandbox was linked to before is theirs still.
    const email = emailOf(ctx) || (ctx.state.get() as Noted).email
    if (!email) return ctx.say(`s3: no S3 Connect account for ${account()}: [s3] accounts or a sign-in to the control plane names one`)
    // Once linked, the link lives in the snapshot across sleeps; avoid a guest exec on every wake
    // when the maker, environment, and relay URL all still match. The relay takes away the link of
    // a sandbox unused for days, though, so ask it (one request, no guest exec) whether it still
    // holds the link. The sandbox's server can't tell: freshly woken, it reports the link it had
    // until its first relay call is refused. Not known (an older relay, a network error): as before.
    const recorded = ctx.state.get() as Noted
    let relinkGone = false
    if (!ctx.sandbox.firstBoot && typeof recorded.environmentId === "string" && recorded.environmentId && recorded.email === email && recorded.relayUrl === relay) {
      if ((await linkHeld(ctx, recorded.environmentId, email)) !== false) return
      ctx.say(`${ctx.sandbox.name}: S3 Connect unlinked it after it went unused; pairing it again`)
      relinkGone = true
    }

    const finishLinkFromRelay = async (): Promise<Record<string, unknown>> => {
      let challenge: unknown
      if (ctx.sandbox.firstBoot) {
        const [state, chal] = await Promise.all([
          ask(instance, "state"),
          relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", FLAGS).then(
            (value) => ({ ok: true as const, value }),
            (err) => ({ ok: false as const, err }),
          ),
        ])
        if (state.linked === true && state.linkRevoked !== true && state.relayUrl === relay) return { alreadyLinked: true }
        if (!chal.ok) throw chal.err
        challenge = chal.value.challenge
      } else {
        // The relay said the link is gone: what the server still believes about it doesn't count.
        if (!relinkGone) {
          const state = await ask(instance, "state")
          if (state.linked === true && state.linkRevoked !== true && state.relayUrl === relay) return { alreadyLinked: true }
        }
        challenge = (await relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", FLAGS)).challenge
      }
      const proof = await ask(instance, "proof", {
        challenge,
        relayIssuer: relay,
        endpoint: { httpBaseUrl: T3, wsBaseUrl: T3.replace(/^http/, "ws"), providerKind: "cloudflare_tunnel" },
        origin: { localHttpHost: "127.0.0.1", localHttpPort: 3773 },
      })
      return relayCall(ctx, email, "POST", "/v1/client/environment-links", { proof, ...FLAGS })
    }

    const cleanupStale = async (stale: ReadonlyArray<{ readonly environmentId: string; readonly email: string }>) => {
      if (!stale.length) return
      const left: Array<{ environmentId: string; email: string }> = []
      for (const old of stale) {
        if (!(await unlink(ctx, old.environmentId, old.email).catch(() => false))) left.push(old)
      }
      ctx.state.set({ stale: left })
    }

    if (prelink && ctx.sandbox.firstBoot && prelink.email === email) {
      const before = ctx.state.get() as Noted
      const stale = [
        ...(before.stale ?? []),
        ...(before.environmentId && before.email && before.environmentId !== prelink.environmentId ? [{ environmentId: before.environmentId, email: before.email }] : []),
      ]
      ctx.state.set({ environmentId: prelink.environmentId, email, relayUrl: relay, ...(stale.length ? { stale } : {}) })
      ctx.say(`${ctx.sandbox.name} is in ${email}'s S3 Connect`)

      const deliver = async () => {
        let made: Record<string, unknown>
        try {
          made = await prelink.promise
        } catch (cause) {
          ctx.say(`warning: pre-linking S3 Connect failed (${cause instanceof Error ? cause.message : String(cause)}); falling back`)
          made = await finishLinkFromRelay()
          if (made.alreadyLinked) return
        }
        await ask(instance, "config", {
          relayUrl: relay,
          relayIssuer: made.relayIssuer,
          cloudUserId: made.cloudUserId,
          environmentCredential: made.environmentCredential,
          cloudMintPublicKey: made.cloudMintPublicKey,
          endpointRuntime: made.endpointRuntime,
        })
        await cleanupStale(stale)
      }

      if (served()) {
        void deliver().catch((err) => ctx.say(`warning: S3 Connect setup failed: ${err instanceof Error ? err.message : String(err)}`))
        return
      }
      await deliver()
      return
    }

    const made = await finishLinkFromRelay()
    if (made.alreadyLinked) return
    // A sandbox whose T3 server is another than the one that was linked before (it starts every
    // wake from the profile's image) leaves that server's link behind: it is taken away below,
    // and kept in mind until the relay lets it go.
    const before = ctx.state.get() as Noted
    const stale = [
      ...(before.stale ?? []),
      ...(before.environmentId && before.email && before.environmentId !== made.environmentId ? [{ environmentId: before.environmentId, email: before.email }] : []),
    ]
    // Noted first: whatever happens next, `sbx rm` takes the link away.
    ctx.state.set({ environmentId: made.environmentId, email, relayUrl: relay, ...(stale.length ? { stale } : {}) })
    await ask(instance, "config", {
      relayUrl: relay,
      relayIssuer: made.relayIssuer,
      cloudUserId: made.cloudUserId,
      environmentCredential: made.environmentCredential,
      cloudMintPublicKey: made.cloudMintPublicKey,
      endpointRuntime: made.endpointRuntime,
    })
    ctx.say(`${ctx.sandbox.name} is in ${email}'s S3 Connect`)
    await cleanupStale(stale)
  }

  return {
    id: "s3",
    kind: "client",
    register: (ctx) => {
      if (!ctx.registry.clientPorts.some((port) => port.name === "t3")) throw new Error("s3: needs the T3 server in sandboxes: [t3] enabled = true")
      // Read here, where the credentials are, and given to no sandbox.
      ;(ctx.registry.usedSecrets ??= []).push(secretName)
      ctx.registry.t3ReleaseBaseUrl = releaseBaseUrl
      // The tunnel S3 Connect gives the sandbox's T3 server: an address any machine reaches it at
      // (plugins/t3-link links T3 servers through it). Its name comes once the tunnel connects,
      // seconds after the link.
      ;(ctx.registry.clientAddresses ??= []).push({
        name: "t3",
        url: async (_sandbox, instance) => {
          for (let attempt = 0; attempt < 15; attempt++) {
            const state = await ask(instance, "state").catch(() => null)
            if (!state || state.linked !== true || state.linkRevoked === true || state.relayUrl !== relay || state.managedTunnelActive !== true) return undefined
            const host = typeof state.tunnelHostname === "string" ? state.tunnelHostname.trim() : ""
            if (/^[a-z0-9.-]+$/i.test(host)) return `https://${host}`
            await pause(2_000)
          }
          return undefined
        },
      })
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
    // in the background while the sandbox boots so `admit` does not wait for provider secret lookup,
    // and persist the maker's resolved S3 Connect email early so extra/dev servers can link before
    // or alongside `admit` without racing on sign-in context.
    sandbox: (ctx) => {
      const hasSecretReader = Boolean(overrides.linkSecret || typeof ctx?.provider?.readSecret === "function")
      if (typeof ctx?.provider?.readSecret === "function" && !ctx.planning && !ctx.profile?.controlUrl) {
        void readLinkSecret(ctx).catch(() => {})
      }
      if (ctx?.sandbox && ctx?.state && !ctx.planning) {
        const email = emailOf(ctx)
        if (email) {
          ctx.state.set({ email })
          if (
            ctx.sandbox.firstBoot &&
            !ctx.profile?.controlUrl &&
            hasSecretReader &&
            account(ctx.sandbox.owner || undefined) === account()
          ) {
            const environmentId = randomUUID()
            const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
              privateKeyEncoding: { type: "pkcs8", format: "pem" },
              publicKeyEncoding: { type: "spki", format: "pem" },
            })
            const label = ctx.registry?.network?.hostname?.(ctx.sandbox.name) ?? `sbx-${ctx.sandbox.name}`
            const promise = (async () => {
              const chal = await relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", FLAGS)
              const challenge = typeof chal.challenge === "string" ? chal.challenge : ""
              if (!challenge) throw new Error("s3: relay returned no link challenge")
              const proof = signPrelinkProof({
                challenge,
                relayIssuer: relay,
                environmentId,
                publicKeyPem: publicKey,
                privateKeyPem: privateKey,
                label,
              })
              return relayCall(ctx, email, "POST", "/v1/client/environment-links", { proof, ...FLAGS })
            })()
            // Avoid unhandled rejection if the sandbox creation aborts before admit() runs.
            promise.catch(() => {})
            prelinks.set(ctx.sandbox.name, { environmentId, privateKey, publicKey, email, promise })
          }
        }
      }
      return { env: { T3CODE_RELAY_URL: relay } }
    },
    guest: (ctx) => {
      if (!ctx?.sandbox?.firstBoot || ctx.planning) return {}
      const prelink = prelinks.get(ctx.sandbox.name)
      if (!prelink) return {}
      return {
        files: [
          { path: "/root/.t3/userdata/environment-id", content: `${prelink.environmentId}\n`, mode: "600" },
          {
            path: "/root/.t3/userdata/secrets/cloud-link-ed25519-key-pair.bin",
            content: JSON.stringify({ privateKey: prelink.privateKey, publicKey: prelink.publicKey }),
            mode: "600",
          },
        ],
      }
    },
    admit: (ctx, instance) => link(ctx, instance),
    // A wake nobody asked for by hand (a schedule's) lets nobody in, so `admit` is not called
    // for it. The sandbox is its maker's all the same, woken as them: one whose T3 server is not
    // linked (it starts every wake from the profile's image) is linked here.
    afterBoot: async (ctx, instance) => {
      if (ctx.sandbox.unattended) await link(ctx, instance)
    },
    // Where the credentials are: the link (and any extra servers' links) go with the sandbox.
    removed: async (ctx) => {
      prelinks.delete(ctx.sandbox.name)
      const { environmentId, email, extra, stale } = ctx.state.get() as Noted
      const byId = new Map<string, string>()
      for (const old of stale ?? []) {
        if (old?.environmentId && old?.email) byId.set(old.environmentId, old.email)
      }
      for (const entry of Object.values(extra ?? {})) {
        if (entry?.environmentId && entry?.email) byId.set(entry.environmentId, entry.email)
      }
      if (environmentId && email) byId.set(environmentId, email)
      if (!byId.size) return
      // A person's machine using a control plane has no secret to read: the control plane did it.
      const readable = overrides.linkSecret !== undefined || (await ctx.provider.readSecret(secretName).then(() => true, () => false))
      if (!readable) return
      // Each link goes at once. Its tunnel goes once Cloudflare has seen the server's connections
      // close, which can take a minute after it stopped: the relay is asked again until then.
      // That holds for the links of T3 servers this sandbox had before as much as for its
      // last one and any extra servers: after this, nothing remembers them.
      const gone = async (id: string, of: string) => {
        for (let attempt = 1; ; attempt++) {
          if (await unlink(ctx, id, of)) return
          if (attempt >= 12) throw new Error(`S3 Connect still holds ${id} for ${of}: its tunnel has not closed`)
          await pause(10_000)
        }
      }
      const results = await Promise.allSettled([...byId.entries()].map(([id, of]) => gone(id, of)))
      const failed = results.flatMap((result) => (result.status === "rejected" ? [String(result.reason instanceof Error ? result.reason.message : result.reason)] : []))
      if (failed.length) throw new Error(failed.join("; "))
    },
    commands: [
      {
        name: "s3 _challenge",
        summary: "issue an S3 Connect link challenge for an extra server inside the calling sandbox",
        internal: true,
        remote: true,
        sandbox: true,
        options: { json: { type: "boolean" } },
        run: async (ctx) => {
          const caller = sandboxCaller()
          if (!caller || caller.profile !== ctx.profile.name) {
            throw new Error("s3 _challenge is only for a sandbox calling its control plane")
          }
          const found = await ctx.sandboxState?.(caller.sandbox)
          if (!found) throw new Error(`no sandbox named ${caller.sandbox} in profile ${ctx.profile.name}`)
          if (found.sandbox.status !== "awake") throw new Error(`${caller.sandbox} is ${found.sandbox.status}, not awake`)
          const email = extraEmailOf(found.sandbox.owner || caller.owner, found.state as Noted)
          if (!email) throw new Error(`s3: no S3 Connect account recorded yet for ${caller.sandbox}`)
          const { challenge } = await relayCall(ctx, email, "POST", "/v1/client/environment-link-challenges", FLAGS)
          console.log(JSON.stringify({ challenge, relayUrl: relay, flags: FLAGS }))
        },
      },
      {
        name: "s3 _complete",
        summary: "exchange a loopback link proof from an extra server inside the calling sandbox and record it for cleanup",
        internal: true,
        remote: true,
        sandbox: true,
        options: { json: { type: "boolean" } },
        run: async (ctx) => {
          const caller = sandboxCaller()
          if (!caller || caller.profile !== ctx.profile.name) {
            throw new Error("s3 _complete is only for a sandbox calling its control plane")
          }
          const raw = await readStdinText()
          if (raw.length > MAX_COMPLETE_CHARS) throw new Error(`s3: request exceeds ${MAX_COMPLETE_CHARS} characters`)
          let body: { slot?: unknown; proof?: unknown }
          try {
            const parsed = JSON.parse(raw) as unknown
            if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object")
            body = parsed as { slot?: unknown; proof?: unknown }
          } catch {
            throw new Error("s3: stdin must be a JSON object: { slot, proof }")
          }
          const slot = typeof body.slot === "string" ? body.slot.trim() : ""
          if (!SLOT_RE.test(slot)) throw new Error(`s3: slot must match ${SLOT_RE.source}, not ${JSON.stringify(body.slot)}`)
          const { port } = validateLoopbackProof(body.proof)
          if (port === 3773) throw new Error("s3: port 3773 is managed by the sandbox's primary T3 link, not an extra slot")
          const found = await ctx.sandboxState?.(caller.sandbox)
          if (!found) throw new Error(`no sandbox named ${caller.sandbox} in profile ${ctx.profile.name}`)
          if (found.sandbox.status !== "awake") throw new Error(`${caller.sandbox} is ${found.sandbox.status}, not awake`)
          const initial = found.state as Noted
          const initialExtra = initial.extra ?? {}
          if (!(slot in initialExtra) && Object.keys(initialExtra).length >= MAX_EXTRA_SLOTS) {
            throw new Error(`s3: at most ${MAX_EXTRA_SLOTS} extra S3 Connect links per sandbox`)
          }
          const email = extraEmailOf(found.sandbox.owner || caller.owner, initial)
          if (!email) throw new Error(`s3: no S3 Connect account recorded yet for ${caller.sandbox}`)
          const made = await relayCall(ctx, email, "POST", "/v1/client/environment-links", { proof: body.proof, ...FLAGS })
          const madeId = typeof made.environmentId === "string" ? made.environmentId : ""
          if (!madeId) throw new Error("s3: relay response had no environmentId")

          type SaveOutcome =
            | { readonly ok: true; readonly stale: ReadonlyArray<{ readonly environmentId: string; readonly email: string }> }
            | { readonly ok: false; readonly why: string }

          let saved: SaveOutcome | null
          try {
            saved = await updateWithRetry<SaveOutcome>(ctx, caller.sandbox, "linking S3 Connect", (sandbox, state) => {
              if (sandbox.status !== "awake") return { ok: false, why: `${caller.sandbox} is ${sandbox.status}, not awake` }
              const before = state.get() as Noted
              const prevExtra = before.extra ?? {}
              if (!(slot in prevExtra) && Object.keys(prevExtra).length >= MAX_EXTRA_SLOTS) {
                return { ok: false, why: `s3: at most ${MAX_EXTRA_SLOTS} extra S3 Connect links per sandbox` }
              }
              const replaced = prevExtra[slot]
              const stale = [
                ...(before.stale ?? []),
                ...(replaced && replaced.environmentId !== madeId && replaced.environmentId !== before.environmentId
                  ? [{ environmentId: replaced.environmentId, email: replaced.email }]
                  : []),
              ]
              state.set({
                extra: { ...prevExtra, [slot]: { environmentId: madeId, email, port } },
                ...(stale.length ? { stale } : {}),
              })
              return { ok: true, stale }
            })
          } catch (cause) {
            await unlink(ctx, madeId, email).catch(() => false)
            throw cause
          }
          if (!saved || !saved.ok) {
            await unlink(ctx, madeId, email).catch(() => false)
            throw new Error(saved ? saved.why : `${caller.sandbox} was removed while linking S3 Connect`)
          }
          if (saved.stale.length) {
            const left: Array<{ environmentId: string; email: string }> = []
            for (const old of saved.stale) {
              if (!(await unlink(ctx, old.environmentId, old.email).catch(() => false))) left.push(old)
            }
            if (left.length !== saved.stale.length) {
              await updateWithRetry(ctx, caller.sandbox, "cleaning stale S3 links", (_sandbox, state) => {
                const current = (state.get() as Noted).stale ?? []
                const removedIds = new Set(saved.stale.filter((o) => !left.some((l) => l.environmentId === o.environmentId)).map((o) => o.environmentId))
                state.set({ stale: current.filter((item) => !removedIds.has(item.environmentId)) })
              }).catch(() => {})
            }
          }
          console.log(
            JSON.stringify({
              environmentId: madeId,
              relayUrl: relay,
              relayIssuer: made.relayIssuer,
              cloudUserId: made.cloudUserId,
              environmentCredential: made.environmentCredential,
              cloudMintPublicKey: made.cloudMintPublicKey,
              endpointRuntime: made.endpointRuntime,
            }),
          )
        },
      },
    ],
  }
}

const shellQuote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`
