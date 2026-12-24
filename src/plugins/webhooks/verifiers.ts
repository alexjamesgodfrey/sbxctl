/**
 * How the services people use most show that a request to a webhook is theirs: each a
 * WebhookVerifier (core/plugin.ts), as any plugin can bring one for a service that is not here.
 * `hmacVerifier` makes one for a service that signs the body alone, which most do.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import type { WebhookRequest, WebhookVerdict, WebhookVerifier } from "../../core/plugin.ts"

/** For a service that signs the time too: how old a request may be. */
const TOLERANCE_SECONDS = 300

/** Compare a secret or a signature with the right one. Both are hashed first, so that neither their length nor where they differ shows in the time it takes. */
export const sameSecret = (given: string, right: string): boolean => timingSafeEqual(createHash("sha256").update(given).digest(), createHash("sha256").update(right).digest())

const field = (value: unknown, key: string): unknown => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>)[key] : undefined)
const word = (value: unknown): string => (typeof value === "string" ? value : "")
const no = (why: string): WebhookVerdict => ({ ok: false, why })
const WRONG = "the signature does not match: the secret is not the one this webhook has, or the body was changed on the way"
const OLD = `the request's timestamp is more than ${TOLERANCE_SECONDS / 60} minutes off: it is an old one sent again, or a clock is wrong`
const fresh = (seconds: number, now: number) => Number.isFinite(seconds) && Math.abs(now / 1000 - seconds) <= TOLERANCE_SECONDS
const stamped = (stamp: string, now: number) => /^\d{1,12}$/.test(stamp) && fresh(Number(stamp), now)
const hex = (r: WebhookRequest, before = "") => createHmac("sha256", r.secret).update(before).update(r.raw).digest("hex")

/** The event and the delivery of a service nothing is known of, by the headers and fields that commonly say them. */
const commonEvent = ({ headers: h, body }: WebhookRequest) =>
  h.get("x-event") ?? h.get("x-event-type") ?? h.get("x-github-event") ?? h.get("x-gitlab-event") ?? h.get("linear-event") ?? (word(field(body, "event")) || word(field(body, "type")))
const commonDelivery = ({ headers: h }: WebhookRequest) =>
  h.get("idempotency-key") ?? h.get("x-delivery-id") ?? h.get("webhook-id") ?? h.get("x-github-delivery") ?? h.get("x-gitlab-event-uuid") ?? h.get("linear-delivery") ?? undefined

export interface HmacVerifierOptions {
  /** What `--verify` calls it: "acme". */
  readonly id: string
  /** For people: "Acme". */
  readonly name: string
  /** What to do there with the address and the secret, in a sentence or two. */
  readonly setup?: string
  /** The header the signature is in: "X-Acme-Signature". */
  readonly header: string
  /** What the signature begins with there: "sha256=". */
  readonly prefix?: string
  /** Default "hex". */
  readonly encoding?: "hex" | "base64"
  /** Who makes the secret. Default "sbx". */
  readonly secretFrom?: "sbx" | "service"
  /** Which event it is, and which delivery, so that one sent twice is acted on once. Default: by the headers and fields that commonly say. */
  readonly event?: (request: WebhookRequest) => string | undefined
  readonly delivery?: (request: WebhookRequest) => string | undefined
  /** Another look at a request whose signature is right (its time, say): why it is refused, or undefined. */
  readonly refuse?: (request: WebhookRequest) => string | undefined
}

/** A service that signs with HMAC-SHA256 of the body, in a header. */
export const hmacVerifier = (options: HmacVerifierOptions): WebhookVerifier => ({
  id: options.id,
  name: options.name,
  setup: options.setup ?? `Give ${options.name} the address and the secret.`,
  ...(options.secretFrom ? { secretFrom: options.secretFrom } : {}),
  verify: (r) => {
    const given = r.headers.get(options.header)?.trim()
    if (!given) return no(`no ${options.header} header`)
    const digest = createHmac("sha256", r.secret).update(r.raw).digest(options.encoding ?? "hex")
    if (!sameSecret(given, `${options.prefix ?? ""}${digest}`)) return no(WRONG)
    const why = options.refuse?.(r)
    if (why) return no(why)
    return { ok: true, event: (options.event ?? commonEvent)(r), delivery: (options.delivery ?? commonDelivery)(r) }
  },
})

const token: WebhookVerifier = {
  id: "token",
  name: "Any service or script",
  setup: "Send the secret with each request, as Authorization: Bearer SECRET or X-Sbx-Token: SECRET, or in the header named here.",
  takesHeader: true,
  verify: (r) => {
    const given = r.header ? r.headers.get(r.header) : (r.headers.get("x-sbx-token") ?? r.headers.get("authorization"))
    if (!given) return no(r.header ? `no ${r.header} header` : "no secret: it goes in `Authorization: Bearer SECRET` or `X-Sbx-Token: SECRET`")
    if (!sameSecret(given.replace(/^Bearer\s+/i, "").trim(), r.secret)) return no("the secret is not the one this webhook has")
    return { ok: true, event: commonEvent(r), delivery: commonDelivery(r) }
  },
}

const github: WebhookVerifier = hmacVerifier({
  id: "github",
  name: "GitHub",
  setup: "In the repository: Settings, Webhooks, Add webhook. Paste the address and the secret, and choose application/json.",
  header: "X-Hub-Signature-256",
  prefix: "sha256=",
  event: ({ headers, body }) => {
    const event = headers.get("x-github-event") ?? ""
    const action = word(field(body, "action"))
    return action ? `${event}.${action}` : event
  },
  delivery: ({ headers }) => headers.get("x-github-delivery") ?? undefined,
})
/** GitHub says hello once, when the webhook is made there. */
const githubWithPing: WebhookVerifier = {
  ...github,
  verify: async (r) => {
    const seen = await github.verify(r)
    return seen.ok && r.headers.get("x-github-event") === "ping" ? { ...seen, reply: { status: "pong" } } : seen
  },
}

const linear: WebhookVerifier = hmacVerifier({
  id: "linear",
  name: "Linear",
  setup: "In Linear: Settings, API, New webhook. Paste the address, then bring its signing secret back here.",
  header: "Linear-Signature",
  secretFrom: "service",
  event: ({ headers, body }) => {
    const event = headers.get("linear-event") ?? word(field(body, "type"))
    const action = word(field(body, "action"))
    return action ? `${event}.${action}` : event
  },
  delivery: ({ headers }) => headers.get("linear-delivery") ?? undefined,
  // The time is in the body, which is signed.
  refuse: ({ body, now }) => (fresh(Number(field(body, "webhookTimestamp") ?? NaN) / 1000, now) ? undefined : OLD),
})

/** Standard Webhooks (standardwebhooks.com), which Svix, Clerk and others send, some by the older header names. */
const standard: WebhookVerifier = {
  id: "standard",
  name: "Standard Webhooks (Svix, Clerk)",
  setup: "Add an endpoint with the address there, then bring its signing secret (whsec_…) back here.",
  secretFrom: "service",
  newSecret: () => `whsec_${randomBytes(32).toString("base64")}`,
  verify: (r) => {
    const of = (name: string) => r.headers.get(`webhook-${name}`) ?? r.headers.get(`svix-${name}`) ?? ""
    const [id, stamp, given] = [of("id"), of("timestamp"), of("signature")]
    if (!id || !stamp || !given) return no("no webhook-id, webhook-timestamp and webhook-signature headers")
    if (!stamped(stamp, r.now)) return no(OLD)
    const right = createHmac("sha256", Buffer.from(r.secret.replace(/^whsec_/, ""), "base64")).update(`${id}.${stamp}.`).update(r.raw).digest("base64")
    if (!given.split(" ").some((one) => one.startsWith("v1,") && sameSecret(one.slice(3), right))) return no(WRONG)
    return { ok: true, event: word(field(r.body, "type")), delivery: id }
  },
}

const stripe: WebhookVerifier = {
  id: "stripe",
  name: "Stripe",
  setup: "In Workbench: Webhooks, Add destination. Paste the address, then bring its signing secret (whsec_…) back here.",
  secretFrom: "service",
  verify: (r) => {
    const parts = (r.headers.get("stripe-signature") ?? "").split(",").map((one) => one.trim().split("=") as [string, string])
    const stamp = parts.find(([key]) => key === "t")?.[1] ?? ""
    const given = parts.filter(([key]) => key === "v1").map(([, value]) => value ?? "")
    if (!stamp || !given.length) return no("no Stripe-Signature header")
    if (!stamped(stamp, r.now)) return no(OLD)
    const right = hex(r, `${stamp}.`)
    if (!given.some((one) => sameSecret(one, right))) return no(WRONG)
    return { ok: true, event: word(field(r.body, "type")), delivery: word(field(r.body, "id")) }
  },
}

const slack: WebhookVerifier = {
  id: "slack",
  name: "Slack",
  setup: "The secret is your app's Signing Secret, under Basic Information. The address goes in Event Subscriptions.",
  secretFrom: "service",
  verify: (r) => {
    const stamp = r.headers.get("x-slack-request-timestamp") ?? ""
    const given = r.headers.get("x-slack-signature") ?? ""
    if (!stamp || !given) return no("no X-Slack-Signature and X-Slack-Request-Timestamp headers")
    if (!stamped(stamp, r.now)) return no(OLD)
    if (!sameSecret(given, `v0=${hex(r, `v0:${stamp}:`)}`)) return no(WRONG)
    const type = word(field(r.body, "type"))
    // Asked once, when the address is given to Slack.
    if (type === "url_verification") return { ok: true, event: type, reply: { challenge: word(field(r.body, "challenge")) } }
    return { ok: true, event: word(field(field(r.body, "event"), "type")) || type || word(field(r.body, "command")), delivery: word(field(r.body, "event_id")) || word(field(r.body, "trigger_id")) }
  },
}

/** An HMAC in a header the webhook names, for a service that has no verifier: hex or base64, with `sha256=` or without. */
const hmac: WebhookVerifier = {
  id: "hmac",
  name: "HMAC-SHA256 of the body",
  setup: "The service signs the body with the secret. Its signature goes in the header named here (X-Signature without one).",
  takesHeader: true,
  verify: (r) => {
    const name = r.header || "X-Signature"
    const given = r.headers.get(name)?.trim().replace(/^sha256=/i, "")
    if (!given) return no(`no ${name} header`)
    const right = hex(r)
    if (!sameSecret(given.toLowerCase(), right) && !sameSecret(given, Buffer.from(right, "hex").toString("base64"))) return no(WRONG)
    return { ok: true, event: commonEvent(r), delivery: commonDelivery(r) }
  },
}

export const VERIFIERS: ReadonlyArray<WebhookVerifier> = [token, githubWithPing, linear, standard, stripe, slack, hmac]
