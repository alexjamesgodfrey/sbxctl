/**
 * Whether a request to a webhook is from the service it was made for: each scheme is how some
 * services sign what they send (or, for `token`, the secret itself in a header). Also what the
 * request says of itself: which delivery it is, so that one sent twice is acted on once, and which event.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto"

export const SCHEMES = ["token", "github", "standard", "stripe", "slack", "hmac"] as const
export type Scheme = (typeof SCHEMES)[number]

/** For a scheme that signs the time too: how old a request may be. */
const TOLERANCE_SECONDS = 300

export type Verified =
  | { readonly ok: false; readonly why: string }
  | { readonly ok: true; readonly event: string; readonly delivery?: string; readonly ping?: boolean; readonly challenge?: string }

export interface WebhookRequest {
  readonly scheme: Scheme
  /** For `token` and `hmac`: the header the secret or the signature is in, where it is not the usual one. */
  readonly header: string
  readonly secret: string
  readonly headers: Headers
  readonly raw: Buffer
  readonly body: unknown
  /** Epoch milliseconds. */
  readonly now: number
}

// Both sides hashed first, so that neither their length nor where they differ shows in the time it takes.
const same = (a: string, b: string) => timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest())
const field = (value: unknown, key: string): unknown => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>)[key] : undefined)
const word = (value: unknown): string => (typeof value === "string" ? value : "")
const line = (value: string, max: number) => value.replace(/\p{Cc}/gu, " ").trim().slice(0, max)

const no = (why: string): Verified => ({ ok: false, why })
const WRONG = "the signature does not match: the secret is not the one this webhook has, or the body was changed on the way"

const yes = (event: string, delivery: string, more: { ping?: boolean; challenge?: string } = {}): Verified => {
  const id = line(delivery, 200)
  return { ok: true, event: line(event, 200), ...(id ? { delivery: id } : {}), ...more }
}

const fresh = (stamp: string, now: number) => /^\d{1,12}$/.test(stamp) && Math.abs(now / 1000 - Number(stamp)) <= TOLERANCE_SECONDS
const OLD = `the request's timestamp is more than ${TOLERANCE_SECONDS / 60} minutes off: it is an old one sent again, or a clock is wrong`

/** The event of a service with no scheme of its own, by the headers and fields that commonly say it. */
const commonEvent = (h: Headers, body: unknown) =>
  h.get("x-event") ?? h.get("x-event-type") ?? h.get("x-github-event") ?? h.get("x-gitlab-event") ?? h.get("linear-event") ?? (word(field(body, "event")) || word(field(body, "type")))
const commonDelivery = (h: Headers) =>
  h.get("idempotency-key") ?? h.get("x-delivery-id") ?? h.get("webhook-id") ?? h.get("x-github-delivery") ?? h.get("x-gitlab-event-uuid") ?? h.get("linear-delivery") ?? ""

export const verifyWebhook = (r: WebhookRequest): Verified => {
  const h = r.headers
  const hex = (...parts: Array<string | Buffer>) => {
    const mac = createHmac("sha256", r.secret)
    for (const part of parts) mac.update(part)
    return mac.digest("hex")
  }
  switch (r.scheme) {
    case "token": {
      const given = r.header ? h.get(r.header) : (h.get("x-sbx-token") ?? h.get("authorization"))
      if (!given) return no(r.header ? `no ${r.header} header` : "no secret: it goes in `Authorization: Bearer SECRET` or `X-Sbx-Token: SECRET`")
      if (!same(given.replace(/^Bearer\s+/i, "").trim(), r.secret)) return no("the secret is not the one this webhook has")
      return yes(commonEvent(h, r.body), commonDelivery(h))
    }
    case "github": {
      const given = h.get("x-hub-signature-256")
      if (!given) return no("no X-Hub-Signature-256 header: give GitHub the webhook's secret")
      if (!same(given, `sha256=${hex(r.raw)}`)) return no(WRONG)
      const event = h.get("x-github-event") ?? ""
      const action = word(field(r.body, "action"))
      return yes(action ? `${event}.${action}` : event, h.get("x-github-delivery") ?? "", event === "ping" ? { ping: true } : {})
    }
    case "standard": {
      // Standard Webhooks (standardwebhooks.com), which Svix, Clerk and others send, some by the older header names.
      const of = (name: string) => h.get(`webhook-${name}`) ?? h.get(`svix-${name}`) ?? ""
      const [id, stamp, given] = [of("id"), of("timestamp"), of("signature")]
      if (!id || !stamp || !given) return no("no webhook-id, webhook-timestamp and webhook-signature headers")
      if (!fresh(stamp, r.now)) return no(OLD)
      const want = createHmac("sha256", Buffer.from(r.secret.replace(/^whsec_/, ""), "base64")).update(`${id}.${stamp}.`).update(r.raw).digest("base64")
      if (!given.split(" ").some((one) => one.startsWith("v1,") && same(one.slice(3), want))) return no(WRONG)
      return yes(word(field(r.body, "type")), id)
    }
    case "stripe": {
      const parts = (h.get("stripe-signature") ?? "").split(",").map((one) => one.trim().split("=") as [string, string])
      const stamp = parts.find(([key]) => key === "t")?.[1] ?? ""
      const given = parts.filter(([key]) => key === "v1").map(([, value]) => value ?? "")
      if (!stamp || !given.length) return no("no Stripe-Signature header")
      if (!fresh(stamp, r.now)) return no(OLD)
      const want = hex(`${stamp}.`, r.raw)
      if (!given.some((one) => same(one, want))) return no(WRONG)
      return yes(word(field(r.body, "type")), word(field(r.body, "id")))
    }
    case "slack": {
      const stamp = h.get("x-slack-request-timestamp") ?? ""
      const given = h.get("x-slack-signature") ?? ""
      if (!stamp || !given) return no("no X-Slack-Signature and X-Slack-Request-Timestamp headers")
      if (!fresh(stamp, r.now)) return no(OLD)
      if (!same(given, `v0=${hex(`v0:${stamp}:`, r.raw)}`)) return no(WRONG)
      const type = word(field(r.body, "type"))
      if (type === "url_verification") return yes(type, "", { challenge: word(field(r.body, "challenge")) })
      return yes(word(field(field(r.body, "event"), "type")) || type || word(field(r.body, "command")), word(field(r.body, "event_id")) || word(field(r.body, "trigger_id")))
    }
    case "hmac": {
      const name = r.header || "x-signature"
      const given = h.get(name)?.trim().replace(/^sha256=/i, "")
      if (!given) return no(`no ${name} header`)
      const want = hex(r.raw)
      if (!same(given.toLowerCase(), want) && !same(given, Buffer.from(want, "hex").toString("base64"))) return no(WRONG)
      return yes(commonEvent(h, r.body), commonDelivery(h))
    }
  }
}
