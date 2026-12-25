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
const oldAfter = (seconds = TOLERANCE_SECONDS) => `the request's timestamp is more than ${seconds % 60 ? `${seconds} seconds` : `${seconds / 60} minutes`} off: it is an old one sent again, or a clock is wrong`
const OLD = oldAfter()
const fresh = (seconds: number, now: number, within = TOLERANCE_SECONDS) => Number.isFinite(seconds) && Math.abs(now / 1000 - seconds) <= within
const stamped = (stamp: string, now: number, within?: number, unit: "s" | "ms" = "s") => /^\d{1,15}$/.test(stamp) && fresh(Number(stamp) / (unit === "ms" ? 1000 : 1), now, within)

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
  /** For a service that signs the time too, which keeps an old request from being sent again. */
  readonly timed?: {
    /** The signature (or several: any may be right) and the time out of the headers, both as they were sent. */
    readonly read: (headers: Headers) => { readonly signature: string | ReadonlyArray<string>; readonly timestamp: string } | undefined
    /** What is signed before the body: (timestamp) => `${timestamp}.` */
    readonly before: (timestamp: string) => string
    /** The headers for a signature and a time: `read` the other way round. */
    readonly write: (signature: string, timestamp: string) => Readonly<Record<string, string>>
    /** What the time is in: epoch seconds (the default) or milliseconds. */
    readonly unit?: "s" | "ms"
    /** Default 300, either way. */
    readonly maxAgeSeconds?: number
  }
  /** Who makes the secret. Default "sbx". */
  readonly secretFrom?: "sbx" | "service"
  readonly events?: Readonly<Record<string, string>>
  /** Which event it is, and which delivery, so that one sent twice is acted on once. Default: by the headers and fields that commonly say. */
  readonly event?: (request: WebhookRequest) => string | undefined
  readonly delivery?: (request: WebhookRequest) => string | undefined
  /** Headers and a body that `event` and `delivery` read these from, for `sbx webhook test --event`. Default: the common ones. */
  readonly say?: (event: string, delivery: string, body: unknown, now: number) => { readonly headers?: Readonly<Record<string, string>>; readonly body?: unknown }
  /** Another look at a request whose signature is right: why it is refused, or undefined. */
  readonly refuse?: (request: WebhookRequest) => string | undefined
  /** An answer to one whose signature is right that asks for no more than that (a handshake), or undefined. */
  readonly reply?: (request: WebhookRequest) => Readonly<Record<string, unknown>> | undefined
}

const digestOf = (secret: string, before: string, raw: Buffer | string, encoding: "hex" | "base64" = "hex") => createHmac("sha256", secret).update(before).update(raw).digest(encoding)
const commonly = (event: string, delivery: string) => ({ headers: { "x-event": event, "idempotency-key": delivery } })
/** A body that says this `action`, whatever a saved one said, for a service whose event is a header and that. */
const withAction = (event: string, body: unknown): { name: string; body: unknown } => {
  const at = event.indexOf(".")
  if (at < 0) return { name: event, body }
  const given = typeof body === "object" && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {}
  return { name: event.slice(0, at), body: { ...given, action: event.slice(at + 1) } }
}

/** A service that signs with HMAC-SHA256: of the body, or (`timed`) of the time and the body. */
export const hmacVerifier = (options: HmacVerifierOptions): WebhookVerifier => {
  const { timed, prefix = "" } = options
  return {
    id: options.id,
    name: options.name,
    setup: options.setup ?? `Give ${options.name} the address and the secret.`,
    ...(options.secretFrom ? { secretFrom: options.secretFrom } : {}),
    ...(options.events ? { events: options.events } : {}),
    verify: (r) => {
      // Anyone can sign with an empty one.
      if (!r.secret) return no("this webhook has no secret")
      const plain = r.headers.get(options.header)?.trim()
      const found = timed ? timed.read(r.headers) : plain ? { signature: plain, timestamp: "" } : undefined
      if (!found) return no(`no ${options.header} header${timed ? " as it should be" : ""}`)
      if (timed && !stamped(found.timestamp, r.now, timed.maxAgeSeconds, timed.unit)) return no(oldAfter(timed.maxAgeSeconds))
      const right = `${prefix}${digestOf(r.secret, timed ? timed.before(found.timestamp) : "", r.raw, options.encoding)}`
      if (![found.signature].flat().some((one) => sameSecret(one, right))) return no(WRONG)
      const why = options.refuse?.(r)
      if (why) return no(why)
      const reply = options.reply?.(r)
      return { ok: true, event: (options.event ?? commonEvent)(r), delivery: (options.delivery ?? commonDelivery)(r), ...(reply ? { reply } : {}) }
    },
    send: (r) => {
      const said = (options.say ?? commonly)(r.event, r.delivery, r.body, r.now) as { headers?: Record<string, string>; body?: unknown }
      const raw = JSON.stringify(said.body === undefined ? r.body : said.body)
      const timestamp = String(timed?.unit === "ms" ? r.now : Math.floor(r.now / 1000))
      const signature = `${prefix}${digestOf(r.secret, timed ? timed.before(timestamp) : "", raw, options.encoding)}`
      return { raw, headers: { ...said.headers, ...(timed ? timed.write(signature, timestamp) : { [options.header]: signature }) } }
    },
  }
}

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
  send: (r) => ({ raw: JSON.stringify(r.body), headers: { ...commonly(r.event, r.delivery).headers, [r.header || "x-sbx-token"]: r.secret } }),
}

const github: WebhookVerifier = hmacVerifier({
  id: "github",
  name: "GitHub",
  setup: "In the repository: Settings, Webhooks, Add webhook. Paste the address and the secret, choose application/json, and under \"Let me select individual events\" tick the ones it takes.",
  header: "X-Hub-Signature-256",
  prefix: "sha256=",
  events: {
    push: "commits pushed (tick Pushes)",
    "pull_request.opened": "a pull request opened (Pull requests)",
    "pull_request.synchronize": "new commits on a pull request (Pull requests)",
    "pull_request.closed": "closed or merged: body.pull_request.merged says which (Pull requests)",
    "issues.opened": "an issue opened (Issues)",
    "issue_comment.created": "a comment on an issue or a pull request (Issue comments)",
    "workflow_run.completed": "a workflow ended: body.workflow_run.conclusion (Workflow runs)",
    deployment_status: "a deployment moved on: ended when body.deployment_status.state is success, failure or error (Deployment statuses, not Deployments)",
    "release.published": "a release published (Releases)",
  },
  event: ({ headers, body }) => {
    const event = headers.get("x-github-event") ?? ""
    const action = word(field(body, "action"))
    return action ? `${event}.${action}` : event
  },
  delivery: ({ headers }) => headers.get("x-github-delivery") ?? undefined,
  say: (event, delivery, given) => {
    const { name, body } = withAction(event, given)
    return { headers: { "x-github-event": name, "x-github-delivery": delivery }, body }
  },
  // Its hello, once, when the webhook is made there.
  reply: ({ headers }) => (headers.get("x-github-event") === "ping" ? { status: "pong" } : undefined),
})

const linear: WebhookVerifier = hmacVerifier({
  id: "linear",
  name: "Linear",
  setup: "In Linear, as a workspace admin: Settings, API, New webhook. Paste the address, tick Issues (or Comments ...) and the teams, then bring its signing secret back here.",
  header: "Linear-Signature",
  secretFrom: "service",
  events: { "Issue.create": "an issue made: body.data.identifier, title, description", "Issue.update": "an issue changed: body.updatedFrom has what it was", "Comment.create": "a comment made: body.data.body" },
  event: ({ headers, body }) => {
    const event = headers.get("linear-event") ?? word(field(body, "type"))
    const action = word(field(body, "action"))
    return action ? `${event}.${action}` : event
  },
  delivery: ({ headers }) => headers.get("linear-delivery") ?? undefined,
  say: (event, delivery, given, now) => {
    const { name, body } = withAction(event, given)
    return { headers: { "linear-event": name, "linear-delivery": delivery }, body: { ...(body as object), type: name, webhookTimestamp: now } }
  },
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
  send: (r) => {
    const raw = JSON.stringify({ ...(typeof r.body === "object" ? r.body : {}), type: r.event })
    const stamp = String(Math.floor(r.now / 1000))
    const signature = createHmac("sha256", Buffer.from(r.secret.replace(/^whsec_/, ""), "base64")).update(`${r.delivery}.${stamp}.${raw}`).digest("base64")
    return { raw, headers: { "webhook-id": r.delivery, "webhook-timestamp": stamp, "webhook-signature": `v1,${signature}` } }
  },
}

const stripe: WebhookVerifier = hmacVerifier({
  id: "stripe",
  name: "Stripe",
  setup: "In Workbench: Webhooks, Add destination. Choose the events, paste the address, then bring its signing secret (whsec_…) back here.",
  header: "Stripe-Signature",
  secretFrom: "service",
  events: { "invoice.paid": "an invoice paid: body.data.object", "checkout.session.completed": "a checkout done", "customer.subscription.deleted": "a subscription ended" },
  timed: {
    read: (headers) => {
      const parts = (headers.get("stripe-signature") ?? "").split(",").map((one) => one.trim().split("="))
      const timestamp = parts.find(([key]) => key === "t")?.[1]
      const signature = parts.filter(([key]) => key === "v1").map(([, value]) => value ?? "")
      return timestamp && signature.length ? { signature, timestamp } : undefined
    },
    before: (timestamp) => `${timestamp}.`,
    write: (signature, timestamp) => ({ "stripe-signature": `t=${timestamp},v1=${signature}` }),
  },
  event: ({ body }) => word(field(body, "type")),
  delivery: ({ body }) => word(field(body, "id")),
  say: (event, delivery, body) => ({ body: { ...(typeof body === "object" ? body : {}), id: delivery, type: event } }),
})

const slack: WebhookVerifier = hmacVerifier({
  id: "slack",
  name: "Slack",
  setup: "The secret is your app's Signing Secret, under Basic Information. The address goes in Event Subscriptions, with the events the app takes.",
  header: "X-Slack-Signature",
  prefix: "v0=",
  secretFrom: "service",
  events: { app_mention: "the app was mentioned: body.event.text", message: "a message where the app is: body.event" },
  timed: {
    read: (headers) => {
      const [signature, timestamp] = [headers.get("x-slack-signature"), headers.get("x-slack-request-timestamp")]
      return signature && timestamp ? { signature, timestamp } : undefined
    },
    before: (timestamp) => `v0:${timestamp}:`,
    write: (signature, timestamp) => ({ "x-slack-signature": signature, "x-slack-request-timestamp": timestamp }),
  },
  event: ({ body }) => word(field(field(body, "event"), "type")) || word(field(body, "type")) || word(field(body, "command")),
  delivery: ({ body }) => word(field(body, "event_id")) || word(field(body, "trigger_id")),
  say: (event, delivery, body) => ({ body: { type: "event_callback", ...(typeof body === "object" ? body : {}), event: { ...((field(body, "event") as object | undefined) ?? {}), type: event }, event_id: delivery } }),
  // Asked once, when the address is given to Slack.
  reply: ({ body }) => (field(body, "type") === "url_verification" ? { challenge: word(field(body, "challenge")) } : undefined),
})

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
    const right = digestOf(r.secret, "", r.raw)
    if (!sameSecret(given.toLowerCase(), right) && !sameSecret(given, Buffer.from(right, "hex").toString("base64"))) return no(WRONG)
    return { ok: true, event: commonEvent(r), delivery: commonDelivery(r) }
  },
  send: (r) => {
    const raw = JSON.stringify(r.body)
    return { raw, headers: { ...commonly(r.event, r.delivery).headers, [r.header || "X-Signature"]: digestOf(r.secret, "", raw) } }
  },
}

export const VERIFIERS: ReadonlyArray<WebhookVerifier> = [token, github, linear, standard, stripe, slack, hmac]

/** A request's body as a verifier and a webhook's command see it: JSON, a form's fields, or text. Throws when it is not UTF-8. */
export const webhookBody = (raw: Buffer, type = ""): unknown => {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(raw)
  const json = (from: string): { readonly value: unknown } | undefined => {
    try {
      return { value: JSON.parse(from) }
    } catch {
      return undefined
    }
  }
  // `curl -d '{...}'` calls what it sends a form, whatever it is.
  const looks = /^\s*[[{]/.test(text) ? json(text) : undefined
  if (looks) return looks.value
  if (/^application\/x-www-form-urlencoded/i.test(type)) {
    const form = Object.fromEntries(new URLSearchParams(text))
    // GitHub's (and Slack's) form: the JSON document in one field.
    return (typeof form.payload === "string" ? json(form.payload) : undefined)?.value ?? form
  }
  const other = json(text)
  return other ? other.value : text
}

/** What a verifier says of a request, for a plugin's tests: `raw` is the body as it is sent. */
export const checkWebhook = async (
  verifier: WebhookVerifier,
  request: { readonly secret: string; readonly headers: Readonly<Record<string, string>>; readonly raw: string; readonly header?: string; readonly now?: number },
): Promise<WebhookVerdict> => {
  const headers = new Headers(request.headers)
  const raw = Buffer.from(request.raw)
  return verifier.verify({ secret: request.secret, header: request.header ?? "", headers, raw, body: webhookBody(raw, headers.get("content-type") ?? ""), now: request.now ?? Date.now() })
}
