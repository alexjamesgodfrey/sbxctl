/**
 * Webhooks (src/control/webhooks.ts): a service's signed request to the control plane wakes a
 * sandbox or starts a run. The control plane is the real one on a loopback port, with a provider
 * in memory; the services are stand-ins that sign as the real ones do. The schemes are held to
 * the examples GitHub, Slack and Standard Webhooks publish.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { createHmac } from "node:crypto"
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { oidc } from "../src/auth/oidc.ts"
import { serve } from "../src/control/server.ts"
import { verifyWebhook, type Scheme } from "../src/control/webhook-verify.ts"
import { MAX_WEBHOOK_BYTES, openWebhooks, wants, webhookWorker, type Webhook, type WebhookActor } from "../src/control/webhooks.ts"
import { rootFromInput } from "../src/core/config.ts"
import { Store } from "../src/core/state.ts"
import { fileState } from "../src/state/file.ts"
import { defaultExec, fakeProvider, type ExecScript } from "./fake-provider.ts"
import { testIssuer } from "./issuer.ts"
import { peopleOf } from "./people.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-webhooks-")))
const issuer = await testIssuer()
afterAll(() => {
  issuer.stop()
  rmSync(TMP, { recursive: true, force: true })
})

const until = async <A>(look: () => A | Promise<A>, what: string, ms = 8_000): Promise<NonNullable<A>> => {
  for (const end = Date.now() + ms; Date.now() < end; await Bun.sleep(15)) {
    const found = await look()
    if (found) return found as NonNullable<A>
  }
  throw new Error(`timed out waiting for ${what}`)
}

// ---------------------------------------------------------------- the schemes

describe("a request is checked as its service signs", () => {
  const check = (scheme: Scheme, secret: string, raw: string, headers: Record<string, string>, more: { header?: string; now?: number } = {}) => {
    let body: unknown = raw
    try {
      body = JSON.parse(raw)
    } catch {}
    return verifyWebhook({ scheme, header: more.header ?? "", secret, headers: new Headers(headers), raw: Buffer.from(raw), body, now: more.now ?? Date.now() })
  }

  test("GitHub, by its own documentation's example", () => {
    const headers = { "x-hub-signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "x-github-event": "push", "x-github-delivery": "guid-1" }
    const secret = "It's a Secret to Everybody"
    expect(check("github", secret, "Hello, World!", headers)).toEqual({ ok: true, event: "push", delivery: "guid-1" })
    expect(check("github", secret, "Hello, World?", headers).ok).toBe(false)
    expect(check("github", "another", "Hello, World!", headers).ok).toBe(false)
    expect(check("github", secret, "Hello, World!", { "x-github-event": "push" }).ok).toBe(false)
  })

  test("Slack, by its own documentation's example, and not an old request", () => {
    const raw =
      "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
    const headers = { "x-slack-request-timestamp": "1531420618", "x-slack-signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503" }
    const secret = "8f742231b10e8888abcd99yyyzzz85a5"
    expect(check("slack", secret, raw, headers, { now: 1531420618_000 }).ok).toBe(true)
    expect(check("slack", secret, raw, headers, { now: 1531420618_000 + 301_000 })).toMatchObject({ ok: false, why: expect.stringContaining("timestamp") })
  })

  test("Standard Webhooks, by its specification's example, also by Svix's header names", () => {
    const raw = '{"test": 2432232314}'
    const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    const signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
    for (const prefix of ["webhook", "svix"]) {
      const headers = { [`${prefix}-id`]: "msg_p5jXN8AQM9LWM0D4loKWxJek", [`${prefix}-timestamp`]: "1614265330", [`${prefix}-signature`]: `v1,bm90aGluZw== ${signature}` }
      expect(check("standard", secret, raw, headers, { now: 1614265330_000 })).toEqual({ ok: true, event: "", delivery: "msg_p5jXN8AQM9LWM0D4loKWxJek" })
      expect(check("standard", secret, raw, headers).ok).toBe(false)
    }
  })

  test("Stripe: any of its signatures, over the time and the body", () => {
    const raw = '{"id":"evt_1","type":"invoice.paid"}'
    const at = Math.floor(Date.now() / 1000)
    const good = createHmac("sha256", "whsec_stripe_secret").update(`${at}.${raw}`).digest("hex")
    expect(check("stripe", "whsec_stripe_secret", raw, { "stripe-signature": `t=${at},v1=${"0".repeat(64)},v1=${good},v0=x` })).toEqual({ ok: true, event: "invoice.paid", delivery: "evt_1" })
    // The time is signed too: a newer one does not make an old request new.
    expect(check("stripe", "whsec_stripe_secret", raw, { "stripe-signature": `t=${at + 1},v1=${good}` }).ok).toBe(false)
  })

  test("a token, in the usual headers or in one of the service's own", () => {
    expect(check("token", "s3cret-s3cret-s3cret", "{}", { authorization: "Bearer s3cret-s3cret-s3cret" }).ok).toBe(true)
    expect(check("token", "s3cret-s3cret-s3cret", '{"event":"built"}', { "x-sbx-token": "s3cret-s3cret-s3cret", "idempotency-key": "k" })).toEqual({ ok: true, event: "built", delivery: "k" })
    expect(check("token", "s3cret-s3cret-s3cret", "{}", { "x-gitlab-token": "s3cret-s3cret-s3cret", "x-gitlab-event": "Push Hook" }, { header: "X-Gitlab-Token" })).toMatchObject({ ok: true, event: "Push Hook" })
    // With a header of its own, only there.
    expect(check("token", "s3cret-s3cret-s3cret", "{}", { authorization: "Bearer s3cret-s3cret-s3cret" }, { header: "X-Gitlab-Token" }).ok).toBe(false)
    for (const given of ["", "Bearer ", "Bearer s3cret", "Bearer s3cret-s3cret-s3creT"]) expect(check("token", "s3cret-s3cret-s3cret", "{}", { authorization: given }).ok, given).toBe(false)
  })

  test("an HMAC of the body in a header, in hex or base64", () => {
    const mac = createHmac("sha256", "linear-secret-linear").update('{"type":"Issue"}')
    const digest = mac.digest()
    for (const given of [digest.toString("hex"), `sha256=${digest.toString("hex")}`, digest.toString("base64")]) {
      expect(check("hmac", "linear-secret-linear", '{"type":"Issue"}', { "linear-signature": given }, { header: "Linear-Signature" }), given).toMatchObject({ ok: true, event: "Issue" })
    }
    expect(check("hmac", "linear-secret-linear", '{"type":"issue"}', { "linear-signature": digest.toString("hex") }, { header: "Linear-Signature" }).ok).toBe(false)
  })

  test("an event's name is all of its kind, or that one", () => {
    expect(wants([], "anything")).toBe(true)
    expect(wants(["pull_request"], "pull_request.opened")).toBe(true)
    expect(wants(["pull_request.opened"], "pull_request.closed")).toBe(false)
    expect(wants(["pull"], "pull_request")).toBe(false)
  })
})

// ---------------------------------------------------------------- what is done, in which order

describe("what arrives is done", () => {
  const add = (hooks: ReturnType<typeof openWebhooks>, more: Partial<Webhook> = {}) =>
    hooks.add({ profile: "team", name: "one", person: "ada", email: "ada@example.com", subject: "user-ada", action: "wake", sandbox: "api", command: "", timeoutMinutes: 15, verify: "token", header: "", events: [], enabled: true, ...more }, "a-secret-of-some-length")
  const open = (path = ":memory:") => openWebhooks(path, () => "a signing key of the control plane")
  const done = { exit: 0, stdout: "", stderr: "", document: null }
  const actor = (more: Partial<WebhookActor>): WebhookActor => ({ execute: async () => done, has: async () => true, submit: () => ({ id: "run-1" }), run: () => ({ status: "running", error: null }), ...more })

  test("one at a time for a sandbox, in order; another sandbox's does not wait", async () => {
    const hooks = open()
    const [api, web] = [add(hooks), add(hooks, { name: "two", sandbox: "web" })]
    for (const key of ["a", "b"]) hooks.accept(api, key, key, "{}")
    hooks.accept(web, "c", "c", "{}")
    const began: string[] = []
    let release = () => {}
    const held = new Promise<void>((ready) => (release = ready))
    const worker = webhookWorker({ hooks: () => hooks, say: () => {}, everyMs: 10, actor: async () => actor({ execute: async (argv) => (began.push(argv[1]!), argv[1] === "api" && began.length <= 2 ? await held : undefined, done) }) })
    await until(() => began.length === 2, "the first of each")
    await Bun.sleep(60)
    expect(began.sort()).toEqual(["api", "web"])
    release()
    await until(() => hooks.deliveries(api.id, 9).every((one) => one.status === "succeeded"), "the second")
    expect(began.filter((one) => one === "api")).toHaveLength(2)
    worker.stop()
  })

  test("a sandbox someone is changing is tried again; another failure is not", async () => {
    const hooks = open()
    const hook = add(hooks)
    let tries = 0
    hooks.accept(hook, "a", "", "{}")
    const worker = webhookWorker({
      hooks: () => hooks, say: () => {}, everyMs: 10, busyEveryMs: 5,
      actor: async () => actor({ execute: async () => (++tries < 3 ? { ...done, exit: 1, stderr: "sbx: api is busy: bo is waking it (for 2s now). Try again shortly" } : tries === 3 ? done : { ...done, exit: 1, stderr: "sbx: the provider said no" }) }),
    })
    await until(() => hooks.deliveries(hook.id, 1)[0]!.status === "succeeded", "the wake")
    expect(tries).toBe(3)
    hooks.accept(hook, "b", "", "{}")
    await until(() => hooks.deliveries(hook.id, 1)[0]!.status === "failed", "the failure")
    await Bun.sleep(40)
    expect(tries).toBe(4)
    expect(hooks.deliveries(hook.id, 1)[0]!.error).toBe("the provider said no")
    worker.stop()
  })

  test("after a restart a wake is done, a command that was under way is not run twice, and a run is followed", async () => {
    const path = join(TMP, "restart.sqlite")
    const before = open(path)
    const wake = add(before)
    const command = add(before, { name: "two", sandbox: "web", command: "deploy" })
    const run = add(before, { name: "three", action: "run", sandbox: "" })
    const ids = [wake, command, run].map((hook) => (before.accept(hook, "k", "", "{}") as { id: string }).id)
    for (const id of ids) before.begin(id)
    before.submitted(ids[2]!, "run-9")
    before.close()
    const hooks = open(path)
    const ran: string[][] = []
    const worker = webhookWorker({ hooks: () => hooks, say: () => {}, everyMs: 10, actor: async () => actor({ execute: async (argv) => (ran.push(argv), done), run: (id) => ({ status: id === "run-9" ? "succeeded" : "failed", error: null }) }) })
    await until(() => ids.every((id) => !["queued", "running"].includes(hooks.delivery(id)!.status)), "all three")
    expect(ids.map((id) => hooks.delivery(id)!.status)).toEqual(["succeeded", "failed", "succeeded"])
    expect(hooks.delivery(ids[1]!)!.error).toContain("restarted")
    expect(ran.map((argv) => argv.slice(0, 2))).toEqual([["up", "api"]])
    worker.stop()
    hooks.close()
  })

  test("a command whose exec is sent a second time, its answer lost, is run once", async () => {
    const hooks = open()
    const count = join(TMP, "count")
    const hook = add(hooks, { command: `echo ran >> ${count}; cat "$SBX_INPUT" >> ${count}` })
    const { id } = hooks.accept(hook, "k", "push", '{"n":1}') as { id: string }
    const sent = async (argv: string[], stdin: string) => {
      const child = Bun.spawn(argv.slice(argv.indexOf("--") + 1), { env: { ...process.env, TMPDIR: TMP }, stdin: new Blob([stdin]), stdout: "pipe", stderr: "pipe" })
      const [stdout, stderr] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()])
      return { ...done, exit: await child.exited, stdout, stderr }
    }
    const worker = webhookWorker({ hooks: () => hooks, say: () => {}, everyMs: 10, actor: async () => actor({ execute: async (argv, stdin) => (argv[0] === "up" ? done : (await sent(argv, stdin!), sent(argv, stdin!))) }) })
    await until(() => hooks.delivery(id)!.status === "failed", "the end")
    expect(readFileSync(count, "utf8")).toBe('ran\n{"n":1}')
    expect(hooks.delivery(id)!.error).toContain("started once")
    worker.stop()
  })

  test("the same request twice is one, unless it failed; too many waiting are refused; a secret is not in the file", () => {
    const path = join(TMP, "kept.sqlite")
    const hooks = open(path)
    const hook = add(hooks)
    const first = hooks.accept(hook, "k", "push", "{}") as { id: string }
    expect(hooks.accept(hook, "k", "push", "{}")).toMatchObject({ id: first.id, duplicate: true })
    hooks.begin(first.id)
    hooks.end(first.id, "failed", "no")
    expect(hooks.accept(hook, "k", "push", "{}")).toMatchObject({ duplicate: false })
    for (let i = 0; i < 99; i++) hooks.accept(hook, `n${i}`, "", "{}")
    expect(hooks.accept(hook, "more", "", "{}")).toBe("full")
    expect(hooks.secretOf(hook.id)).toBe("a-secret-of-some-length")
    hooks.db.exec("PRAGMA wal_checkpoint(TRUNCATE)")
    expect(readFileSync(path).includes("a-secret-of-some-length")).toBe(false)
    expect(() => openWebhooks(path, () => "the key of another control plane").secretOf(hook.id)).toThrow()
    hooks.close()
  })
})

test("a profile's webhooks take its new name or go with it, and a merged person's are the other's", () => {
  const hooks = openWebhooks(":memory:", () => "a signing key of the control plane")
  const add = (profile: string, name: string, person: string) =>
    hooks.add({ profile, name, person, email: `${person}@example.com`, subject: "", action: "run", sandbox: "", command: "", timeoutMinutes: 15, verify: "token", header: "", events: [], enabled: true }, "a-secret-of-some-length")
  const [one, two] = [add("team", "one", "ada"), add("team", "two", "bo")]
  add("other", "one", "bo")
  expect(hooks.renameProfile("team", "crew")).toBe(2)
  expect(hooks.byId(one.id)).toMatchObject({ profile: "crew", name: "one" })
  expect(hooks.countOf("bo")).toBe(2)
  expect(hooks.renamePerson("bo", "ada")).toBe(2)
  expect(hooks.byId(two.id)!.person).toBe("ada")
  hooks.accept(one, "k", "", "{}")
  expect(hooks.removeProfile("crew")).toBe(2)
  expect(hooks.byId(one.id)).toBeUndefined()
  expect(hooks.waiting()).toEqual([])
  expect(hooks.list("other")).toHaveLength(1)
  hooks.close()
})

// ---------------------------------------------------------------- the control plane

describe("the control plane", () => {
  const stops: Array<() => unknown> = []
  afterEach(async () => {
    for (const stop of stops.splice(0)) await stop()
  })
  let worlds = 0

  const world = async (exec: ExecScript = defaultExec) => {
    const dir = join(TMP, `world-${++worlds}`)
    const provider = fakeProvider({ exec })
    const people = peopleOf({ ada: { admin: true }, bo: {}, cy: {} })
    const auth = oidc({ issuer: issuer.origin, clientId: "sbx", people })
    const profile = { provider: provider.definition, auth }
    const root = rootFromInput(join(dir, "sbxctl.config.ts"), {
      defaultProfile: "team",
      profiles: {
        team: { ...profile, state: fileState({ path: join(dir, "team.db") }), endpoint: { command: "echo hi", concurrency: 1, retentionDays: 1, timeoutMinutes: 5, outputs: [], submitters: [], maxInputBytes: 65536 } },
        plain: { ...profile, state: fileState({ path: join(dir, "plain.db") }) },
      },
    })
    const store = new Store(join(dir, "store.db"))
    const said: string[] = []
    const served = serve({ root, host: "127.0.0.1", port: 0, say: (line) => said.push(line), store, inProcess: true, wakeEveryMs: 0, catalog: null, boardMemory: true, telemetrySecret: "webhooks-test-signing-key-0123456789", webhooksDb: join(dir, "webhooks.sqlite"), runsDb: join(dir, "runs.sqlite"), webhookEveryMs: 20 })
    stops.push(() => served.stop())
    const base = `http://127.0.0.1:${served.server.port}`
    const api = async (who: string, method: string, path: string, body?: unknown) => {
      const response = await fetch(base + path, { method, headers: { ...(await issuer.as(`${who}@example.com`)), "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
      return { status: response.status, body: (await response.json()) as any }
    }
    const sbx = async (who: string, ...argv: string[]) => (await api(who, "POST", "/v1/call", { profile: "team", argv })).body as { exit: number; stdout: string; stderr: string; document: any }
    const make = async (who: string, input: Record<string, unknown>, profileName = "team") => {
      const made = await api(who, "POST", `/v1/profiles/${profileName}/webhooks`, input)
      expect(made.status, JSON.stringify(made.body)).toBe(201)
      return made.body as { webhook: any; secret: string }
    }
    const github = (url: string, secret: string, event: string, body: unknown, delivery: string = crypto.randomUUID()) => {
      const raw = JSON.stringify(body)
      return fetch(url, { method: "POST", body: raw, headers: { "content-type": "application/json", "x-github-event": event, "x-github-delivery": delivery, "x-hub-signature-256": `sha256=${createHmac("sha256", secret).update(raw).digest("hex")}` } })
    }
    const deliveries = async (who: string, name: string) => (await api(who, "GET", `/v1/profiles/team/webhooks/${name}/deliveries`)).body.deliveries as any[]
    const over = (who: string, name: string) => until(async () => ((all) => (all.length && all.every((one) => !["queued", "running"].includes(one.status)) ? all : null))(await deliveries(who, name)), `${name}'s deliveries`)
    const statusOf = async (sandbox: string) => ((await sbx("ada", "ls", "--json")).document.sandboxes as any[]).find((one) => one.name === sandbox)?.status
    return { provider, base, api, sbx, make, github, deliveries, over, statusOf, said, people }
  }

  const asleep = async (w: Awaited<ReturnType<typeof world>>, name = "api") => {
    expect((await w.sbx("ada", "up", name, "--no-open", "--json")).exit).toBe(0)
    expect((await w.sbx("ada", "sleep", name, "--json")).exit).toBe(0)
    expect(await w.statusOf(name)).toBe("asleep")
  }

  test("a signed request wakes the sandbox and runs the command with the request; the same one again does nothing", async () => {
    const ran: Array<{ command: string; stdin?: string }> = []
    const w = await world((command, call) => (command.includes("SBX_INPUT") ? (ran.push({ command, stdin: call.stdin }), { stdout: "deployed 4f2a91c\n" }) : defaultExec(command, call)))
    await asleep(w)
    const { webhook, secret } = await w.make("ada", { name: "deploy", wake: "api", command: "./deploy.sh", verify: "github", event: ["push", "pull_request.opened"] })
    expect(webhook).toMatchObject({ name: "deploy", profile: "team", action: "wake", sandbox: "api", owner: "ada", enabled: true, lastDelivery: null })
    expect(webhook.url).toMatch(new RegExp(`^${w.base}/v1/hooks/[A-Za-z0-9_-]{32}$`))

    const answer = await w.github(webhook.url, secret, "push", { ref: "refs/heads/main" }, "guid-1")
    expect(answer.status).toBe(202)
    expect(await answer.json()).toMatchObject({ status: "queued", delivery: expect.any(String) })
    const [one] = await w.over("ada", "deploy")
    expect(one).toMatchObject({ event: "push", status: "succeeded", error: null, output: "deployed 4f2a91c" })
    expect(await w.statusOf("api")).toBe("awake")
    expect(ran).toHaveLength(1)
    expect(ran[0]!.command).toContain("./deploy.sh")
    const input = JSON.parse(ran[0]!.stdin!)
    expect(input).toMatchObject({ webhook: "deploy", delivery: "guid-1", event: "push", body: { ref: "refs/heads/main" }, headers: { "x-github-event": "push" } })
    expect(Object.keys(input.headers)).not.toContain("x-hub-signature-256")

    const again = await w.github(webhook.url, secret, "push", { ref: "refs/heads/main" }, "guid-1")
    expect(again.status).toBe(200)
    expect(await again.json()).toMatchObject({ duplicate: true, status: "succeeded" })
    // An event it does not take, and GitHub's ping: answered, and nothing done.
    expect(await (await w.github(webhook.url, secret, "issues", { action: "opened" })).json()).toMatchObject({ status: "ignored" })
    expect(await (await w.github(webhook.url, secret, "ping", { zen: "." })).json()).toMatchObject({ status: "pong" })
    await Bun.sleep(80)
    expect(ran).toHaveLength(1)
  })

  test("a request that is not the service's does nothing, and says nothing of the webhook", async () => {
    const w = await world()
    await asleep(w)
    const { webhook, secret } = await w.make("ada", { name: "deploy", wake: "api", verify: "github" })
    expect((await w.github(webhook.url, "wrong", "push", {})).status).toBe(401)
    expect((await fetch(webhook.url, { method: "POST", body: "{}" })).status).toBe(401)
    expect((await fetch(webhook.url)).status).toBe(405)
    expect((await fetch(`${w.base}/v1/hooks/${"x".repeat(32)}`, { method: "POST", body: "{}" })).status).toBe(404)
    expect((await fetch(`${w.base}/v1/hooks/short`, { method: "POST", body: "{}" })).status).toBe(404)
    expect((await fetch(webhook.url, { method: "POST", body: "x".repeat(MAX_WEBHOOK_BYTES + 1) })).status).toBe(413)
    expect(await w.deliveries("ada", "deploy")).toEqual([])
    expect(await w.statusOf("api")).toBe("asleep")
    const listed = (await w.api("ada", "GET", "/v1/profiles/team/webhooks")).body
    expect(listed.webhooks[0].lastRefused.why).toContain("X-Hub-Signature-256")
    expect(JSON.stringify(listed)).not.toContain(secret)
    // Paused: a good request is refused, so that the service sends it again.
    await w.api("ada", "PATCH", "/v1/profiles/team/webhooks/deploy", { pause: true })
    expect((await w.github(webhook.url, secret, "push", {})).status).toBe(403)
    await w.api("ada", "PATCH", "/v1/profiles/team/webhooks/deploy", { resume: true })
    expect((await w.github(webhook.url, secret, "push", {})).status).toBe(202)
    // A new secret ends the old one.
    const { secret: next } = (await w.api("ada", "PATCH", "/v1/profiles/team/webhooks/deploy", { newSecret: true })).body
    expect((await w.github(webhook.url, secret, "push", {})).status).toBe(401)
    expect((await w.github(webhook.url, next, "push", {})).status).toBe(202)
    await w.over("ada", "deploy")
    // Removed: as if it had never been.
    expect((await w.api("ada", "DELETE", "/v1/profiles/team/webhooks/deploy")).body).toEqual({ removed: "deploy", profile: "team" })
    expect((await w.github(webhook.url, next, "push", {})).status).toBe(404)
  })

  test("a run is the profile's endpoint's, in a sandbox of its own, and its end is the delivery's", async () => {
    const inputs: string[] = []
    const w = await world((command, call) => (command.includes("sbx-once") ? (inputs.push(call.stdin!), {}) : command.includes("setup-done") ? { stdout: "done\n0\n" } : defaultExec(command, call)))
    const { webhook, secret } = await w.make("bo", { name: "jobs", run: true })
    const send = () => fetch(webhook.url, { method: "POST", headers: { authorization: `Bearer ${secret}`, "content-type": "application/json", "idempotency-key": "one" }, body: '{"event":"built","n":1}' })
    expect((await send()).status).toBe(202)
    expect((await send()).status).toBe(200)
    const [one] = await w.over("bo", "jobs")
    const { run } = one
    expect(one).toMatchObject({ event: "built", status: "succeeded", run: expect.any(String) })
    expect(JSON.parse(inputs[0]!)).toMatchObject({ webhook: "jobs", event: "built", body: { n: 1 } })
    // The run is Bo's own, as if they had submitted it.
    expect((await w.api("bo", "GET", `/v1/profiles/team/runs/${run}`)).body).toMatchObject({ status: "succeeded", tags: { webhook: "jobs", event: "built" } })
    // A profile that takes no runs says what to do.
    const refused = await w.api("bo", "POST", "/v1/profiles/plain/webhooks", { name: "jobs", run: true })
    expect(refused.status).toBe(400)
    expect(refused.body.error).toContain("endpoint.command")
  })

  test("a webhook is its maker's: others do not see it, and an admin can stop it but not make it do something else", async () => {
    const w = await world()
    await asleep(w)
    await w.make("bo", { name: "mine", wake: "api", command: "true" })
    const at = "/v1/profiles/team/webhooks"
    expect((await w.api("cy", "GET", at)).body.webhooks).toEqual([])
    for (const [method, path, body] of [["DELETE", "/mine", undefined], ["PATCH", "/mine", { pause: true }], ["GET", "/mine/deliveries", undefined], ["POST", "/mine/test", {}]] as const) expect((await w.api("cy", method, at + path, body)).status, `${method} ${path}`).toBe(400)
    expect((await w.api("ada", "GET", at)).body.webhooks).toHaveLength(1)
    expect((await w.api("ada", "PATCH", `${at}/mine`, { command: "id" })).status).toBe(403)
    expect((await w.api("ada", "POST", `${at}/mine/test`, {})).status).toBe(403)
    expect((await w.api("ada", "PATCH", `${at}/mine`, { pause: true })).body.webhook.enabled).toBe(false)
    expect((await w.api("ada", "DELETE", `${at}/mine`)).status).toBe(200)
    expect((await fetch(w.base + at, { headers: {} })).status).toBe(401)
  })

  test("one whose maker is no longer on the team does nothing", async () => {
    const w = await world()
    await asleep(w)
    const { webhook, secret } = await w.make("bo", { name: "mine", wake: "api" })
    ;(w.people.people.bo as { removed?: unknown }).removed = { by: "ada", at: new Date().toISOString() }
    expect((await fetch(webhook.url, { method: "POST", headers: { "x-sbx-token": secret }, body: "{}" })).status).toBe(202)
    const [one] = await w.over("ada", "mine")
    expect(one.status).toBe("failed")
    expect(await w.statusOf("api")).toBe("asleep")
  })

  test("JSON is read as JSON whatever it is called (`curl -d` calls it a form), and a form as a form", async () => {
    const stdin: string[] = []
    const w = await world((command, call) => (command.includes("SBX_INPUT") ? (stdin.push(call.stdin!), {}) : defaultExec(command, call)))
    await asleep(w)
    const { webhook, secret } = await w.make("ada", { name: "deploy", wake: "api", command: "true" })
    const form = "application/x-www-form-urlencoded"
    for (const [type, body] of [[form, '{"event":"built","n":1}'], [form, `payload=${encodeURIComponent('{"event":"built","n":2}')}`], [form, "event=built&n=3"], ["text/plain", "just words"]] as const) {
      expect((await fetch(webhook.url, { method: "POST", headers: { "x-sbx-token": secret, "content-type": type }, body })).status).toBe(202)
    }
    const all = await w.over("ada", "deploy")
    expect(all.map((one) => one.event)).toEqual([null, "built", "built", "built"])
    expect(stdin.map((one) => JSON.parse(one).body)).toEqual([{ event: "built", n: 1 }, { event: "built", n: 2 }, { event: "built", n: "3" }, "just words"])
  })

  test("a sandbox that went is said, and never made; a test does the real thing", async () => {
    const w = await world()
    await asleep(w)
    await w.make("ada", { name: "deploy", wake: "api" })
    const tried = await w.api("ada", "POST", "/v1/profiles/team/webhooks/deploy/test", { body: { n: 1 } })
    expect(tried.status).toBe(202)
    expect((await w.over("ada", "deploy"))[0]).toMatchObject({ event: "test", status: "succeeded" })
    expect(await w.statusOf("api")).toBe("awake")
    expect((await w.sbx("ada", "rm", "api", "--force")).exit).toBe(0)
    await w.api("ada", "POST", "/v1/profiles/team/webhooks/deploy/test", {})
    expect((await w.over("ada", "deploy"))[0]).toMatchObject({ status: "failed", error: expect.stringContaining("no sandbox named api") })
    expect(await w.statusOf("api")).toBeUndefined()
  })

  test("the command line says what is wrong with what it is given", async () => {
    const w = await world()
    await asleep(w)
    const bad: Array<[string[], string]> = [
      [["add", "x"], "usage"],
      [["add", "x", "--wake", "api", "--run"], "usage"],
      [["add", "Bad Name", "--wake", "api"], "is not a webhook's name"],
      [["add", "x", "--wake", "nope"], "no sandbox named nope"],
      [["add", "x", "--wake", "api", "--verify", "md5"], "--verify is one of"],
      [["add", "x", "--wake", "api", "--verify", "github", "--header", "X-A"], "--header goes with"],
      [["add", "x", "--run", "--command", "id"], "--command goes with --wake"],
      [["add", "x", "--wake", "api", "--timeout-minutes", "90"], "1 to 60"],
      [["change", "nope", "--pause"], "no webhook of yours"],
      [["rm", "nope"], "no webhook of yours"],
    ]
    for (const [argv, why] of bad) {
      const said = await w.sbx("ada", "webhook", ...argv)
      expect(said.exit, argv.join(" ")).toBe(1)
      expect(said.stderr, argv.join(" ")).toContain(why)
    }
    const given = await w.api("ada", "POST", "/v1/call", { profile: "team", argv: ["webhook", "add", "stripe", "--wake", "api", "--verify", "stripe", "--secret-stdin", "--json"], stdin: "whsec_given_by_stripe\n" })
    expect(given.body.document.secret).toBeUndefined()
    expect((await w.sbx("ada", "webhook", "add", "stripe", "--wake", "api")).stderr).toContain("already")
    // Another scheme has a secret of its own.
    expect((await w.sbx("ada", "webhook", "change", "stripe", "--verify", "github")).stderr).toContain("--new-secret")
    const changed = await w.sbx("ada", "webhook", "change", "stripe", "--command", "date", "--event", "invoice", "--json")
    expect(changed.document.webhook).toMatchObject({ sandbox: "api", command: "date", events: ["invoice"], verify: "stripe" })
  })
})
