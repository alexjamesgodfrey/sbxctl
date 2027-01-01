/**
 * Webhooks (src/control/webhooks.ts): a service's signed request to the control plane wakes a
 * sandbox or starts a run. The control plane is the real one on a loopback port, with a provider
 * in memory; the services are stand-ins that sign as the real ones do. The schemes are held to
 * the examples GitHub, Slack and Standard Webhooks publish.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { createHmac } from "node:crypto"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { oidc } from "../src/auth/oidc.ts"
import { serve } from "../src/control/server.ts"
import { hmacVerifier, webhooks, webhookVerifiersOf } from "../src/plugins/webhooks/index.ts"
import { checkWebhook, VERIFIERS } from "../src/plugins/webhooks/verifiers.ts"
import type { SandboxPlugin, WebhookVerifier } from "../src/core/plugin.ts"
import { preloadTomlPlugins, tomlRoot } from "../src/core/toml.ts"
import { MAX_WEBHOOK_BYTES, openWebhooks, unreachable, wants, webhookWorker, type Webhook, type WebhookActor } from "../src/control/webhooks.ts"
import { start } from "../src/plugins/start/index.ts"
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
  const check = async (id: string, secret: string, raw: string, headers: Record<string, string>, more: { header?: string; now?: number } = {}) => {
    let body: unknown = raw
    try {
      body = JSON.parse(raw)
    } catch {}
    return VERIFIERS.find((one) => one.id === id)!.verify({ header: more.header ?? "", secret, headers: new Headers(headers), raw: Buffer.from(raw), body, now: more.now ?? Date.now() })
  }

  test("GitHub, by its own documentation's example", async () => {
    const headers = { "x-hub-signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "x-github-event": "push", "x-github-delivery": "guid-1" }
    const secret = "It's a Secret to Everybody"
    expect(await check("github", secret, "Hello, World!", headers)).toEqual({ ok: true, event: "push", delivery: "guid-1" })
    expect((await check("github", secret, "Hello, World?", headers)).ok).toBe(false)
    expect((await check("github", "another", "Hello, World!", headers)).ok).toBe(false)
    expect((await check("github", secret, "Hello, World!", { "x-github-event": "push" })).ok).toBe(false)
  })

  test("Slack, by its own documentation's example, and not an old request", async () => {
    const raw =
      "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
    const headers = { "x-slack-request-timestamp": "1531420618", "x-slack-signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503" }
    const secret = "8f742231b10e8888abcd99yyyzzz85a5"
    expect((await check("slack", secret, raw, headers, { now: 1531420618_000 })).ok).toBe(true)
    expect(await check("slack", secret, raw, headers, { now: 1531420618_000 + 301_000 })).toMatchObject({ ok: false, why: expect.stringContaining("timestamp") })
  })

  test("Standard Webhooks, by its specification's example, also by Svix's header names", async () => {
    const raw = '{"test": 2432232314}'
    const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    const signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
    for (const prefix of ["webhook", "svix"]) {
      const headers = { [`${prefix}-id`]: "msg_p5jXN8AQM9LWM0D4loKWxJek", [`${prefix}-timestamp`]: "1614265330", [`${prefix}-signature`]: `v1,bm90aGluZw== ${signature}` }
      expect(await check("standard", secret, raw, headers, { now: 1614265330_000 })).toEqual({ ok: true, event: "", delivery: "msg_p5jXN8AQM9LWM0D4loKWxJek" })
      expect((await check("standard", secret, raw, headers)).ok).toBe(false)
    }
  })

  test("Stripe: any of its signatures, over the time and the body", async () => {
    const raw = '{"id":"evt_1","type":"invoice.paid"}'
    const at = Math.floor(Date.now() / 1000)
    const good = createHmac("sha256", "whsec_stripe_secret").update(`${at}.${raw}`).digest("hex")
    expect(await check("stripe", "whsec_stripe_secret", raw, { "stripe-signature": `t=${at},v1=${"0".repeat(64)},v1=${good},v0=x` })).toEqual({ ok: true, event: "invoice.paid", delivery: "evt_1" })
    // The time is signed too: a newer one does not make an old request new.
    expect((await check("stripe", "whsec_stripe_secret", raw, { "stripe-signature": `t=${at + 1},v1=${good}` })).ok).toBe(false)
  })

  test("a token, in the usual headers or in one of the service's own", async () => {
    expect((await check("token", "s3cret-s3cret-s3cret", "{}", { authorization: "Bearer s3cret-s3cret-s3cret" })).ok).toBe(true)
    expect(await check("token", "s3cret-s3cret-s3cret", '{"event":"built"}', { "x-sbx-token": "s3cret-s3cret-s3cret", "idempotency-key": "k" })).toEqual({ ok: true, event: "built", delivery: "k" })
    expect(await check("token", "s3cret-s3cret-s3cret", "{}", { "x-gitlab-token": "s3cret-s3cret-s3cret", "x-gitlab-event": "Push Hook" }, { header: "X-Gitlab-Token" })).toMatchObject({ ok: true, event: "Push Hook" })
    // With a header of its own, only there.
    expect((await check("token", "s3cret-s3cret-s3cret", "{}", { authorization: "Bearer s3cret-s3cret-s3cret" }, { header: "X-Gitlab-Token" })).ok).toBe(false)
    for (const given of ["", "Bearer ", "Bearer s3cret", "Bearer s3cret-s3cret-s3creT"]) expect((await check("token", "s3cret-s3cret-s3cret", "{}", { authorization: given })).ok, given).toBe(false)
  })

  test("an HMAC of the body in a header, in hex or base64", async () => {
    const mac = createHmac("sha256", "linear-secret-linear").update('{"type":"Issue"}')
    const digest = mac.digest()
    for (const given of [digest.toString("hex"), `sha256=${digest.toString("hex")}`, digest.toString("base64")]) {
      expect(await check("hmac", "linear-secret-linear", '{"type":"Issue"}', { "linear-signature": given }, { header: "Linear-Signature" }), given).toMatchObject({ ok: true, event: "Issue" })
    }
    expect((await check("hmac", "linear-secret-linear", '{"type":"issue"}', { "linear-signature": digest.toString("hex") }, { header: "Linear-Signature" })).ok).toBe(false)
  })

  test("Linear: the body, whose own time is recent", async () => {
    const signed = (raw: string) => ({ "linear-signature": createHmac("sha256", "lin_wh_secret_of_linear").update(raw).digest("hex"), "linear-event": "Issue", "linear-delivery": "d-1" })
    const now = Date.now()
    const raw = JSON.stringify({ action: "create", type: "Issue", webhookTimestamp: now })
    expect(await check("linear", "lin_wh_secret_of_linear", raw, signed(raw))).toEqual({ ok: true, event: "Issue.create", delivery: "d-1" })
    for (const old of [JSON.stringify({ action: "create", webhookTimestamp: now - 600_000 }), "{}"]) expect(await check("linear", "lin_wh_secret_of_linear", old, signed(old))).toMatchObject({ ok: false, why: expect.stringContaining("timestamp") })
    expect((await check("linear", "another", raw, signed(raw))).ok).toBe(false)
  })

  test("each can send a request of its own, which passes its check as the event that was asked for", async () => {
    for (const verifier of VERIFIERS) {
      const secret = verifier.newSecret?.() ?? "a-secret-of-some-length"
      for (const event of [...Object.keys(verifier.events ?? {}), "made.up"]) {
        const { headers, raw } = verifier.send!({ secret, header: "", event, delivery: "d-1", body: { n: 1 }, now: Date.now() })
        expect(await checkWebhook(verifier, { secret, headers, raw }), `${verifier.id} ${event}`).toEqual({ ok: true, event, delivery: "d-1" })
        expect((await checkWebhook(verifier, { secret: verifier.newSecret?.() ?? "another-secret-of-a-length", headers, raw })).ok, `${verifier.id}, another secret`).toBe(false)
        if (verifier.id !== "token") expect((await checkWebhook(verifier, { secret, headers, raw: raw.replace("1", "2") })).ok, `${verifier.id}, another body`).toBe(false)
      }
    }
  })

  test("the event asked for is the one that is sent, whatever a saved payload says", async () => {
    const saved = { action: "opened", type: "Other", id: "old", event: { type: "old", text: "hi" }, event_id: "old", kept: 1 }
    for (const [id, event] of [["github", "pull_request.synchronize"], ["linear", "Issue.update"], ["stripe", "invoice.paid"], ["slack", "app_mention"], ["standard", "user.created"], ["token", "built"], ["hmac", "built"]] as const) {
      const verifier = VERIFIERS.find((one) => one.id === id)!
      const secret = verifier.newSecret?.() ?? "a-secret-of-some-length"
      const { headers, raw } = verifier.send!({ secret, header: "", event, delivery: "d-2", body: saved, now: Date.now() })
      expect(await checkWebhook(verifier, { secret, headers, raw }), id).toEqual({ ok: true, event, delivery: "d-2" })
      expect(JSON.parse(raw), id).toMatchObject({ kept: 1 })
    }
  })

  test("a service that signs the time, shakes hands, and has a secret of its own is made with hmacVerifier alone", async () => {
    const pagey = hmacVerifier({
      id: "pagey",
      name: "Pagey",
      header: "X-Pagey-Signature",
      secretFrom: "service",
      timed: {
        read: (h) => ((found) => (found ? { timestamp: found[1]!, signature: found[2]! } : undefined))(/^t=(\d+),s=([0-9a-f]+)$/.exec(h.get("x-pagey-signature") ?? "")),
        before: (timestamp) => `${timestamp}.`,
        write: (signature, timestamp) => ({ "x-pagey-signature": `t=${timestamp},s=${signature}` }),
        maxAgeSeconds: 90,
      },
      event: ({ body }) => (body as { event?: { kind?: string } }).event?.kind,
      delivery: ({ body }) => (body as { event?: { id?: string } }).event?.id,
      say: (kind, id) => ({ body: { event: { kind, id } } }),
      reply: ({ body }) => ((body as { type?: string }).type === "handshake" ? { token: (body as { token: string }).token } : undefined),
    })
    const secret = "pagey-secret-pagey"
    const now = Date.now()
    const sent = pagey.send!({ secret, header: "", event: "alert", delivery: "7", body: {}, now })
    expect(await checkWebhook(pagey, { secret, ...sent, now })).toEqual({ ok: true, event: "alert", delivery: "7" })
    expect(await checkWebhook(pagey, { secret, ...sent, now: now + 100_000 })).toMatchObject({ ok: false, why: expect.stringContaining("90 seconds") })
    expect((await checkWebhook(pagey, { secret, raw: sent.raw, headers: {} })).ok).toBe(false)
    const raw = '{"type":"handshake","token":"abc"}'
    const stamp = String(Math.floor(now / 1000))
    const headers = { "x-pagey-signature": `t=${stamp},s=${createHmac("sha256", secret).update(`${stamp}.${raw}`).digest("hex")}` }
    expect(await checkWebhook(pagey, { secret, raw, headers })).toMatchObject({ ok: true, reply: { token: "abc" } })
    // A time in milliseconds.
    const ms = hmacVerifier({ id: "ms", name: "Ms", header: "X-Ms", timed: { unit: "ms", read: (h) => ((found) => (found ? { timestamp: found[0]!, signature: found[1]! } : undefined))(h.get("x-ms")?.split(";")), before: (at) => at, write: (signature, at) => ({ "x-ms": `${at};${signature}` }) } })
    const late = ms.send!({ secret, header: "", event: "e", delivery: "1", body: { event: "e" }, now })
    expect((await checkWebhook(ms, { secret, ...late, now: now + 299_000 })).ok).toBe(true)
    expect((await checkWebhook(ms, { secret, ...late, now: now + 301_000 })).ok).toBe(false)
    // Anyone can sign with an empty secret.
    const empty = pagey.send!({ secret: "", header: "", event: "alert", delivery: "7", body: {}, now })
    expect((await checkWebhook(pagey, { secret: "", ...empty, now })).ok).toBe(false)
  })

  test("an event's name is all of its kind, or that one", async () => {
    expect(wants([], "anything")).toBe(true)
    expect(wants(["pull_request"], "pull_request.opened")).toBe(true)
    expect(wants(["pull_request.opened"], "pull_request.closed")).toBe(false)
    expect(wants(["pull"], "pull_request")).toBe(false)
  })
})

// ---------------------------------------------------------------- the plugin

describe("the plugin", () => {
  const acme = hmacVerifier({ id: "acme", name: "Acme", header: "X-Acme" })

  test("a profile takes webhooks from the built-in services, those given to it, and those its other plugins bring", () => {
    const ids = (plugins: SandboxPlugin[]) => webhookVerifiersOf(plugins)?.map((one) => one.id)
    const builtIn = VERIFIERS.map((one) => one.id)
    expect(ids([webhooks()])).toEqual(builtIn)
    expect(ids([webhooks({ verifiers: [acme] })])).toEqual([...builtIn, "acme"])
    expect(ids([{ id: "p", kind: "tool", webhookVerifiers: [acme] }, webhooks()])).toEqual(["acme", ...builtIn])
    // A plugin that brings one does not turn them on.
    expect(ids([{ id: "p", kind: "tool", webhookVerifiers: [acme] }])).toBeUndefined()
    // One's own in place of a built-in; two of one name from two plugins are refused.
    const mine = { ...acme, id: "github" }
    expect(webhookVerifiersOf([webhooks({ verifiers: [mine] })])!.filter((one) => one.id === "github")).toEqual([mine])
    expect(() => ids([webhooks(), { id: "p", kind: "tool", webhookVerifiers: [mine] }])).toThrow('two plugins check webhooks from "github": webhooks and p')
    expect(() => webhooks({ verifiers: [{ ...acme, id: "Not One" }] })).toThrow("a verifier's id")
  })

  test("in a config that is code, by what sbxctl exports", async () => {
    const { defineConfig, hmacVerifier: exported, dockerLocal, webhooks: plugin } = await import("../src/index.ts")
    const config = defineConfig({ profiles: { work: { provider: dockerLocal(), plugins: [plugin({ verifiers: [exported({ id: "acme", name: "Acme", header: "X-Acme" })] })] } } })
    expect(webhookVerifiersOf(rootFromInput(join(TMP, "code.config.ts"), config).profile("work").plugins)!.map((one) => one.id)).toContain("acme")
  })

  test("in config.toml: off, on by webhooks.enabled, and a service from a plugin loaded by its source", async () => {
    const dir = join(TMP, "toml")
    mkdirSync(join(dir, "acme"), { recursive: true })
    writeFileSync(join(dir, "acme", "sbx-plugin.toml"), 'id = "acme"\nversion = "1.0.0"\ndescription = "Acme"\nentry = "index.ts"\n')
    writeFileSync(join(dir, "acme", "index.ts"), 'import { hmacVerifier, type SandboxPlugin } from "sbxctl"\nexport const acme = (): SandboxPlugin => ({ id: "acme", kind: "tool", webhookVerifiers: [hmacVerifier({ id: "acme", name: "Acme", header: "X-Acme" })] })\n')
    const path = join(dir, "config.toml")
    writeFileSync(path, `default_profile = "a"\n[defaults.modal]\nprofile = "m"\n[defaults.ssh]\nenabled = true\n[profiles.a]\n[profiles.b.webhooks]\nenabled = true\n[profiles.c.webhooks]\nenabled = true\n[profiles.c.plugins.acme]\nsource = ${JSON.stringify(join(dir, "acme"))}\n`)
    await preloadTomlPlugins(path, { profile: "c" })
    const root = tomlRoot(path)
    const ids = (name: string) => webhookVerifiersOf(root.profile(name).plugins)?.map((one) => one.id)
    expect(ids("a")).toBeUndefined()
    expect(ids("b")).toEqual(VERIFIERS.map((one) => one.id))
    expect(ids("c")).toContain("acme")
  })
})

// ---------------------------------------------------------------- what is done, in which order

describe("what arrives is done", () => {
  const add = (hooks: ReturnType<typeof openWebhooks>, more: Partial<Webhook> = {}) =>
    hooks.add({ profile: "team", name: "one", person: "ada", email: "ada@example.com", subject: "user-ada", action: "wake", sandbox: "api", command: "", timeoutMinutes: 15, perHour: 0, verify: "token", header: "", events: [], enabled: true, ...more }, "a-secret-of-some-length")
  const open = (path = ":memory:") => openWebhooks(path, () => "a signing key of the control plane")
  const done = { exit: 0, stdout: "", stderr: "", document: null }
  const actor = (more: Partial<WebhookActor>): WebhookActor => ({ execute: async () => done, workdir: async () => TMP, submit: () => ({ id: "run-1" }), run: () => ({ status: "running", error: null }), ...more })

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
    const hook = add(hooks, { command: `echo ran >> count; cat "$SBX_INPUT" >> count` })
    const { id } = hooks.accept(hook, "k", "push", '{"n":1}') as { id: string }
    const sent = async (argv: string[], stdin: string) => {
      // Not the /run/sbx of the machine the tests run on, which has one when it is a sandbox.
      const command = argv.slice(argv.indexOf("--") + 1).map((arg) => arg.replaceAll("/run/sbx", join(TMP, "run")))
      const child = Bun.spawn(command, { env: { ...process.env, TMPDIR: TMP }, stdin: new Blob([stdin]), stdout: "pipe", stderr: "pipe" })
      const [stdout, stderr] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()])
      return { ...done, exit: await child.exited, stdout, stderr }
    }
    const worker = webhookWorker({ hooks: () => hooks, say: () => {}, everyMs: 10, actor: async () => actor({ execute: async (argv, stdin) => (argv[0] === "up" ? done : (await sent(argv, stdin!), sent(argv, stdin!))) }) })
    await until(() => hooks.delivery(id)!.status === "failed", "the end")
    expect(readFileSync(count, "utf8")).toBe('ran\n{"n":1}')
    expect(hooks.delivery(id)!.error).toContain("started once")
    worker.stop()
  })

  test("no more than its limit in any hour: room comes back one by one; a test, a repeat and a passed-over event don't count", () => {
    let now = 1_800_000_000_000
    const hooks = openWebhooks(":memory:", () => "a signing key of the control plane", () => now)
    const hook = add(hooks, { perHour: 3 })
    const send = (key: string, test = false) => hooks.accept(hook, key, "", "{}", test)
    for (const key of ["a", "b", "c"]) {
      expect(send(key)).toMatchObject({ status: "queued" })
      now += 60_000
    }
    expect(send("d")).toEqual({ refused: "it acts on 3 requests in an hour, and has", retryAfter: 3420 })
    expect(send("a")).toMatchObject({ duplicate: true })
    expect(send("t", true)).toMatchObject({ status: "queued" })
    // Another webhook has a count of its own, and one without a limit none.
    expect(hooks.accept(add(hooks, { name: "two", perHour: 0 }), "a", "", "{}")).toMatchObject({ status: "queued" })
    now += 3_419_000
    expect(send("d")).toMatchObject({ retryAfter: 1 })
    now += 1_000
    expect(send("d")).toMatchObject({ status: "queued" })
    expect(send("e")).toMatchObject({ refused: expect.any(String), retryAfter: 60 })
    // Raised: at once.
    expect(hooks.accept(hooks.change(hook.id, { perHour: 5 }), "e", "", "{}")).toMatchObject({ status: "queued" })
  })

  test("a file from before the limit is brought up to date, also by two at once, and its webhooks have one", () => {
    const path = join(TMP, "older.sqlite")
    const older = open(path)
    const hook = add(older, { perHour: 7 })
    older.accept(hook, "a", "", "{}")
    older.db.exec("ALTER TABLE hooks DROP COLUMN perHour; ALTER TABLE deliveries DROP COLUMN test; DROP TABLE acted;")
    older.close()
    const [one, two] = [open(path), open(path)]
    expect(one.byId(hook.id)!.perHour).toBe(60)
    expect(two.accept(two.byId(hook.id)!, "b", "", "{}")).toMatchObject({ status: "queued" })
    expect(one.deliveries(hook.id, 9)).toHaveLength(2)
    one.close()
    two.close()
  })

  test("a schedule's run waits for the last one, and serves all that arrived before it", async () => {
    const hooks = open()
    const hook = add(hooks, { action: "schedule", sandbox: "" })
    const asked: string[][] = []
    let going = true
    const worker = webhookWorker({
      hooks: () => hooks, say: () => {}, everyMs: 5, busyEveryMs: 10,
      actor: async () => actor({ execute: async (argv) => (asked.push(argv), { ...done, exit: going ? 1 : 0, document: { outcomes: [{ sandbox: "jobs-old", outcome: "removed" }, { sandbox: "jobs-older", outcome: "failed", error: "not removed: x" }, { sandbox: going ? "jobs-1" : "jobs-2", outcome: going ? "busy" : "made" }] } }) }),
    })
    for (const key of ["a", "b", "c"]) hooks.accept(hook, key, "push", "{}")
    await until(() => asked.length > 2, "a few tries")
    expect(hooks.deliveries(hook.id, 9).every((one) => ["queued", "running"].includes(one.status))).toBe(true)
    going = false
    await until(() => hooks.deliveries(hook.id, 9).every((one) => one.status === "succeeded"), "all three")
    const made = asked.length
    await Bun.sleep(40)
    expect(asked.length).toBe(made)
    expect(asked.every((argv) => argv.join(" ") === "wake --run --json")).toBe(true)
    expect(hooks.deliveries(hook.id, 9).every((one) => one.output.includes("jobs-2"))).toBe(true)
    // One that can't be made says why.
    worker.stop()
    const failing = webhookWorker({ hooks: () => hooks, say: () => {}, everyMs: 5, actor: async () => actor({ execute: async () => ({ ...done, exit: 1, stderr: "sbx: profile jobs has no [schedule] to run" }) }) })
    hooks.accept(hook, "d", "push", "{}")
    await until(() => hooks.deliveries(hook.id, 1)[0]!.status === "failed", "the failure")
    expect(hooks.deliveries(hook.id, 1)[0]!.error).toContain("no [schedule]")
    failing.stop()
    // Each waits a day from when it came, however many were ahead of it.
    const tried: string[][] = []
    const stuck = webhookWorker({
      hooks: () => hooks, say: () => {}, everyMs: 5, busyEveryMs: 10, scheduleWaitMs: 60,
      actor: async () => actor({ execute: async (argv) => (tried.push(argv), { ...done, exit: 1, document: { outcomes: [{ sandbox: "jobs-1", outcome: "busy" }] } }) }),
    })
    for (const key of ["e", "f", "g"]) hooks.accept(hook, key, "push", "{}")
    await until(() => hooks.deliveries(hook.id, 3).every((one) => one.status === "failed"), "all given up")
    expect(hooks.deliveries(hook.id, 3).every((one) => one.error!.includes("given up"))).toBe(true)
    stuck.stop()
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
    expect(hooks.accept(hook, "more", "", "{}")).toMatchObject({ refused: expect.stringContaining("100 requests are waiting") })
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
    hooks.add({ profile, name, person, email: `${person}@example.com`, subject: "", action: "run", sandbox: "", command: "", timeoutMinutes: 15, perHour: 0, verify: "token", header: "", events: [], enabled: true }, "a-secret-of-some-length")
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

  const world = async (exec: ExecScript = defaultExec, plugins: ReadonlyArray<SandboxPlugin> = [webhooks()], again?: string) => {
    const dir = again ?? join(TMP, `world-${++worlds}`)
    const provider = fakeProvider({ exec })
    const people = peopleOf({ ada: { admin: true }, bo: {}, cy: {} })
    const auth = oidc({ issuer: issuer.origin, clientId: "sbx", people })
    const profile = { provider: provider.definition, auth, plugins }
    const root = rootFromInput(join(dir, "sbxctl.config.ts"), {
      defaultProfile: "team",
      profiles: {
        team: { ...profile, state: fileState({ path: join(dir, "team.db") }), endpoint: { command: "echo hi", concurrency: 1, retentionDays: 1, timeoutMinutes: 5, outputs: [], submitters: [], maxInputBytes: 65536 } },
        plain: { ...profile, state: fileState({ path: join(dir, "plain.db") }) },
        jobs: { ...profile, plugins: [...plugins, start({ command: "true" })], schedule: { cron: "0 6 * * *", tz: "UTC", owner: "bo", keepFailed: true }, state: fileState({ path: join(dir, "jobs.db") }) },
        off: { ...profile, plugins: [], state: fileState({ path: join(dir, "off.db") }) },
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
    return { dir, provider, base, api, sbx, make, github, deliveries, over, statusOf, said, people }
  }

  const asleep = async (w: Awaited<ReturnType<typeof world>>, name = "api") => {
    expect((await w.sbx("ada", "up", name, "--no-open", "--json")).exit).toBe(0)
    expect((await w.sbx("ada", "sleep", name, "--json")).exit).toBe(0)
    expect(await w.statusOf(name)).toBe("asleep")
  }

  test("a signed request wakes the sandbox and runs the command with the request; the same one again does nothing", async () => {
    const ran: Array<{ command: string; stdin?: string }> = []
    const w = await world((command, call) => (command.includes("SBX_INPUT") ? (ran.push({ command, stdin: call.stdin === undefined ? undefined : String(call.stdin) }), { stdout: "deployed 4f2a91c\n" }) : defaultExec(command, call)))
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
    const w = await world((command, call) => (command.includes("sbx-once") ? (inputs.push(String(call.stdin!)), {}) : command.includes("setup-done") ? { stdout: "done\n0\n" } : defaultExec(command, call)))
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
    const w = await world((command, call) => (command.includes("SBX_INPUT") ? (stdin.push(String(call.stdin!)), {}) : defaultExec(command, call)))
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

  test("off unless the profile has the plugin: none can be made, and what was made before is refused, but can be taken away", async () => {
    const w = await world()
    const off = await w.api("ada", "GET", "/v1/profiles/off/webhooks")
    expect(off.body).toEqual({ profile: "off", on: false, why: expect.stringContaining("adds webhooks() to its plugins"), takes: [], webhooks: [] })
    const refused = await w.api("ada", "POST", "/v1/profiles/off/webhooks", { name: "x", run: true })
    expect(refused.status).toBe(400)
    expect(refused.body.error).toContain("adds webhooks() to its plugins")

    await asleep(w)
    const { webhook, secret } = await w.make("ada", { name: "deploy", wake: "api", verify: "github" })
    // Turned off: the control plane as it is after that.
    for (const stop of stops.splice(0)) await stop()
    const after = await world(defaultExec, [], w.dir)
    const url = after.base + new URL(webhook.url).pathname
    expect((await after.github(url, secret, "push", {})).status).toBe(403)
    expect(await after.deliveries("ada", "deploy")).toEqual([])
    expect((await after.api("ada", "POST", "/v1/profiles/team/webhooks/deploy/test", {})).status).toBe(400)
    expect((await after.api("ada", "GET", "/v1/profiles/team/webhooks")).body).toMatchObject({ on: false, webhooks: [{ name: "deploy" }] })
    expect((await after.api("ada", "DELETE", "/v1/profiles/team/webhooks/deploy")).status).toBe(200)
  })

  test("another plugin brings a service of its own; one that throws, or says less than yes, is a no", async () => {
    const acme = hmacVerifier({ id: "acme", name: "Acme", header: "X-Acme-Signature", prefix: "v1=", event: ({ body }) => (body as { kind: string }).kind, delivery: ({ headers }) => headers.get("x-acme-id") ?? undefined })
    const said = (id: string, verify: WebhookVerifier["verify"]): WebhookVerifier => ({ id, name: id, setup: "", verify })
    const other: SandboxPlugin = { id: "acme", kind: "tool", webhookVerifiers: [acme, said("throws", () => { throw new Error("the secret is hunter2") }), said("vague", () => ({ ok: 1 }) as never), said("odd", async () => ({ ok: true, event: "a\nb", reply: undefined }))] }
    const w = await world(defaultExec, [webhooks(), other])
    await asleep(w)
    expect((await w.api("ada", "GET", "/v1/profiles/team/webhooks")).body.takes).toEqual([...VERIFIERS.map((one) => one.id), "acme", "throws", "vague", "odd"])
    const { webhook, secret } = await w.make("ada", { name: "acme", wake: "api", verify: "acme", event: ["built"] })
    const raw = '{"kind":"built"}'
    const send = (key: string) => fetch(webhook.url, { method: "POST", body: raw, headers: { "x-acme-id": "1", "x-acme-signature": `v1=${createHmac("sha256", key).update(raw).digest("hex")}` } })
    expect((await send("wrong")).status).toBe(401)
    expect((await send(secret)).status).toBe(202)
    expect((await send(secret)).status).toBe(200)
    expect((await w.over("ada", "acme"))[0]).toMatchObject({ event: "built", status: "succeeded" })
    for (const id of ["throws", "vague"]) {
      const made = await w.make("ada", { name: id, wake: "api", verify: id })
      const answer = await fetch(made.webhook.url, { method: "POST", body: "{}" })
      expect(answer.status, id).toBe(401)
      expect(await answer.text()).not.toContain("hunter2")
      expect(await w.deliveries("ada", id)).toEqual([])
    }
    expect(w.said.join()).toContain("hunter2")
    const odd = await w.make("ada", { name: "odd", wake: "api", verify: "odd" })
    expect((await fetch(odd.webhook.url, { method: "POST", body: "{}" })).status).toBe(202)
    expect((await w.over("ada", "odd"))[0].event).toBe("a b")
  })

  test("a test with an event goes the way a real one does: signed, checked, and by the events it takes; --wait says how it ended", async () => {
    const seen: string[] = []
    let exit = 0
    const w = await world((command, call) => (command.includes("SBX_INPUT") ? (seen.push(String(call.stdin!)), { code: exit, stdout: "done it\n" }) : defaultExec(command, call)))
    await asleep(w)
    const { secret } = await w.make("ada", { name: "prs", wake: "api", command: "x", verify: "github", event: ["pull_request.opened"] })
    const at = "/v1/profiles/team/webhooks/prs"
    const good = await w.api("ada", "POST", `${at}/test`, { event: "pull_request.opened", body: { pull_request: { number: 7 } }, wait: true })
    expect(good).toMatchObject({ status: 202, body: { webhook: "prs", status: "succeeded", event: "pull_request.opened", output: "done it" } })
    expect(JSON.parse(seen[0]!)).toMatchObject({ event: "pull_request.opened", headers: { "x-github-event": "pull_request" }, body: { action: "opened", pull_request: { number: 7 } } })
    // One it does not take: said with what to do about it, here and in its deliveries.
    const other = (await w.api("ada", "POST", `${at}/test`, { event: "pull_request.synchronize", wait: true })).body
    expect(other).toMatchObject({ delivery: null, status: "ignored" })
    expect(other.error).toContain("pull_request.synchronize arrived, and this webhook takes only pull_request.opened. If that is the one it is for: `sbx webhook change prs --event pull_request.synchronize`")
    // By GitHub's own name for it, not the one action that happened to arrive.
    expect((await w.api("ada", "POST", `${at}/test`, { event: "deployment_status.completed" })).body.error).toContain("--event deployment_status`")
    expect((await w.deliveries("ada", "prs"))[1]).toMatchObject({ error: other.error, test: true })
    // GitHub's hello is answered, and does nothing.
    expect((await w.api("ada", "POST", `${at}/test`, { event: "ping", wait: true })).body).toMatchObject({ status: "ignored", error: expect.stringContaining("pong") })
    // One that fails is an answer, and exit 1 for the command line.
    exit = 4
    expect((await w.api("ada", "POST", `${at}/test`, { wait: true })).body).toMatchObject({ status: "failed", error: "the command ended with exit 4" })
    expect((await w.sbx("ada", "webhook", "test", "prs", "--wait")).exit).toBe(1)
    expect(seen).toHaveLength(3)
    // What was refused is said with what arrived.
    await w.github(`${w.base}${new URL((await w.api("ada", "GET", "/v1/profiles/team/webhooks")).body.webhooks[0].url).pathname}`, "wrong", "push", {})
    const all = (await w.api("ada", "GET", `${at}/deliveries?wait=true`)).body
    expect(all.lastRefused.why).toContain("does not match")
    expect(JSON.stringify(all)).not.toContain(secret)
  })

  test("past its limit the service is told when to send again, and the person why; nobody but sbx can call a request a test", async () => {
    const w = await world()
    await asleep(w)
    const { webhook, secret } = await w.make("ada", { name: "few", wake: "api", perHour: 2 })
    expect(webhook.perHour).toBe(2)
    const send = (key: string) => fetch(webhook.url, { method: "POST", headers: { "x-sbx-token": secret, "idempotency-key": key }, body: "{}" })
    expect((await send("test-1")).status).toBe(202)
    expect((await send("test-2")).status).toBe(202)
    const third = await send("test-3")
    expect(third.status).toBe(429)
    expect(Number(third.headers.get("retry-after"))).toBeGreaterThan(3_500)
    const all = (await w.api("ada", "GET", "/v1/profiles/team/webhooks/few/deliveries?wait=true")).body
    expect(all.deliveries.map((one: { test?: boolean }) => one.test)).toEqual([undefined, undefined])
    expect(all.lastRefused.why).toContain("--per-hour N")
    // Their own test still goes, and is said to be one.
    expect((await w.api("ada", "POST", "/v1/profiles/team/webhooks/few/test", { event: "x", wait: true })).body.status).toBe("succeeded")
    expect((await w.deliveries("ada", "few"))[0].test).toBe(true)
    expect((await w.api("ada", "PATCH", "/v1/profiles/team/webhooks/few", { perHour: 0 })).body.webhook.perHour).toBeNull()
    expect((await send("test-3")).status).toBe(202)
    expect((await w.make("ada", { name: "usual", wake: "api" })).webhook.perHour).toBe(60)
    for (const bad of ["-1", "1.5", "x", "10001"]) expect((await w.sbx("ada", "webhook", "change", "few", `--per-hour=${bad}`)).stderr, bad).toContain("--per-hour is a whole number")
  })

  test("a profile's scheduled job is started now by its owner, by hand or by a webhook of theirs, and by nobody else", async () => {
    const w = await world()
    const call = async (who: string, ...argv: string[]) => (await w.api(who, "POST", "/v1/call", { profile: "jobs", argv })).body as { exit: number; stderr: string; document: any }
    expect((await call("ada", "wake", "--run", "--json")).stderr).toContain("profile jobs's runs are bo's")
    expect((await w.api("ada", "POST", "/v1/profiles/jobs/webhooks", { name: "x", schedule: true })).body.error).toContain("theirs to make")
    expect((await w.api("bo", "POST", "/v1/profiles/team/webhooks", { name: "x", schedule: true })).body.error).toContain("no [schedule]")
    expect((await w.api("bo", "POST", "/v1/profiles/jobs/webhooks", { name: "x", schedule: true, command: "id" })).body.error).toContain("start.command")
    expect((await call("bo", "wake", "--run", "--due")).stderr).toContain("--run takes no sandbox")

    const { webhook, secret } = await w.make("bo", { name: "rebuild", schedule: true }, "jobs")
    expect(webhook).toMatchObject({ action: "schedule", sandbox: null, command: null })
    expect((await fetch(webhook.url, { method: "POST", headers: { "x-sbx-token": secret }, body: "{}" })).status).toBe(202)
    const all = (await w.api("bo", "GET", "/v1/profiles/jobs/webhooks/rebuild/deliveries?wait=true")).body.deliveries
    expect(all[0]).toMatchObject({ status: "succeeded", output: expect.stringMatching(/^made jobs-\d{8}: /) })
    const made = ((await call("bo", "ls", "--json")).document.sandboxes as any[]).find((one) => one.name.startsWith("jobs-"))
    expect(made).toMatchObject({ owner: "bo", status: "awake", tags: { schedule: "jobs" } })
    // By hand while that one is going: said, and none made.
    const again = await call("bo", "wake", "--run", "--json")
    expect(again).toMatchObject({ exit: 1, document: { profile: "jobs", outcomes: [{ sandbox: made.name, outcome: "busy" }] } })
    expect(again.stderr).toContain("still going")
  })

  test("what is made says what is left to do, and why a service could not reach it", async () => {
    const w = await world()
    await asleep(w)
    const github = (await w.api("ada", "POST", "/v1/profiles/team/webhooks", { name: "gh", wake: "api", verify: "github" })).body
    expect(github).toMatchObject({ secret: expect.any(String), next: expect.stringContaining("application/json"), webhook: { warning: expect.stringContaining("only this machine") } })
    // A service with a secret of its own: one of sbx's is not shown, as it would be no use there.
    const linear = (await w.api("ada", "POST", "/v1/profiles/team/webhooks", { name: "li", wake: "api", verify: "linear" })).body
    expect(linear.secret).toBeUndefined()
    expect(linear.next).toContain("sbx webhook change li --secret-stdin")
    expect(unreachable("https://sbx.example.com")).toBeUndefined()
    for (const at of ["http://127.0.0.1:8321", "https://10.1.2.3", "https://box.local", "https://[::1]:1", "https://100.100.1.1"]) expect(unreachable(at), at).toContain("only this machine")
    expect(unreachable("http://sbx.example.com")).toContain("not https")
    // A name someone else has: not theirs to change, and said so.
    expect((await w.sbx("bo", "webhook", "add", "gh", "--wake", "api")).stderr).toContain("someone else's webhook")
    expect((await w.sbx("ada", "webhook", "add", "gh", "--wake", "api")).stderr).toContain("you have a webhook called gh")
    // The services are said when they are asked for.
    const plain = (await w.api("ada", "GET", "/v1/profiles/team/webhooks")).body
    expect(plain.services).toBeUndefined()
    const asked = (await w.api("ada", "GET", "/v1/profiles/team/webhooks?services=true")).body
    expect(asked.services.find((one: { id: string }) => one.id === "github").events["pull_request.synchronize"]).toContain("new commits")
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
      [["add", "x", "--wake", "api", "--verify", "github", "--header", "X-A"], "takes no --header"],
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
