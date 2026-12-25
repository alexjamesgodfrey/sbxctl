/**
 * `sbx webhook ...`, as the control plane runs it for whoever asked (webhooks.ts says what a
 * webhook is). A webhook is its maker's: what it does is done as them, so only they say what that
 * is. An admin sees every one, and may pause, resume or remove it.
 */
import { randomUUID } from "node:crypto"
import { parseArgs } from "node:util"
import { envOf } from "../core/context.ts"
import { say } from "../core/host.ts"
import { fail } from "../core/provider.ts"
import type { WebhookVerifier } from "../core/plugin.ts"
import { served, servedAdmin, servedEmail, servedUser } from "../core/served.ts"
import { account } from "../core/shared.ts"
import {
  DEFAULT_PER_HOUR,
  DEFAULT_TIMEOUT_MINUTES,
  MAX_PER_HOUR,
  MAX_TIMEOUT_MINUTES,
  MAX_WEBHOOK_BYTES,
  WEBHOOKS_URL,
  WEBHOOK_NAME,
  deliveryReport,
  inputFor,
  newSecret,
  openWebhooks,
  type Webhook,
  type WebhookChange,
  type Webhooks,
} from "./webhooks.ts"

/** Set by the control plane: who the person is to their issuer, which is whose the runs a webhook starts are. */
export const SUBJECT = "SBX_SUBJECT"

export interface WebhookCommand {
  readonly prog: string
  readonly profile: string
  /** What follows `webhook`. */
  readonly rest: ReadonlyArray<string>
  readonly readStdin: () => Promise<string>
  /** The services the profile takes webhooks from (plugins/webhooks); undefined: it takes none. */
  readonly verifiers: ReadonlyArray<WebhookVerifier> | undefined
  /** Where the profile is written, when that is code: nothing sets it from here. */
  readonly code?: string
  /** What the control plane does with a request that arrives (receiveWebhook), for a test that goes the same way. */
  readonly receive: (hooks: Webhooks, id: string, request: Request) => Promise<Response>
  /** Whether the profile takes runs ([endpoint] enabled). */
  readonly takesRuns: () => boolean
  /** The profile's [schedule], when it has one. */
  readonly schedule: () => { readonly owner: string } | undefined
  /** Whose a sandbox of the profile is, for one the person may see; undefined: there is none. */
  readonly sandbox: (name: string) => Promise<{ readonly owner: string } | undefined>
}

const printJson = (value: unknown) => console.log(JSON.stringify(value, null, 2))
const WHAT = {
  wake: { type: "string" },
  run: { type: "boolean" },
  schedule: { type: "boolean" },
  command: { type: "string" },
  "timeout-minutes": { type: "string" },
  "per-hour": { type: "string" },
  verify: { type: "string" },
  header: { type: "string" },
  event: { type: "string", multiple: true },
  "secret-stdin": { type: "boolean" },
} as const
const JSON_FLAG = { json: { type: "boolean" } } as const

export const runWebhookCommand = async (given: WebhookCommand): Promise<number> => {
  const { prog, profile } = given
  const [action, ...args] = given.rest
  const usage = (what: string) => fail(`usage: ${prog} webhook ${what}`)
  if (!envOf(WEBHOOKS_URL)) throw fail(`a webhook arrives at a control plane, and profile ${profile} is used without one: run \`${prog} serve\` where the internet reaches it, and ask it (\`${prog} skill show webhooks\`)`)
  const off = `webhooks are off in profile ${profile}: ${given.code ? `it is written in code (${given.code}), so whoever keeps that adds webhooks() to its plugins` : `an admin of it turns them on with \`${prog} profile set ${profile} webhooks.enabled true\``}`
  // What was made before they were turned off can still be looked at and taken away.
  if (!given.verifiers && action !== "ls" && action !== "deliveries" && action !== "rm") {
    throw fail(off)
  }
  const me = served() ? account(servedUser() ?? "") : ""
  const mine = (hook: Webhook) => !served() || account(hook.person) === me
  const hooks = openWebhooks()
  try {
    /** The webhook of that name, for someone who may see it. */
    const find = (name: string | undefined, extra: string | undefined, what: string): Webhook => {
      if (!name || extra !== undefined) throw usage(what)
      const hook = hooks.named(profile, name)
      if (!hook || !(mine(hook) || servedAdmin())) throw fail(`profile ${profile} has no webhook of yours called ${name} (\`${prog} webhook ls -p ${profile}\`)`)
      return hook
    }
    switch (action) {
      case "ls": {
        const { values, positionals } = parseArgs({ args, options: { services: { type: "boolean" }, ...JSON_FLAG }, allowPositionals: true, strict: true })
        if (positionals.length) throw usage("ls [--services] [--json]")
        const shown = hooks.list(profile).filter((hook) => mine(hook) || servedAdmin()).map(hooks.report)
        if (values.json) {
          printJson({
            profile,
            on: given.verifiers !== undefined,
            ...(given.verifiers ? {} : { why: off }),
            takes: (given.verifiers ?? []).map((one) => one.id),
            ...(values.services ? { services: (given.verifiers ?? []).map(serviceReport) } : {}),
            webhooks: shown,
          })
        } else if (values.services) for (const one of given.verifiers ?? []) console.log([`${one.id}  ${one.name}: ${one.setup}`, ...Object.entries(one.events ?? {}).map(([event, about]) => `    --event ${event}  ${about}`)].join("\n"))
        else if (!shown.length) console.log(!given.verifiers ? off : `profile ${profile} has no webhooks${servedAdmin() || !served() ? "" : " of yours"}`)
        else
          for (const one of shown) {
            console.log(`${one.name}  ${one.enabled ? doing(one) : "paused"}${one.owner ? `  by ${one.owner}` : ""}\n  ${one.url}  (${one.verify}${one.events.length ? `: ${one.events.join(", ")}` : ""})`)
            if (one.lastDelivery) console.log(`  last: ${one.lastDelivery.receivedAt}  ${one.lastDelivery.event ?? ""}  ${one.lastDelivery.status}${one.lastDelivery.error ? `: ${one.lastDelivery.error}` : ""}`)
            if (one.lastRefused) console.log(`  last refused: ${one.lastRefused.at}  ${one.lastRefused.why}`)
          }
        return 0
      }
      case "add": {
        const { values: v, positionals } = parseArgs({ args, options: { ...WHAT, ...JSON_FLAG }, allowPositionals: true, strict: true })
        const [name, extra] = positionals
        if (!name || extra !== undefined || [v.wake, v.run, v.schedule].filter(Boolean).length !== 1) throw usage("add NAME --wake SANDBOX | --run | --schedule [--command COMMAND] [--verify SCHEME] [--event EVENT]... [--secret-stdin] [--json]")
        if (!WEBHOOK_NAME.test(name)) throw fail(`"${name}" is not a webhook's name: lowercase letters, digits and dashes, beginning with a letter, 48 at most`)
        const other = hooks.named(profile, name)
        if (other) throw fail(mine(other) ? `you have a webhook called ${name} in profile ${profile} already: \`${prog} webhook change ${name} ...\` changes it, with the same options` : `someone else's webhook in profile ${profile} is called ${name}: choose another name`)
        const what = await checked(given, v, undefined)
        const own = v["secret-stdin"] ? await secretFrom(given) : undefined
        const secret = own ?? newSecret(verifierOf(given, what.verify))
        const hook = hooks.add({ profile, name, person: me, email: servedEmail() ?? "", subject: envOf(SUBJECT) ?? "", ...what, enabled: true }, secret)
        const webhook = hooks.report(hook)
        say(`made webhook ${name}: ${doing(webhook)}, as ${webhook.owner ?? "this machine"}${webhook.perHour ? `, ${webhook.perHour} times in an hour at most (--per-hour)` : ", without a limit"}`)
        const verifier = verifierOf(given, what.verify)
        const next = `${webhook.warning ? `First: ${webhook.warning}. Then: ` : ""}${verifier.setup}${!own && verifier.secretFrom === "service" ? ` Until then nothing it sends is taken: \`${prog} webhook change ${name} --secret-stdin\`, which the person pipes the secret into.` : ""}`
        if (webhook.warning) say(`warning: ${webhook.warning}`)
        // A service that makes its own secret has no use for one of sbx's: it is kept, and not shown, so that nothing passes until then.
        if (v.json) printJson({ webhook, ...(own || verifier.secretFrom === "service" ? {} : { secret }), next })
        else {
          console.log(`address  ${webhook.url}`)
          say(`next: ${next}`)
          if (verifier.secretFrom === "service") return 0
          if (!own) console.log(`secret   ${secret}\n(the secret is not shown again)`)
        }
        return 0
      }
      case "change": {
        const { values: v, positionals } = parseArgs({
          args,
          options: { ...WHAT, "no-command": { type: "boolean" }, "any-event": { type: "boolean" }, pause: { type: "boolean" }, resume: { type: "boolean" }, "new-secret": { type: "boolean" }, ...JSON_FLAG },
          allowPositionals: true,
          strict: true,
        })
        const hook = find(positionals[0], positionals[1], "change NAME [options] (`sbx webhook change --help` lists them)")
        const { json, pause, resume, ...rest } = v
        if (pause && resume) throw fail("--pause and --resume: one or the other")
        if (v["new-secret"] && v["secret-stdin"]) throw fail("--new-secret has sbx make the secret, --secret-stdin gives one: one or the other")
        if (v.command !== undefined && v["no-command"]) throw fail("--command and --no-command: one or the other")
        if (v.event && v["any-event"]) throw fail("--event and --any-event: one or the other")
        const more = Object.values(rest).some((value) => value !== undefined)
        if (!more && !pause && !resume) throw fail(`nothing to change: \`${prog} webhook change --help\` says what can be`)
        if (more && !mine(hook)) throw fail(`${hook.name} is ${hook.person}'s, and does what it does as them: only they change that. An admin may --pause, --resume or remove it`)
        const what: WebhookChange = more ? await checked(given, v, hook) : {}
        if (what.verify !== undefined && what.verify !== hook.verify && !v["new-secret"] && !v["secret-stdin"]) throw fail(`${what.verify} takes a secret of its own: give --new-secret, or the service's with --secret-stdin`)
        const own = v["secret-stdin"] ? await secretFrom(given) : undefined
        const secret = own ?? (v["new-secret"] ? newSecret(verifierOf(given, what.verify ?? hook.verify)) : undefined)
        const webhook = hooks.report(hooks.change(hook.id, { ...what, ...(secret !== undefined ? { secret } : {}), ...(pause ? { enabled: false } : resume ? { enabled: true } : {}) }))
        say(`webhook ${hook.name}: ${webhook.enabled ? doing(webhook) : "paused"}`)
        if (json) printJson({ webhook, ...(secret !== undefined && !own ? { secret, next: `Put this secret at ${verifierOf(given, webhook.verify).name} in place of the old one, which no longer works.` } : {}) })
        else if (secret !== undefined && !own) console.log(`secret   ${secret}\n(the old one no longer works, and this one is not shown again)`)
        return 0
      }
      case "rm": {
        const { values, positionals } = parseArgs({ args, options: JSON_FLAG, allowPositionals: true, strict: true })
        const hook = find(positionals[0], positionals[1], "rm NAME [--json]")
        hooks.remove(hook.id)
        say(`removed webhook ${hook.name}: its address no longer works`)
        if (values.json) printJson({ removed: hook.name, profile })
        return 0
      }
      case "test": {
        const { values, positionals } = parseArgs({ args, options: { event: { type: "string" }, stdin: { type: "boolean" }, wait: { type: "boolean" }, ...JSON_FLAG }, allowPositionals: true, strict: true })
        const hook = find(positionals[0], positionals[1], "test NAME [--event EVENT] [--stdin] [--wait] [--json]")
        if (!mine(hook)) throw fail(`${hook.name} is ${hook.person}'s, and does what it does as them: only they try it`)
        if (!hook.enabled) throw fail(`${hook.name} is paused: \`${prog} webhook change ${hook.name} --resume\` first`)
        const body = values.stdin ? await bodyFrom(given) : { test: true }
        let id: string | undefined
        let ignored: string | undefined
        if (values.event === undefined) {
          const accepted = hooks.accept(hook, `test-${randomUUID()}`, "test", JSON.stringify(inputFor(hook, "test", "test", Date.now(), {}, body)), true)
          if ("refused" in accepted) throw fail(`${accepted.refused}: \`${prog} webhook deliveries ${hook.name}\` says what`)
          id = accepted.id
        } else {
          // As the service would send it, signed with the webhook's secret, and taken in as anything that arrives is.
          const verifier = verifierOf(given, hook.verify)
          if (!verifier.send) throw fail(`the plugin that checks ${verifier.name} can't make a request of its own: leave --event out, which tries ${hook.name} without its check`)
          const sent = verifier.send({ secret: hooks.secretOf(hook.id), header: hook.header, event: values.event, delivery: `test-${randomUUID()}`, body, now: Date.now() })
          const response = await given.receive(hooks, hook.id, new Request("http://localhost/", { method: "POST", headers: { "content-type": "application/json", ...sent.headers }, body: sent.raw }))
          const said = (await response.json()) as { delivery?: string; status?: string; why?: string; error?: string }
          if (!response.ok) throw fail(`the request was refused (${response.status}): ${said.error}`)
          id = said.delivery
          ignored = said.why ?? (id ? undefined : `answered with ${JSON.stringify(said)}, and nothing to do`)
        }
        const over = id && values.wait ? await waited(() => (hooks.delivery(id!)!.ended ? id! : undefined)) : undefined
        const report = id ? deliveryReport(hooks.delivery(id)!) : undefined
        if (values.json) printJson({ webhook: hook.name, delivery: id ?? null, status: report?.status ?? "ignored", ...(report && over ? { event: report.event, error: report.error, ...("output" in report ? { output: report.output } : {}), ...("run" in report ? { run: report.run } : {}) } : {}), ...(ignored ? { error: ignored } : {}) })
        else console.log(ignored ? `ignored: ${ignored}` : report && over ? [`${report.status}${report.error ? `: ${report.error}` : ""}`, "output" in report ? report.output : ""].filter(Boolean).join("\n") : id)
        if (id && !over) say(`${hook.name} is ${values.wait ? "still at it" : "being done now"}: \`${prog} webhook deliveries ${hook.name} --wait -p ${profile}\` says what came of it`)
        return over && report?.status === "failed" ? 1 : 0
      }
      case "deliveries": {
        const { values, positionals } = parseArgs({ args, options: { wait: { type: "boolean" }, ...JSON_FLAG }, allowPositionals: true, strict: true })
        const hook = find(positionals[0], positionals[1], "deliveries NAME [--wait] [--json]")
        if (values.wait) await waited(() => (hooks.deliveries(hook.id, 200).every((one) => one.ended) ? hook.id : undefined))
        const deliveries = hooks.deliveries(hook.id, 200).map(deliveryReport)
        const { lastRefused } = hooks.report(hook)
        if (values.json) printJson({ webhook: hook.name, profile, deliveries, lastRefused })
        else if (!deliveries.length) console.log(`nothing has arrived for ${hook.name}`)
        else for (const one of deliveries) console.log(`${one.receivedAt}  ${one.status.padEnd(9)}  ${one.event ?? "-"}${one.run ? `  run ${one.run}` : ""}${one.error ? `  ${one.error}` : ""}`)
        if (!values.json && lastRefused) console.log(`last refused: ${lastRefused.at}  ${lastRefused.why}`)
        return 0
      }
      default:
        throw usage("ls | add NAME | change NAME | rm NAME | test NAME | deliveries NAME")
    }
  } finally {
    hooks.close()
  }
}

/** How long --wait waits: less than what is in front of a control plane lets an answer take. */
const WAIT_MS = 50_000
const waited = async (look: () => string | undefined): Promise<string | undefined> => {
  for (const end = Date.now() + WAIT_MS; Date.now() < end; await Bun.sleep(200)) {
    const found = look()
    if (found) return found
  }
  return undefined
}

const serviceReport = (one: WebhookVerifier) => ({ id: one.id, name: one.name, setup: one.setup, secretFrom: one.secretFrom ?? "sbx", takesHeader: one.takesHeader === true, events: one.events ?? {} })

const doing = (one: Pick<ReturnType<Webhooks["report"]>, "action" | "sandbox" | "command">) => (one.action === "run" ? "starts a run in a new sandbox" : one.action === "schedule" ? "starts a run of the profile's schedule" : `wakes ${one.sandbox}${one.command ? ` and runs \`${one.command.length > 60 ? `${one.command.slice(0, 60)}...` : one.command}\` in it` : ""}`)

const secretFrom = async (given: WebhookCommand): Promise<string> => {
  const secret = (await given.readStdin()).trim()
  if (secret.length < 16 || secret.length > 512 || /[^\x21-\x7e]/.test(secret)) throw fail("the secret on stdin is one line of 16 to 512 characters, with no spaces")
  return secret
}
const bodyFrom = async (given: WebhookCommand): Promise<unknown> => {
  const text = await given.readStdin()
  if (Buffer.byteLength(text) > MAX_WEBHOOK_BYTES) throw fail(`a webhook takes ${MAX_WEBHOOK_BYTES} bytes at most`)
  try {
    return JSON.parse(text)
  } catch {
    throw fail("what is on stdin is not JSON")
  }
}

const verifierOf = (given: WebhookCommand, id: string): WebhookVerifier => {
  const found = given.verifiers?.find((one) => one.id === id)
  if (!found) throw fail(`--verify is one of ${(given.verifiers ?? []).map((one) => one.id).join(", ")}, not ${JSON.stringify(id)}: a plugin of the profile can add a service (docs/plugins.md, "Checking a service's webhooks")`)
  return found
}

type Values = { wake?: string; run?: boolean; schedule?: boolean; command?: string; "no-command"?: boolean; "timeout-minutes"?: string; "per-hour"?: string; verify?: string; header?: string; event?: string[]; "any-event"?: boolean }

/** What a webhook does and takes, from what was given and (for a change) what it was. */
const checked = async (given: WebhookCommand, v: Values, had: Webhook | undefined) => {
  if ([v.wake !== undefined, v.run, v.schedule].filter(Boolean).length > 1) throw fail("--wake, --run and --schedule: a webhook does one of them")
  const action = v.run ? "run" : v.schedule ? "schedule" : v.wake !== undefined ? "wake" : had!.action
  if (v.schedule) {
    const plan = given.schedule()
    if (!plan) throw fail(`profile ${given.profile} has no [schedule] to run (\`${given.prog} skill show schedules\`)`)
    if (served() && (!plan.owner || account(plan.owner) !== account(servedUser() ?? ""))) throw fail(plan.owner ? `profile ${given.profile}'s runs are ${plan.owner}'s (schedule.owner), so a webhook that starts them is theirs to make` : `profile ${given.profile}'s runs are nobody's: set schedule.owner first`)
  }
  const sandbox = action === "wake" ? (v.wake ?? had!.sandbox) : ""
  if (v.wake !== undefined && !(await given.sandbox(sandbox))) throw fail(`no sandbox named ${sandbox} in profile ${given.profile}: a webhook wakes one that is there (\`${given.prog} ls\`), or with --run makes a new one each time`)
  if (v.run && !given.takesRuns()) {
    throw fail(`profile ${given.profile} takes no runs: say what a run does first (\`${given.prog} profile set ${given.profile} endpoint.command COMMAND\`, then endpoint.enabled true; \`${given.prog} skill show schedules\`)`)
  }
  if (v.command !== undefined && action !== "wake") throw fail(`--command goes with --wake: what a run does is the profile's ${action === "run" ? "endpoint.command" : "start.command"}`)
  const command = action !== "wake" || v["no-command"] ? "" : (v.command ?? had?.command ?? "").trim()
  if (v.command !== undefined && !command) throw fail("--command is a shell command line")
  if (command.length > 4096 || command.includes("\0")) throw fail("--command is a shell command line of 4096 characters at most: keep a longer one in a script in the sandbox")
  const minutes = v["timeout-minutes"] === undefined ? (had?.timeoutMinutes ?? DEFAULT_TIMEOUT_MINUTES) : Number(v["timeout-minutes"])
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_TIMEOUT_MINUTES) throw fail(`--timeout-minutes is a whole number, 1 to ${MAX_TIMEOUT_MINUTES}`)
  const perHour = v["per-hour"] === undefined ? (had?.perHour ?? DEFAULT_PER_HOUR) : /^\d+$/.test(v["per-hour"]) ? Number(v["per-hour"]) : NaN
  if (!Number.isInteger(perHour) || perHour > MAX_PER_HOUR) throw fail(`--per-hour is a whole number up to ${MAX_PER_HOUR}, or 0 for no limit`)
  const verify = v.verify ?? had?.verify ?? "token"
  const takesHeader = verifierOf(given, verify).takesHeader === true
  if (v.header !== undefined && !takesHeader) throw fail(`--verify ${verify} takes no --header: it knows its own`)
  const header = takesHeader ? (v.header ?? (had?.verify === verify ? had.header : "")).trim() : ""
  if (header && !/^[A-Za-z0-9-]{1,100}$/.test(header)) throw fail(`${JSON.stringify(header)} is not a header's name`)
  const events = v["any-event"] ? [] : [...new Set((v.event ?? had?.events ?? []).map((one) => one.trim()))]
  if (events.length > 50 || events.some((one) => !/^[^\s,]{1,200}$/.test(one))) throw fail("--event is one event's name (`push`, `pull_request.opened`), given again for each more, 50 at most")
  return { action, sandbox, command, timeoutMinutes: minutes, perHour, verify, header, events } as const
}
