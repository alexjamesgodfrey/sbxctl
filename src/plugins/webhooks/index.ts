/**
 * Webhooks: a profile that has this plugin can be woken, or have a run started, by a service's
 * signed request to its control plane (`sbx webhook`). The plugin says that it may, and by which
 * services: the ones built in (verifiers.ts), those given here, and those any other plugin of the
 * profile brings (`webhookVerifiers`). It puts nothing in a sandbox.
 *
 * What arrives, and what is then done as whom, is the control plane's own (control/webhooks.ts):
 * a verifier only says whether a request is the service's.
 */
import type { SandboxPlugin, WebhookVerifier } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import { served } from "../../core/served.ts"
import { VERIFIERS } from "./verifiers.ts"

export { checkWebhook, hmacVerifier, sameSecret, webhookBody, type HmacVerifierOptions } from "./verifiers.ts"

export interface WebhooksOptions {
  /** Services besides the ones built in; one with the id of a built-in takes its place. */
  readonly verifiers?: ReadonlyArray<WebhookVerifier>
}

const ID = "webhooks"
const checked = (verifier: WebhookVerifier): WebhookVerifier => {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(verifier.id)) throw new Error(`webhooks: a verifier's id is lowercase letters, digits and dashes, 32 at most, not ${JSON.stringify(verifier.id)}`)
  return verifier
}

export const webhooks = (options: WebhooksOptions = {}): SandboxPlugin => {
  const own = (options.verifiers ?? []).map(checked)
  return {
    id: ID,
    kind: "core",
    webhookVerifiers: [...VERIFIERS.filter((one) => !own.some((mine) => mine.id === one.id)), ...own],
    doctor: (ctx) => [
      served() || ctx.profile.controlUrl
        ? { level: "ok", label: "webhooks: arrive at the control plane (`sbx webhook ls`)" }
        : { level: "info", label: "webhooks: this profile is used without a control plane, which is where they arrive (`sbx serve`)" },
    ],
  }
}

/** The services a profile takes webhooks from; undefined: it takes none, as it has not the plugin. */
export const webhookVerifiersOf = (plugins: ReadonlyArray<SandboxPlugin>): ReadonlyArray<WebhookVerifier> | undefined => {
  if (!plugins.some((plugin) => plugin.id === ID)) return undefined
  const from = new Map<string, string>()
  return plugins.flatMap((plugin) =>
    (plugin.webhookVerifiers ?? []).map((verifier) => {
      checked(verifier)
      const other = from.get(verifier.id)
      if (other) throw new SbxError({ message: `two plugins check webhooks from "${verifier.id}": ${other} and ${plugin.id}` })
      from.set(verifier.id, plugin.id)
      return verifier
    }),
  )
}
