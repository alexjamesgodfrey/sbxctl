/**
 * 1Password as a profile's secret provider (see core/secrets.ts): a secret is an item, by its
 * title or id, and its fields are the item's fields by their labels (`token_id`, `token_secret`).
 * Read through 1Password's `op` CLI: with the desktop app's integration it asks the person to
 * approve, as the app does; on a machine without the app, with a service account's token in
 * OP_SERVICE_ACCOUNT_TOKEN.
 */
import { run as runLocal } from "../core/host.ts"
import type { SecretProvider } from "../core/secrets.ts"
import type { SecretsOverrides } from "./aws.ts"

export interface OnePasswordOptions {
  /** The vault the items are in, by name or id. Default: every vault the person can read. */
  readonly vault?: string
  /** The 1Password account to read with (its sign-in address or id), when the person has several. */
  readonly account?: string
}

/** What op says is wrong: the first line of it, without its time stamp (what follows is advice of its own). */
const firstLine = (text: string) => text.trim().split("\n")[0]?.replace(/^\[ERROR\] \S+ \S+ /, "").slice(0, 300).replace(/\.$/, "") ?? ""

export const onePassword = (options: OnePasswordOptions = {}, overrides: SecretsOverrides = {}): SecretProvider => {
  const run = overrides.run ?? runLocal
  return {
    kind: "secrets",
    name: "1password",
    description: `1Password (${options.vault ? `vault ${options.vault}` : "any vault"})`,
    read: async (secret) => {
      const args = ["item", "get", secret, "--format", "json", "--reveal", ...(options.vault ? ["--vault", options.vault] : []), ...(options.account ? ["--account", options.account] : [])]
      // Approving in the app can take a person a moment.
      let out = await run("op", args, { timeoutMs: 120_000 })
      // An op from before values were hidden by default doesn't know the flag, and needs none.
      if (out.code > 0 && /unknown flag: --reveal/.test(out.stderr)) out = await run("op", args.filter((arg) => arg !== "--reveal"), { timeoutMs: 120_000 })
      if (out.code === -1) throw new Error(`it is read with 1Password's CLI, op, which didn't start (${firstLine(out.stderr) || "is it installed?"}): https://developer.1password.com/docs/cli/get-started`)
      if (out.code !== 0) {
        throw new Error(`${firstLine(out.stderr) || `op exited ${out.code}`}. In the 1Password app, turn on Settings > Developer > "Integrate with 1Password CLI" and unlock it; without the app, set OP_SERVICE_ACCOUNT_TOKEN`)
      }
      let item: { fields?: unknown }
      try {
        item = JSON.parse(out.stdout) as { fields?: unknown }
      } catch {
        throw new Error("op did not answer with the item as JSON")
      }
      const fields: Record<string, string> = {}
      for (const field of Array.isArray(item.fields) ? (item.fields as Array<{ label?: unknown; value?: unknown }>) : []) {
        // The first field of a label counts: an item can have the same label in two sections.
        if (typeof field.label === "string" && typeof field.value === "string" && field.value !== "" && !Object.hasOwn(fields, field.label)) fields[field.label] = field.value
      }
      return fields
    },
  }
}
