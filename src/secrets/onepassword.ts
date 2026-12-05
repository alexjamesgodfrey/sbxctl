/**
 * 1Password as a profile's secret provider (see core/secrets.ts): a secret is an item, by its
 * title or id, and its fields are the item's fields by their labels (`token_id`, `token_secret`).
 * An item of the kind "SSH Key" gives its private key as `ssh_key`. Read through 1Password's
 * `op` CLI: with the desktop app's integration, or on a machine without the app with a service
 * account's token in OP_SERVICE_ACCOUNT_TOKEN.
 *
 * With the app, 1Password asks the person to approve (Touch ID) for every new terminal and for
 * every program that isn't started from one, and again after ten minutes without use. sbx reads
 * the secret from all of those: a command in a new tab, the forwarder in the background, an
 * app's connection. So what was read is kept, in a file of sbx's own that only the person can
 * read, for `keepHours` (twelve by default: asked once a working day). It is forgotten when it is
 * refused where it is used, and never kept with `keepHours: 0`.
 *
 * And a prompt that nobody answered is not followed by another from the background. An app that
 * keeps a connection to a sandbox tries again every few minutes, all night: once what was kept
 * has run out, each try would put a prompt on the screen of someone who isn't there. So after a
 * prompt that wasn't approved, a command without a terminal (an app's connection, a background
 * process, an agent's command) is refused at once, and says how to approve: any sbx command in a
 * terminal, where a person is, asks again. After twelve hours the background may ask once more.
 */
import { createHash } from "node:crypto"
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { run as runLocal, STATE_DIR } from "../core/host.ts"
import type { SecretProvider } from "../core/secrets.ts"
import type { SecretsOverrides } from "./aws.ts"

export interface OnePasswordOptions {
  /** The vault the items are in, by name or id. Default: every vault the person can read. */
  readonly vault?: string
  /** The 1Password account to read with (its sign-in address or id), when the person has several. */
  readonly account?: string
  /** How long what was read is kept on this machine before 1Password is asked again. Default 12;
   * 0: never kept, and asked every time. */
  readonly keepHours?: number
}

/** Stand-ins for what it does on this machine (tests). */
export interface OnePasswordOverrides extends SecretsOverrides {
  /** Where what was read is kept. Default: `secrets` in sbx's state directory. */
  readonly keptIn?: string
  readonly now?: () => number
  /** Is a person at this command (it has a terminal)? Default: asks the process. */
  readonly attended?: () => boolean
}

/** How long the background stays quiet after a prompt nobody approved. */
const QUIET_MS = 12 * 3600_000

/** What op says is wrong: the first line of it, without its time stamp (what follows is advice of its own). */
const firstLine = (text: string) => text.trim().split("\n")[0]?.replace(/^\[ERROR\] \S+ \S+ /, "").slice(0, 300).replace(/[\s.:]+$/, "") ?? ""

/** The person was asked to approve and didn't: nobody there, or they said no. */
const notApproved = (said: string) => /authorization (timeout|denied|prompt dismissed)|prompt dismissed|user cancell?ed/i.test(said)

/** What to do about it, by what op said. */
const advice = (said: string) =>
  notApproved(said)
    ? "1Password asked you to approve and got no yes: run it again, and approve when it asks"
    : /more than one item/i.test(said)
      ? "Say which vault ([secrets] vault), or name the item by its id (in the app: Copy Item UUID)"
      : /isn't an item|isn't a vault/i.test(said)
        ? "Check the item's title, and the vault and account in [secrets]"
        : 'In the 1Password app, turn on Settings > Developer > "Integrate with 1Password CLI" and unlock it; without the app, set OP_SERVICE_ACCOUNT_TOKEN'

interface Field {
  readonly label?: unknown
  readonly value?: unknown
  readonly section?: unknown
  readonly ssh_formats?: { readonly openssh?: { readonly value?: unknown } }
}

/** An item's fields by their labels. Of two with one label, the one outside any section counts,
 * then the first. A private key is taken in the form ssh reads. */
const fieldsOf = (item: { readonly category?: unknown; readonly fields?: unknown }): Record<string, string> => {
  const all = Array.isArray(item.fields) ? (item.fields as Field[]) : []
  const fields: Record<string, string> = {}
  for (const field of [...all.filter((f) => !f.section), ...all.filter((f) => f.section)]) {
    const value = typeof field.ssh_formats?.openssh?.value === "string" ? field.ssh_formats.openssh.value : field.value
    if (typeof field.label === "string" && typeof value === "string" && value !== "" && !Object.hasOwn(fields, field.label)) fields[field.label] = value
  }
  // 1Password's own kind of item for a key calls it "private key": the same as a field `ssh_key`.
  if (item.category === "SSH_KEY" && !Object.hasOwn(fields, "ssh_key") && fields["private key"]) fields.ssh_key = fields["private key"]
  return fields
}

export const onePassword = (options: OnePasswordOptions = {}, overrides: OnePasswordOverrides = {}): SecretProvider => {
  const run = overrides.run ?? runLocal
  const now = overrides.now ?? Date.now
  const attended = overrides.attended ?? (() => Boolean(process.stderr.isTTY || process.stdin.isTTY))
  const keepHours = options.keepHours ?? 12
  if (!Number.isFinite(keepHours) || keepHours < 0) throw new Error(`1password: keepHours is a number of hours, 0 or more, not ${JSON.stringify(options.keepHours)}`)
  // A service account's token says which account it is; op refuses to be told as well.
  const account = () => (process.env.OP_SERVICE_ACCOUNT_TOKEN ? undefined : options.account)
  /** One file per secret, vault and account: the same title elsewhere is another secret. */
  const keptAt = (secret: string) =>
    join(overrides.keptIn ?? join(STATE_DIR, "secrets"), `1password-${createHash("sha256").update(JSON.stringify([options.account ?? process.env.OP_ACCOUNT ?? "", options.vault ?? "", secret])).digest("hex").slice(0, 16)}.json`)
  const forget = (secret: string) => rmSync(keptAt(secret), { force: true })
  /** Left when a prompt for this secret wasn't approved, for the background to stay quiet by. */
  const unanswered = (secret: string) => `${keptAt(secret)}.unanswered`
  const quiet = (secret: string) => {
    try {
      return now() - Number(readFileSync(unanswered(secret), "utf8")) < QUIET_MS
    } catch {
      return false
    }
  }
  const kept = (secret: string): Record<string, string> | undefined => {
    try {
      const found = JSON.parse(readFileSync(keptAt(secret), "utf8")) as { until?: unknown; fields?: unknown }
      if (typeof found.until === "number" && now() < found.until && typeof found.fields === "object" && found.fields !== null) return found.fields as Record<string, string>
    } catch {
      // not kept, or not readable: ask
    }
    return undefined
  }
  const keep = (secret: string, fields: Record<string, string>) => {
    const path = keptAt(secret)
    mkdirSync(join(path, ".."), { recursive: true, mode: 0o700 })
    const tmp = `${path}.tmp-${process.pid}`
    writeFileSync(tmp, JSON.stringify({ until: now() + keepHours * 3600_000, fields }), { mode: 0o600 })
    chmodSync(tmp, 0o600)
    renameSync(tmp, path)
  }

  return {
    kind: "secrets",
    name: "1password",
    description: `1Password (${options.vault ? `vault ${options.vault}` : "any vault"}; ${keepHours > 0 ? `kept on this machine for ${keepHours} h` : "asked every time"})`,
    forget,
    read: async (secret) => {
      // A reference names one field; an item is named by its title or id, and its vault in [secrets].
      if (secret.startsWith("op://")) throw new Error("name the item by its title or id, and its vault with [secrets] vault, not by an op:// reference")
      if (keepHours === 0) forget(secret)
      else {
        const found = kept(secret)
        if (found) return found
      }
      if (!attended() && quiet(secret)) {
        throw new Error("1Password asked for approval earlier and nobody gave it, so nothing in the background asks again for now. Run an sbx command in a terminal (`sbx doctor`) and approve there")
      }
      const args = ["item", "get", secret, "--format", "json", "--reveal", ...(options.vault ? ["--vault", options.vault] : []), ...(account() ? ["--account", account()!] : [])]
      // Approving in the app can take a person a moment.
      let out = await run("op", args, { timeoutMs: 120_000 })
      // An op from before values were hidden by default doesn't know the flag, and needs none.
      if (out.code > 0 && /unknown flag: --reveal/.test(out.stderr)) out = await run("op", args.filter((arg) => arg !== "--reveal"), { timeoutMs: 120_000 })
      const leftUnanswered = () => {
        mkdirSync(join(unanswered(secret), ".."), { recursive: true, mode: 0o700 })
        writeFileSync(unanswered(secret), String(now()), { mode: 0o600 })
      }
      if (out.timedOut) {
        leftUnanswered()
        throw new Error("1Password did not answer within two minutes: is the app locked, or waiting for you to approve?")
      }
      if (out.code === -1) throw new Error(`it is read with 1Password's CLI, op, which didn't start (${firstLine(out.stderr) || "is it installed?"}): https://developer.1password.com/docs/cli/get-started`)
      if (out.code !== 0) {
        const said = firstLine(out.stderr) || `op exited ${out.code}`
        if (notApproved(said)) leftUnanswered()
        throw new Error(`${said}. ${advice(said)}`)
      }
      let item: { category?: unknown; fields?: unknown }
      try {
        item = JSON.parse(out.stdout) as { category?: unknown; fields?: unknown }
      } catch {
        throw new Error("op did not answer with the item as JSON")
      }
      const fields = fieldsOf(item)
      rmSync(unanswered(secret), { force: true })
      if (keepHours > 0) keep(secret, fields)
      return fields
    },
  }
}
