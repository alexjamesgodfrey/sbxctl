/**
 * Secret providers: where a profile keeps the credentials sbxctl itself starts from.
 *
 * sbxctl has several kinds of extension. A sandbox provider owns compute, and plugins add to a
 * sandbox (see plugin.ts); a state provider keeps a shared profile's sandboxes (state-provider.ts). A secret provider is where the sandbox provider's own credentials
 * come from (Modal's token, exe.dev's key): a store a team already signs in to, so that a
 * repo's config works for anyone who can sign in there and has nothing else set up. A profile
 * uses at most one, and needs none when those credentials are on the machine (a profile in
 * ~/.modal.toml, a key file).
 *
 * These are not the secrets of the sandbox provider (its capability `secrets`, `sbx secret …`):
 * those are kept for sandboxes, a GitHub token or a model key, and are added outside them.
 *
 * A secret here has a name and a few named fields of text. Built in: AWS Secrets Manager
 * (secrets/aws.ts) and 1Password (secrets/onepassword.ts). Anything that can answer `read` can be
 * another, in a profile written as code.
 */
import { SbxError } from "./provider.ts"

export interface SecretProvider {
  readonly kind: "secrets"
  /** "aws", "1password". */
  readonly name: string
  /** For people, without connecting: "AWS Secrets Manager (us-west-2)". */
  readonly description: string
  /**
   * The fields of the secret called `secret`. It may ask the person to sign in or to approve.
   * Rejects with an Error whose message says what is wrong and what to do about it: it is shown
   * as it is, after what the secret was wanted for.
   */
  readonly read: (secret: string) => Promise<Readonly<Record<string, string>>>
  /** For one that keeps what it read between commands: forget this secret. Called when what it
   * held was refused where it is used (a token that was rotated), so that it is read anew. */
  readonly forget?: (secret: string) => void
}

/** One secret of a secret provider: what a sandbox provider is given in place of a credential. */
export interface SecretRef {
  readonly from: SecretProvider
  readonly name: string
}

/** For people: `secret team/dev/modal in AWS Secrets Manager (us-west-2)`. */
export const describeSecret = (ref: SecretRef) => `secret ${ref.name} in ${ref.from.description}`

/** What was read, for as long as this process runs: a command asks its secret provider once. */
const known = new WeakMap<SecretProvider, Map<string, Promise<Readonly<Record<string, string>>>>>()

/** Read it again next time: what it held was refused (a token that was rotated, say). */
export const forgetSecret = (ref: SecretRef) => {
  known.get(ref.from)?.delete(ref.name)
  ref.from.forget?.(ref.name)
}

/**
 * The `fields` of a secret, which hold `what` ("the Modal token"). Refused, in words for the
 * person running the command, when the secret can't be read or lacks one of them.
 */
export const secretFields = async <K extends string>(ref: SecretRef, what: string, fields: ReadonlyArray<K>): Promise<Readonly<Record<K, string>>> => {
  let secrets = known.get(ref.from)
  if (!secrets) known.set(ref.from, (secrets = new Map()))
  let reading = secrets.get(ref.name)
  if (!reading) {
    reading = ref.from.read(ref.name)
    secrets.set(ref.name, reading)
    // A failure isn't kept: signing in and trying again must work within one process (the TUI).
    reading.catch(() => secrets.get(ref.name) === reading && secrets.delete(ref.name))
  }
  let values: Readonly<Record<string, string>>
  try {
    values = await reading
  } catch (cause) {
    const said = cause instanceof Error ? cause.message : String(cause)
    // On a control plane, the usual cause: its role reads only the secrets it is let read.
    const onControlPlane = process.env.SBX_SERVED === "1" || process.env.SBX_STORED_PROFILES !== undefined
    const hint = onControlPlane && /AccessDenied|ResourceNotFound|not authorized|PERMISSION_DENIED|NOT_FOUND|refused access|was not found/i.test(said)
      ? ` (it is read by exactly the name ${ref.name}, from the profile's [secrets], with the control plane's own credentials: a control plane must be allowed to read it, which with infra/control or infra/control-gcp is SBX_CONTROL_READ_SECRETS)`
      : ""
    throw new SbxError({ message: `could not read ${what} from ${describeSecret(ref)}: ${said}${hint}`, cause })
  }
  const missing = fields.filter((field) => typeof values[field] !== "string" || values[field] === "")
  // Not remembered that way: once the secret is put right, the next command reads it as it is.
  if (missing.length) forgetSecret(ref)
  if (missing.length) throw new SbxError({ message: `${describeSecret(ref)} should hold ${what} as ${fields.join(" and ")}; it has no ${missing.join(" and no ")}` })
  return values as Readonly<Record<K, string>>
}
