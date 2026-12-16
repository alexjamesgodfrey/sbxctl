/**
 * Which of three things this `sbx` is, for a profile that has a control plane.
 *
 * A control plane (`sbx serve`, control/server.ts) is an `sbx` that runs where a team's
 * credentials are, and does for each person who signs in what they could otherwise only do with
 * those credentials themselves. So a command about such a profile runs in two places:
 *
 *   - served: the `sbx` the control plane starts for one request, as the person who asked
 *     (SBX_SERVED=1, SBX_USER, SBX_PERSON). It makes, wakes and removes sandboxes with the
 *     profile's own provider, and adds nothing of the machine it runs on: no host entry, no
 *     forwarder, no desktop app. What it knows of the person is what their own machine sent.
 *   - client: the `sbx` on a person's machine, for a profile with `[control] url`. It asks the
 *     control plane for everything that needs the credentials, and does this machine's half
 *     itself: its way in, its apps.
 *
 * Anything else is plain: a profile without a control plane, where one `sbx` does both.
 */
import { emitControlBootEvent, emitControlCreated, envOf, runInRequestContext, runWithQuietStdout } from "./context.ts"

export { emitControlBootEvent, emitControlCreated, runWithQuietStdout }

export interface ServedRequestContext {
  readonly scope?: object
  readonly served: boolean
  readonly user?: string
  readonly person?: PersonInfo
  readonly admin?: boolean
  readonly email?: string
  readonly wakeFor?: string
  readonly personSettings?: { readonly profile: string; readonly sections: Record<string, Record<string, unknown>> }
  readonly teamSettings?: { readonly profile: string; readonly sections: Record<string, unknown> }
  readonly onBootEvent?: (ev: string) => void
  readonly stdout?: (chunk: string) => void
  readonly stderr?: (chunk: string) => void
}

/** Compatibility wrapper that runs `fn` inside `RequestContext` ALS without mutating `process.env`. */
export const runWithServedContext = <A>(ctx: ServedRequestContext, fn: () => A): A =>
  runInRequestContext(
    {
      scope: ctx.scope ?? {},
      env: {
        SBX_SERVED: ctx.served ? "1" : "0",
        SBX_USER: ctx.user,
        SBX_PERSON_ADMIN: ctx.admin ? "1" : undefined,
        SBX_EMAIL: ctx.email,
        [WAKE_FOR]: ctx.wakeFor,
        SBX_PERSON: ctx.person ? JSON.stringify(ctx.person) : undefined,
        SBX_PERSON_SETTINGS: ctx.personSettings ? JSON.stringify(ctx.personSettings) : undefined,
        SBX_TEAM_SETTINGS: ctx.teamSettings ? JSON.stringify(ctx.teamSettings) : undefined,
      },
      stdout: [],
      stderr: [],
      ...(ctx.stdout ? { onStdout: ctx.stdout } : {}),
      ...(ctx.stderr ? { onStderr: ctx.stderr } : {}),
      ...(ctx.onBootEvent ? { onBootEvent: ctx.onBootEvent } : {}),
    },
    fn,
  )

/** This `sbx` was started by a control plane to act for one person. */
export const served = (): boolean => envOf("SBX_SERVED") === "1"

/**
 * Whose sandboxes `wake --due` acts on, when a control plane runs it (control/server.ts): it runs
 * once for each person who made a sandbox with a schedule, as them, and once as itself for the
 * sandboxes nobody made (WAKE_UNOWNED). Unset: all of the profile's.
 */
export const WAKE_FOR = "SBX_WAKE_FOR"
export const WAKE_UNOWNED = "-"

/** Who a command is run for when the control plane runs it for a sandbox (control/server.ts). */
export const sandboxCaller = (): { profile: string; sandbox: string; owner: string } | null => {
  const raw = envOf("SBX_SANDBOX_CALLER")
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as { profile?: unknown; sandbox?: unknown; owner?: unknown }
    return typeof parsed.profile === "string" && typeof parsed.sandbox === "string" ? { profile: parsed.profile, sandbox: parsed.sandbox, owner: typeof parsed.owner === "string" ? parsed.owner : "" } : null
  } catch {
    return null
  }
}

/** For a served `sbx`: whether the person signed in as an admin. */
export const servedAdmin = (): boolean => served() && envOf("SBX_PERSON_ADMIN") === "1"

/** For a served `sbx`: the OS/display user name set by `SBX_USER`, if any. */
export const servedUser = (): string | undefined => envOf("SBX_USER") || undefined

/** For a served `sbx`: the `SBX_WAKE_FOR` owner hint, if any. */
export const servedWakeFor = (): string | undefined => envOf(WAKE_FOR) || undefined

/** For a served `sbx`: the email the person signed in to the control plane with, as the issuer verified it. */
export const servedEmail = (): string | undefined => (served() ? envOf("SBX_EMAIL") || undefined : undefined)

/** SBX_CONTROL=off: use a profile's own provider even though it names a control plane (for
 * whoever holds the credentials: the people who run it). */
export const controlOff = (): boolean => envOf("SBX_CONTROL") === "off"

/** What a person's own machine tells the control plane about them, for the sandboxes they enter. */
export interface PersonInfo {
  /** Their public ssh key on that machine: what lets them in to their account. */
  readonly key?: string
  readonly gitName?: string
  readonly gitEmail?: string
}

/** What a sandbox takes as a person's key (plugins/ssh/guest/person.sh). */
const KEY_RE = /^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+( [^\r\n]{0,200})?$/
const LINE_RE = /^[^\r\n\0]{0,200}$/

/** What is in it that can be used as it is: a public key that is one, one line of a name. */
export const checkedPerson = (given: unknown): PersonInfo => {
  const from = (typeof given === "object" && given !== null ? given : {}) as Record<string, unknown>
  const key = typeof from.key === "string" ? from.key.trim() : ""
  const line = (value: unknown) => (typeof value === "string" && LINE_RE.test(value) ? value.trim() : "")
  return {
    ...(KEY_RE.test(key) ? { key } : {}),
    ...(line(from.gitName) ? { gitName: line(from.gitName) } : {}),
    ...(line(from.gitEmail) ? { gitEmail: line(from.gitEmail) } : {}),
  }
}

/** For a served `sbx`: the person it acts for, as their machine described them. */
export const servedPerson = (): PersonInfo => {
  if (!served()) return {}
  try {
    return checkedPerson(JSON.parse(envOf("SBX_PERSON") ?? "{}"))
  } catch {
    return {}
  }
}
