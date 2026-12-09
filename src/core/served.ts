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

import { AsyncLocalStorage } from "node:async_hooks"

/**
 * Per-request execution context when `sbx serve` handles requests in-process.
 * Stored in AsyncLocalStorage so concurrent requests never share or mutate `process.env`.
 */
export interface ServedRequestContext {
  /** Unique token identifying this request's lock ownership scope in `core/shared.ts`. */
  readonly scope: object
  readonly served: boolean
  readonly user?: string
  readonly person?: PersonInfo
  readonly admin?: boolean
  readonly email?: string
  readonly wakeFor?: string
  readonly personSettings?: { readonly profile: string; readonly sections: Record<string, Record<string, unknown>> }
  readonly teamSettings?: { readonly profile: string; readonly sections: Record<string, unknown> }
  /** Optional sink for streaming boot milestones (`created`, `ssh:ready`, `t3:pair-url:...`, etc.). */
  readonly onBootEvent?: (ev: string) => void
  /** Optional per-request stream writers for in-process stdout/stderr capture. */
  readonly stdout?: (chunk: string) => void
  readonly stderr?: (chunk: string) => void
}

const requestContext = new AsyncLocalStorage<ServedRequestContext>()

/** Active per-request context when running in-process under `sbx serve`, or undefined otherwise. */
export const currentServedContext = (): ServedRequestContext | undefined => requestContext.getStore()

/** Run `fn` inside an isolated per-request served context (never mutates `process.env`). */
export const runWithServedContext = <A>(ctx: Omit<ServedRequestContext, "scope"> & { readonly scope?: object }, fn: () => A): A =>
  requestContext.run({ ...ctx, scope: ctx.scope ?? {} }, fn)

/**
 * Inside an active ALS request context, route stdout to stderr for `--json` commands without
 * mutating the process-wide `console.log` global across concurrent requests.
 */
export const runWithQuietStdout = <A>(fn: () => A): A | undefined => {
  const ctx = requestContext.getStore()
  if (!ctx || !ctx.stderr) return undefined
  return requestContext.run({ ...ctx, stdout: ctx.stderr }, fn)
}

/**
 * Emit a boot milestone event (`created`, `ssh:ready`, `t3:ready`, `t3:pair-url:...`, `overlay:ready`)
 * to the active control-plane stream sink, if any. Never throws and never logs sensitive events.
 */
export const emitControlBootEvent = (ev: string): void => {
  const sink = requestContext.getStore()?.onBootEvent
  if (!sink || !ev) return
  try {
    sink(ev)
  } catch {
    // Sink failures must never abort a sandbox boot.
  }
}

/** Run `fn` with a boot-event sink attached to the current AsyncLocalStorage context. */
export const withControlBootEventSink = <A>(sink: (ev: string) => void, fn: () => A): A => {
  const parent = requestContext.getStore()
  if (parent) {
    return requestContext.run({ ...parent, onBootEvent: sink }, fn)
  }
  return requestContext.run(
    {
      scope: {},
      served: process.env.SBX_SERVED === "1",
      ...(process.env.SBX_USER ? { user: process.env.SBX_USER } : {}),
      ...(process.env.SBX_PERSON_ADMIN === "1" ? { admin: true } : {}),
      ...(process.env.SBX_EMAIL ? { email: process.env.SBX_EMAIL } : {}),
      ...(process.env[WAKE_FOR] ? { wakeFor: process.env[WAKE_FOR] } : {}),
      onBootEvent: sink,
    },
    fn,
  )
}

/** This `sbx` was started by a control plane to act for one person. */
export const served = (): boolean => {
  const ctx = requestContext.getStore()
  return ctx ? ctx.served : process.env.SBX_SERVED === "1"
}

/** Whether the active served caller is an admin of the profile. */
export const servedAdmin = (): boolean => {
  const ctx = requestContext.getStore()
  if (ctx) return ctx.served && ctx.admin === true
  return process.env.SBX_SERVED === "1" && process.env.SBX_PERSON_ADMIN === "1"
}

/** Active served user name (`SBX_USER`), reading ALS first when running in-process. */
export const servedUser = (): string | undefined => {
  const ctx = requestContext.getStore()
  if (ctx) return ctx.user || undefined
  return process.env.SBX_USER || undefined
}

/**
 * Whose sandboxes `wake --due` acts on, when a control plane runs it (control/server.ts): it runs
 * once for each person who made a sandbox with a schedule, as them, and once as itself for the
 * sandboxes nobody made (WAKE_UNOWNED). Unset: all of the profile's.
 */
export const WAKE_FOR = "SBX_WAKE_FOR"
export const WAKE_UNOWNED = "-"

export const servedWakeFor = (): string | undefined => {
  const ctx = requestContext.getStore()
  if (ctx) return ctx.wakeFor
  return process.env[WAKE_FOR] || undefined
}

/** For a served `sbx`: the email the person signed in to the control plane with, as the issuer verified it. */
export const servedEmail = (): string | undefined => {
  const ctx = requestContext.getStore()
  if (ctx) return ctx.served ? ctx.email || undefined : undefined
  return served() ? process.env.SBX_EMAIL || undefined : undefined
}

/** SBX_CONTROL=off: use a profile's own provider even though it names a control plane (for
 * whoever holds the credentials: the people who run it). */
export const controlOff = (): boolean => process.env.SBX_CONTROL === "off"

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
  const ctx = requestContext.getStore()
  if (ctx) return ctx.served ? checkedPerson(ctx.person ?? {}) : {}
  if (!served()) return {}
  try {
    return checkedPerson(JSON.parse(process.env.SBX_PERSON ?? "{}"))
  } catch {
    return {}
  }
}
