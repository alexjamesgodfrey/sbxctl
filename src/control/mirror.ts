/**
 * The sandboxes of a profile that is used through its control plane, as this machine has them:
 * a copy of what the control plane says, and nothing more. Where a shared profile's machines all
 * write to a state provider (core/shared.ts), a control plane's clients only read: every change
 * is the control plane's own, so there are no locks to take and nothing to publish.
 *
 * What this machine alone knows of a sandbox (its forwarder, whether its apps were told) stays
 * in the local copy as it is.
 */
import { Effect } from "effect"
import type { ProfileConfig } from "../core/config.ts"
import { say } from "../core/host.ts"
import { SbxError } from "../core/provider.ts"
import type { Sharing } from "../core/shared.ts"
import type { Sandbox, Store } from "../core/state.ts"
import { documentRemote } from "./client.ts"
import type { Control } from "./provider.ts"

export interface Mirror extends Sharing {
  /** The same as `pull`, after the control plane looked at which sandboxes went to sleep by themselves. */
  readonly checked: Effect.Effect<void, SbxError>
  /** Adopt a Sandbox record already returned by a streaming control-plane RPC without an extra `_records` round-trip. */
  readonly adopt: (remote: Sandbox) => boolean
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

export const makeMirror = (control: Control, store: Store, profile: ProfileConfig): Mirror => {
  const records = (args: ReadonlyArray<string>) =>
    Effect.tryPromise({
      try: async () => (await documentRemote<{ sandboxes: ReadonlyArray<Sandbox> }>(control.url, { profile: profile.name, argv: ["_records", ...args] })).sandboxes,
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: text(cause), cause })),
    })

  /** Take one as the control plane has it. Not over a sandbox of another profile of this machine. */
  const take = (remote: Sandbox): boolean => {
    const local = store.get(remote.name)
    if (local && local.profile !== profile.name) {
      say(`warning: ${profile.name} has a sandbox called ${remote.name}, and so does your profile ${local.profile}; the control plane's is not shown`)
      return false
    }
    // Another sandbox than the one this machine knew by that name: what it noted about the old one goes.
    if (local && local.createdAt !== remote.createdAt) store.delete(local.name)
    store.put({ ...remote, profile: profile.name })
    return true
  }

  const all = (args: ReadonlyArray<string>) =>
    Effect.gen(function* () {
      const remote = yield* records(args)
      const names = new Set(remote.filter(take).map((sandbox) => sandbox.name))
      for (const local of store.all()) if (local.profile === profile.name && !names.has(local.name)) store.delete(local.name)
      store.markSynced(profile.name)
    })

  const refresh = (name: string) =>
    Effect.gen(function* () {
      const [remote] = yield* records([name])
      if (remote) take(remote)
      else if (store.get(name)?.profile === profile.name) store.delete(name)
    })

  return {
    enabled: true,
    pull: all([]),
    checked: all(["--check"]),
    refresh,
    adopt: take,
    // Nothing is changed from here, so there is nothing to hold or to publish.
    exclusive: (_name, _what, body) => body,
    holding: () => Effect.void,
    flush: () => Effect.void,
  }
}
