/**
 * State providers: where a shared profile keeps its sandboxes, so that everyone who uses the
 * profile sees, wakes and removes the same ones (see shared.ts for what is kept and how).
 *
 * sbxctl has several kinds of extension. A sandbox provider owns compute and plugins add to a
 * sandbox (plugin.ts); a secret provider is where the sandbox provider's own credentials come
 * from (secrets.ts). A state provider is the fourth: a small key-value store a team can reach,
 * kept apart from the sandbox provider so that any provider can be shared, and the list of
 * sandboxes doesn't depend on the compute. A profile has at most one. One without keeps its
 * sandboxes on each machine only: it is not shared.
 *
 * Built in: AWS DynamoDB (state/aws.ts) and Cloudflare D1 (state/cloudflare.ts). Anything that can
 * answer these five calls can be another, in a profile written as code. Two rules it must keep:
 * a read sees every write made before it (no copies that lag), and `put` with `ifAbsent` writes
 * only when the key isn't there, at once for everyone. Locks are made of that. `put` with
 * `ifValueEquals` it should keep too: old entries are rewritten with it, and a store that passes it
 * over writes them whatever is there by then, over what a teammate changed in that moment.
 */
import { Effect } from "effect"
import { SbxError } from "./provider.ts"

/**
 * What an error says when a write may have been made all the same: it was sent, and its answer did
 * not come. A control plane that reads it takes the write as made until it has read otherwise.
 */
export const MAYBE_WRITTEN = "it may have been written all the same"

export type StateWriteOp =
  | { readonly op: "put"; readonly key: string; readonly value: string; readonly ifAbsent?: boolean; readonly ifValueEquals?: string }
  | { readonly op: "delete"; readonly key: string; readonly ifValueEquals?: string }
  /** Nothing written: the others only when this key holds exactly that. */
  | { readonly op: "check"; readonly key: string; readonly ifValueEquals: string }

export interface StateProvider {
  readonly kind: "state"
  /** "aws", "cloudflare". */
  readonly name: string
  /** For people, without connecting: "DynamoDB table sbx-state (us-west-2)". */
  readonly description: string
  /** Every key that starts with `prefix`, with its value. */
  readonly list: (prefix: string) => Promise<ReadonlyArray<{ readonly key: string; readonly value: string }>>
  readonly get: (key: string) => Promise<string | null>
  /** Write it; with `ifAbsent`, only when the key doesn't exist yet; with `ifValueEquals`, only when it holds exactly that (compare and swap). Says whether it wrote. */
  readonly put: (key: string, value: string, options?: { readonly ifAbsent?: boolean; readonly ifValueEquals?: string }) => Promise<boolean>
  readonly delete: (key: string) => Promise<void>
  /** Atomically apply puts and conditional/unconditional deletes together when supported. Returns false if a condition failed. */
  readonly transactWrite?: (ops: ReadonlyArray<StateWriteOp>) => Promise<boolean>
  /**
   * Make the store, once, as someone allowed to (`sbx state setup`): a table, a database. Leaves
   * one that is there as it is. Resolves to what it did, in a few words for people.
   */
  readonly setup: () => Promise<{ readonly made: boolean; readonly said: string }>
}

/** The store as Effects, failing with what to do when it can't be reached. */
export interface StateStore {
  readonly list: (prefix: string) => Effect.Effect<ReadonlyArray<{ readonly key: string; readonly value: string }>, SbxError>
  readonly get: (key: string) => Effect.Effect<string | null, SbxError>
  readonly put: (key: string, value: string, options?: { readonly ifAbsent?: boolean; readonly ifValueEquals?: string }) => Effect.Effect<boolean, SbxError>
  readonly delete: (key: string) => Effect.Effect<void, SbxError>
  readonly transactWrite?: (ops: ReadonlyArray<StateWriteOp>) => Effect.Effect<boolean, SbxError>
}

export const stateStore = (state: StateProvider): StateStore => {
  const attempt = <A>(use: () => Promise<A>) =>
    Effect.tryPromise({
      try: use,
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `${state.description}: ${cause instanceof Error ? cause.message : String(cause)}`, cause })),
    })
  return {
    list: (prefix) => attempt(() => state.list(prefix)),
    get: (key) => attempt(() => state.get(key)),
    put: (key, value, options) => attempt(() => state.put(key, value, options)),
    delete: (key) => attempt(() => state.delete(key)),
    ...(state.transactWrite ? { transactWrite: (ops) => attempt(() => state.transactWrite!(ops)) } : {}),
  }
}
