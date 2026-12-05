/**
 * The sandbox provider: the one service in a profile that owns compute. Modal is the built-in
 * one; anything that can create a container, run commands in it and snapshot its filesystem can
 * be another (see providers/docker for a local one).
 *
 * What a provider creates and stops is an instance: what runs while a sandbox is awake. The
 * sandbox itself (its name, repo and snapshots) is the engine's to keep, in state.ts.
 */
import { Context, Data, type Effect, type Layer } from "effect"
import type { Capability, ExecResult, ImageSpec, SandboxSpec } from "./plugin.ts"

/** A failure with a message meant for the person running the command. */
export class SbxError extends Data.TaggedError("SbxError")<{ readonly message: string; readonly cause?: unknown }> {}

/** The instance's name is still held by one that is shutting down. Worth retrying shortly. */
export class NameInUse extends Data.TaggedError("NameInUse")<{ readonly name: string }> {}

export interface CreateRequest {
  /** Unique among the profile's running instances. */
  readonly name: string
  /** A fresh image to build (cached by the provider), or a snapshot to restore. */
  readonly image: { readonly spec: ImageSpec } | { readonly snapshot: string }
  readonly command: ReadonlyArray<string>
  readonly spec: SandboxSpec
  readonly cpu: number
  readonly memoryMiB: number
  readonly timeoutSeconds: number
  readonly region?: string
}

/** What an instance left behind when it stopped by itself: a snapshot, or why there is none. */
export type ExitSnapshot = { readonly snapshot: string } | { readonly none: string }

export interface ProviderInstance {
  readonly id: string
  readonly exec: (command: string, options?: { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void; stopOnLine?: string }) => Effect.Effect<ExecResult, SbxError>
  readonly alive: Effect.Effect<boolean, SbxError>
  readonly awaitSidecars?: Effect.Effect<void, SbxError>
  readonly streamBoot?: (
    payload: string,
    onLine: (line: string) => void,
    options?: { timeoutSeconds?: number },
  ) => Effect.Effect<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }, SbxError>
  /** Snapshot the filesystem, with no expiry. Returns the snapshot's id. */
  readonly snapshot: Effect.Effect<string, SbxError>
  readonly terminate: Effect.Effect<void, SbxError>
  /**
   * Stop it and keep nothing of it: for a sandbox that is being removed. Only a provider whose
   * snapshot of an instance is the instance itself (a paused VM) has this, because there
   * `terminate` alone would leave that VM behind. Without it the engine uses `terminate`.
   */
  readonly destroy?: Effect.Effect<void, SbxError>
  /** Public URL of a published port (capability `tunnels`). */
  readonly tunnelUrl: (port: number) => Effect.Effect<string, SbxError>
  /** A token for one client through the provider's proxy to `port` (capability `connectTokens`).
   * The client sends it as `Bearer <token>` in `header` (default `Authorization`). */
  readonly connectToken: (port: number, metadata: string) => Effect.Effect<{ readonly url: string; readonly token: string; readonly header?: string }, SbxError>
  /** Run a shell command in a sidecar of the instance (capability `sidecars`). */
  readonly sidecarExec: (sidecar: string, command: string, options?: { timeoutSeconds?: number; stdin?: string }) => Effect.Effect<ExecResult, SbxError>
  /** Reload mounted volumes on this instance (capability `volumes`). */
  readonly reloadVolumes?: Effect.Effect<void, SbxError>
}

export interface SandboxProviderShape {
  readonly name: string
  /** For people: where sandboxes run, e.g. "Modal acme/dev". */
  readonly description: string
  /** The provider-side grouping instances are created in (a Modal app). */
  readonly app: string
  readonly capabilities: ReadonlySet<Capability>
  /**
   * false: an instance runs until it is stopped, and a request's `timeoutSeconds` is not a limit
   * (a VM that is paused and resumed). Left out or true: the provider stops an instance after
   * `timeoutSeconds`, so a sandbox puts itself to sleep shortly before.
   */
  readonly lifetimeLimit?: boolean
  /** Do the credentials work? */
  readonly check: Effect.Effect<void, SbxError>
  /** True if `create` supports `bootFromStdin` and instances implement `streamBoot`. */
  readonly supportsStdinBoot?: boolean
  readonly create: (request: CreateRequest, options: { readonly announceBuild: (message: string) => void }) => Effect.Effect<ProviderInstance, SbxError | NameInUse>
  /** Materialize an ImageSpec into an immutable provider image/snapshot ID without running a sandbox. */
  readonly buildImage?: (spec: ImageSpec, options: { readonly announceBuild: (message: string) => void }) => Effect.Effect<string, SbxError>
  /** A running instance by id, or null when it no longer runs. */
  readonly find: (id: string) => Effect.Effect<ProviderInstance | null, SbxError>
  readonly deleteSnapshot: (id: string) => Effect.Effect<void, SbxError>
  /**
   * The snapshot an instance left when it stopped, kept without expiry like one from `snapshot`.
   * Every provider takes one, which is what lets a sandbox put itself to sleep. Waits up to `waitSeconds` while it is still being written,
   * and fails when it isn't there by then: asking again later can succeed.
   */
  readonly exitSnapshot: (id: string, options: { readonly waitSeconds: number }) => Effect.Effect<ExitSnapshot, SbxError>
  /** Delete the exit snapshot of an instance whose filesystem was saved another way. Fails while
   * that snapshot is still being written. */
  readonly discardExitSnapshot: (id: string) => Effect.Effect<void, SbxError>
  /**
   * A small key-value store that everyone using this provider account sees (capability
   * `registry`): where a shared profile keeps its sandboxes. `put` with `ifAbsent` writes only
   * when the key doesn't exist and says whether it wrote, which is what makes a lock.
   */
  readonly kv: {
    readonly list: (prefix: string) => Effect.Effect<ReadonlyArray<{ readonly key: string; readonly value: string }>, SbxError>
    readonly get: (key: string) => Effect.Effect<string | null, SbxError>
    readonly put: (key: string, value: string, options?: { readonly ifAbsent?: boolean }) => Effect.Effect<boolean, SbxError>
    readonly delete: (key: string) => Effect.Effect<void, SbxError>
  }
  /** Named secrets (capability `secrets`). */
  readonly hasSecret: (name: string) => Effect.Effect<boolean, SbxError>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Effect.Effect<void, SbxError>
  /** Read a named secret back, by running a throwaway instance that has it. */
  readonly readSecret: (name: string) => Effect.Effect<Readonly<Record<string, string>>, SbxError>
  /**
   * The identity a sidecar presents to third parties (capability `sidecars.identity`): the OIDC
   * issuer and the subject patterns that match this profile's sidecar named `sidecar`.
   */
  readonly identity: (sidecar: string) => Effect.Effect<{ readonly issuer: string; readonly audience: string; readonly subjects: ReadonlyArray<string>; readonly account: string }, SbxError>
  /** Ensure a named persistent volume exists (capability `volumes`). */
  readonly ensureVolume?: (name: string, options?: { readonly version?: 1 | 2 }) => Effect.Effect<void, SbxError>
  /** Synchronize a local session-mirror directory with a persistent volume (capability `volumes`). */
  readonly syncVolumeDir?: (options: {
    readonly volume: string
    readonly version?: 1 | 2
    readonly localDir: string
    readonly ownEnvId?: string
    readonly pushOnly?: boolean
    readonly pullOnly?: boolean
  }) => Effect.Effect<{ readonly uploaded: ReadonlyArray<string>; readonly downloaded: ReadonlyArray<string> }, SbxError>
}

export class SandboxProvider extends Context.Service<SandboxProvider, SandboxProviderShape>()("sbxctl/SandboxProvider") {}

/** What a provider factory such as `modal({...})` returns: a named recipe for the service. */
export interface ProviderDefinition {
  readonly kind: "provider"
  readonly name: string
  /** For people, without connecting: e.g. "Modal acme/dev". */
  readonly description: string
  /** For people: where its own credentials come from, e.g. "profile acme in ~/.modal.toml" or
   * "secret team/dev/modal in AWS Secrets Manager (us-west-2)". */
  readonly credentials?: string
  readonly layer: Layer.Layer<SandboxProvider, SbxError>
}

export const fail = (message: string, cause?: unknown) => new SbxError({ message, cause })

/** What a sandbox's instance is called at the provider. Providers and identity policies rely on
 * the `sbx-` prefix. */
export const instanceName = (sandbox: string) => `sbx-${sandbox}`
