/**
 * The sandbox provider: the one service in a profile that owns compute. Modal is the built-in
 * one; anything that can create a container, run commands in it and snapshot its filesystem can
 * be another (see providers/docker for a local one).
 *
 * What a provider creates and stops is an instance: what runs while a sandbox is awake. The
 * sandbox itself (its name, repo and snapshots) is the engine's to keep, in state.ts.
 */
import { Context, Data, type Effect, type Layer } from "effect"
import type { Capability, ExecResult, Finding, ImageSpec, ImageStep, PluginCommand, SandboxSpec } from "./plugin.ts"

/** A failure with a message meant for the person running the command. */
export class SbxError extends Data.TaggedError("SbxError")<{ readonly message: string; readonly cause?: unknown }> {}

/** The instance's name is still held by one that is shutting down. Worth retrying shortly. */
export class NameInUse extends Data.TaggedError("NameInUse")<{ readonly name: string }> {}

export interface CreateRequest {
  /** Unique among the profile's running instances. */
  readonly name: string
  /** A fresh image to build (cached by the provider), or a snapshot to restore. A spec with
   * `prebuilt` is only given to a provider with the capability `images`. */
  readonly image: { readonly spec: ImageSpec } | { readonly snapshot: string }
  readonly command: ReadonlyArray<string>
  readonly spec: SandboxSpec
  readonly cpu: number
  readonly memoryMiB: number
  readonly gpu?: string
  readonly timeoutSeconds: number
  readonly region?: string
  /** Optional reservation key (`--reserve-key`) to claim/schedule only onto slots reserved with `--key`. */
  readonly reserveKey?: string
  /** When true, skip exit snapshotting (ephemeral / no-snapshot sandboxes). */
  readonly noSnapshot?: boolean
  /** Mark this instance as ephemeral (no shared publishing locally, auto-reap on exit/expiry). */
  readonly ephemeral?: boolean
  /** Optional lazy supplier of the compact gzip+base64 guest bundle (`encodeCompactPayload`),
   * allowing providers to deliver the bundle during `create` (e.g. warm-standby `--claim`)
   * without a separate post-create upload exec round-trip.
   */
  readonly getCompactBundle?: () => Promise<string>
  /** Pre-staged resources returned by `SandboxProviderShape.prepare` before the old instance stopped. */
  readonly prepared?: PreparedInstance
}

/** Pre-staged compute/resources ready to be claimed by `create` after the old instance sleeps. */
export interface PreparedInstance {
  readonly token: unknown
  readonly release: Effect.Effect<void, never>
}

export interface PrepareRequest {
  readonly name: string
  readonly currentInstanceId?: string
  readonly baseSnapshotId?: string
  readonly spec: SandboxSpec
  readonly cpu: number
  readonly memoryMiB: number
  readonly timeoutSeconds: number
  readonly region?: string
  readonly gpu?: string
  readonly reserveKey?: string
}

/** What an instance left behind when it stopped by itself: a snapshot, or why there is none. */
export type ExitSnapshot = { readonly snapshot: string } | { readonly none: string }

/** A bidirectional byte tunnel opened directly to a port inside a running instance. */
export interface DirectTunnel {
  send(data: Uint8Array): void
  onData(cb: (chunk: Uint8Array) => void): void
  onClose(cb: () => void): void
  close(): void
}

/** Options for streaming file writes (`openFileWrite`). */
export interface FileWriteOptions {
  readonly mode?: string
  readonly mkdir?: boolean
  readonly user?: string
  readonly timeoutSeconds?: number
}

/** Options for streaming file reads (`readFileStream`). */
export interface FileReadStreamOptions {
  readonly user?: string
  readonly timeoutSeconds?: number
}

/** Streaming writable handle returned by `openFileWrite`. */
export interface FileWriteStream {
  write(chunk: Uint8Array): Promise<void>
  close(): Promise<{ readonly size: number }>
  abort(): Promise<void>
}

export interface ProviderInstance {
  readonly id: string
  /**
   * True when `create` already delivered and unpacked the guest bundle (e.g. via warm-standby
   * `--claim`), so the engine can watch readiness directly without re-uploading the bundle.
   */
  readonly bundleDelivered?: boolean
  /** `onlyStream`: what `onStdout` was given is not wanted in the result too, which then has no
   * stdout. A provider may pass over it, and gives both. */
  readonly exec: (command: string, options?: { timeoutSeconds?: number; stdin?: string | Uint8Array; env?: Readonly<Record<string, string>>; user?: string; onStdout?: (text: string) => void; onlyStream?: boolean; stopOnLine?: string }) => Effect.Effect<ExecResult, SbxError>
  /** Optional streaming binary write handle (writes to a temp file and atomically renames on close). */
  readonly openFileWrite?: (path: string, options?: FileWriteOptions) => Effect.Effect<FileWriteStream, SbxError>
  /** Optional streaming binary read stream yielding raw file bytes. */
  readonly readFileStream?: (path: string, options?: FileReadStreamOptions) => Effect.Effect<ReadableStream<Uint8Array>, SbxError>
  readonly alive: Effect.Effect<boolean, SbxError>
  readonly awaitSidecars?: Effect.Effect<void, SbxError>
  readonly streamBoot?: (
    payload: string,
    onLine: (line: string) => void,
    options?: { timeoutSeconds?: number },
  ) => Effect.Effect<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }, SbxError>
  /** Snapshot the filesystem, with no expiry. Returns the snapshot's id. */
  readonly snapshot: Effect.Effect<string, SbxError>
  /** Run guest stop steps and take the snapshot in one remote exec round trip when supported. */
  readonly stopAndSnapshot?: Effect.Effect<string, SbxError>
  /** Return the snapshot id when guest stop + `sync` already persisted the disk during sleep. */
  readonly snapshotSynced?: Effect.Effect<string, SbxError>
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
   * The client sends it as `Bearer <token>` in `header` (default `Authorization`). A token that is a
   * JWT with `exp` may be kept for later connections until then; any other token is good only for
   * the process that asked (a provider whose way in lives and ends with that process). */
  readonly connectToken: (port: number, metadata: string) => Effect.Effect<{ readonly url: string; readonly token: string; readonly header?: string }, SbxError>
  /** Run a shell command in a sidecar of the instance (capability `sidecars`). */
  readonly sidecarExec: (sidecar: string, command: string, options?: { timeoutSeconds?: number; stdin?: string }) => Effect.Effect<ExecResult, SbxError>
  /** Open a direct in-process byte tunnel to `port` (used by `sbx serve` `/v1/carry` to skip spawning `sbx _connect`). Returns `null` when unavailable so callers fall back cleanly. */
  readonly openDirectTunnel?: (port: number) => Promise<DirectTunnel | null>
  /**
   * Roll a running instance back in-place to `snapshotId` without recreating it.
   * Returns `{ restored: true }` on success, or `null` when in-place rollback cannot run
   * (e.g. base image/arch mismatch, legacy sidecar, or unreachable agent) so the engine
   * falls back cleanly to terminate + wake.
   */
  readonly rollbackInPlace?: (request: {
    readonly snapshotId: string
    readonly spec: SandboxSpec
    readonly getCompactBundle: () => Promise<string>
    readonly onEvent?: (ev: string) => void
  }) => Effect.Effect<{ readonly restored: boolean } | null, SbxError>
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
  /**
   * What `sbx doctor` says about the provider beyond its credentials, asked once those work. For a
   * provider that runs on something a person sets up first and it never makes itself (a cluster,
   * say): one finding for each piece, with what to do about a missing one.
   */
  readonly doctor?: Effect.Effect<ReadonlyArray<Finding>, SbxError>
  /** True if `create` supports `bootFromStdin` and instances implement `streamBoot`. */
  readonly supportsStdinBoot?: boolean
  /** True when the provider's image includes python3 and exec supports streaming stdout, so upload + boot watching can share one exec (`uploadCompact(..., { watch: true })`). */
  readonly supportsCompactWatch?: boolean
  /** True when `connectToken` opens a process-bound transport (such as `kubectl port-forward`) that cannot be cached for another process. */
  readonly ephemeralConnectTokens?: boolean
  /** True when explicit `sleep` / `rm` skips leaving an exit snapshot in the background, so callers can omit `discardExitSnapshot` leftover lookups. */
  readonly noExitSnapshotOnTerminate?: boolean
  /** True when `create` supports claiming/targeting keyed reservations (`sbx reserve --key` / `sbx up --reserve-key`). */
  readonly supportsReserveKey?: boolean
  /**
   * Optional pre-staging before stopping a running sandbox during `sbx resize`: allocate/boot compute
   * at the target size and warm images, secrets, or blobs while the old instance stays awake.
   * Returns `null` when nothing can be staged ahead of time. `release` cleans up unused resources if
   * the swap fails or is aborted before `create` consumes them.
   */
  readonly prepare?: (request: PrepareRequest, options: { readonly announceBuild: (message: string) => void }) => Effect.Effect<PreparedInstance | null, SbxError>
  readonly create: (request: CreateRequest, options: { readonly announceBuild: (message: string) => void }) => Effect.Effect<ProviderInstance, SbxError | NameInUse>
  /**
   * Capability `images`: build an image now, without starting anything from it, and say what the
   * provider calls it. A provider that has it makes two promises. A spec may name such an image,
   * or a snapshot an instance's `snapshot` returned, as `prebuilt`: that is what is started
   * from, with the steps on top. And any number of sandboxes can be started from one such image,
   * which stays as it was. Where a snapshot is a sandbox's own disk or VM, leave both out.
   */
  readonly buildImage?: (spec: ImageSpec, options: { readonly announceBuild: (message: string) => void }) => Effect.Effect<string, SbxError>
  /** Provider-specific image layers merged into `imageSpec()` (e.g. Nitro's `sbx-nfs` lazy loader). */
  readonly imageSteps?: () => ReadonlyArray<ImageStep>
  /** A running instance by id, or null when it no longer runs. Fails when the provider can't say:
   * null is taken for an instance that stopped. */
  readonly find: (id: string) => Effect.Effect<ProviderInstance | null, SbxError>
  /** Acquire a connect token directly by provider instance id without a prior `find` lookup. */
  readonly connectTokenById?: (
    id: string,
    port: number,
    metadata?: string,
  ) => Effect.Effect<{ readonly url: string; readonly token: string } | null, SbxError>
  /** Return the set of currently running instance ids in a single provider call (`sbx ls`). */
  readonly listRunning?: Effect.Effect<ReadonlySet<string>, SbxError>
  /** Fast direct exec by instance id without a preflight `find` check; returns null to fall back to `needAwake`. */
  readonly directExec?: (
    id: string,
    command: string,
    options?: {
      readonly timeoutSeconds?: number
      readonly stdin?: string | Uint8Array
      readonly env?: Readonly<Record<string, string>>
      readonly user?: string
      readonly onStdout?: (text: string) => void
      /** As in `ProviderInstance.exec`. */
      readonly onlyStream?: boolean
      /** Told once the command may have run: a failure after that is the command's, and it is not run again. */
      readonly onStarted?: () => void
    },
  ) => Effect.Effect<ExecResult | null, SbxError>
  readonly deleteSnapshot: (id: string) => Effect.Effect<void, SbxError>
  /** Verify `snapshotId` is valid and restorable on this provider before stopping or modifying any running instance. */
  readonly validateRestoreSnapshot?: (snapshotId: string) => Effect.Effect<void, SbxError>
  /**
   * The snapshot an instance left when it stopped, kept without expiry like one from `snapshot`.
   * Every provider takes one, which is what lets a sandbox put itself to sleep. Waits up to `waitSeconds` while it is still being written,
   * and fails when it isn't there by then: asking again later can succeed.
   */
  readonly exitSnapshot: (id: string, options: { readonly waitSeconds: number }) => Effect.Effect<ExitSnapshot, SbxError>
  /** Delete the exit snapshot of an instance whose filesystem was saved another way. Fails while
   * that snapshot is still being written. */
  readonly discardExitSnapshot: (id: string) => Effect.Effect<void, SbxError>
  /** Named secrets (capability `secrets`). */
  readonly hasSecret: (name: string) => Effect.Effect<boolean, SbxError>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Effect.Effect<void, SbxError>
  /** Take a named secret away: true when there was one, false when nothing was kept under that
   * name. Left out by a provider that can't (`sbx secret rm` then says so). */
  readonly deleteSecret?: (name: string) => Effect.Effect<boolean, SbxError>
  /** Read a named secret back, by running a throwaway instance that has it. */
  readonly readSecret: (name: string) => Effect.Effect<Readonly<Record<string, string>>, SbxError>
  /** The names of the secrets it keeps (for `sbx secret migrate`). Left out by one that can't say. */
  readonly listSecrets?: Effect.Effect<ReadonlyArray<string>, SbxError>
  /** Whether a secret is kept, and when what it holds runs out when it says (its EXPIRES_AT key,
   * which is not itself secret). Only where the one store keeps sandbox secrets (secrets/store.ts),
   * and through a control plane that has it. */
  readonly describeSecret?: (name: string) => Effect.Effect<{ readonly has: boolean; readonly expires?: string }, SbxError>
  /** The one store of sandbox secrets, when the profile has one (`[sandbox_secrets] store`):
   * then the secret calls above are the store's, and nothing is kept with the provider. */
  readonly secretStore?: import("../secrets/store.ts").SandboxSecretStore
  /** With a store: the provider's own secret calls, for moving what it kept into the store. */
  readonly providerCopies?: {
    readonly description: string
    readonly list?: Effect.Effect<ReadonlyArray<string>, SbxError>
    readonly has: (name: string) => Effect.Effect<boolean, SbxError>
    readonly read: (name: string) => Effect.Effect<Readonly<Record<string, string>>, SbxError>
    readonly remove?: (name: string) => Effect.Effect<boolean, SbxError>
  }
  /**
   * The identity a sidecar presents to third parties (capability `sidecars.identity`): the OIDC
   * issuer and the subject patterns that match this profile's sidecar named `sidecar`.
   */
  readonly identity: (sidecar: string) => Effect.Effect<{ readonly issuer: string; readonly audience: string; readonly subjects: ReadonlyArray<string>; readonly account: string }, SbxError>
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
  /**
   * Commands this provider adds to `sbx` in a profile that has it, for what only it can do and
   * no plugin could ask of every provider (nitro's `sbx reserve`). They are a plugin's commands
   * in every way but where they come from, and run on this provider.
   */
  readonly commands?: ReadonlyArray<PluginCommand>
  /** With the one store of sandbox secrets: the provider as it is without it (secrets/store.ts). */
  readonly unstored?: ProviderDefinition
}

export const fail = (message: string, cause?: unknown) => new SbxError({ message, cause })

/** Valid Kubernetes label value for `sbx reserve --key` / `sbx up --reserve-key`. */
export const RESERVE_KEY_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$/

/** Validate a reservation key, failing with an actionable message if invalid. */
export const validateReserveKey = (raw: string, flag = "--key"): string => {
  if (!RESERVE_KEY_RE.test(raw)) {
    throw fail(`${flag} must be 1–63 characters of letters, digits, dots, dashes or underscores, starting and ending with a letter or digit (got ${JSON.stringify(raw)})`)
  }
  return raw
}

/** What a sandbox's instance is called at the provider. Providers and identity policies rely on
 * the `sbx-` prefix. */
export const instanceName = (sandbox: string) => `sbx-${sandbox}`
