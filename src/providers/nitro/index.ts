/**
 * AWS Nitro Sandboxes as a sandbox provider: each sandbox is a pod in a microVM of its own
 * (`runtimeClassName: isolated-sandbox`) on an EKS Auto Mode cluster.
 *
 * The provider and its setup are two things. The setup is whatever stays when no sandbox runs:
 * the cluster and, in it, a namespace, a StorageClass, a service account and the node pools
 * sandboxes run on; in the account, an image repository. It is made once, by infra/nitro (an Alchemy stack) or any other way, and the
 * provider only uses it: `sbx doctor` says what is missing. The provider makes what belongs to one
 * sandbox (cluster.ts) and keeps a profile's secrets in the account (aws.ts).
 *
 * So a profile on the recommended setup brings one credential, as with Modal: an AWS profile.
 *
 * What differs from Modal, by what AWS offers:
 * - Running disks default to fast local ephemeral storage (`[nitro] disk = "ephemeral"`, via
 *   `emptyDir` + sparse loopback ext4) or opt-in Generic Ephemeral EBS (`disk = "ebs"`), and
 *   snapshots archive incrementally into S3 via a per-sandbox snapshot sidecar (with Pod Identity):
 *   sleeping removes the pod, waking restores at most a base and a single delta into writable
 *   `upper/` in parallel onto a fresh disk, large deltas merge into a fresh base, and
 *   `keep_snapshots` prunes old deltas immediately via ref-counted tombstones (legacy
 *   `nitro:disk:<pvc>` snapshots remain wakeable and removable).
 * - Images are built with Docker on this machine and pushed to ECR (`sbx image build`/`bake` work).
 * - A connect token leads through `kubectl port-forward`, on this machine's loopback: there is
 *   no address on the internet for a sandbox, and none to set up.
 * - No public tunnels.
 * - Room on the cluster can be held ahead of time, for a batch of sandboxes (`sbx reserve`,
 *   reserve.ts): only in a profile that says how much, and the one thing here that adds commands.
 */
import { Effect, Layer } from "effect"
import type { Capability } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"
import { createAwsServices } from "./aws.ts"
import { createCluster, type Running } from "./cluster.ts"
import { createImageBuilder, type ImageBuilder } from "./images.ts"
import { SBX_NFS_IMAGE_STEP } from "./nfs-image.ts"
import { createReservations, reserveCommands } from "./reserve.ts"
import {
  AGENT_NONCE_ANN,
  defaultNitroTransport,
  instanceId,
  resolveNitroOptions,
  RESERVATION_KEY,
  SHARED_PROXY_ANN,
  shortMessage,
  type NitroOptions,
  type NitroTransport,
} from "./types.ts"

export { dockerfileOf, imageHasCurrentNfsAbi, imageHash, imageTagFor, type ImageBuilder } from "./images.ts"
export { SBX_NFS_ABI, SBX_NFS_IMAGE_STEP } from "./nfs-image.ts"
export { getInProcessNitroScheduler, NitroSchedulerRegistry, setInProcessNitroScheduler } from "./scheduler.ts"
export {
  AGENT_NONCE_ANN,
  diskSnapshotId,
  parseInstanceId,
  parsePrebuiltId,
  parseSnapshotId,
  prebuiltImageId,
  RESERVATION_KEY,
  resolveNitroOptions,
  s3SnapshotId,
  SHARED_PROXY_ANN,
  type ExitRecord,
  type NitroConfig,
  type NitroOptions,
  type NitroSnapshotFormatOption,
  type NitroTransport,
  type ParsedPrebuiltId,
  type ParsedSnapshotId,
  type SnapshotBaseRef,
  type SnapshotFormat,
  type SnapshotManifest,
} from "./types.ts"

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "snapshots",
  "images",
  "runtime.vm",
  "secrets",
  "egress.headerInjection",
  "egress.allowlist",
  "sidecars",
  "sidecars.identity",
  "connectTokens",
  "mounts.s3",
])

/** `nitro` with its local commands and image builder replaced, for tests. */
export const nitroWith = (options: NitroOptions, deps: { readonly transport?: NitroTransport; readonly imageBuilder?: ImageBuilder } = {}): ProviderDefinition => {
  const config = resolveNitroOptions(options)
  const transport = deps.transport ?? defaultNitroTransport
  const aws = createAwsServices(config, transport)
  const images = deps.imageBuilder ?? createImageBuilder(config, aws, transport)
  const cluster = createCluster(config, aws, images, transport)

  const attempt = <A>(what: string, work: () => Promise<A>): Effect.Effect<A, SbxError> =>
    Effect.tryPromise({ try: work, catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `nitro ${what}: ${shortMessage(cause)}`, cause })) })

  const instance = (running: Running): ProviderInstance => ({
    id: instanceId(running.pod, running.boot),
    ...(running.bundleDelivered ? { bundleDelivered: true } : {}),
    ...(running.bootStream
      ? {
          streamBoot: (_payload, onLine, options) => attempt("boot stream", () => running.bootStream!.consume(onLine, options)),
        }
      : {}),
    exec: (command, options) => attempt("exec", () => cluster.execIn(running.pod, "sandbox", command, options, running)),
    openFileWrite: (filePath, options) =>
      attempt("openFileWrite", async () => {
        const viaAgent = await cluster.openFileWrite(running, filePath, options)
        if (viaAgent) return viaAgent
        throw new SbxError({ message: "nitro agent does not support streaming /v1/files yet" })
      }),
    readFileStream: (filePath, options) =>
      attempt("readFileStream", async () => {
        const viaAgent = await cluster.readFileStream(running, filePath, options)
        if (viaAgent) return viaAgent
        throw new SbxError({ message: "nitro agent does not support streaming /v1/files yet" })
      }),
    alive: attempt("alive", () => cluster.alive(running)),
    ...(running.companions.length
      ? { awaitSidecars: attempt("sidecars", () => Promise.all(running.companions.map((name) => cluster.waitRunning(name, "a pod next to the sandbox"))).then(() => undefined)) }
      : {}),
    snapshot: attempt("snapshot", () => cluster.snapshot(running)),
    stopAndSnapshot: attempt("snapshot", () => cluster.stopAndSnapshot(running)),
    terminate: attempt("stop", () => cluster.stop(running.sandboxKey ?? running.pod, { running })),
    // Legacy disk-backed sandboxes keep a standalone PVC that `destroy` removes; S3-backed ones
    // use ephemeral disks that Kubernetes removes with the pod.
    ...(running.legacyDisk
      ? {
          destroy: attempt("remove", async () => {
            await Promise.all([cluster.stop(running.sandboxKey ?? running.pod, { running }), cluster.removeDisk(running.legacyDisk!)])
          }),
        }
      : {}),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the nitro provider has no public tunnels" })),
    // The cluster's own way in to a pod, signed in as this person: nothing listens anywhere but
    // on this machine, for as long as this process runs. So the token says nothing and is never
    // good for a later connection (a connection is carried by the process that asked).
    connectToken: (port) =>
      attempt("connect", async () => {
        const local = await cluster.forward(running.pod, port, running, { held: true })
        return { url: `http://127.0.0.1:${local}`, token: "port-forward" }
      }),
    sidecarExec: (sidecar, command, options) => attempt(`exec in ${sidecar}`, () => cluster.execIn(cluster.sidecarPod(running.sandboxKey ?? running.pod, sidecar), "sidecar", command, options)),
    openDirectTunnel: (port) => cluster.openDirectTunnel(running, port),
    ...(!running.legacyDisk
      ? {
          rollbackInPlace: (req) => attempt("rollback", () => cluster.rollbackInPlace(running, req)),
        }
      : {}),
  })

  const service: SandboxProviderShape = {
    name: "nitro",
    description: config.description,
    app: config.app,
    capabilities: CAPABILITIES,
    supportsCompactWatch: true,
    ephemeralConnectTokens: true,
    noExitSnapshotOnTerminate: true,
    supportsReserveKey: true,
    check: attempt("credentials", () => aws.accountId().then(() => undefined)),
    doctor: attempt("doctor", () => cluster.doctor()),
    prepare: (request, { announceBuild }) =>
      Effect.tryPromise({
        try: () =>
          cluster.prepare(request, announceBuild).then((staged) =>
            staged
              ? { token: staged, release: Effect.promise(() => staged.release().catch(() => undefined)) }
              : null,
          ),
        catch: (cause): SbxError => (cause instanceof SbxError ? cause : new SbxError({ message: `nitro prepare: ${shortMessage(cause)}`, cause })),
      }),
    create: (request, { announceBuild }) =>
      Effect.tryPromise({
        try: () => cluster.create(request, announceBuild).then(instance),
        catch: (cause): SbxError | NameInUse => (cause instanceof NameInUse || cause instanceof SbxError ? cause : new SbxError({ message: `nitro create: ${shortMessage(cause)}`, cause })),
      }),
    buildImage: (spec, { announceBuild }) => attempt("build image", () => cluster.buildImage(spec, announceBuild)),
    imageSteps: () => [SBX_NFS_IMAGE_STEP],
    find: (id) => attempt("find", () => cluster.find(id).then((running) => (running ? instance(running) : null))),
    ...(cluster.listRunning ? { listRunning: attempt("list running", () => cluster.listRunning!()) } : {}),
    ...(transport.execWs || transport.agentClient
      ? { directExec: (id: string, command: string, options) => attempt("exec", () => cluster.directExec(id, command, options)) }
      : {}),
    deleteSnapshot: (id) => attempt("remove", () => cluster.deleteSnapshot(id).then(() => undefined)),
    validateRestoreSnapshot: (id) => attempt("restore", () => cluster.validateRestoreSnapshot(id)),
    exitSnapshot: (id, { waitSeconds }) => attempt("exit", () => cluster.exitSnapshot(id, waitSeconds)),
    discardExitSnapshot: (id) => attempt("discard exit", () => cluster.discardExitSnapshot(id)),
    hasSecret: (name) => attempt(`secret ${name}`, () => aws.hasSecret(name)),
    putSecret: (name, values) => attempt(`secret ${name}`, () => aws.putSecret(name, values)),
    deleteSecret: (name) => attempt(`removing secret ${name}`, () => aws.deleteSecret(name)),
    readSecret: (name) => attempt(`reading secret ${name}`, () => aws.readSecret(name)),
    listSecrets: attempt("listing secrets", () => aws.listSecrets()),
    identity: (sidecar) => attempt("identity", () => cluster.identity(sidecar)),
  }

  return {
    kind: "provider",
    name: "nitro",
    description: config.description,
    layer: Layer.effect(
      SandboxProvider,
      Effect.gen(function* () {
        yield* Effect.addFinalizer(() =>
          Effect.promise(() =>
            cluster
              .flushPendingPatches()
              .catch(() => undefined)
              .finally(() => cluster.dispose()),
          ),
        )
        return service
      }),
    ),
    // Only in a profile that may hold room ahead of time: `sbx reserve` (reserve.ts).
    ...(config.reserve > 0 ? { commands: reserveCommands(config, createReservations(config, cluster, images, transport)) } : {}),
  }
}

/** AWS Nitro Sandboxes as a profile's sandbox provider: `provider: nitro({ region: "us-west-2" })`. */
export const nitro = (options: NitroOptions = {}): ProviderDefinition => nitroWith(options)
