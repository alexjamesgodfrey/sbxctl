/**
 * AWS Nitro Sandboxes as a sandbox provider: each sandbox is a pod in a microVM of its own
 * (`runtimeClassName: isolated-sandbox`) on an EKS Auto Mode cluster.
 *
 * The provider and its setup are two things. The setup is whatever stays when no sandbox runs:
 * the cluster and, in it, a namespace, a StorageClass and a service account; in the account, an
 * image repository. It is made once, by infra/nitro (an Alchemy stack) or any other way, and the
 * provider only uses it: `sbx doctor` says what is missing. The provider makes what belongs to one
 * sandbox (cluster.ts) and keeps a profile's secrets and registry in the account (aws.ts).
 *
 * So a profile on the recommended setup brings one credential, as with Modal: an AWS profile.
 *
 * What differs from Modal, by what AWS offers:
 * - A sandbox's disk is its one snapshot (as a VM is on exe.dev): `keep_snapshots` keeps nothing.
 *   What is on the disk is a list of directories (guest/launch.sh), not the whole filesystem.
 * - Images are built with Docker on this machine.
 * - A connect token leads through `kubectl port-forward`, on this machine's loopback: there is
 *   no address on the internet for a sandbox, and none to set up.
 * - No public tunnels.
 */
import { Effect, Layer } from "effect"
import type { Capability } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"
import { createAwsServices } from "./aws.ts"
import { createCluster, type Running } from "./cluster.ts"
import { createImageBuilder, type ImageBuilder } from "./images.ts"
import { defaultNitroTransport, diskOf, instanceId, resolveNitroOptions, shortMessage, type NitroOptions, type NitroTransport } from "./types.ts"

export { dockerfileOf, imageHash, type ImageBuilder } from "./images.ts"
export { parseInstanceId, parseSnapshotId, resolveNitroOptions, type NitroConfig, type NitroOptions, type NitroTransport } from "./types.ts"

const CAPABILITIES: ReadonlySet<Capability> = new Set(["snapshots", "runtime.vm", "secrets", "registry", "egress.headerInjection", "sidecars", "sidecars.identity", "connectTokens"])

/** `nitro` with its local commands and image builder replaced, for tests. */
export const nitroWith = (options: NitroOptions, deps: { readonly transport?: NitroTransport; readonly imageBuilder?: ImageBuilder } = {}): ProviderDefinition => {
  const config = resolveNitroOptions(options)
  const transport = deps.transport ?? defaultNitroTransport
  const aws = createAwsServices(config, transport)
  const cluster = createCluster(config, aws, deps.imageBuilder ?? createImageBuilder(config, aws, transport), transport)

  const attempt = <A>(what: string, work: () => Promise<A>): Effect.Effect<A, SbxError> =>
    Effect.tryPromise({ try: work, catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `nitro ${what}: ${shortMessage(cause)}`, cause })) })

  const instance = (running: Running): ProviderInstance => ({
    id: instanceId(running.pod, running.boot),
    exec: (command, options) => attempt("exec", () => cluster.execIn(running.pod, "sandbox", command, options)),
    alive: attempt("alive", () => cluster.alive(running)),
    ...(running.companions.length
      ? { awaitSidecars: attempt("sidecars", () => Promise.all(running.companions.map((name) => cluster.waitRunning(name, "a pod next to the sandbox"))).then(() => undefined)) }
      : {}),
    snapshot: attempt("snapshot", () => cluster.snapshot(running)),
    terminate: attempt("stop", () => cluster.stop(running.pod)),
    // The disk is the snapshot: removing a sandbox that never slept has to take it too.
    destroy: attempt("remove", async () => {
      await cluster.stop(running.pod)
      await cluster.removeDisk(diskOf(running.pod))
    }),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the nitro provider has no public tunnels" })),
    // The cluster's own way in to a pod, signed in as this person: nothing listens anywhere but
    // on this machine, for as long as this process runs. So the token says nothing and is never
    // good for a later connection (a connection is carried by the process that asked).
    connectToken: (port) =>
      attempt("connect", async () => {
        const local = await transport.forward("kubectl", [...(await cluster.kubeFlags()), "-n", cluster.namespace, "port-forward", "--address", "127.0.0.1", `pod/${running.pod}`, `:${port}`])
        return { url: `http://127.0.0.1:${local}`, token: "port-forward" }
      }),
    sidecarExec: (sidecar, command, options) => attempt(`exec in ${sidecar}`, () => cluster.execIn(cluster.sidecarPod(running.pod, sidecar), "sidecar", command, options)),
  })

  const service: SandboxProviderShape = {
    name: "nitro",
    description: config.description,
    app: config.app,
    capabilities: CAPABILITIES,
    check: attempt("credentials", () => aws.accountId().then(() => undefined)),
    doctor: attempt("doctor", () => cluster.doctor()),
    create: (request, { announceBuild }) =>
      Effect.tryPromise({
        try: () => cluster.create(request, announceBuild).then(instance),
        catch: (cause): SbxError | NameInUse => (cause instanceof NameInUse || cause instanceof SbxError ? cause : new SbxError({ message: `nitro create: ${shortMessage(cause)}`, cause })),
      }),
    find: (id) => attempt("find", () => cluster.find(id).then((running) => (running ? instance(running) : null))),
    deleteSnapshot: (id) => attempt("remove", () => cluster.deleteSnapshot(id).then(() => undefined)),
    exitSnapshot: (id, { waitSeconds }) => attempt("exit", () => cluster.exitSnapshot(id, waitSeconds)),
    // The disk an instance leaves is the sandbox's one snapshot: there is never one to throw away.
    discardExitSnapshot: () => Effect.void,
    kv: {
      list: (prefix) => attempt("registry", () => aws.kv.list(prefix)),
      get: (key) => attempt("registry", () => aws.kv.get(key)),
      put: (key, value, options) => attempt("registry", () => aws.kv.put(key, value, options)),
      delete: (key) => attempt("registry", () => aws.kv.delete(key)),
    },
    hasSecret: (name) => attempt(`secret ${name}`, () => aws.hasSecret(name)),
    putSecret: (name, values) => attempt(`secret ${name}`, () => aws.putSecret(name, values)),
    readSecret: (name) => attempt(`reading secret ${name}`, () => aws.readSecret(name)),
    identity: (sidecar) => attempt("identity", () => cluster.identity(sidecar)),
  }

  return { kind: "provider", name: "nitro", description: config.description, layer: Layer.succeed(SandboxProvider, service) }
}

/** AWS Nitro Sandboxes as a profile's sandbox provider: `provider: nitro({ region: "us-west-2" })`. */
export const nitro = (options: NitroOptions = {}): ProviderDefinition => nitroWith(options)
