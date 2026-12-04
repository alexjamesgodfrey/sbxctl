/**
 * AWS Nitro Sandboxes as an sbxctl sandbox provider (`nitro`).
 *
 * Supports three AWS Nitro Sandboxes compute backends under one unified provider:
 *   - `eks`: Amazon EKS (`runtimeClassName: isolated-sandbox` / `confidential-sandbox`)
 *   - `ecs`: Amazon ECS Managed Instances (`trustedExecutionConfiguration.isolationMode`)
 *   - `ec2`: Direct Amazon EC2 parent instance (`containerd-shim-nitro-sandbox-v2` or Firecracker `/dev/nitro_enclaves`)
 *
 * All three share AWS Secrets Manager (`secrets`), SSM Parameter Store (`registry`), HS256 JWT
 * `connectTokens`, host/sibling `egress.headerInjection` proxies, and isolated Nitro sidecars.
 */
import { Effect, Layer } from "effect"
import type { Capability } from "../../core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type ProviderDefinition, type ProviderInstance, type SandboxProviderShape } from "../../core/provider.ts"
import { createAwsServices } from "./aws.ts"
import { buildFirecrackerConfig, createEc2Backend } from "./ec2.ts"
import { createEcsBackend, parseEcsExecOutput } from "./ecs.ts"
import { createEksBackend } from "./eks.ts"
import { createImageBuilder, dockerfileOf, imageHash, type ImageBuilder } from "./images.ts"
import {
  defaultNitroTransport,
  parseNitroInstanceId,
  parseNitroSnapshotId,
  resolveNitroOptions,
  shortMessage,
  type NitroBackendDriver,
  type NitroOptions,
  type NitroTransport,
} from "./types.ts"

export * from "./types.ts"
export { buildFirecrackerConfig, dockerfileOf, imageHash, parseEcsExecOutput, type ImageBuilder }

const CAPABILITIES: ReadonlySet<Capability> = new Set([
  "snapshots",
  "runtime.vm",
  "secrets",
  "registry",
  "egress.headerInjection",
  "sidecars",
  "sidecars.identity",
  "connectTokens",
])

export interface NitroDeps {
  readonly transport?: NitroTransport
  readonly imageBuilder?: ImageBuilder
}

/** `nitro` with injectable transport/image builder for unit and lifecycle tests. */
export const nitroWith = (options: NitroOptions, deps: NitroDeps = {}): ProviderDefinition => {
  const config = resolveNitroOptions(options)
  const transport = deps.transport ?? defaultNitroTransport
  const aws = createAwsServices(config, transport)

  const attempt = <A>(what: string, fn: () => Promise<A>): Effect.Effect<A, SbxError> =>
    Effect.tryPromise({
      try: fn,
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `nitro (${config.backend}) ${what}: ${shortMessage(cause)}`, cause })),
    })

  const makeDriver = (): NitroBackendDriver => {
    if (config.backend === "eks") {
      const builder = deps.imageBuilder ?? createImageBuilder(config, { aws, transport })
      return createEksBackend(config, aws, builder, transport)
    }
    if (config.backend === "ecs") {
      const builder = deps.imageBuilder ?? createImageBuilder(config, { aws, transport })
      return createEcsBackend(config, aws, builder, transport)
    }
    return createEc2Backend(config, aws, transport)
  }

  const driver = makeDriver()

  const service: SandboxProviderShape = {
    name: "nitro",
    description: config.description,
    app: config.app,
    capabilities: CAPABILITIES,
    lifetimeLimit: false,
    check: attempt("check", () => driver.check()),
    create: (request, { announceBuild }) =>
      Effect.tryPromise<ProviderInstance, SbxError | NameInUse>({
        try: () => driver.create(request, announceBuild),
        catch: (cause): SbxError | NameInUse => {
          if (cause instanceof NameInUse) return cause
          if (cause instanceof SbxError) return cause
          return new SbxError({ message: `nitro (${config.backend}) create: ${shortMessage(cause)}`, cause })
        },
      }),
    find: (id) => attempt("find", () => driver.find(id)),
    deleteSnapshot: (id) => attempt("delete snapshot", () => driver.deleteSnapshot(id)),
    exitSnapshot: (id, { waitSeconds }) => attempt("exit snapshot", () => driver.exitSnapshot(id, waitSeconds)),
    discardExitSnapshot: (id) => attempt("discard exit snapshot", () => driver.discardExitSnapshot(id)),
    kv: {
      list: (prefix) => attempt("registry list", () => aws.kv.list(prefix)),
      get: (key) => attempt("registry get", () => aws.kv.get(key)),
      put: (key, value, opts) => attempt("registry put", () => aws.kv.put(key, value, opts)),
      delete: (key) => attempt("registry delete", () => aws.kv.delete(key)),
    },
    hasSecret: (name) => attempt(`secret ${name}`, () => aws.hasSecret(name)),
    putSecret: (name, values) => attempt(`secret ${name}`, () => aws.putSecret(name, values)),
    readSecret: (name) => attempt(`reading secret ${name}`, () => aws.readSecret(name)),
    identity: (sidecar) => attempt("identity", () => driver.identity(sidecar)),
  }

  return {
    kind: "provider",
    name: "nitro",
    description: config.description,
    layer: Layer.succeed(SandboxProvider, service),
  }
}

/** AWS Nitro Sandboxes as a profile's sandbox provider: `provider: nitro({ backend: "eks", eks: { cluster: "dev" } })`. */
export const nitro = (options: NitroOptions): ProviderDefinition => nitroWith(options)
