// Throwaway probe that preceded the TypeScript rewrite: Effect v4 + Modal's JS SDK.
// A miniature of the proposed design: a SandboxProvider service that declares capabilities, and
// plugins that require capabilities and contribute to the sandbox spec. Runs live against Modal.
import { Context, Data, Effect, Layer, type Scope } from "effect"
import { ModalClient, OutboundPolicy, OutboundRoute } from "modal"

// ---------------------------------------------------------------- core contract
type Capability = "egress.header-injection" | "sidecar.identity" | "snapshot.filesystem" | "runtime.vm"

class MissingCapability extends Data.TaggedError("MissingCapability")<{ plugin: string; capability: Capability }> {}
class ProviderError extends Data.TaggedError("ProviderError")<{ step: string; cause: unknown }> {}

interface SandboxSpec {
  readonly env: Record<string, string>
  readonly egress: ReadonlyArray<{ domain: string; headers: Record<string, string>; secret: string }>
  readonly sidecars: ReadonlyArray<{ name: string; command: string[]; identity: boolean; memoryMiB: number }>
  readonly runtime?: "gvisor" | "vm"
}
const emptySpec: SandboxSpec = { env: {}, egress: [], sidecars: [] }

interface Plugin {
  readonly name: string
  readonly requires: ReadonlyArray<Capability>
  readonly contribute: (spec: SandboxSpec) => SandboxSpec
}

interface Sandbox {
  readonly id: string
  readonly exec: (command: string[]) => Effect.Effect<string, ProviderError>
  readonly sidecarExec: (name: string, command: string[]) => Effect.Effect<string, ProviderError>
  readonly snapshot: Effect.Effect<string, ProviderError>
}

class SandboxProvider extends Context.Service<SandboxProvider, {
  readonly name: string
  readonly capabilities: ReadonlySet<Capability>
  readonly create: (spec: SandboxSpec) => Effect.Effect<Sandbox, ProviderError, Scope.Scope>
  readonly deleteImage: (id: string) => Effect.Effect<void, ProviderError>
}>()("sbxctl/SandboxProvider") {}

// ---------------------------------------------------------------- plugins
const github: Plugin = {
  name: "github",
  requires: ["egress.header-injection"],
  contribute: (s) => ({
    ...s,
    env: { ...s.env, GH_TOKEN: "sbx-placeholder" },
    egress: [...s.egress, { domain: "api.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" }],
  }),
}
const awsEdge: Plugin = {
  name: "aws",
  requires: ["sidecar.identity"],
  contribute: (s) => ({ ...s, sidecars: [...s.sidecars, { name: "edge", command: ["sleep", "infinity"], identity: true, memoryMiB: 256 }] }),
}
const docker: Plugin = { name: "docker", requires: ["runtime.vm"], contribute: (s) => ({ ...s, runtime: "vm" }) }

// ---------------------------------------------------------------- Modal provider
const step = <A>(name: string, f: () => Promise<A>) =>
  Effect.tryPromise({ try: f, catch: (cause) => new ProviderError({ step: name, cause }) })

const ModalLive = Layer.effect(
  SandboxProvider,
  Effect.sync(() => {
    const client = new ModalClient() // MODAL_PROFILE / MODAL_ENVIRONMENT, like the Python SDK
    const run = async (target: { exec: (c: string[], p: { mode: "text" }) => Promise<any> }, command: string[]) => {
      const p = await target.exec(command, { mode: "text" })
      const [out] = await Promise.all([p.stdout.readText(), p.stderr.readText()])
      await p.wait()
      return out.trim()
    }
    return {
      name: "modal",
      capabilities: new Set<Capability>(["egress.header-injection", "sidecar.identity", "snapshot.filesystem", "runtime.vm"]),
      deleteImage: (id) => step("image.delete", () => client.images.delete(id)),
      create: (spec) =>
        Effect.acquireRelease(
          step("sandbox.create", async () => {
            const app = await client.apps.fromName("sbx-probe", { createIfMissing: true })
            const image = client.images
              .fromRegistry("debian:bookworm-slim")
              .dockerfileCommands(["RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates jq"])
            // Route-based policy: decrypt and add headers for the plugins' domains, pass everything else.
            const routes = []
            for (const r of spec.egress) {
              routes.push(OutboundRoute.https({
                domains: [r.domain],
                headerReplacements: [{ headers: r.headers, secret: await client.secrets.fromName(r.secret) }],
              }))
            }
            const policy = new OutboundPolicy({ allowTlsDecryption: true, routes: [...routes, OutboundRoute.any()] })
            const reserve = spec.sidecars.reduce((n, s) => n + s.memoryMiB, 0)
            const sb = await client.sandboxes.create(app, image, {
              command: ["sleep", "infinity"],
              env: spec.env,
              runtime: spec.runtime,
              cpu: 1,
              memoryMiB: 2048,
              timeoutMs: 10 * 60_000,
              outboundPolicy: policy,
              ...(spec.runtime === "vm" && reserve > 0 ? { experimentalOptions: { vm_sidecar_memory_reserve_mib: String(reserve) } } : {}),
            })
            for (const s of spec.sidecars) {
              await sb.experimentalSidecars.create(s.name, image, {
                command: s.command,
                includeOidcIdentityToken: s.identity,
                ...(spec.runtime === "vm" ? { experimentalMemoryReserveConsumeMiB: s.memoryMiB } : {}),
              })
            }
            return sb
          }),
          (sb) => Effect.promise(() => sb.terminate()).pipe(Effect.ignore),
        ).pipe(
          Effect.map((sb): Sandbox => ({
            id: sb.sandboxId,
            exec: (command) => step("exec", () => run(sb, command)),
            sidecarExec: (name, command) =>
              step("sidecar.exec", async () => run(await sb.experimentalSidecars.get(name), command)),
            snapshot: step("snapshot", async () => (await sb.snapshotFilesystem({ ttlMs: 60 * 60_000 })).imageId),
          })),
        ),
    }
  }),
)

// A provider without the capabilities, to show what a plugin that can't be satisfied looks like.
const BareProvider = Layer.succeed(SandboxProvider, {
  name: "bare",
  capabilities: new Set<Capability>(),
  create: () => Effect.die("unreachable"),
  deleteImage: () => Effect.void,
})

// ---------------------------------------------------------------- core
const plan = (plugins: ReadonlyArray<Plugin>) =>
  Effect.gen(function* () {
    const provider = yield* SandboxProvider
    for (const p of plugins) {
      for (const capability of p.requires) {
        if (!provider.capabilities.has(capability)) return yield* new MissingCapability({ plugin: p.name, capability })
      }
    }
    return plugins.reduce((spec, p) => p.contribute(spec), emptySpec)
  })

const program = Effect.gen(function* () {
  const provider = yield* SandboxProvider
  const spec = yield* plan([github, awsEdge, docker])
  const t0 = Date.now()
  const sb = yield* provider.create(spec)
  const created = Date.now() - t0
  const kernel = yield* sb.exec(["uname", "-r"])
  const placeholder = yield* sb.exec(["sh", "-c", "echo $GH_TOKEN"])
  const login = yield* sb.exec(["sh", "-c", "curl -s -H 'Authorization: Bearer placeholder' https://api.github.com/user | jq -r .login"])
  const identity = yield* sb.sidecarExec("edge", [
    "sh", "-c",
    't="${MODAL_IDENTITY_TOKEN:-$(cat "$MODAL_IDENTITY_TOKEN_FILE" 2>/dev/null)}"; [ -n "$t" ] && echo "identity token present (${#t} chars)" || echo "no identity token"',
  ])
  const snapshot = yield* sb.snapshot
  yield* provider.deleteImage(snapshot)
  return { provider: provider.name, sandbox: sb.id, createdMs: created, kernel, placeholder, githubLogin: login, sidecar: identity, snapshot: `${snapshot} (deleted)` }
}).pipe(Effect.scoped)

const main = Effect.gen(function* () {
  const bare = yield* plan([github, awsEdge, docker]).pipe(
    Effect.provide(BareProvider),
    Effect.catchTag("MissingCapability", (e) => Effect.succeed(`refused: plugin "${e.plugin}" needs ${e.capability}`)),
  )
  console.log("bare provider:", bare)
  const result = yield* program.pipe(Effect.provide(ModalLive))
  console.log("modal provider:", JSON.stringify(result, null, 2))
})

Effect.runPromise(main).catch((e) => {
  console.error("FAILED", e)
  process.exit(1)
})
