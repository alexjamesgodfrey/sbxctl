/**
 * The AWS Nitro Sandboxes provider (`src/providers/nitro`) against an account and a cluster in
 * memory (fake-nitro.ts): its options and config.toml, what it keeps in the account, a sandbox's
 * life on the cluster, what `sbx doctor` says of a setup with a piece missing, and the engine on top.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { CoreSettings, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import { layered, profileInput, repoTomlRoot } from "../src/core/toml.ts"
import { secondsLeft } from "../src/plugins/ssh/fast.ts"
import { dockerfileOf, imageHash, nitro, nitroWith, resolveNitroOptions, type NitroOptions } from "../src/providers/nitro/index.ts"
import type { NitroTransport } from "../src/providers/nitro/types.ts"
import { fakeNitro, type FakeNitro } from "./fake-nitro.ts"

const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")

let stderr: Mock<typeof process.stderr.write>
let said: string[] = []
const ambient = { AWS_REGION: process.env.AWS_REGION, AWS_DEFAULT_REGION: process.env.AWS_DEFAULT_REGION }
beforeAll(() => {
  delete process.env.AWS_REGION
  delete process.env.AWS_DEFAULT_REGION
})
afterAll(() => {
  for (const [name, value] of Object.entries(ambient)) if (value !== undefined) process.env[name] = value
})
beforeEach(() => {
  said = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    said.push(String(chunk).replace(/^sbx: /, "").replace(/\n$/, ""))
    return true
  }) as typeof process.stderr.write)
})
afterEach(() => stderr.mockRestore())

const run = <A>(effect: Effect.Effect<A, unknown>) => Effect.runPromise(effect as Effect.Effect<A, never>)
const refused = async (effect: Effect.Effect<unknown, unknown>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect as Effect.Effect<unknown, SbxError>)
  if (Exit.isSuccess(exit)) throw new Error("expected failure, got success")
  return (Cause.squash(exit.cause) as Error).message
}

const REGION = { region: "us-west-2" }
const IMAGE = { base: "python:3.12-slim-bookworm", steps: [{ id: "base", order: 10, commands: ["RUN apt-get install -y git"] }] }
const SPEC: SandboxSpec = { env: { GIT_TERMINAL_PROMPT: "0" }, egress: [], sidecars: [] }
const request = (over: Partial<CreateRequest> = {}): CreateRequest => ({
  name: "sbx-api",
  image: { spec: IMAGE },
  command: ["bash", "-c", "echo runner"],
  spec: SPEC,
  cpu: 2,
  memoryMiB: 4096,
  timeoutSeconds: 86400,
  ...over,
})
/** A sandbox with a header rule and the AWS edge's sidecar: the pods that hold credentials. */
const GUARDED: SandboxSpec = {
  env: {},
  egress: [{ domain: "api.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" }],
  sidecars: [{ name: "edge", image: IMAGE, command: ["python3", "/opt/sbx/edge.py"], secrets: ["sbx-edge-ca"], identityToken: true, memoryMiB: 512, ports: [443] }],
}

const makeService = async (options: NitroOptions = REGION, fake: FakeNitro = fakeNitro()) => {
  const def = nitroWith(options, { transport: fake.transport })
  const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
  return { fake, def, service }
}
const create = (service: SandboxProviderShape, over: Partial<CreateRequest> = {}) => run(service.create(request(over), { announceBuild: (m) => void said.push(m) }))

// ---------------------------------------------------------------- options & config.toml

describe("options and config.toml", () => {
  test("only the region has no default: the rest are the names the setup uses", () => {
    expect(() => nitro({})).toThrow("needs region")
    expect(resolveNitroOptions(REGION)).toMatchObject({
      cluster: "sbx", namespace: "sbx", runtimeClass: "isolated-sandbox", storageClass: "sbx", sidecarServiceAccount: "sbx-sidecar", ecrRepo: "sbx-images",
      diskGiB: 30, platform: "linux/arm64", description: "AWS Nitro sbx/sbx (us-west-2)",
    })
    // Another app is another namespace, with its own names in the account.
    expect(resolveNitroOptions({ ...REGION, app: "team" })).toMatchObject({ namespace: "team", storageClass: "sbx-team", sidecarServiceAccount: "sbx-team-sidecar", ecrRepo: "sbx-team-images" })
    expect(() => nitro({ ...REGION, app: "Bad App" })).toThrow("app must be lowercase letters")
    expect(() => nitro({ ...REGION, namespace: "Not_A_Name" })).toThrow("namespace must be a Kubernetes name")
    expect(() => nitro({ ...REGION, platform: "windows/amd64" })).toThrow('platform is "linux/amd64" or "linux/arm64"')
    expect(() => nitro({ ...REGION, diskGiB: 0 })).toThrow("diskGiB must be a positive integer")
  })

  test("a profile on the recommended setup is one line; a different cluster names what differs", () => {
    const sections = (profile: Record<string, unknown>) => layered({ defaults: { ssh: { enabled: true } }, profiles: { p: profile } }, "p")
    expect(profileInput("p", sections({ nitro: REGION })).provider).toMatchObject({ name: "nitro", description: "AWS Nitro sbx/sbx (us-west-2)" })
    expect(profileInput("p", sections({ nitro: { ...REGION, cluster: "dev", namespace: "agents" } })).provider!.description).toBe("AWS Nitro dev/agents (us-west-2)")

    const both = { modal: { profile: "acme" }, nitro: REGION }
    expect(() => profileInput("p", sections(both))).toThrow("has settings for several providers (modal, nitro)")
    expect(profileInput("p", sections({ ...both, provider: "nitro" })).provider!.name).toBe("nitro")
    expect(() => profileInput("p", sections({ provider: "nitro" }))).toThrow("needs the AWS region of its cluster")
  })

  test("a repo's shared profile takes only this machine's own keys from the user's config", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-repo-"))
    try {
      const repoFile = join(dir, "repo.toml")
      Bun.write(repoFile, `[profiles.team.state]\nprovider = "aws"\n[profiles.team.nitro]\nregion = "us-west-2"\ncluster = "prod"\n[profiles.team.ssh]\nenabled = true\n`)
      const userRoot = {
        path: join(dir, "user.toml"),
        defaultProfile: "team",
        names: ["team"],
        toml: { profiles: { team: { nitro: { aws_profile: "my-sso", kubeconfig: "/tmp/my-kube", cluster: "hijacked" } } } },
        profile: () => { throw new Error("unused") },
      }
      const root = repoTomlRoot({ root: dir, file: repoFile, kind: "toml" }, userRoot as any)
      expect(root.describe!("team").ignored).toEqual(["nitro.cluster"])
      expect(root.profile("team").provider.description).toBe("AWS Nitro prod/sbx (us-west-2)")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------- what is kept in the account

describe("what a profile keeps in the AWS account", () => {
  test("secrets, also over one that AWS is still deleting", async () => {
    const { fake, service } = await makeService()
    expect(await run(service.hasSecret("github"))).toBe(false)
    await run(service.putSecret("github", { GITHUB_TOKEN: "ghp_123" }))
    expect(await run(service.readSecret("github"))).toEqual({ GITHUB_TOKEN: "ghp_123" })
    fake.secrets.get("sbx/secret/github")!.deleted = true
    expect(await run(service.hasSecret("github"))).toBe(false)
    await run(service.putSecret("github", { GITHUB_TOKEN: "ghp_456" }))
    expect(await run(service.readSecret("github"))).toEqual({ GITHUB_TOKEN: "ghp_456" })
  })

  test("an image is built and pushed once, into the repository the setup made", async () => {
    expect(dockerfileOf(IMAGE)).toBe("FROM python:3.12-slim-bookworm\nRUN apt-get install -y git\n")
    const { fake, service } = await makeService()
    await create(service)
    expect(fake.dockerBuilds).toHaveLength(1)
    expect([...fake.ecrImages]).toEqual([`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`])
    expect(said.some((s) => s.includes("building the sandbox image on this machine"))).toBe(true)
    said = []
    await create(service, { name: "sbx-web" })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(said).toEqual([])

    // The repository is the setup's: one that is missing is said, never made.
    const bare = fakeNitro()
    bare.ecrRepos.clear()
    expect(await refused((await makeService(REGION, bare)).service.create(request(), { announceBuild: () => {} }))).toContain("has no ECR repository sbx-images: it is part of the setup")
    expect(bare.calls.some((c) => c.args.includes("create-repository"))).toBe(false)
  })
})

// ---------------------------------------------------------------- a sandbox on the cluster

describe("a sandbox on the cluster", () => {
  test("is a pod in its own microVM, on a disk that the setup's storage class provides", async () => {
    const { fake, service } = await makeService()
    const made = await create(service)
    expect(made.id).toMatch(/^nitro:pod:sbx-api:[0-9a-f]{8}$/)

    const pod = fake.the("pod", "sbx-api")!
    expect(pod.spec).toMatchObject({ runtimeClassName: "isolated-sandbox", restartPolicy: "Never", automountServiceAccountToken: false, activeDeadlineSeconds: 86400, nodeSelector: { "kubernetes.io/arch": "arm64" } })
    expect(pod.metadata.annotations).toEqual({ "karpenter.sh/do-not-disrupt": "true" })
    const [container] = pod.spec.containers
    expect(container.command).toEqual(["bash", "/run/sbx-nitro/launch.sh", "bash", "-c", "echo runner"])
    expect(container.securityContext).toEqual({ privileged: true })
    expect(container.resources.limits).toEqual({ cpu: "2", memory: "4096Mi" })

    const disk = fake.the("pvc", "sbx-api-disk")!
    expect(disk.spec).toEqual({ accessModes: ["ReadWriteOncePod"], storageClassName: "sbx", resources: { requests: { storage: "30Gi" } } })
    expect(disk.metadata.annotations["sbxctl.dev/image"]).toBe(container.image)
    expect(disk.metadata.annotations["sbxctl.dev/arch"]).toBe("arm64")
    expect(disk.metadata.annotations["sbxctl.dev/booted"]).toBeTruthy()

    // Nothing next to it holds a credential: nothing to fence, and nothing the setup owns was made.
    expect(fake.names("networkpolicy")).toEqual([])
    expect(fake.names("namespace")).toEqual(["sbx"])
    expect(fake.names("storageclass")).toEqual(["sbx"])
    expect(made.awaitSidecars).toBeUndefined()

    const twice = await Effect.runPromiseExit(service.create(request(), { announceBuild: () => {} }))
    expect(Exit.isFailure(twice) && Cause.squash(twice.cause) instanceof NameInUse).toBe(true)
  })

  test("credentials go to pods next to it, which only it can reach", async () => {
    const { fake, service } = await makeService()
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    await run(service.putSecret("sbx-edge-ca", { SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" }))
    const made = await create(service, { spec: GUARDED })

    // The header rule's token and the proxy's key are in the proxy's Secret. What the sandbox
    // mounts has the certificate and the addresses, and nothing else.
    expect(fake.the("secret", "sbx-api-egress")!.stringData["config.json"]).toContain("ghp_secret")
    const config = fake.the("configmap", "sbx-api-cfg")!
    expect(config.data["egress-ca.crt"]).toContain("BEGIN CERTIFICATE")
    expect(JSON.stringify(config.data)).not.toMatch(/PRIVATE KEY|ghp_secret|KEY/)
    const egress = fake.the("service", "sbx-api-egress")!.spec.clusterIP
    const edge = fake.the("service", "sbx-api-edge")!.spec.clusterIP
    expect(config.data.hosts).toBe(`${edge} edge # sbx-nitro\n${egress} api.github.com # sbx-nitro\n`)

    // The sidecar signs in as the service account the setup made, with a token for AWS.
    const side = fake.the("pod", "sbx-api-edge")!
    expect(side.spec.serviceAccountName).toBe("sbx-sidecar")
    expect(side.spec.volumes[0].projected.sources[0].serviceAccountToken.audience).toBe("sts.amazonaws.com")
    expect(side.spec.activeDeadlineSeconds).toBe(86400 + 600)
    expect(fake.the("secret", "sbx-api-edge")!.stringData).toEqual({ SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" })
    expect(await run(service.identity("edge"))).toMatchObject({
      issuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123", audience: "sts.amazonaws.com", subjects: ["system:serviceaccount:sbx:sbx-sidecar"],
    })

    expect(fake.the("networkpolicy", "sbx-api")!.spec).toEqual({
      podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-api" }, matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sidecar", "egress"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-api", "sbxctl.dev/role": "sandbox" } } }] }],
    })
    expect(fake.the("pod", "sbx-api")!.metadata.labels["sbxctl.dev/role"]).toBe("sandbox")
    expect(side.metadata.labels["sbxctl.dev/role"]).toBe("sidecar")

    await run(made.awaitSidecars!)
    fake.onExec = (cmd) => ({ code: 0, stdout: `ran:${cmd}`, stderr: "" })
    expect((await run(made.exec("pwd"))).stdout).toBe("ran:pwd")
    expect((await run(made.sidecarExec("edge", "id"))).stdout).toBe("ran:id")
    // A command in the sandbox runs in its filesystem on the disk; one in a sidecar, in that pod as it is.
    expect(fake.execs.at(-2)).toMatchObject({ pod: "sbx-api", command: "pwd", inSandbox: true })
    expect(fake.execs.at(-1)).toMatchObject({ pod: "sbx-api-edge", container: "sidecar", inSandbox: false })
  })

  test("ssh reaches it through the cluster's own port-forward, on this machine only", async () => {
    const { fake, service } = await makeService()
    const made = await create(service)
    const token = await run(made.connectToken(2222, JSON.stringify({ user: "alice" })))
    expect(token.url).toBe("http://127.0.0.1:40001")
    expect(fake.forwards[0]!.slice(-6)).toEqual(["-n", "sbx", "port-forward", "--address", "127.0.0.1", "pod/sbx-api", ":2222"].slice(-6))
    // It is good for the process that asked and no other: the ssh plugin must never keep it.
    expect(secondsLeft(token.token)).toBe(0)
    expect(await refused(made.tunnelUrl(8080))).toContain("no public tunnels")
  })

  test("a sign-in the cluster no longer accepts is made again, and the call with it", async () => {
    // A kept token is refused as soon as the AWS session that signed it has ended, which can be
    // minutes into the ten it is kept for (an image build outlasts it).
    const fake = fakeNitro()
    let ended = false
    const refusal = "error: You must be logged in to the server (Unauthorized)"
    const transport: NitroTransport = {
      ...fake.transport,
      exec: async (cmd, args, options) => {
        if (cmd === "aws" && args.includes("get-token")) ended = false
        if (cmd === "kubectl" && ended) return { code: 1, stdout: "", stderr: refusal }
        return fake.transport.exec(cmd, args, options)
      },
      forward: async (command, args) => {
        if (ended) throw new SbxError({ message: `kubectl port-forward: ${refusal}` })
        return fake.transport.forward(command, args)
      },
    }
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(REGION, { transport }).layer)))
    const made = await create(service)
    const signIns = () => fake.calls.filter((call) => call.cmd === "aws" && call.args.includes("get-token")).length
    const before = signIns()

    ended = true
    expect((await run(made.exec("pwd"))).code).toBe(0)
    expect(signIns()).toBe(before + 1)
    ended = true
    expect((await run(made.connectToken(2222, "{}"))).url).toBe("http://127.0.0.1:40001")
    expect(signIns()).toBe(before + 2)
    // Nothing is asked of AWS again while the cluster takes the token.
    expect((await run(made.exec("pwd"))).code).toBe(0)
    expect(signIns()).toBe(before + 2)

    // A kubeconfig of the person's own is theirs to keep signed in: the refusal is passed on as it is.
    const theirs = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith({ ...REGION, kubeconfig: "/tmp/my-kube" }, { transport }).layer)))
    ended = true
    expect(await refused(theirs.find(made.id))).toContain("You must be logged in to the server")
    expect(signIns()).toBe(before + 2)
    ended = false
  })

  test("sleeps by losing its pod and wakes on the same disk", async () => {
    const { fake, service } = await makeService()
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    await run(service.putSecret("sbx-edge-ca", { SBX_CA_KEY: "KEY" }))
    const made = await create(service, { spec: GUARDED })
    const image = fake.the("pod", "sbx-api")!.spec.containers[0].image

    const snapshot = await run(made.snapshot)
    expect(snapshot).toBe("nitro:disk:sbx-api-disk")
    expect(fake.execs.at(-1)).toMatchObject({ pod: "sbx-api", command: "sync", inSandbox: true })
    await run(made.terminate)
    expect(fake.names("pod")).toEqual([])
    expect([fake.names("service"), fake.names("secret"), fake.names("networkpolicy"), fake.names("configmap")]).toEqual([[], [], [], []])
    expect(fake.names("pvc")).toEqual(["sbx-api-disk"])
    expect(await run(service.find(made.id))).toBeNull()

    // Waking builds nothing and makes no disk: the one it has says which image it runs, and for
    // which kind of machine, whatever this machine would build for.
    const elsewhere = (await makeService({ ...REGION, platform: "linux/amd64" }, fake)).service
    const woken = await create(elsewhere, { image: { snapshot }, spec: GUARDED })
    expect(fake.the("pod", "sbx-api")!.spec.nodeSelector).toEqual({ "kubernetes.io/arch": "arm64" })
    expect(fake.the("pod", "sbx-api-edge")!.spec.nodeSelector).toEqual({ "kubernetes.io/arch": "arm64" })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(fake.the("pod", "sbx-api")!.spec.containers[0].image).toBe(image)
    expect(woken.id).not.toBe(made.id)
    expect((await run(service.find(woken.id)))?.id).toBe(woken.id)
    expect(await run(service.find(made.id))).toBeNull()

    // It puts itself to sleep by ending: the disk is what it leaves, and its other pods go.
    fake.the("pod", "sbx-api")!.status.phase = "Succeeded"
    expect(await run(service.exitSnapshot(woken.id, { waitSeconds: 5 }))).toEqual({ snapshot })
    expect(fake.names("pod")).toEqual([])
    expect(fake.names("pvc")).toEqual(["sbx-api-disk"])

    // A pod that is gone altogether (its node was lost) left its disk all the same.
    const again = await create(service, { image: { snapshot } })
    fake.objects.delete("pod/sbx/sbx-api")
    expect(await run(service.exitSnapshot(again.id, { waitSeconds: 5 }))).toEqual({ snapshot })

    await run(service.deleteSnapshot(snapshot))
    expect(fake.names("pvc")).toEqual([])
    expect(await refused(service.create(request({ image: { snapshot } }), { announceBuild: () => {} }))).toContain("the disk of sbx-api (sbx-api-disk) is gone")
    expect(await refused(service.create(request({ image: { snapshot: "im-modal123" } }), { announceBuild: () => {} }))).toContain("is not a disk of the nitro provider")
  })

  test("is not recorded as stopped when the cluster did not stop it", async () => {
    const { fake, service } = await makeService()
    const made = await create(service)
    fake.deleteFails = 'pods "sbx-api" is forbidden: User cannot delete resource'
    expect(await refused(made.terminate)).toContain("stopping sbx-api: pods \"sbx-api\" is forbidden")
    expect(fake.names("pod")).toEqual(["sbx-api"])
    fake.deleteFails = undefined

    // Removing one that never slept takes its disk too.
    await run(made.destroy!)
    expect([fake.names("pod"), fake.names("pvc")]).toEqual([[], []])
  })

  test("takes over what a stopped sbx left, and nothing that holds work", async () => {
    const { fake, service } = await makeService()
    // A disk no sandbox ever ran on is replaced.
    fake.objects.set("pvc/sbx/sbx-api-disk", { kind: "PersistentVolumeClaim", metadata: { name: "sbx-api-disk", namespace: "sbx", annotations: { "sbxctl.dev/image": "old" } }, spec: {} })
    const made = await create(service)
    expect(fake.the("pvc", "sbx-api-disk")!.metadata.annotations["sbxctl.dev/image"]).not.toBe("old")
    await run(made.terminate)

    // One a sandbox ran on belongs to that sandbox: a new sandbox of the name is refused.
    expect(await refused(service.create(request(), { announceBuild: () => {} }))).toContain("already has a disk sbx-api-disk")
    expect(fake.names("pvc")).toEqual(["sbx-api-disk"])

    // A pod that was never given a node holds the name only for a while.
    fake.newPodPhase = "Pending"
    const pending = { kind: "Pod", metadata: { name: "sbx-web", namespace: "sbx", labels: { "sbxctl.dev/sandbox": "sbx-web" }, creationTimestamp: new Date().toISOString() }, status: { phase: "Pending" } }
    fake.objects.set("pod/sbx/sbx-web", pending)
    const waiting = await Effect.runPromiseExit(service.create(request({ name: "sbx-web" }), { announceBuild: () => {} }))
    expect(Exit.isFailure(waiting) && Cause.squash(waiting.cause) instanceof NameInUse).toBe(true)
    pending.metadata.creationTimestamp = new Date(Date.now() - 3_600_000).toISOString()
    fake.newPodPhase = "Running"
    await create(service, { name: "sbx-web" })
    expect(fake.the("pod", "sbx-web")!.status.phase).toBe("Running")

    // A pod that runs on a disk no sandbox was recorded on is what a stopped `sbx up` left of a
    // sandbox that never was: making that sandbox takes it over, once it is plainly not being made.
    const left = (age: number) => {
      fake.objects.set("pod/sbx/sbx-new", { kind: "Pod", metadata: { name: "sbx-new", namespace: "sbx", labels: { "sbxctl.dev/sandbox": "sbx-new", "sbxctl.dev/boot": "left" }, creationTimestamp: new Date(Date.now() - age).toISOString() }, status: { phase: "Running" } })
      fake.objects.set("pvc/sbx/sbx-new-disk", { kind: "PersistentVolumeClaim", metadata: { name: "sbx-new-disk", namespace: "sbx", annotations: { "sbxctl.dev/image": "old" } }, spec: {} })
    }
    left(5_000)
    const making = await Effect.runPromiseExit(service.create(request({ name: "sbx-new" }), { announceBuild: () => {} }))
    expect(Exit.isFailure(making) && Cause.squash(making.cause) instanceof NameInUse).toBe(true)
    left(300_000)
    const taken = await create(service, { name: "sbx-new" })
    expect(fake.the("pod", "sbx-new")!.metadata.labels["sbxctl.dev/boot"]).not.toBe("left")
    expect(fake.the("pvc", "sbx-new-disk")!.metadata.annotations["sbxctl.dev/image"]).not.toBe("old")
    // One that a sandbox was recorded on is that sandbox's, awake: its name is in use.
    const again = await Effect.runPromiseExit(service.create(request({ name: "sbx-new" }), { announceBuild: () => {} }))
    expect(Exit.isFailure(again) && Cause.squash(again.cause) instanceof NameInUse).toBe(true)
    await run(taken.terminate)
  })
})

// ---------------------------------------------------------------- the setup, as `sbx doctor` sees it

describe("sbx doctor on a setup", () => {
  const doctor = async (change: (fake: FakeNitro) => void, options: NitroOptions = REGION) => {
    const fake = fakeNitro()
    change(fake)
    const { service } = await makeService(options, fake)
    return { fake, findings: await run(service.doctor!) }
  }
  const fixes = (findings: ReadonlyArray<{ level: string; label: string; fix?: string }>) => findings.filter((f) => f.level === "fix").map((f) => `${f.label}: ${f.fix}`)

  test("says each piece is there, and makes none", async () => {
    const { fake, findings } = await doctor(() => {})
    expect(findings.map((f) => `${f.level} ${f.label}`)).toEqual([
      "ok EKS cluster sbx (Kubernetes 1.37)",
      "ok namespace sbx",
      "ok runtime class isolated-sandbox",
      "ok storage class sbx",
      "ok service account sbx-sidecar",
      "ok nodes for linux/arm64: sbx, sbx-warm (always on: sbx-warm)",
      "ok ECR repository sbx-images",
      "ok network policies are enforced",
      "ok Docker, to build sandbox images on this machine",
    ])
    expect(fake.calls.some((c) => c.args.includes("apply") || c.args.some((a) => a.startsWith("create-")))).toBe(false)
  })

  test("names the missing piece and the key that says where another one is", async () => {
    const missing = await doctor((fake) => {
      fake.objects.delete("storageclass//sbx")
      fake.objects.delete("serviceaccount/sbx/sbx-sidecar")
      fake.objects.delete("configmap/kube-system/amazon-vpc-cni")
      fake.ecrRepos.clear()
      fake.dockerRunning = false
    })
    expect(fixes(missing.findings)).toEqual([
      "storage class sbx: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] storage_class",
      "service account sbx-sidecar: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] sidecar_service_account",
      "ECR repository sbx-images: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] ecr_repo",
      "Docker: start Docker: a sandbox image is built on this machine the first time it is used",
    ])
    expect(missing.findings.find((f) => f.level === "info")?.label).toContain("could not confirm the cluster enforces them")

    // An image no node pool starts nodes for: said before a sandbox waits for a node that never comes.
    const other = fixes((await doctor(() => {}, { ...REGION, platform: "linux/amd64" })).findings)
    expect(other).toEqual([])
    const none = await doctor((fake) => (fake.objects.delete("nodepool//sbx"), fake.objects.delete("nodepool//sbx-warm")))
    expect(fixes(none.findings)[0]).toContain("nodes for linux/arm64: no node pool of this cluster starts arm64 nodes")

    // Without the cluster, or without a way in, there is nothing more to look at.
    expect(fixes((await doctor(() => {}, { ...REGION, cluster: "elsewhere" })).findings)[0]).toContain("EKS cluster elsewhere: ")
    expect(fixes((await doctor((fake) => (fake.clusters.get("sbx")!.version = "1.35"))).findings)).toEqual(["EKS cluster sbx: it runs Kubernetes 1.35: Nitro Sandboxes need 1.36 or later"])
    expect(fixes((await doctor((fake) => fake.objects.delete("namespace//sbx"))).findings)).toEqual([
      "namespace sbx: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] namespace",
    ])
  })
})

// ---------------------------------------------------------------- room held ahead of time

describe("room held ahead of time (sbx reserve)", () => {
  /** The provider of a profile that may hold room for `reserve` sandboxes, its commands, and a way to run one. */
  const holding = (reserve = 4, fake: FakeNitro = fakeNitro()) => {
    const def = nitroWith({ ...REGION, reserve }, { transport: fake.transport })
    const printed: string[] = []
    const ctx = { profile: { name: "work", flags: "-p work" }, settings: { cpu: 4, memoryMiB: 8192 }, imageSpec: () => IMAGE, say: (message: string) => void said.push(message) }
    const sbx = async (name: string, values: Record<string, unknown> = {}, positionals: string[] = []) => {
      const log = spyOn(console, "log").mockImplementation((line?: unknown) => void printed.push(String(line)))
      try {
        await def.commands!.find((c) => c.name === name)!.run(ctx as never, { values, positionals })
      } finally {
        log.mockRestore()
      }
      return printed.splice(0).join("\n")
    }
    const failing = (name: string, values: Record<string, unknown> = {}, positionals: string[] = []) => sbx(name, values, positionals).then(() => "it went through", (e: Error) => e.message)
    return { fake, def, sbx, failing, slots: () => fake.names("pod").filter((name) => name.startsWith("hold-")) }
  }

  test("is the provider's own, and only in a profile that says how much may be held", () => {
    expect(nitroWith(REGION, { transport: fakeNitro().transport }).commands).toBeUndefined()
    expect(holding().def.commands!.map((c) => c.name)).toEqual(["reserve", "reserve ls", "reserve rm"])
    // From config.toml: one number, off at 0.
    const profile = (nitro: Record<string, unknown>) => profileInput("work", layered({ profiles: { work: { nitro: { region: "us-west-2", ...nitro }, ssh: { enabled: true } } } }, "work"))
    expect(profile({}).provider!.commands).toBeUndefined()
    expect(profile({ reserve: 3 }).provider!.commands!.map((c) => c.name)).toContain("reserve")
    expect(() => profile({ reserve: true })).toThrow("reserve is how many sandboxes' worth of room may be held ahead of time")
    expect(() => resolveNitroOptions({ ...REGION, reserve: -1 })).toThrow("0 or more")
  })

  test("a slot asks for what a sandbox and the pods next to it ask for, runs its image, yields to a sandbox, and ends by itself", async () => {
    const { fake, sbx, slots } = holding()
    const made = JSON.parse(await sbx("reserve", { count: "2", ttl: "1h", json: true }))
    expect(made).toMatchObject({ profile: "work", slots: 2, cpu: 4.5, memoryMiB: 9216, ttlSeconds: 3600, max: 4 })
    expect(made.id).toMatch(/^[0-9a-f]{6}$/)
    expect(slots()).toEqual([`hold-${made.id}-1`, `hold-${made.id}-2`])
    const pod = fake.the("pod", `hold-${made.id}-1`)!
    expect(pod.spec).toMatchObject({
      runtimeClassName: "isolated-sandbox",
      nodeSelector: { "kubernetes.io/arch": "arm64" },
      priorityClassName: "sbx-reserve",
      restartPolicy: "Never",
      activeDeadlineSeconds: 3600,
      automountServiceAccountToken: false,
    })
    expect(pod.spec.containers).toEqual([
      { name: "hold", image: `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`, command: ["sleep", "infinity"], resources: { requests: { cpu: "4500m", memory: "9216Mi" }, limits: { cpu: "4500m", memory: "9216Mi" } } },
    ])
    expect(pod.metadata.labels).toMatchObject({ "sbxctl.dev/role": "reservation", "sbxctl.dev/reservation": made.id, "sbxctl.dev/profile": "work" })
    // No disk, nothing next to it, and nothing a sandbox's own pods are found by.
    expect(pod.metadata.labels["sbxctl.dev/sandbox"]).toBeUndefined()
    expect(fake.names("pvc")).toEqual([])
    expect(fake.names("service")).toEqual([])
    // The profile's image was built for it, as for a sandbox.
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(said.join("\n")).toContain("holding room for 2 sandboxes of profile work")
    expect(said.join("\n")).toContain(`sbx reserve rm ${made.id} -p work`)
  })

  test("without the image it holds the nodes only, and builds nothing", async () => {
    const { fake, sbx, slots } = holding()
    const id = await sbx("reserve", { count: "1", "no-image": true })
    expect(id).toMatch(/^[0-9a-f]{6}$/)
    expect(fake.the("pod", slots()[0]!)!.spec.containers[0].image).toBe("public.ecr.aws/docker/library/python:3.12-slim-bookworm")
    expect(fake.the("pod", slots()[0]!)!.spec.activeDeadlineSeconds).toBe(1800)
    expect(fake.dockerBuilds).toEqual([])
  })

  test("no more is held than the profile may, whoever holds it, and never without an end", async () => {
    const { sbx, failing, slots } = holding(3)
    await sbx("reserve", { count: "2", "no-image": true })
    expect(await failing("reserve", { count: "2", "no-image": true })).toBe("profile work may hold room for 3 sandboxes in all ([nitro] reserve), and 2 are held already (`sbx reserve ls`): 2 more is too many")
    expect(slots()).toHaveLength(2)
    await sbx("reserve", { count: "1", "no-image": true })
    expect(slots()).toHaveLength(3)
    expect(await failing("reserve", {})).toContain("--count is how many sandboxes to hold room for")
    expect(await failing("reserve", { count: "0" })).toContain("--count is how many")
    expect(await failing("reserve", { count: "1" }, ["now"])).toContain("usage: sbx reserve --count N")
    expect(await failing("reserve", { count: "1", ttl: "forever" })).toContain("like 30m or 2h")
    expect(await failing("reserve", { count: "1", ttl: "13h" })).toContain("between 1m and 12h")
    expect(await failing("reserve", { count: "1", ttl: "30s" })).toContain("between 1m and 12h")
  })

  test("another profile's room is not this one's: not counted, not listed, not let go", async () => {
    const fake = fakeNitro()
    const work = holding(2, fake)
    await work.sbx("reserve", { count: "2", "no-image": true })
    const other = nitroWith({ ...REGION, reserve: 2 }, { transport: fake.transport })
    const printed: string[] = []
    const log = spyOn(console, "log").mockImplementation((line?: unknown) => void printed.push(String(line)))
    try {
      const ctx = { profile: { name: "lab", flags: "-p lab" }, settings: { cpu: 2, memoryMiB: 4096 }, imageSpec: () => IMAGE, say: () => {} }
      await other.commands!.find((c) => c.name === "reserve")!.run(ctx as never, { values: { count: "2", "no-image": true }, positionals: [] })
      await other.commands!.find((c) => c.name === "reserve ls")!.run(ctx as never, { values: { json: true }, positionals: [] })
    } finally {
      log.mockRestore()
    }
    expect(JSON.parse(printed.at(-1)!)).toMatchObject({ profile: "lab", held: 2, reservations: [{ slots: 2, cpu: 2.5, memoryMiB: 5120 }] })
    expect(work.slots()).toHaveLength(4)
  })

  test("ls says what is left and ready; a slot a sandbox took or whose time came is no longer held", async () => {
    const { fake, sbx, slots } = holding()
    const made = JSON.parse(await sbx("reserve", { count: "3", "no-image": true, json: true }))
    expect(JSON.parse(await sbx("reserve ls", { json: true }))).toEqual({
      profile: "work",
      max: 4,
      held: 3,
      reservations: [{ id: made.id, by: expect.any(String), slots: 3, ready: 3, expires: made.expires, cpu: 4.5, memoryMiB: 9216, image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm" }],
    })
    // The cluster gives a size back as it likes to write it.
    fake.the("pod", slots()[0]!)!.spec.containers[0].resources.requests = { cpu: "4500m", memory: "9Gi" }
    expect(JSON.parse(await sbx("reserve ls", { json: true })).reservations[0]).toMatchObject({ cpu: 4.5, memoryMiB: 9216 })
    // A sandbox took the first one's place (the cluster removed it), the second's time came, the third still waits for a node.
    fake.objects.delete(`pod/sbx/hold-${made.id}-1`)
    fake.the("pod", `hold-${made.id}-2`)!.status = { phase: "Failed", reason: "DeadlineExceeded" }
    fake.the("pod", `hold-${made.id}-3`)!.status = { phase: "Pending" }
    expect(JSON.parse(await sbx("reserve ls", { json: true }))).toMatchObject({ held: 1, reservations: [{ id: made.id, slots: 1, ready: 0 }] })
    // What ended is gone from the cluster too.
    expect(slots()).toEqual([`hold-${made.id}-3`])
    expect(await sbx("reserve ls")).toContain("1 of 4 held")
    fake.objects.delete(`pod/sbx/hold-${made.id}-3`)
    expect(await sbx("reserve ls")).toBe("no room is held for profile work (it may hold 4: sbx reserve --count N)")
  })

  test("--wait waits for the nodes and the image, and says how far it is", async () => {
    const { fake, sbx } = holding()
    fake.newPodPhase = "Pending"
    const sleeps: number[] = []
    const sleep = fake.transport.sleep
    ;(fake.transport as { sleep: NitroTransport["sleep"] }).sleep = async (ms) => {
      sleeps.push(ms)
      // A node comes for one after the first look, for the other after the second.
      const waiting = fake.names("pod").filter((name) => fake.the("pod", name)!.status.phase === "Pending")
      if (waiting[0]) fake.the("pod", waiting[0])!.status = { phase: "Running" }
      return sleep(ms)
    }
    const made = JSON.parse(await sbx("reserve", { count: "2", "no-image": true, wait: true, json: true }))
    expect(made).toMatchObject({ slots: 2, ready: 2 })
    expect(sleeps.length).toBe(2)
    expect(said.filter((line) => / of 2 ready/.test(line))).toEqual(["0 of 2 ready: the rest wait for a node, or for the image on it", "1 of 2 ready: the rest wait for a node, or for the image on it"])
    expect(said.join("\n")).toContain("all 2 ready after")
  })

  test("rm lets go what is named, or all that this person made, and nothing else", async () => {
    const { fake, sbx, failing, slots } = holding()
    const first = await sbx("reserve", { count: "1", "no-image": true })
    const second = await sbx("reserve", { count: "2", "no-image": true })
    // A teammate's, in the same profile.
    for (const name of slots().filter((slot) => slot.startsWith(`hold-${second}-`))) fake.the("pod", name)!.metadata.labels["sbxctl.dev/owner"] = "dana"
    expect(await failing("reserve rm", {}, [])).toContain("usage: sbx reserve rm ID...")
    expect(await failing("reserve rm", { all: true }, [first])).toContain("usage: sbx reserve rm ID...")
    expect(await failing("reserve rm", {}, ["nope"])).toBe(`profile work holds no reservation nope (it holds ${first}, ${second})`)
    expect(JSON.parse(await sbx("reserve rm", { all: true, json: true }))).toEqual({ profile: "work", removed: [first], slots: 1 })
    expect(slots()).toEqual([`hold-${second}-1`, `hold-${second}-2`])
    expect(JSON.parse(await sbx("reserve rm", { json: true }, [second]))).toEqual({ profile: "work", removed: [second], slots: 2 })
    expect(slots()).toEqual([])
    await sbx("reserve rm", { all: true })
    expect(said.at(-1)).toBe("you hold no room")
  })

  test("a cluster whose setup has no priority class for it says so, in doctor and when asked to hold room", async () => {
    const fake = fakeNitro()
    fake.objects.delete("priorityclass//sbx-reserve")
    const { def, failing, slots } = holding(2, fake)
    expect(await failing("reserve", { count: "1", "no-image": true })).toContain("AWS Nitro sbx/sbx (us-west-2) has no priority class sbx-reserve, which is what lets a sandbox take held room: its setup makes it")
    expect(slots()).toEqual([])
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
    const findings = await run(service.doctor!)
    expect(findings.find((f) => f.label.includes("sbx-reserve"))).toMatchObject({ level: "fix", fix: expect.stringContaining("[nitro] reserve = 0") })
    // With it, doctor says so; and a profile that holds no room is told nothing of it.
    const there = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(holding(2).def.layer)))
    expect((await run(there.doctor!)).map((f) => `${f.level} ${f.label}`)).toContain("ok priority class sbx-reserve, for sbx reserve")
    const off = await makeService()
    expect((await run(off.service.doctor!)).some((f) => f.label.includes("reserve"))).toBe(false)
  })
})

// ---------------------------------------------------------------- the engine on top

const realClock = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))

describe("the engine on the nitro provider", () => {
  const SETTINGS: CoreSettings = {
    cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
    git: { name: "Test User", email: "test@example.com" },
    welcome: { enabled: false, prompt: "" },
    repos: [], repoPanes: {}, image: [], ports: [], preview: {},
  }
  const quick: Clock.Clock = {
    ...realClock,
    currentTimeMillisUnsafe: () => realClock.currentTimeMillisUnsafe(),
    currentTimeNanosUnsafe: () => realClock.currentTimeNanosUnsafe(),
    monotonicTimeNanosUnsafe: () => realClock.monotonicTimeNanosUnsafe(),
    sleep: (d) => realClock.sleep(Duration.millis(Duration.toMillis(d) / 1000)),
  }
  const go = <A>(effect: Effect.Effect<A, SbxError>) => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))

  test("plan, doctor, up, sleep, wake, a sandbox that sleeps by itself, and rm", async () => {
    const fake = fakeNitro()
    fake.onExec = (cmd) => (cmd.includes("/run/sbx/state") ? { code: 0, stdout: "S:ready\n", stderr: "" } : { code: 0, stdout: "", stderr: "" })
    const def = nitroWith(REGION, { transport: fake.transport })
    const store = new state.Store(":memory:")
    const plugins: SandboxPlugin[] = [{ id: "probe", kind: "tool", doctor: () => [{ level: "ok", label: "probe" }] }]
    const engine = await go(
      makeEngine({ name: "work", base: "work", dir: "/tmp/sbx-nitro-work", source: "test", shared: false, settings: SETTINGS, provider: def, plugins }, store).pipe(Effect.provide(def.layer)),
    )
    const on = <A>(effect: Effect.Effect<A, SbxError, SandboxProvider>) => go(effect.pipe(Effect.provide(def.layer)))

    const plan = await on(engine.plan("api"))
    expect(plan.provider).toBe("AWS Nitro sbx/sbx (us-west-2)")
    // A pod ends at the profile's timeout, as an instance on Modal does.
    expect(plan.resources.lifetimeLimit).toBe(true)

    // The provider's findings come after its credentials and before the plugins'.
    const findings = await on(engine.doctor)
    expect(findings.map((f) => f.label).slice(0, 3)).toEqual(["AWS Nitro sbx/sbx (us-west-2): credentials work", "EKS cluster sbx (Kubernetes 1.37)", "namespace sbx"])
    expect(findings.some((f) => f.label === "probe")).toBe(true)
    expect(findings.every((f) => f.level !== "fix")).toBe(true)
    fake.objects.delete("storageclass//sbx")
    expect((await on(engine.doctor)).filter((f) => f.level === "fix").map((f) => f.label)).toEqual(["storage class sbx"])
    fake.objects.set("storageclass//sbx", { kind: "StorageClass", metadata: { name: "sbx" } })

    await on(engine.up("api", { open: false }))
    expect(store.get("api")?.status).toBe("awake")

    await on(engine.sleep("api"))
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: "nitro:disk:sbx-api-disk" })
    expect(fake.names("pod")).toEqual([])

    await on(engine.up("api", { open: false }))
    expect(store.get("api")?.status).toBe("awake")

    fake.the("pod", "sbx-api")!.status.phase = "Succeeded"
    await on(engine.check)
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: "nitro:disk:sbx-api-disk" })

    await on(engine.rm("api", { force: true }))
    expect(store.get("api")).toBeNull()
    expect([fake.names("pod"), fake.names("pvc")]).toEqual([[], []])
  })
})
