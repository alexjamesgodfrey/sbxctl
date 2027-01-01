/**
 * The AWS Nitro Sandboxes provider (`src/providers/nitro`) against an account and a cluster in
 * memory (fake-nitro.ts): its options and config.toml, what it keeps in the account, a sandbox's
 * life on the cluster, what `sbx doctor` says of a setup with a piece missing, and the engine on top.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Cause, Clock, Duration, Effect, Exit, Layer } from "effect"
import { exportAwsCredentials, invalidateAwsCredentials, presignEksToken, presignS3GetUrl } from "../src/core/aws-sigv4.ts"
import { STATE_DIR } from "../src/core/host.ts"
import type { CoreSettings, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import { layered, profileInput, repoTomlRoot } from "../src/core/toml.ts"
import { base as basePlugin } from "../src/plugins/base/index.ts"
import { image as imagePlugin } from "../src/plugins/image/index.ts"
import { secondsLeft } from "../src/plugins/ssh/fast.ts"
import { ssh } from "../src/plugins/ssh/index.ts"
import { createAwsServices, generateEphemeralCa } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { dockerfileOf, imageHasCurrentNfsAbi, imageHash, imageTagFor, nitro, nitroWith, resolveNitroOptions, s3SnapshotId, SBX_NFS_ABI, SBX_NFS_IMAGE_STEP, setInProcessNitroScheduler, type NitroOptions } from "../src/providers/nitro/index.ts"
import { createPodBuilders, NFS_ABI, RUNTIME_CFG_HASH } from "../src/providers/nitro/pods.ts"
import { createReservations, HOLD_COMMAND, reserveCommands } from "../src/providers/nitro/reserve.ts"
import { BASE_SNAPSHOT_ANN, NitroSchedulerRegistry } from "../src/providers/nitro/scheduler.ts"
import { collectProxyPodsByNode, projectPod } from "../src/providers/nitro/scheduling.ts"
import { AGENT_CERT_SHA256_ANN, AGENT_NONCE_ANN, SHARED_PROXY_ANN, defaultNitroTransport, diskSnapshotId, type NitroTransport } from "../src/providers/nitro/types.ts"
import {
  AgentUnavailableError,
  SharedProxyError,
  AgentClient,
  derivePodAgentToken,
  type AgentClaimStreamResult,
  type AgentExecResult,
  type AgentTarget,
  type SharedProxyClient,
  type SharedProxyTarget,
} from "../src/providers/nitro/agent-client.ts"
import { fakeNitro, type FakeNitro } from "./fake-nitro.ts"
import { STANDBY_CFG_HASH, createFakeK8sServer, makeK8sTransport, makeStubProxyAndAgentClients, mkNode, mkStandbyPod, seedSharedProxiesOnFakeK8s, waitUntil } from "./helpers/nitro-cluster.ts"
import { stageGuestRuntime } from "./helpers/nitro-guest.ts"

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
const IMAGE = { base: "python:3.12-slim-trixie", steps: [{ id: "base", order: 10, commands: ["RUN apt-get install -y git"] }] }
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
const seedMap = (objects: Map<string, Record<string, any>>, nodeName: string, extra: Record<string, unknown> = {}) => (
  seedSharedProxiesOnFakeK8s(objects, {
    namespace: "sbx-system", nodeNames: [nodeName], snapshotAdminKey: "test-snap-admin-key-32bytes",
    snapshotSvcIp: "172.20.8.10", edgeSvcIp: "172.20.8.11", egressSvcIp: "172.20.8.12", ...extra,
  }),
  makeStubProxyAndAgentClients(undefined, () => { throw new AgentUnavailableError("no direct agent exec in mock") })
)

// ---------------------------------------------------------------- options & config.toml

describe("options and config.toml", () => {
  test("only the region has no default: the rest are the names the setup uses", () => {
    expect(() => nitro({})).toThrow("needs region")
    expect(resolveNitroOptions(REGION)).toMatchObject({
      cluster: "sbx", namespace: "sbx", runtimeClass: "isolated-sandbox", disk: "ephemeral", storageClass: "sbx", sidecarServiceAccount: "sbx-sidecar",
      snapshotServiceAccount: "sbx-snapshot", ecrRepo: "sbx-images", diskGiB: 30, platform: "linux/arm64", description: "AWS Nitro sbx/sbx (us-west-2)",
    })
    expect(resolveNitroOptions({ ...REGION, disk: "ebs" }).disk).toBe("ebs")
    expect(() => nitro({ ...REGION, disk: "nvme" as never })).toThrow('disk is "ephemeral" or "ebs"')
    expect(resolveNitroOptions(REGION).snapshotBucket).toBeUndefined()
    // Another app is another namespace, with its own names in the account.
    expect(resolveNitroOptions({ ...REGION, app: "team" })).toMatchObject({
      namespace: "team", storageClass: "sbx-team", sidecarServiceAccount: "sbx-team-sidecar", snapshotServiceAccount: "sbx-team-snapshot", ecrRepo: "sbx-team-images",
    })
    expect(resolveNitroOptions({ ...REGION, snapshotBucket: "my-snaps-123" }).snapshotBucket).toBe("my-snaps-123")
    expect(() => nitro({ ...REGION, snapshotBucket: "Bad_Bucket" })).toThrow("snapshotBucket must be a valid S3 bucket name")
    expect(() => nitro({ ...REGION, app: "Bad App" })).toThrow("app must be lowercase letters")
    expect(() => nitro({ ...REGION, namespace: "Not_A_Name" })).toThrow("namespace must be a Kubernetes name")
    expect(() => nitro({ ...REGION, platform: "windows/amd64" })).toThrow('platform is "linux/amd64" or "linux/arm64"')
    expect(() => nitro({ ...REGION, diskGiB: 0 })).toThrow("diskGiB must be a positive integer")
  })

  test("a profile on the recommended setup is one line; a different cluster names what differs", () => {
    const sections = (profile: Record<string, unknown>) => layered({ defaults: { ssh: { enabled: true } }, profiles: { p: profile } }, "p")
    expect(profileInput("p", sections({ nitro: REGION })).provider).toMatchObject({ name: "nitro", description: "AWS Nitro sbx/sbx (us-west-2)" })
    expect(profileInput("p", sections({ nitro: { ...REGION, cluster: "dev", namespace: "agents" } })).provider!.description).toBe("AWS Nitro dev/agents (us-west-2)")
    expect(profileInput("p", sections({ nitro: { ...REGION, snapshot_bucket: "custom-snaps", snapshot_service_account: "custom-sa" } })).provider!.name).toBe("nitro")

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
    // Taken away: AWS holds it for its recovery window, and keeping it again brings it back.
    expect(await run(service.deleteSecret!("github"))).toBe(true)
    expect(await run(service.hasSecret("github"))).toBe(false)
    expect(await run(service.deleteSecret!("github"))).toBe(false)
    expect(await run(service.deleteSecret!("never-kept"))).toBe(false)
    await run(service.putSecret("github", { GITHUB_TOKEN: "ghp_789" }))
    expect(await run(service.readSecret("github"))).toEqual({ GITHUB_TOKEN: "ghp_789" })
  })

  test("an image is built and pushed once, into the repository the setup made", async () => {
    expect(dockerfileOf(IMAGE)).toBe("FROM python:3.12-slim-trixie\nRUN apt-get install -y git\n")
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
  test("is a pod in its own microVM, on an ephemeral disk that the setup's storage class provides", async () => {
    // Base image includes zstd so Nitro snapshots compress/decompress with zstd -T0 instead of gzip.
    const baseLayers = basePlugin().image!({ settings: { image: [] } } as any)
    expect(baseLayers.find((l) => l.id === "base")?.commands.join("\n")).toContain("zstd")

    const { fake, service } = await makeService()
    const made = await create(service)
    expect(made.id).toMatch(/^nitro:pod:sbx-api:[0-9a-f]{8}$/)

    const pod = fake.the("pod", "sbx-api")!
    expect(pod.spec).toMatchObject({
      runtimeClassName: "isolated-sandbox",
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      terminationGracePeriodSeconds: 300,
      activeDeadlineSeconds: 86400,
      nodeSelector: { "kubernetes.io/arch": "arm64" },
    })
    const EXPECTED_THROTTLES = {
      "karpenter.sh/do-not-disrupt": "true",
      "sandbox.amazonaws.com/ingress-bandwidth": "2G",
      "sandbox.amazonaws.com/egress-bandwidth": "2G",
      "sandbox.amazonaws.com/ingress-packets-per-second": "200000",
      "sandbox.amazonaws.com/egress-packets-per-second": "200000",
      "sandbox.amazonaws.com/overlay-disk-bandwidth": "2G",
      "sandbox.amazonaws.com/overlay-disk-iops": "6000",
    }
    expect(pod.metadata.annotations).toMatchObject(EXPECTED_THROTTLES)
    expect(pod.metadata.annotations["sbxctl.dev/booted"]).toBeTruthy()
    const [container] = pod.spec.containers
    expect(container.command).toEqual(["bash", "/run/sbx-runtime/launch.sh", "--cold-agent", "30"])
    expect(container.securityContext).toEqual({ privileged: true })
    expect(container.resources.limits).toEqual({ cpu: "2", memory: "4096Mi", "ephemeral-storage": "32Gi" })

    // Default running disk uses emptyDir + sparse loopback ext4, shared runtime ConfigMap, and shared proxy DaemonSets.
    expect(fake.names("pvc")).toEqual([])
    expect(fake.names("pod")).toEqual(["sbx-api"])
    const diskVol = pod.spec.volumes.find((v: Record<string, any>) => v.name === "disk")
    expect(diskVol).toEqual({ name: "disk", emptyDir: { sizeLimit: "30Gi" } })
    expect(container.volumeMounts.find((m: Record<string, any>) => m.name === "disk")?.mountPath).toBe("/sbx-disk-backing")
    expect(pod.spec.volumes.some((v: Record<string, any>) => String(v.name).includes("cache") || v.secret?.secretName === "sbx-blob-cache-auth")).toBe(false)
    expect(fake.the("secret", "sbx-api-snapshot-token")).toBeUndefined()
    expect(fake.the("configmap", "sbx-api-cfg")).toBeUndefined()
    const envNames = (container.env as Array<{ name: string; value: string }>).map((e) => e.name).sort()
    expect(envNames).toEqual(["SBX_AGENT_TOKEN_HASH", "SBX_RUNTIME_DIR", "SBX_SNAPSHOT_WARM_URL"])
    const rtName = fake.names("configmap").find((n) => n.startsWith("sbx-runtime-"))!
    expect(rtName).toBeTruthy()
    const rtData = fake.the("configmap", rtName)!.data
    expect(rtData["layer.py"]).toBeUndefined()
    expect(rtData["launch-snapshot.sh"]).toBeUndefined()
    for (const f of ["launch.sh", "launch-disk.sh", "launch-restore.sh", "agent.py"]) {
      expect(rtData[f]).toBeTruthy()
    }
    const launchShText = rtData["launch.sh"]
    expect(launchShText).toContain('[ "$disk_mode" != "ephemeral" ] && sync')
    expect(launchShText).toMatch(/_sbx_http_health "\$\{snap_url\}\/health"[\s\S]*stop\.sh/)
    expect(fake.claims.at(-1)!.claim).toMatchObject({
      diskMode: "ephemeral",
      diskGib: 30,
      restoreCompression: "",
      snapshotUrl: "http://172.20.2.10:8080",
    })
    expect(fake.claims.at(-1)!.claim.token).toMatch(/^[0-9a-f]{64}$/)
    expect(fake.names("namespace")).toEqual(["sbx", "sbx-system"])
    expect(fake.names("storageclass")).toEqual(["sbx"])
    expect(made.awaitSidecars).toBeUndefined()
    expect(made.bundleDelivered).toBeUndefined()
    expect(made.destroy).toBeUndefined()

    const twice = await Effect.runPromiseExit(service.create(request(), { announceBuild: () => {} }))
    expect(Exit.isFailure(twice) && Cause.squash(twice.cause) instanceof NameInUse).toBe(true)

    // Opt-in disk = "ebs" uses Generic Ephemeral EBS Volume at /sbx-disk.
    const ebsSvc = (await makeService({ ...REGION, disk: "ebs" }, fake)).service
    await create(ebsSvc, { name: "sbx-ebs" })
    const ebsPod = fake.the("pod", "sbx-ebs")!
    const ebsVol = ebsPod.spec.volumes.find((v: Record<string, any>) => v.name.startsWith("disk-"))
    expect(ebsVol.ephemeral.volumeClaimTemplate.spec).toEqual({
      accessModes: ["ReadWriteOncePod"],
      storageClassName: "sbx",
      resources: { requests: { storage: "30Gi" } },
    })
    expect(ebsPod.spec.containers[0].volumeMounts.find((m: Record<string, any>) => m.name.startsWith("disk-"))?.mountPath).toBe("/sbx-disk")
    expect(fake.claims.at(-1)!.claim.diskMode).toBe("ebs")
  })

  test("credentials go to shared node-proxy sessions for edge/egress and projected identity pods for custom sidecars", async () => {
    const { fake, service } = await makeService()
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    await run(service.putSecret("sbx-edge-ca", { SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" }))
    const made = await create(service, { spec: GUARDED })

    // Built-in edge & egress are served by the shared node-proxy DaemonSet (zero per-sandbox sidecar Pods/Secrets/NetworkPolicies).
    expect(fake.names("pod")).toEqual(["sbx-api"])
    expect(fake.the("pod", "sbx-api-edge")).toBeUndefined()
    expect(fake.the("pod", "sbx-api-egress")).toBeUndefined()
    expect(fake.the("networkpolicy", "sbx-api")).toBeUndefined()
    const claimPayload = fake.claims.at(-1)!.claim
    expect(claimPayload.egressCaCrt).toContain("BEGIN CERTIFICATE")
    expect(claimPayload.hosts).toBe("172.20.2.11 edge # sbx-nitro\n172.20.2.12 api.github.com # sbx-nitro\n")
    const nodeSession = [...fake.sessions.values()].find((s) => Boolean((s.payload as any)?.edge))?.payload as any
    expect(nodeSession.edge).toMatchObject({ caKeyPem: "KEY", caCertPem: "CERT" })
    expect(nodeSession.egress.routes["api.github.com"]).toEqual([["Authorization", "Bearer ghp_secret"]])
    expect(made.awaitSidecars).toBeUndefined()
    expect(await run(service.identity("edge"))).toMatchObject({
      issuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123", audience: "sts.amazonaws.com", subjects: ["system:serviceaccount:sbx-system:sbx-sidecar"],
    })
    expect(await run(service.identity("helper"))).toMatchObject({
      issuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123", audience: "sts.amazonaws.com", subjects: ["system:serviceaccount:sbx:sbx-sidecar"],
    })

    // Custom non-edge companion sidecars still run isolated sidecar pods with projected identity tokens & NetworkPolicies.
    const CUSTOM_SPEC: SandboxSpec = {
      env: {},
      egress: [],
      sidecars: [{ name: "helper", image: IMAGE, command: ["python3", "/opt/helper.py"], secrets: ["sbx-edge-ca"], identityToken: true, memoryMiB: 512, ports: [8080] }],
    }
    const madeCustom = await create(service, { name: "sbx-custom", spec: CUSTOM_SPEC })
    const customSide = fake.the("pod", "sbx-custom-helper")!
    expect(customSide.spec.serviceAccountName).toBe("sbx-sidecar")
    expect(customSide.spec.volumes[0].projected.sources[0].serviceAccountToken.audience).toBe("sts.amazonaws.com")
    expect(fake.the("secret", "sbx-custom-helper")!.stringData).toEqual({ SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" })
    expect(fake.the("networkpolicy", "sbx-custom")!.spec).toEqual({
      podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-custom" }, matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sidecar", "egress", "snapshot"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-custom", "sbxctl.dev/role": "sandbox" } } }] }],
    })
    expect(fake.the("pod", "sbx-custom")!.metadata.labels["sbxctl.dev/role"]).toBe("sandbox")
    expect(customSide.metadata.labels["sbxctl.dev/role"]).toBe("sidecar")
    await run(madeCustom.awaitSidecars!)

    fake.onExec = (cmd) => ({ code: 0, stdout: `ran:${cmd}`, stderr: "" })
    expect((await run(made.exec("pwd"))).stdout).toBe("ran:pwd")
    expect((await run(madeCustom.sidecarExec("helper", "id"))).stdout).toBe("ran:id")
    expect(fake.execs.at(-2)).toMatchObject({ pod: "sbx-api", command: "pwd", inSandbox: true })
    expect(fake.execs.at(-1)).toMatchObject({ pod: "sbx-custom-helper", container: "sidecar", inSandbox: false })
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
    const fake = fakeNitro()
    let ended = false
    const refusal = "error: You must be logged in to the server (Unauthorized)"
    const kubectlWrapped: NitroTransport = {
      ...fake.kubectlTransport,
      exec: async (cmd, args, options) => {
        if (cmd === "aws" && args.includes("get-token")) ended = false
        if (cmd === "kubectl" && ended) return { code: 1, stdout: "", stderr: refusal }
        return fake.kubectlTransport.exec(cmd, args, options)
      },
      forward: async (command, args) => {
        if (ended) throw new SbxError({ message: `kubectl port-forward: ${refusal}` })
        return fake.kubectlTransport.forward(command, args)
      },
    }
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(REGION, { transport: fake.transport }).layer)))
    const made = await create(service)
    const kubectlSvc = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(REGION, { transport: kubectlWrapped }).layer)))
    const kubectlMade = (await run(kubectlSvc.find(made.id)))!
    const signIns = () => fake.calls.filter((call) => call.cmd === "aws" && call.args.includes("get-token")).length
    const before = signIns()

    ended = true
    expect((await run(kubectlMade.exec("pwd"))).code).toBe(0)
    expect(signIns()).toBe(before + 1)
    ended = true
    expect((await run(kubectlMade.connectToken(2222, "{}"))).url).toBe("http://127.0.0.1:40001")
    expect(signIns()).toBe(before + 2)
    // Nothing is asked of AWS again while the cluster takes the token.
    expect((await run(kubectlMade.exec("pwd"))).code).toBe(0)
    expect(signIns()).toBe(before + 2)

    // A kubeconfig of the person's own is theirs to keep signed in: the refusal is passed on as it is.
    const theirs = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith({ ...REGION, kubeconfig: "/tmp/my-kube" }, { transport: kubectlWrapped }).layer)))
    ended = true
    expect(await refused(theirs.find(made.id))).toContain("You must be logged in to the server")
    expect(signIns()).toBe(before + 2)
    ended = false
  })

  test("sleeps by archiving to S3 and deleting the pod, then wakes on a fresh pod from S3", async () => {
    const { fake, service } = await makeService()
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    await run(service.putSecret("sbx-edge-ca", { SBX_CA_KEY: "KEY" }))
    const made = await create(service, { spec: GUARDED })
    const image = fake.the("pod", "sbx-api")!.spec.containers[0].image
    const bucket = fake.s3Buckets.get("sbx-snapshots-123456789012-us-west-2")!

    const snapshot = await run(made.snapshot)
    expect(snapshot).toMatch(/^nitro:s3:sbx-api-[0-9a-f]{8}-[0-9a-f]{8}$/)
    const snapId = snapshot.slice("nitro:s3:".length)
    expect(fake.execs.at(-1)).toMatchObject({ pod: "sbx-api", command: `--snapshot ${snapId}`, inSandbox: false })
    expect(bucket.has(`snapshots/${snapId}.json`)).toBe(true)
    expect(bucket.has(`snapshots/${snapId}.tar.zst`)).toBe(true)
    await run(made.terminate)
    expect(fake.names("pod")).toEqual([])
    expect([fake.names("service"), fake.names("secret"), fake.names("networkpolicy"), fake.names("pvc")]).toEqual([["sbx-blob-cache"], [], [], []])
    expect(fake.names("configmap").filter((n) => !n.startsWith("sbx-runtime-"))).toEqual([])
    expect(await run(service.find(made.id))).toBeNull()

    // Waking builds nothing: the S3 manifest says which image it runs, and for which kind of machine,
    // whatever this machine would build for.
    const elsewhere = (await makeService({ ...REGION, platform: "linux/amd64" }, fake)).service
    const woken = await create(elsewhere, { image: { snapshot }, spec: GUARDED })
    expect(fake.the("pod", "sbx-api")!.spec.nodeSelector).toEqual({ "kubernetes.io/arch": "arm64" })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(fake.the("pod", "sbx-api")!.spec.containers[0].image).toBe(image)
    const wakeDirect = JSON.parse(String(fake.claims.at(-1)!.claim.directRestoreJson))
    expect(wakeDirect.base).toMatchObject({ compression: "zstd" })
    expect(fake.claims.at(-1)!.claim.restoreCompression).toBe("zstd")
    expect(woken.id).not.toBe(made.id)
    expect((await run(service.find(woken.id)))?.id).toBe(woken.id)
    expect(await run(service.find(made.id))).toBeNull()

    // It puts itself to sleep by ending and leaving an exit record in S3.
    const wokenBoot = woken.id.split(":").pop()!
    const exitSnap = s3SnapshotId(`sbx-api-${wokenBoot}-exit`)
    bucket.set(`snapshots/sbx-api-${wokenBoot}-exit.tar.zst`, "exit-archive")
    bucket.set(`snapshots/sbx-api-${wokenBoot}-exit.json`, JSON.stringify({ version: 1, id: `sbx-api-${wokenBoot}-exit`, image, arch: "arm64", compression: "zstd", dataKey: `snapshots/sbx-api-${wokenBoot}-exit.tar.zst`, sizeBytes: 12, createdAt: "2026-12-07T00:00:00Z" }))
    bucket.set(`exits/sbx-api/${wokenBoot}.json`, JSON.stringify({ snapshot: exitSnap, createdAt: "2026-12-07T00:00:00Z" }))
    fake.the("pod", "sbx-api")!.status.phase = "Succeeded"
    expect(await run(service.exitSnapshot(woken.id, { waitSeconds: 5 }))).toEqual({ snapshot: exitSnap })
    expect(fake.names("pod")).toEqual([])

    // discardExitSnapshot removes an unused exit snapshot and its exit pointer.
    await run(service.discardExitSnapshot(woken.id))
    expect(bucket.has(`snapshots/sbx-api-${wokenBoot}-exit.json`)).toBe(false)
    expect(bucket.has(`snapshots/sbx-api-${wokenBoot}-exit.tar.zst`)).toBe(false)
    expect(bucket.has(`exits/sbx-api/${wokenBoot}.json`)).toBe(false)

    // A pod that is gone without an exit record says so and cleans up its companions.
    const again = await create(service, { image: { snapshot } })
    fake.objects.delete("pod/sbx/sbx-api")
    expect(await run(service.exitSnapshot(again.id, { waitSeconds: 5 }))).toEqual({ none: "its pod stopped without leaving a snapshot in S3" })
    expect(fake.names("pod")).toEqual([])

    await run(service.deleteSnapshot(snapshot))
    expect(bucket.has(`snapshots/${snapId}.json`)).toBe(false)
    expect(bucket.has(`snapshots/${snapId}.tar.zst`)).toBe(false)
    expect(await refused(service.create(request({ image: { snapshot } }), { announceBuild: () => {} }))).toContain(`snapshot ${snapId} of sbx-api is gone`)
    expect(await refused(service.create(request({ image: { snapshot: "im-modal123" } }), { announceBuild: () => {} }))).toContain("is not a snapshot of the nitro provider")
  })

  test("legacy nitro:disk:<pvc> snapshots wake, migrate to S3 on sleep, and delete cleanly", async () => {
    const { fake, service } = await makeService()
    const bucket = fake.s3Buckets.get("sbx-snapshots-123456789012-us-west-2")!
    fake.objects.set("pvc/sbx/sbx-old-disk", {
      kind: "PersistentVolumeClaim",
      metadata: { name: "sbx-old-disk", namespace: "sbx", annotations: { "sbxctl.dev/image": "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:legacy", "sbxctl.dev/arch": "arm64", "sbxctl.dev/booted": "oldboot" } },
      spec: {},
    })
    const woken = await create(service, { name: "sbx-old", image: { snapshot: "nitro:disk:sbx-old-disk" } })
    expect(woken.destroy).toBeDefined()
    expect(fake.the("pod", "sbx-old")!.spec.volumes.find((v: Record<string, any>) => v.name === "disk").persistentVolumeClaim.claimName).toBe("sbx-old-disk")

    // Sleeping takes an S3 snapshot, leaving the legacy PVC intact until deleteSnapshot removes it.
    const s3Snap = await run(woken.snapshot)
    expect(s3Snap).toMatch(/^nitro:s3:sbx-old-/)
    expect(bucket.has(`snapshots/${s3Snap.slice("nitro:s3:".length)}.json`)).toBe(true)
    await run(woken.terminate)
    expect(fake.names("pvc")).toEqual(["sbx-old-disk"])

    // If a legacy sandbox exited without writing an S3 exit record, exitSnapshot still falls back to its PVC.
    const again = await create(service, { name: "sbx-old", image: { snapshot: "nitro:disk:sbx-old-disk" } })
    fake.the("pod", "sbx-old")!.status.phase = "Succeeded"
    expect(await run(service.exitSnapshot(again.id, { waitSeconds: 5 }))).toEqual({ snapshot: "nitro:disk:sbx-old-disk" })

    await run(service.deleteSnapshot("nitro:disk:sbx-old-disk"))
    expect(fake.names("pvc")).toEqual([])
  })

  test("is not recorded as stopped when the cluster did not stop it", async () => {
    const { fake, service } = await makeService()
    const made = await create(service)
    fake.deleteFails = 'pods "sbx-api" is forbidden: User cannot delete resource'
    expect(await refused(made.terminate)).toContain("stopping sbx-api: pods \"sbx-api\" is forbidden")
    expect(fake.names("pod")).toEqual(["sbx-api"])
    fake.deleteFails = undefined

    await run(made.terminate)
    expect([fake.names("pod"), fake.names("pvc")]).toEqual([[], []])
  })

  test("takes over what a stopped sbx left, and nothing that holds work", async () => {
    const { fake, service } = await makeService()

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

    // A pod that never finished its first boot (`sbxctl.dev/booted` absent) is taken over once old enough.
    const left = (age: number) => {
      fake.objects.set("pod/sbx/sbx-new", { kind: "Pod", metadata: { name: "sbx-new", namespace: "sbx", labels: { "sbxctl.dev/sandbox": "sbx-new", "sbxctl.dev/boot": "left" }, creationTimestamp: new Date(Date.now() - age).toISOString() }, status: { phase: "Running" } })
    }
    left(5_000)
    const making = await Effect.runPromiseExit(service.create(request({ name: "sbx-new" }), { announceBuild: () => {} }))
    expect(Exit.isFailure(making) && Cause.squash(making.cause) instanceof NameInUse).toBe(true)
    left(300_000)
    const taken = await create(service, { name: "sbx-new" })
    expect(fake.the("pod", "sbx-new")!.metadata.labels["sbxctl.dev/boot"]).not.toBe("left")
    expect(fake.the("pod", "sbx-new")!.metadata.annotations["sbxctl.dev/booted"]).toBeTruthy()
    // One that finished booting is awake: its name is in use.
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
      "ok running disk: ephemeral (local node storage, 30 GiB)",
      "ok service account sbx-sidecar",
      "ok nodes for linux/arm64: sbx, sbx-warm (always on: sbx-warm)",
      "ok ECR repository sbx-images",
      "ok network policies are enforced",
      "ok Docker, to build sandbox images on this machine",
      "ok S3 snapshot bucket sbx-snapshots-123456789012-us-west-2",
      "ok node blob cache sbx-blob-cache",
      "ok shared node proxies (sbx-snapshot, sbx-edge, sbx-egress, sbx-agent-gateway)",
      "ok locality-aware scheduling: 1 cluster node visible",
      "ok service account sbx-snapshot",
      "ok pod identity for sbx-snapshot",
    ])
    expect(fake.calls.some((c) => c.args.includes("apply") || c.args.some((a) => a.startsWith("create-")))).toBe(false)
  })

  test("names the missing piece and the key that says where another one is", async () => {
    // Missing StorageClass does not fail default ephemeral mode.
    const noScEphemeral = await doctor((fake) => void fake.objects.delete("storageclass//sbx"))
    expect(fixes(noScEphemeral.findings)).toEqual([])

    const missing = await doctor(
      (fake) => {
        fake.objects.delete("storageclass//sbx")
        fake.objects.delete("serviceaccount/sbx/sbx-sidecar")
        fake.objects.delete("configmap/kube-system/amazon-vpc-cni")
        fake.ecrRepos.clear()
        fake.s3Buckets.clear()
        fake.podIdentities.clear()
        fake.dockerRunning = false
      },
      { ...REGION, disk: "ebs" },
    )
    expect(fixes(missing.findings)).toEqual([
      "storage class sbx: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] storage_class",
      "service account sbx-sidecar: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] sidecar_service_account",
      "ECR repository sbx-images: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] ecr_repo",
      "Docker: start Docker: a sandbox image is built on this machine the first time it is used",
      "S3 snapshot bucket sbx-snapshots-123456789012-us-west-2: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] snapshot_bucket",
      "pod identity for sbx-snapshot: no EKS Pod Identity association binds sbx/sbx-snapshot to an S3 IAM role (infra/nitro in sbxctl's repository makes it)",
    ])
    expect(missing.findings.find((f) => f.level === "info")?.label).toContain("could not confirm the cluster enforces them")

    // Missing optional node blob cache reports info (never blocks doctor).
    const noCache = await doctor((fake) => {
      fake.objects.delete("service/sbx/sbx-blob-cache")
      fake.objects.delete("service/sbx-system/sbx-blob-cache")
    })
    expect(fixes(noCache.findings)).toEqual([])
    expect(noCache.findings.find((f) => f.level === "info")?.label).toContain("node blob cache sbx-blob-cache: not installed")

    // Missing required shared node proxy reports a fix.
    const noShared = await doctor((fake) => void fake.objects.delete("service/sbx-system/sbx-egress"))
    expect(fixes(noShared.findings)).toEqual([
      "shared node proxies (sbx-egress): this cluster does not have the required shared node proxy resources/pods ready (sbx-egress): deploy/update infra/nitro in sbxctl's repository",
    ])

    // Missing snapshot service account reports that directly.
    const noSnapSa = await doctor((fake) => void fake.objects.delete("serviceaccount/sbx/sbx-snapshot"))
    expect(fixes(noSnapSa.findings)).toEqual([
      "service account sbx-snapshot: it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] snapshot_service_account",
    ])

    // IRSA annotation on the snapshot service account is accepted when Pod Identity is absent.
    const irsa = await doctor((fake) => {
      fake.podIdentities.clear()
      fake.the("serviceaccount", "sbx-snapshot")!.metadata.annotations = { "eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/custom-snap" }
    })
    expect(fixes(irsa.findings)).toEqual([])
    expect(irsa.findings.map((f) => `${f.level} ${f.label}`)).toContain("ok IAM role for sbx-snapshot (arn:aws:iam::123456789012:role/custom-snap)")

    // When list-pod-identity-associations cannot be queried (e.g. AccessDenied), report info instead of blocking.
    const fakeDenied = fakeNitro()
    const deniedSvc = await makeService(REGION, fakeDenied)
    const deniedTransport: NitroTransport = {
      ...fakeDenied.transport,
      exec: async (cmd, args, opts) =>
        cmd === "aws" && args.includes("list-pod-identity-associations")
          ? { code: 1, stdout: "", stderr: "An error occurred (AccessDeniedException)" }
          : fakeDenied.transport.exec(cmd, args, opts),
    }
    const deniedDef = nitroWith(REGION, { transport: deniedTransport })
    const deniedLoaded = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(deniedDef.layer)))
    const deniedFindings = await run(deniedLoaded.doctor!)
    expect(fixes(deniedFindings)).toEqual([])
    expect(deniedFindings.find((f) => f.label.includes("pod identity for sbx-snapshot"))?.level).toBe("info")
    void deniedSvc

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
  const holding = (reserve = 4, fake: FakeNitro = fakeNitro(), transport = fake.transport) => {
    const def = nitroWith({ ...REGION, reserve }, { transport })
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
      enableServiceLinks: false,
    })
    expect(pod.spec.containers).toEqual([
      { name: "hold", image: `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`, command: [...HOLD_COMMAND], resources: { requests: { cpu: "4500m", memory: "9216Mi" }, limits: { cpu: "4500m", memory: "9216Mi" } } },
    ])
    expect(pod.metadata.labels).toMatchObject({ "sbxctl.dev/role": "reservation", "sbxctl.dev/reservation": made.id, "sbxctl.dev/profile": "work" })
    // No disk, nothing next to it, and nothing a sandbox's own pods are found by.
    expect(pod.metadata.labels["sbxctl.dev/sandbox"]).toBeUndefined()
    expect(fake.names("pvc")).toEqual([])
    expect(fake.names("service")).toEqual(["sbx-blob-cache"])
    // The profile's image was built for it, as for a sandbox.
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(said.join("\n")).toContain("holding room for 2 sandboxes of profile work")
    expect(said.join("\n")).toContain(`sbx reserve rm ${made.id} -p work`)
  })

  test("holds a sandbox's own size when it has no pods of its own next to it, and more when it does or that is not known", async () => {
    const size = async (companionSpecs: (() => Promise<unknown>) | undefined, values: Record<string, unknown> = {}) => {
      const { fake, def } = holding()
      const log = spyOn(console, "log").mockImplementation(() => {})
      try {
        const ctx = { profile: { name: "work", flags: "-p work" }, settings: { cpu: 4, memoryMiB: 8192 }, imageSpec: () => IMAGE, say: () => {}, ...(companionSpecs ? { companionSpecs } : {}) }
        await def.commands!.find((c) => c.name === "reserve")!.run(ctx as never, { values: { count: "1", ...values }, positionals: [] })
      } finally {
        log.mockRestore()
      }
      return fake.the("pod", fake.names("pod").find((name) => name.startsWith("hold-"))!)!.spec.containers[0].resources.requests
    }
    const says = (ownCompanions: boolean) => async () => ({ sidecarImages: [], hasEgress: true, ownCompanions })
    // The edge and the snapshots run once on each node.
    expect(await size(says(false))).toEqual({ cpu: "4000m", memory: "8192Mi" })
    expect(await size(says(false), { "no-image": true })).toEqual({ cpu: "4000m", memory: "8192Mi" })
    expect(await size(says(true))).toEqual({ cpu: "4500m", memory: "9216Mi" })
    expect(await size(async () => Promise.reject(new Error("no plan")))).toEqual({ cpu: "4500m", memory: "9216Mi" })
    expect(await size(undefined)).toEqual({ cpu: "4500m", memory: "9216Mi" })
  })

  test("without the image it holds the nodes only, and builds nothing", async () => {
    const { fake, sbx, slots } = holding()
    const id = await sbx("reserve", { count: "1", "no-image": true })
    expect(id).toMatch(/^[0-9a-f]{6}$/)
    expect(fake.the("pod", slots()[0]!)!.spec.containers[0].image).toBe("public.ecr.aws/docker/library/python:3.12-slim-trixie")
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
      reservations: [{ id: made.id, by: expect.any(String), slots: 3, ready: 3, expires: made.expires, cpu: 4.5, memoryMiB: 9216, image: "public.ecr.aws/docker/library/python:3.12-slim-trixie" }],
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
    const fake = fakeNitro()
    const { sbx } = holding(4, fake, fake.kubectlTransport)
    fake.newPodPhase = "Pending"
    const sleeps: number[] = []
    const sleep = fake.kubectlTransport.sleep
    ;(fake.kubectlTransport as { sleep: NitroTransport["sleep"] }).sleep = async (ms) => {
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

  test("plan, doctor, up, sleep, wake, pruning, a sandbox that sleeps by itself, and rm", async () => {
    const fake = fakeNitro()
    fake.onExec = (cmd) => (cmd.includes("/run/sbx/state") ? { code: 0, stdout: "S:ready\n", stderr: "" } : { code: 0, stdout: "", stderr: "" })
    const def = nitroWith(REGION, { transport: fake.transport })
    const store = new state.Store(":memory:")
    const plugins: SandboxPlugin[] = [{ id: "probe", kind: "tool", doctor: () => [{ level: "ok", label: "probe" }] }]
    const engine = await go(
      makeEngine({ name: "work", base: "work", dir: "/tmp/sbx-nitro-work", source: "test", shared: false, settings: SETTINGS, provider: def, plugins }, store).pipe(Effect.provide(def.layer)),
    )
    const on = <A>(effect: Effect.Effect<A, SbxError, SandboxProvider>) => go(effect.pipe(Effect.provide(def.layer)))
    const bucket = fake.s3Buckets.get("sbx-snapshots-123456789012-us-west-2")!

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
    expect((await on(engine.doctor)).filter((f) => f.level === "fix")).toEqual([])
    const ebsDef = nitroWith({ ...REGION, disk: "ebs" }, { transport: fake.transport })
    const ebsDoc = await run(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(ebsDef.layer), Effect.flatMap((s) => s.doctor!)))
    expect(ebsDoc.filter((f) => f.level === "fix").map((f) => f.label)).toEqual(["storage class sbx"])
    fake.objects.set("storageclass//sbx", { kind: "StorageClass", metadata: { name: "sbx" } })

    // Boot 1 (base) -> sleep 1 -> wake 2 -> sleep 2 (delta of snap1) -> wake 3 -> sleep 3 (delta of snap1):
    // keepSnapshots = 2 prunes snap1 (tombstoned while snap3 still references it); snap2 is never a parent.
    await on(engine.up("api", { open: false }))
    expect(store.get("api")?.status).toBe("awake")

    await on(engine.sleep("api"))
    const snap1 = store.get("api")?.snapshotId!
    const snap1Id = snap1.slice("nitro:s3:".length)
    expect(snap1).toMatch(/^nitro:s3:sbx-api-/)
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: snap1 })
    expect(fake.names("pod")).toEqual([])

    await on(engine.up("api", { open: false }))
    await on(engine.sleep("api"))
    const snap2 = store.get("api")?.snapshotId!
    const snap2Id = snap2.slice("nitro:s3:".length)
    expect(snap2).not.toBe(snap1)
    expect(JSON.parse(bucket.get(`snapshots/${snap2Id}.json`)!)).toMatchObject({ kind: "delta", base: { id: snap1Id } })
    expect(store.get("api")!.snapshotHistory).toEqual([snap1])

    await on(engine.up("api", { open: false }))
    await on(engine.sleep("api"))
    const snap3 = store.get("api")?.snapshotId!
    const snap3Id = snap3.slice("nitro:s3:".length)
    expect(JSON.parse(bucket.get(`snapshots/${snap3Id}.json`)!)).toMatchObject({ kind: "delta", base: { id: snap1Id } })
    expect(store.get("api")!.snapshotHistory).toEqual([snap2])
    expect(bucket.has(`snapshots/${snap1Id}.json`)).toBe(true)
    expect(bucket.has(`tombstones/${snap1Id}`)).toBe(true)
    expect(bucket.has(`snapshots/${snap2Id}.json`)).toBe(true)
    expect(bucket.has(`snapshots/${snap3Id}.json`)).toBe(true)

    await on(engine.up("api", { open: false }))
    expect(store.get("api")?.status).toBe("awake")

    const boot4 = store.get("api")!.instanceId!.split(":").pop()!
    const snap4Id = `sbx-api-${boot4}-exit`
    const snap4 = s3SnapshotId(snap4Id)
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash({ base: "python:3.12-slim-trixie", steps: [] }, "linux/arm64")}`
    bucket.set(`snapshots/${snap4Id}.tar.zst`, "exit-bytes")
    bucket.set(`snapshots/${snap4Id}.json`, JSON.stringify({ version: 2, kind: "base", id: snap4Id, image: imgUri, arch: "arm64", compression: "zstd", dataKey: `snapshots/${snap4Id}.tar.zst`, sizeBytes: 10, createdAt: "2026-12-07T00:00:00Z" }))
    bucket.set(`exits/sbx-api/${boot4}.json`, JSON.stringify({ snapshot: snap4, createdAt: "2026-12-07T00:00:00Z" }))
    fake.the("pod", "sbx-api")!.status.phase = "Succeeded"
    await on(engine.check)
    expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: snap4 })
    // Exit snapshot pruned snap2 immediately (no tombstones because snap3 never depended on snap2).
    expect(bucket.has(`snapshots/${snap2Id}.json`)).toBe(false)

    await on(engine.rm("api", { force: true }))
    expect(store.get("api")).toBeNull()
    expect([fake.names("pod"), fake.names("pvc")]).toEqual([[], []])
    // Removing snap3 clears refs to tombstoned snap1 and deletes both cleanly.
    expect([...bucket.keys()].filter((k) => k.startsWith("snapshots/") || k.startsWith("tombstones/") || k.startsWith("refs/"))).toEqual([])
  })

  test("sbx image build and sbx image bake work on nitro and launch independent sandboxes", async () => {
    const fake = fakeNitro()
    fake.onExec = (cmd) => {
      if (cmd.includes("/run/sbx/state")) return { code: 0, stdout: "S:ready\n", stderr: "" }
      if (cmd.includes("setup-done")) return { code: 0, stdout: "done\n0 2026-12-07T00:00:00Z\n", stderr: "" }
      if (cmd.includes("clean.sh")) return { code: 0, stdout: "baked\n", stderr: "" }
      return { code: 0, stdout: "", stderr: "" }
    }
    const def = nitroWith(REGION, { transport: fake.transport })
    const store = new state.Store(":memory:")
    const extraStep: SandboxPlugin = { id: "tool", kind: "tool", image: () => [{ id: "tool", order: 20, commands: ["RUN echo tool"] }] }
    const engine = await go(
      makeEngine({ name: "work", base: "work", dir: "/tmp/sbx-nitro-img", source: "test", shared: false, settings: SETTINGS, provider: def, plugins: [imagePlugin()] }, store).pipe(Effect.provide(def.layer)),
    )
    const bucket = fake.s3Buckets.get("sbx-snapshots-123456789012-us-west-2")!

    // 1. `sbx image build`: builds once and starts new sandboxes with no rebuild (or adds missing layers FROM prebuilt).
    const imgPlugin = engine.plugins.find((p) => p.id === "image")!
    const printed: string[] = []
    const log = spyOn(console, "log").mockImplementation((...a: unknown[]) => void printed.push(a.join(" ")))
    let builtJson: { image: string }
    try {
      await imgPlugin.commands!.find((c) => c.name === "image build")!.run(engine.commandContext(imgPlugin), { values: { json: true }, positionals: [] })
      builtJson = JSON.parse(printed.pop()!)
    } finally {
      log.mockRestore()
    }
    expect(builtJson!.image).toContain("/nitro:image:arm64:")
    expect(fake.dockerBuilds).toHaveLength(1)

    const withBuilt = await go(
      makeEngine(
        { name: "work", base: "work", dir: "/tmp/sbx-nitro-img", source: "test", shared: false, settings: SETTINGS, provider: def, plugins: [imagePlugin({ prebuilt: builtJson!.image })] },
        new state.Store(":memory:"),
      ).pipe(Effect.provide(def.layer)),
    )
    await go(withBuilt.up("built-1", { open: false }).pipe(Effect.provide(def.layer)))
    expect(fake.dockerBuilds).toHaveLength(1)

    // With an extra layer added after build: docker login precedes `FROM <ecrUri>` docker build.
    const withAddedLayer = await go(
      makeEngine(
        { name: "work", base: "work", dir: "/tmp/sbx-nitro-img", source: "test", shared: false, settings: SETTINGS, provider: def, plugins: [imagePlugin({ prebuilt: builtJson!.image }), extraStep] },
        new state.Store(":memory:"),
      ).pipe(Effect.provide(def.layer)),
    )
    const beforeCalls = fake.calls.length
    await go(withAddedLayer.up("built-2", { open: false }).pipe(Effect.provide(def.layer)))
    expect(fake.dockerBuilds).toHaveLength(2)
    expect(fake.dockerBuilds[1]!.dockerfile).toContain("FROM 123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:")
    expect(fake.dockerBuilds[1]!.dockerfile).toContain("RUN echo tool")
    const addedCalls = fake.calls.slice(beforeCalls).map((c) => `${c.cmd}:${c.args[0]}`)
    expect(addedCalls.indexOf("docker:login")).toBeLessThan(addedCalls.indexOf("docker:build"))

    // 2. `sbx image bake`: runs scratch sandbox, snapshots to S3, removes scratch, keeps baked S3 snapshot.
    const log2 = spyOn(console, "log").mockImplementation((...a: unknown[]) => void printed.push(a.join(" ")))
    let bakedJson: { image: string }
    try {
      await imgPlugin.commands!.find((c) => c.name === "image bake")!.run(engine.commandContext(imgPlugin), { values: { json: true }, positionals: [] })
      bakedJson = JSON.parse(printed.pop()!)
    } finally {
      log2.mockRestore()
    }
    expect(bakedJson!.image).toContain("/nitro:s3:")
    const bakedSnapId = bakedJson!.image.split("/nitro:s3:")[1]!
    expect(bucket.has(`snapshots/${bakedSnapId}.json`)).toBe(true)
    expect(store.all()).toEqual([])

    // Two sandboxes launched from the baked image both restore from the baked S3 snapshot,
    // and removing one does NOT delete the baked snapshot.
    const bakeStore = new state.Store(":memory:")
    const withBake = await go(
      makeEngine(
        { name: "work", base: "work", dir: "/tmp/sbx-nitro-img", source: "test", shared: false, settings: SETTINGS, provider: def, plugins: [imagePlugin({ prebuilt: bakedJson!.image })] },
        bakeStore,
      ).pipe(Effect.provide(def.layer)),
    )
    await go(withBake.up("a", { open: false }).pipe(Effect.provide(def.layer)))
    await go(withBake.up("b", { open: false }).pipe(Effect.provide(def.layer)))
    expect(fake.claims.slice(-2).map((c) => String(c.claim.directRestoreJson))).toEqual([
      expect.stringContaining(`snapshots/${bakedSnapId}.tar.zst`),
      expect.stringContaining(`snapshots/${bakedSnapId}.tar.zst`),
    ])
    await go(withBake.rm("a", { force: true }).pipe(Effect.provide(def.layer)))
    expect(bucket.has(`snapshots/${bakedSnapId}.json`)).toBe(true)
    await go(withBake.rm("b", { force: true }).pipe(Effect.provide(def.layer)))
    expect(bucket.has(`snapshots/${bakedSnapId}.json`)).toBe(true)

    // 3. Base + single delta from bake with keepSnapshots = 1:
    // every sleep writes a depth-1 delta pointing directly at bake, immediately deleting the prior delta.
    const incStore = new state.Store(":memory:")
    const withBakeOne = await go(
      makeEngine(
        { name: "work", base: "work", dir: "/tmp/sbx-nitro-img", source: "test", shared: false, settings: { ...SETTINGS, keepSnapshots: 1 }, provider: def, plugins: [imagePlugin({ prebuilt: bakedJson!.image })] },
        incStore,
      ).pipe(Effect.provide(def.layer)),
    )
    const sleepIds: string[] = []
    for (let i = 0; i < 4; i++) {
      await go(withBakeOne.up("inc", { open: false }).pipe(Effect.provide(def.layer)))
      await go(withBakeOne.sleep("inc").pipe(Effect.provide(def.layer)))
      const sid = incStore.get("inc")!.snapshotId!.slice("nitro:s3:".length)
      sleepIds.push(sid)
      const m = JSON.parse(bucket.get(`snapshots/${sid}.json`)!) as { kind: string; base: { id: string } }
      expect(m).toMatchObject({ kind: "delta", base: { id: bakedSnapId } })
      expect([...bucket.keys()].filter((k) => k.startsWith("tombstones/"))).toEqual([])
      expect([...bucket.keys()].filter((k) => k.startsWith("refs/"))).toEqual([`refs/${bakedSnapId}/${sid}`])
      expect([...bucket.keys()].filter((k) => k.startsWith("snapshots/") && k.endsWith(".json")).sort()).toEqual(
        [`snapshots/${bakedSnapId}.json`, `snapshots/${sid}.json`].sort(),
      )
    }
    expect(new Set(sleepIds).size).toBe(4)
    await go(withBakeOne.rm("inc", { force: true }).pipe(Effect.provide(def.layer)))
    expect(bucket.has(`snapshots/${bakedSnapId}.json`)).toBe(true)
    expect([...bucket.keys()].filter((k) => k.startsWith("refs/") || k.startsWith("tombstones/"))).toEqual([])
  })

  test("Nitro boots with single-exec uploadCompact + watch, receives t3:pair-url, and skips wasted ssh port-forward", async () => {
    const prevRepo = process.env.SBX_REPO
    process.env.SBX_REPO = "off"
    const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-ssh-single-"))
    const prevHome = process.env.HOME
    process.env.HOME = dir
    try {
      const fake = fakeNitro()
      fake.onClaim = (_claim, onLine) => {
        onLine("E:ssh:ready")
        onLine("E:t3:pair-url:http://127.0.0.1:37730/pair?token=p1")
        onLine("S:ready")
      }
      const events: string[] = []
      const def = nitroWith(REGION, { transport: fake.transport })
      const store = new state.Store(":memory:")
      const net = ssh({}, { startForwarder: () => {}, reachable: async () => true })
      const watcher: SandboxPlugin = {
        id: "t3-pair-probe",
        kind: "client",
        bootEvent: (_ctx, _inst, ev) => {
          events.push(ev)
        },
      }
      const engine = await go(
        makeEngine({ name: "work", base: "work", dir: join(dir, "work"), source: "test", shared: false, settings: SETTINGS, provider: def, plugins: [net, watcher] }, store).pipe(Effect.provide(def.layer)),
      )
      await go(engine.up("api", { open: false }).pipe(Effect.provide(def.layer)))
      expect(events).toEqual(["created", "ssh:ready", "t3:pair-url:http://127.0.0.1:37730/pair?token=p1"])
      expect(fake.execs).toEqual([])
      expect(fake.forwards).toEqual([])
      await go(engine.rm("api", { force: true }).pipe(Effect.provide(def.layer)))
    } finally {
      if (prevHome === undefined) delete process.env.HOME
      else process.env.HOME = prevHome
      if (prevRepo === undefined) delete process.env.SBX_REPO
      else process.env.SBX_REPO = prevRepo
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------- Rust sbx-nfs overlayfs, throwaways, plan & merge

describe("sbx-nfs layer helper", () => {
  const { ensureSbxNfsBin } = require("./helpers/daemon-bin.ts") as typeof import("./helpers/daemon-bin.ts")
  const NFS_BIN = ensureSbxNfsBin()
  const runNfs = (args: string[]) => {
    const out = spawnSync(NFS_BIN!, args, { encoding: "utf8" })
    if (out.status !== 0) throw new Error(`sbx-nfs ${args[0]} failed (${out.status}): ${out.stderr}\n${out.stdout}`)
    return out.stdout.trim()
  }

  test.skipIf(!NFS_BIN)("excludes throwaways, triggers rebase on large deltas, and merges base + delta", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-layer-py-"))
    try {
      const disk = join(dir, "disk")
      const meta = join(dir, "meta.json")
      mkdirSync(join(disk, "upper", "tmp"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "tmp"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "cache", "apt", "archives", "partial"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "lib", "apt", "lists"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "log", "journal"), { recursive: true })
      mkdirSync(join(disk, "upper", "root", ".cache", "pip"), { recursive: true })
      mkdirSync(join(disk, "upper", "app"), { recursive: true })
      mkdirSync(join(disk, "docker"), { recursive: true })

      writeFileSync(join(disk, "upper", "tmp", "junk.bin"), "x".repeat(5000))
      writeFileSync(join(disk, "upper", "var", "tmp", "scratch"), "x".repeat(4000))
      writeFileSync(join(disk, "upper", "var", "cache", "apt", "archives", "git.deb"), "x".repeat(3000))
      writeFileSync(join(disk, "upper", "var", "cache", "apt", "archives", "partial", "part"), "x".repeat(2000))
      writeFileSync(join(disk, "upper", "var", "lib", "apt", "lists", "Packages"), "x".repeat(2000))
      writeFileSync(join(disk, "upper", "var", "log", "journal", "sys.journal"), "x".repeat(2000))
      writeFileSync(join(disk, "upper", "root", ".cache", "pip", "wheel.whl"), "w".repeat(120))
      writeFileSync(join(disk, "upper", "app", "main.py"), "hello") // 5 bytes

      // 1. Throwaways excluded from upper_bytes, user cache preserved; initial commit is base.
      writeFileSync(meta, "")
      const p0 = JSON.parse(runNfs(["snapshot", "--plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(p0).toMatchObject({ kind: "base", reason: "initial", needs_merge: false, docker_mode: "none", upper_bytes: 125 })

      // 2. Docker present + matching digest -> docker_mode = "inherit" on small delta.
      writeFileSync(join(disk, "docker", "image.db"), "d1")
      const digest = runNfs(["snapshot", "--docker-digest", join(disk, "docker")])
      expect(digest).toMatch(/^[0-9a-f]{64}$/)
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 1000, has_docker: true, docker_digest: digest }))
      const pDelta = JSON.parse(runNfs(["snapshot", "--plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDelta).toMatchObject({ kind: "delta", reason: "delta", needs_merge: false, docker_mode: "inherit" })

      // Docker changed -> docker_mode = "new".
      writeFileSync(join(disk, "docker", "container.json"), "{}")
      const pDockerChanged = JSON.parse(runNfs(["snapshot", "--plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDockerChanged).toMatchObject({ kind: "delta", docker_mode: "new" })

      // 3. Rebase triggers: large_delta (>= --rebase-delta-bytes) and large_delta_ratio (>= 50% of base_bytes).
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 10000, has_docker: false }))
      expect(JSON.parse(runNfs(["snapshot", "--plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "100", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "large_delta", needs_merge: true,
      })
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 200, has_docker: false }))
      expect(JSON.parse(runNfs(["snapshot", "--plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "large_delta_ratio", needs_merge: true,
      })

      // 4. Merge base/upper + current upper: overwrites, symlinks, file<->dir swap, opaque dir, whiteout, throwaways.
      const baseUpper = join(disk, "base", "upper")
      mkdirSync(join(baseUpper, "etc"), { recursive: true })
      mkdirSync(join(baseUpper, "opaq"), { recursive: true })
      mkdirSync(join(baseUpper, "wasdir"), { recursive: true })
      writeFileSync(join(baseUpper, "etc", "conf"), "v0")
      writeFileSync(join(baseUpper, "etc", "del"), "bye")
      writeFileSync(join(baseUpper, "opaq", "stale"), "old")
      writeFileSync(join(baseUpper, "wasdir", "inner"), "inside")
      writeFileSync(join(baseUpper, "wasfile"), "file-to-dir")

      mkdirSync(join(disk, "upper", "etc"), { recursive: true })
      mkdirSync(join(disk, "upper", "opaq"), { recursive: true })
      mkdirSync(join(disk, "upper", "wasfile"), { recursive: true })
      writeFileSync(join(disk, "upper", "etc", "conf"), "v1")
      writeFileSync(join(disk, "upper", "opaq", "fresh"), "new")
      writeFileSync(join(disk, "upper", "wasfile", "child"), "dir-content")
      symlinkSync("/etc/conf", join(disk, "upper", "etc", "link"))
      writeFileSync(join(disk, "upper", "wasdir"), "now-a-file")
      const wo = join(disk, "upper", "etc", "del")
      writeFileSync(wo, "")
      const setXattr = spawnSync("python3", ["-c", 'import os,sys; os.setxattr(sys.argv[1],"user.overlay.opaque",b"y"); os.setxattr(sys.argv[2],"user.overlay.whiteout",b"y")', join(disk, "upper", "opaq"), wo])
      const hasXattr = setXattr.status === 0

      const stage = join(dir, "stage")
      runNfs(["snapshot", "--merge", "--disk", disk, "--dest", stage, "--opaque-xattr", "user.overlay.opaque", "--whiteout-xattr", "user.overlay.whiteout"])
      expect(readFileSync(join(stage, "upper", "etc", "conf"), "utf8")).toBe("v1")
      expect(readlinkSync(join(stage, "upper", "etc", "link"))).toBe("/etc/conf")
      if (hasXattr) expect(existsSync(join(stage, "upper", "opaq", "stale"))).toBe(false)
      expect(readFileSync(join(stage, "upper", "opaq", "fresh"), "utf8")).toBe("new")
      expect(readFileSync(join(stage, "upper", "wasdir"), "utf8")).toBe("now-a-file")
      expect(readFileSync(join(stage, "upper", "wasfile", "child"), "utf8")).toBe("dir-content")
      expect(lstatSync(join(stage, "upper", "etc", "del")).isFile()).toBe(true)
      expect(readFileSync(join(stage, "upper", "etc", "del"), "utf8")).toBe("")
      expect(existsSync(join(stage, "upper", "tmp"))).toBe(true)
      expect(existsSync(join(stage, "upper", "tmp", "junk.bin"))).toBe(false)
      expect(existsSync(join(stage, "upper", "var", "lib", "apt", "lists", "Packages"))).toBe(false)
      expect(readFileSync(join(stage, "upper", "root", ".cache", "pip", "wheel.whl"), "utf8")).toContain("www")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------- AWS SigV4 + EKS token presigner + direct AWS/S3 HTTP

describe("direct AWS SigV4 HTTP client and EKS token presigner", () => {
  test("presignEksToken builds deterministic k8s-aws-v1. URL matching SigV4 sha256('') vector", () => {
    const fixed = new Date("2026-12-07T12:00:00.000Z")
    const creds = { AccessKeyId: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", SessionToken: "tok-123" }
    const token = presignEksToken({ cluster: "prod", region: "us-west-2", credentials: creds, now: fixed })
    expect(token.startsWith("k8s-aws-v1.")).toBe(true)
    const rawUrl = Buffer.from(token.slice("k8s-aws-v1.".length), "base64url").toString("utf8")
    const url = new URL(rawUrl)
    expect(url.origin).toBe("https://sts.us-west-2.amazonaws.com")
    expect(url.searchParams.get("Action")).toBe("GetCallerIdentity")
    expect(url.searchParams.get("Version")).toBe("2011-06-15")
    expect(url.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256")
    expect(url.searchParams.get("X-Amz-Credential")).toBe("AKIAIOSFODNN7EXAMPLE/20261207/us-west-2/sts/aws4_request")
    expect(url.searchParams.get("X-Amz-Date")).toBe("20261207T120000Z")
    expect(url.searchParams.get("X-Amz-Expires")).toBe("60")
    expect(url.searchParams.get("X-Amz-Security-Token")).toBe("tok-123")
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("host;x-k8s-aws-id")

    const paramsWithoutSig = new URLSearchParams(url.searchParams)
    paramsWithoutSig.delete("X-Amz-Signature")
    const canonicalQs = [...paramsWithoutSig.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([k, v]) => `${encodeURIComponent(k).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}=${encodeURIComponent(v).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}`)
      .join("&")
    const canonicalReq = ["GET", "/", canonicalQs, "host:sts.us-west-2.amazonaws.com\nx-k8s-aws-id:prod\n", "host;x-k8s-aws-id", createHash("sha256").update("").digest("hex")].join("\n")
    const sts = ["AWS4-HMAC-SHA256", "20261207T120000Z", "20261207/us-west-2/sts/aws4_request", createHash("sha256").update(canonicalReq).digest("hex")].join("\n")
    const hmac = (k: string | Buffer, d: string) => createHmac("sha256", k).update(d).digest()
    const key = hmac(hmac(hmac(hmac(`AWS4${creds.SecretAccessKey}`, "20261207"), "us-west-2"), "sts"), "aws4_request")
    expect(url.searchParams.get("X-Amz-Signature")).toBe(createHmac("sha256", key).update(sts).digest("hex"))

    const withoutSession = presignEksToken({ cluster: "cn", region: "cn-north-1", credentials: { AccessKeyId: creds.AccessKeyId, SecretAccessKey: creds.SecretAccessKey }, now: fixed })
    const cnUrl = new URL(Buffer.from(withoutSession.slice("k8s-aws-v1.".length), "base64url").toString("utf8"))
    expect(cnUrl.origin).toBe("https://sts.cn-north-1.amazonaws.com.cn")
    expect(cnUrl.searchParams.has("X-Amz-Security-Token")).toBe(false)
  })

  test("uses direct SigV4 HTTP for STS, Secrets Manager, ECR, EKS Pod Identity, and S3 with ExpiredToken retry and endpoint fallback", async () => {
    const fake = fakeNitro()
    let exportCalls = 0
    let getSecretCalls = 0
    let expiredOnce = false
    const s3Requests: Array<{ method: string; url: string; sha256?: string }> = []
    const s3Objects = new Map<string, string>([
      [
        "snapshots/delta-1.json",
        JSON.stringify({
          version: 2,
          kind: "delta",
          id: "delta-1",
          image: "img:1",
          arch: "arm64",
          compression: "zstd",
          dataKey: "snapshots/delta-1.tar.zst",
          sizeBytes: 10,
          base: { id: "base-0", dataKey: "snapshots/base-0.tar.zst", compression: "zstd", sizeBytes: 50 },
          createdAt: "2026-12-07T00:00:00Z",
        }),
      ],
      ["snapshots/delta-1.tar.zst", "delta-data"],
      ["snapshots/base-0.json", JSON.stringify({ version: 2, kind: "base", id: "base-0", image: "img:1", arch: "arm64", compression: "zstd", dataKey: "snapshots/base-0.tar.zst", sizeBytes: 50, createdAt: "2026-12-07T00:00:00Z" })],
      ["snapshots/base-0.tar.zst", "base-data"],
      ["refs/base-0/delta-1", ""],
      ["tombstones/base-0", ""],
    ])
    fake.secrets.set("sbx/secret/sbx-github", {
      arn: "arn:aws:secretsmanager:us-west-2:123456789012:secret:sbx-github",
      value: JSON.stringify({ GITHUB_TOKEN: "ghp_direct", ENTERPRISE_TOKEN: "ghp_ent" }),
      deleted: false,
    })

    const transport: NitroTransport = {
      ...fake.transport,
      exec: async (cmd, args, options) => {
        if (cmd === "aws" && args[0] === "configure" && args[1] === "export-credentials") {
          exportCalls++
          return { code: 0, stdout: JSON.stringify({ AccessKeyId: `AKIA${exportCalls}`, SecretAccessKey: "secret", SessionToken: `sess-${exportCalls}` }), stderr: "" }
        }
        return fake.transport.exec(cmd, args, options)
      },
      fetch: async (url, init) => {
        const target = init?.headers?.["x-amz-target"] ?? null
        const mkRes = (status: number, body: unknown, errType?: string) => ({
          status,
          headers: new Headers(errType ? { "x-amzn-errortype": errType } : {}),
          text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
          body: null,
        })
        if (expiredOnce) {
          expiredOnce = false
          return mkRes(400, { __type: "ExpiredTokenException", message: "token expired" }, "ExpiredTokenException")
        }
        if (url.startsWith("https://sts.us-west-2.amazonaws.com/")) {
          return mkRes(200, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/direct</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
        }
        if (url.includes("/pod-identity-associations")) {
          const parsed = new URL(url)
          expect(parsed.searchParams.get("namespace")).toBe("sbx")
          expect(parsed.searchParams.get("serviceAccount")).toBe("sbx-snapshot")
          return mkRes(200, { associations: [{ associationId: "a-123" }] })
        }
        if (url.startsWith("https://my-snaps.s3.us-west-2.amazonaws.com/")) {
          const parsed = new URL(url)
          const method = init?.method ?? "GET"
          s3Requests.push({ method, url, ...(init?.headers?.["x-amz-content-sha256"] ? { sha256: init.headers["x-amz-content-sha256"] } : {}) })
          const key = parsed.pathname.replace(/^\/+/, "")
          if (!key && method === "HEAD") return mkRes(200, "")
          if (!key && method === "GET" && parsed.searchParams.get("list-type") === "2") {
            const pfx = parsed.searchParams.get("prefix") ?? ""
            const match = [...s3Objects.keys()].find((k) => k.startsWith(pfx))
            return mkRes(200, match ? `<ListBucketResult><Contents><Key>${match}</Key></Contents></ListBucketResult>` : `<ListBucketResult></ListBucketResult>`)
          }
          if (method === "GET") return s3Objects.has(key) ? mkRes(200, s3Objects.get(key)!) : mkRes(404, "<Error><Code>NoSuchKey</Code></Error>")
          if (method === "HEAD") return s3Objects.has(key) ? mkRes(200, "") : mkRes(404, "")
          if (method === "PUT") {
            s3Objects.set(key, init?.body ?? "")
            return mkRes(200, "")
          }
          if (method === "DELETE") {
            s3Objects.delete(key)
            return mkRes(204, "")
          }
        }
        if (target === "secretsmanager.GetSecretValue") {
          getSecretCalls++
          const { SecretId } = JSON.parse(init?.body ?? "{}") as { SecretId: string }
          const entry = fake.secrets.get(SecretId)
          return entry ? mkRes(200, { ARN: entry.arn, SecretString: entry.value }) : mkRes(400, { __type: "ResourceNotFoundException", message: "missing" })
        }
        if (target === "AmazonEC2ContainerRegistry_V20150921.DescribeImages") {
          return mkRes(400, { __type: "ImageNotFoundException", message: "missing" })
        }
        if (target === "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken") {
          return mkRes(200, { authorizationData: [{ authorizationToken: Buffer.from("AWS:pw-from-http").toString("base64") }] })
        }
        return mkRes(404, { message: "unexpected url" })
      },
    }

    const def = nitroWith(REGION, { transport })
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
    expiredOnce = true
    await run(service.check)
    expect(exportCalls).toBe(2)

    const aws = (await import("../src/providers/nitro/aws.ts")).createAwsServices(resolveNitroOptions(REGION), transport)
    const routes = await aws.resolveEgressRoutes([
      { domain: "api.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" },
      { domain: "uploads.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" },
      { domain: "raw.githubusercontent.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" },
      { domain: "github.example.com", headers: { Authorization: "Bearer $ENTERPRISE_TOKEN" }, secret: "sbx-github" },
    ])
    expect(routes["api.github.com"]).toEqual([["Authorization", "Bearer ghp_direct"]])
    expect(routes["github.example.com"]).toEqual([["Authorization", "Bearer ghp_ent"]])
    expect(getSecretCalls).toBe(1)

    expect(await aws.hasPodIdentity("sbx", "sbx", "sbx-snapshot")).toBe("ok")
    expect(await aws.hasBucket("my-snaps")).toBe(true)
    expect((await aws.readSnapshotManifest("my-snaps", "delta-1"))?.id).toBe("delta-1")
    await aws.deleteS3Snapshot("my-snaps", "delta-1")
    expect([...s3Objects.keys()]).toEqual([])
    expect(s3Requests.every((r) => typeof r.sha256 === "string" && r.sha256.length === 64)).toBe(true)
    expect(fake.calls.some((c) => c.cmd === "aws" && (c.args[0] === "s3" || c.args[0] === "s3api" || c.args.includes("list-pod-identity-associations")))).toBe(false)

    const eksTok = await aws.eksToken("sbx")
    expect(eksTok.startsWith("k8s-aws-v1.")).toBe(true)
    expect(fake.calls.some((c) => c.cmd === "aws" && c.args.includes("get-token"))).toBe(false)

    const prevEndpoint = process.env.AWS_ENDPOINT_URL
    process.env.AWS_ENDPOINT_URL = "http://127.0.0.1:4566"
    try {
      const beforeCli = fake.calls.length
      expect(await aws.ecrLoginPassword()).toBe("fake-ecr-password")
      expect(fake.calls.slice(beforeCli).some((c) => c.cmd === "aws" && c.args.includes("get-login-password"))).toBe(true)
    } finally {
      if (prevEndpoint === undefined) delete process.env.AWS_ENDPOINT_URL
      else process.env.AWS_ENDPOINT_URL = prevEndpoint
    }
  })

  test("exportAwsCredentials reads env credentials and invalidation clears cache", async () => {
    const prev = { k: process.env.AWS_ACCESS_KEY_ID, s: process.env.AWS_SECRET_ACCESS_KEY, t: process.env.AWS_SESSION_TOKEN }
    process.env.AWS_ACCESS_KEY_ID = "AKIATESTCACHE"
    process.env.AWS_SECRET_ACCESS_KEY = "secrettestcache"
    process.env.AWS_SESSION_TOKEN = "sesscache"
    try {
      invalidateAwsCredentials(undefined)
      const creds = await exportAwsCredentials(undefined)
      expect(creds).toEqual({ AccessKeyId: "AKIATESTCACHE", SecretAccessKey: "secrettestcache", SessionToken: "sesscache" })
    } finally {
      if (prev.k === undefined) delete process.env.AWS_ACCESS_KEY_ID
      else process.env.AWS_ACCESS_KEY_ID = prev.k
      if (prev.s === undefined) delete process.env.AWS_SECRET_ACCESS_KEY
      else process.env.AWS_SECRET_ACCESS_KEY = prev.s
      if (prev.t === undefined) delete process.env.AWS_SESSION_TOKEN
      else process.env.AWS_SESSION_TOKEN = prev.t
    }
  })
})

// ---------------------------------------------------------------- Direct Kubernetes HTTPS REST + Watch + exec retry

describe("direct Kubernetes HTTPS REST and Watch client", () => {
  test("creates via direct HTTPS, watches Pod RUNNING event without polling, refreshes 401 once, deletes Services individually, retries transient execIn, and runs doctor", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-k8s-http-"))
    const ca = generateEphemeralCa("mock-k8s-ca")
    writeFileSync(join(dir, "ca.key"), ca.caKey, { mode: 0o600 })
    writeFileSync(join(dir, "ca.crt"), ca.caCert, { mode: 0o644 })
    writeFileSync(join(dir, "srv.ext"), "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    const reqDer = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "srv.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    expect(reqDer.status).toBe(0)
    const signSrv = spawnSync("openssl", ["x509", "-req", "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "5", "-extfile", join(dir, "srv.ext"), "-out", join(dir, "srv.crt")], { input: reqDer.stdout, encoding: "utf8" })
    expect(signSrv.status).toBe(0)

    const objects = new Map<string, Record<string, any>>()
    const seededHttp = seedMap(objects, "node-1")
    objects.set("namespace//sbx", { kind: "Namespace", metadata: { name: "sbx" } })
    objects.set("runtimeclass//isolated-sandbox", { kind: "RuntimeClass", metadata: { name: "isolated-sandbox" } })
    objects.set("storageclass//sbx", { kind: "StorageClass", metadata: { name: "sbx" } })
    objects.set("serviceaccount/sbx/sbx-sidecar", { kind: "ServiceAccount", metadata: { name: "sbx-sidecar", namespace: "sbx" } })
    objects.set("serviceaccount/sbx/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx" } })
    objects.set("configmaps/kube-system/amazon-vpc-cni", { kind: "ConfigMap", metadata: { name: "amazon-vpc-cni", namespace: "kube-system" }, data: { "enable-network-policy-controller": "true" } })
    objects.set("nodepool//sbx", { kind: "NodePool", metadata: { name: "sbx" }, spec: { template: { spec: { requirements: [{ key: "kubernetes.io/arch", operator: "In", values: ["arm64"] }] } } } })

    const watchers = new Set<{ ns: string; plural: string; fieldSelector: string | null; labelSelector: string | null; send: (line: string) => void }>()
    let rv = 10
    let svcSeq = 10
    let serviceGetCount = 0
    let rejectedTokenOnce: string | null = null
    let nextUnauthorized = false
    const matches = (obj: Record<string, any>, labelSel: string | null, fieldSel: string | null) => {
      if (fieldSel?.startsWith("metadata.name=") && obj.metadata?.name !== fieldSel.slice("metadata.name=".length)) return false
      if (labelSel) {
        for (const pair of labelSel.split(",")) {
          const [k, v] = pair.split("=")
          if (obj.metadata?.labels?.[k!] !== v) return false
        }
      }
      return true
    }
    const notify = (nsName: string, plural: string, type: string, object: Record<string, any>) => {
      const line = JSON.stringify({ type, object }) + "\n"
      for (const w of watchers) {
        if (w.ns === nsName && w.plural === plural && matches(object, w.labelSelector, w.fieldSelector)) w.send(line)
      }
    }
    const keyOf = (plural: string, nsName: string, name: string) => {
      const clusterWide = new Set(["namespace", "runtimeclass", "storageclass", "nodepool", "priorityclass", "nodes"])
      return `${plural}/${clusterWide.has(plural) ? "" : nsName}/${name}`
    }

    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      tls: { key: readFileSync(join(dir, "srv.key")), cert: readFileSync(join(dir, "srv.crt")) },
      async fetch(req) {
        const url = new URL(req.url)
        const auth = req.headers.get("authorization") ?? ""
        if (nextUnauthorized) {
          nextUnauthorized = false
          rejectedTokenOnce = auth
          return Response.json({ kind: "Status", status: "Failure", reason: "Unauthorized", message: "token expired", code: 401 }, { status: 401 })
        }
        if (rejectedTokenOnce && auth === rejectedTokenOnce) {
          return Response.json({ kind: "Status", status: "Failure", reason: "Unauthorized", message: "still using refused token", code: 401 }, { status: 401 })
        }

        const json = (body: unknown, status = 200) => Response.json(body, { status })
        const parts = url.pathname.split("/").filter(Boolean)
        let nsName = ""
        let plural = ""
        let objName: string | undefined
        if (parts[0] === "api" && parts[1] === "v1") {
          if (parts[2] === "namespaces" && parts.length === 4) {
            plural = "namespaces"
            objName = parts[3]
          } else if (parts[2] === "namespaces") {
            nsName = parts[3]!
            plural = parts[4]!
            objName = parts[5]
          } else if (parts[2]) {
            plural = parts[2]
            objName = parts[3]
          }
        } else if (parts[0] === "apis") {
          if (parts[3] === "namespaces") {
            nsName = parts[4]!
            plural = parts[5]!
            objName = parts[6]
          } else {
            plural = parts[3]!
            objName = parts[4]
          }
        }
        const storePlural =
          plural === "nodepools"
            ? "nodepool"
            : plural === "namespaces"
              ? "namespace"
              : plural === "runtimeclasses"
                ? "runtimeclass"
                : plural === "storageclasses"
                  ? "storageclass"
                  : plural === "serviceaccounts"
                    ? "serviceaccount"
                    : plural === "priorityclasses"
                      ? "priorityclass"
                      : plural

        if (req.method === "GET") {
          const sharedSvcNames = new Set(["sbx-snapshot", "sbx-edge", "sbx-egress", "sbx-blob-cache", "sbx-agent-gateway"])
          if (plural === "services" && objName && !sharedSvcNames.has(objName)) serviceGetCount++
          if (url.searchParams.get("watch") === "true") {
            const labelSelector = url.searchParams.get("labelSelector")
            const fieldSelector = url.searchParams.get("fieldSelector")
            let sub: { ns: string; plural: string; fieldSelector: string | null; labelSelector: string | null; send: (line: string) => void } | undefined
            const stream = new ReadableStream({
              start(controller) {
                const enc = new TextEncoder()
                sub = {
                  ns: nsName,
                  plural,
                  fieldSelector,
                  labelSelector,
                  send: (line) => {
                    try {
                      controller.enqueue(enc.encode(line))
                    } catch {
                      // already closed
                    }
                  },
                }
                watchers.add(sub)
                req.signal.addEventListener("abort", () => {
                  if (sub) watchers.delete(sub)
                  try {
                    controller.close()
                  } catch {
                    // ignore
                  }
                })
              },
              cancel() {
                if (sub) watchers.delete(sub)
              },
            })
            return new Response(stream, { status: 200, headers: { "content-type": "application/json" } })
          }
          if (objName) {
            const found = objects.get(keyOf(storePlural, nsName, objName))
            if (!found) return json({ kind: "Status", status: "Failure", reason: "NotFound", message: `${objName} not found`, code: 404 }, 404)
            return json(found)
          }
          if (plural === "services") serviceGetCount++
          const labelSelector = url.searchParams.get("labelSelector")
          const fieldSelector = url.searchParams.get("fieldSelector")
          const items = [...objects.entries()]
            .filter(([k, o]) => k.startsWith(`${storePlural}/${nsName}/`) && matches(o, labelSelector, fieldSelector))
            .map(([, o]) => o)
          return json({ kind: "List", metadata: { resourceVersion: String(++rv) }, items })
        }

        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const name = String(obj.metadata.name)
          const k = keyOf(storePlural, nsName, name)
          if (objects.has(k)) return json({ kind: "Status", status: "Failure", reason: "AlreadyExists", message: `${name} already exists`, code: 409 }, 409)
          obj.metadata.creationTimestamp = new Date().toISOString()
          if (plural === "services") obj.spec.clusterIP = `172.20.99.${++svcSeq}`
          if (plural === "pods") {
            obj.status = { phase: "Pending", containerStatuses: [] }
            const delay = name === "sbx-api" ? 35 : 20
            setTimeout(() => {
              const cur = objects.get(k)
              if (!cur) return
              cur.status = { phase: "Running", podIP: "10.88.0.5", containerStatuses: [{ state: { running: {} } }] }
              notify(nsName, plural, "MODIFIED", cur)
            }, delay)
          }
          objects.set(k, obj)
          rv++
          obj.metadata.resourceVersion = String(rv)
          return json(obj, 201)
        }

        if (req.method === "PATCH") {
          const k = keyOf(storePlural, nsName, objName!)
          const patch = JSON.parse(await req.text()) as Record<string, any>
          const cur = objects.get(k)
          if (!cur) return json({ kind: "Status", status: "Failure", reason: "NotFound", code: 404 }, 404)
          if (patch.metadata?.annotations) {
            cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...patch.metadata.annotations }
          } else {
            Object.assign(cur, patch)
          }
          objects.set(k, cur)
          return json(cur)
        }

        if (req.method === "DELETE") {
          if (plural === "services" && !objName) {
            return json({ kind: "Status", status: "Failure", reason: "MethodNotAllowed", message: "deletecollection not allowed on services", code: 405 }, 405)
          }
          if (objName) {
            const k = keyOf(storePlural, nsName, objName)
            const cur = objects.get(k)
            if (!cur) return json({ kind: "Status", status: "Failure", reason: "NotFound", code: 404 }, 404)
            objects.delete(k)
            notify(nsName, plural, "DELETED", cur)
            return json({ kind: "Status", status: "Success" })
          }
          const labelSelector = url.searchParams.get("labelSelector")
          const removed: Record<string, any>[] = []
          for (const [k, o] of [...objects.entries()]) {
            if (k.startsWith(`${storePlural}/${nsName}/`) && matches(o, labelSelector, null)) {
              objects.delete(k)
              removed.push(o)
              notify(nsName, plural, "DELETED", o)
            }
          }
          return json({ kind: "List", items: removed })
        }

        return json({ message: "unhandled" }, 500)
      },
    })

    const clusterName = `k8s-http-${process.pid}-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const fake = fakeNitro()
      fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      fake.secrets.set("sbx/secret/sbx-github", { arn: "arn:gh", value: JSON.stringify({ GITHUB_TOKEN: "ghp_secret" }), deleted: false })
      fake.secrets.set("sbx/secret/sbx-edge-ca", { arn: "arn:ca", value: JSON.stringify({ SBX_CA_KEY: "KEY" }), deleted: false })

      let credExports = 0
      let execAttempts = 0
      let execPartialOnce = false
      const kubectlCalls: Array<ReadonlyArray<string>> = []
      const transport: NitroTransport = {
        ...fake.transport,
        execWs: undefined,
        fetch: defaultNitroTransport.fetch,
        exec: async (cmd, args, options) => {
          if (cmd === "kubectl") {
            kubectlCalls.push(args)
            if (args.includes("exec")) {
              if (execPartialOnce) {
                options?.onStdout?.("partial-output")
                return { code: 1, stdout: "partial-output", stderr: "unable to upgrade connection: ContainerCreating" }
              }
              execAttempts++
              if (execAttempts <= 2) return { code: 1, stdout: "", stderr: 'error: unable to upgrade connection: container "sandbox" is not running (ContainerCreating)' }
              return { code: 0, stdout: "ok-after-retry\n", stderr: "" }
            }
            return { code: 1, stdout: "", stderr: "unexpected kubectl call when k8s HTTP is active" }
          }
          if (cmd === "aws" && args[0] === "configure" && args[1] === "export-credentials") {
            credExports++
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: `AKIAHTTP${credExports}`, SecretAccessKey: "secret", SessionToken: `tok-${credExports}` }), stderr: "" }
          }
          return fake.transport.exec(cmd, args, options)
        },
      }
      const prevFetch = transport.fetch!
      const wrappedTransport: NitroTransport = {
        ...transport,
        sharedProxyClient: seededHttp.sharedProxyClient,
        agentClient: seededHttp.agentClient,
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return prevFetch(url, init)
          const target = init?.headers?.["x-amz-target"] ?? ""
          const mk = (status: number, body: unknown) => ({ status, headers: new Headers(), text: async () => (typeof body === "string" ? body : JSON.stringify(body)), body: null })
          if (url.startsWith("https://sts.")) return mk(200, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:test</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
          if (url.startsWith("https://eks.") && url.includes("/pod-identity-associations")) {
            return mk(200, { associations: [{ associationId: "a-1" }] })
          }
          if (url.startsWith("https://eks.")) {
            return mk(200, { cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") }, identity: { oidc: { issuer: "https://oidc.test/id" } } } })
          }
          if (url.includes(".s3.") && (init?.method === "HEAD" || init?.method === "DELETE")) return mk(200, "")
          if (url.includes(".s3.") && url.includes("/exits/sbx-api/")) {
            const pod = objects.get("pods/sbx/sbx-api")
            const boot = pod?.metadata?.labels?.["sbxctl.dev/boot"] ?? ""
            return mk(200, { snapshot: `nitro:s3:sbx-api-${boot}-exit`, createdAt: "2026-12-07T00:00:00Z" })
          }
          if (target.endsWith(".DescribeRepositories")) return mk(200, { repositories: [{ repositoryName: "sbx-images" }] })
          if (target.endsWith(".DescribeImages")) return mk(200, { imageDetails: [] })
          if (target === "secretsmanager.GetSecretValue") {
            const { SecretId } = JSON.parse(init?.body ?? "{}") as { SecretId: string }
            const entry = fake.secrets.get(SecretId)
            return entry ? mk(200, { ARN: entry.arn, SecretString: entry.value }) : mk(400, { __type: "ResourceNotFoundException" })
          }
          return mk(404, {})
        },
      }

      const def = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport: wrappedTransport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      const t0 = performance.now()
      const made = await create(service, { spec: GUARDED })
      const elapsedMs = performance.now() - t0
      expect(elapsedMs).toBeLessThan(1000)
      expect(kubectlCalls).toEqual([])
      expect(serviceGetCount).toBe(0)
      expect(made.awaitSidecars).toBeUndefined()

      const claimPayload = seededHttp.claims.at(-1)!.claim
      expect(claimPayload.hosts).toBe("172.20.8.11 edge # sbx-nitro\n172.20.8.12 api.github.com # sbx-nitro\n")
      expect(claimPayload.snapshotUrl).toBe("http://172.20.8.10:8080")
      expect(objects.get("pods/sbx/sbx-api")!.spec.enableServiceLinks).toBe(false)
      for (let i = 0; i < 20 && !objects.get("pods/sbx/sbx-api")?.metadata?.annotations?.["sbxctl.dev/booted"]; i++) await Bun.sleep(5)
      expect(objects.get("pods/sbx/sbx-api")!.metadata.annotations["sbxctl.dev/booted"]).toBeTruthy()

      const exportsBefore401 = credExports
      nextUnauthorized = true
      expect((await run(service.find(made.id)))?.id).toBe(made.id)
      expect(credExports).toBe(exportsBefore401 + 1)

      execAttempts = 0
      expect((await run(made.exec("echo hi"))).stdout).toBe("ok-after-retry\n")
      expect(execAttempts).toBe(3)

      execPartialOnce = true
      const execCallsBefore = kubectlCalls.length
      const partialRes = await run(made.exec("echo partial", { onStdout: () => {} }))
      expect(partialRes.code).toBe(1)
      expect(kubectlCalls.length).toBe(execCallsBefore + 1)
      execPartialOnce = false

      const exitPromise = run(service.exitSnapshot(made.id, { waitSeconds: 5 }))
      setTimeout(() => {
        const p = objects.get("pods/sbx/sbx-api")
        if (p) {
          p.status.phase = "Succeeded"
          notify("sbx", "pods", "MODIFIED", p)
        }
      }, 25)
      const exited = await exitPromise
      expect("snapshot" in exited && exited.snapshot.startsWith("nitro:s3:sbx-api-")).toBe(true)
      expect([...objects.keys()].filter((k) => k.startsWith("services/sbx/"))).toEqual([])
      expect([...objects.keys()].filter((k) => k.startsWith("pods/sbx/"))).toEqual([])

      objects.set("services/sbx/sbx-blob-cache", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" } })
      const findings = await run(service.doctor!)
      expect(findings.every((f) => f.level === "ok")).toBe(true)
      expect(kubectlCalls.filter((a) => !a.includes("exec"))).toEqual([])
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------- Guest optimizations & reserve improvements

describe("guest boot speedups and reserve preemption", () => {
  test("launch.sh --in enters the sandbox's own mount namespace, and chroots only when the image could not make one", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-enter-"))
    try {
      const run = join(dir, "run")
      const bin = join(dir, "bin")
      mkdirSync(run, { recursive: true })
      mkdirSync(bin, { recursive: true })
      for (const tool of ["nsenter", "chroot"]) {
        writeFileSync(join(bin, tool), `#!/bin/sh\nprintf '%s|' ${tool} "$@"\nprintf '%s' "$FOO_VAR"\n`, { mode: 0o755 })
      }
      writeFileSync(join(run, "sbx-root-ready"), "")
      writeFileSync(join(run, "sbx-claim-env.sh"), "export FOO_VAR=claimed\n")
      const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
      const enter = () =>
        spawnSync("bash", [launchPath, "--in", "bash", "-c", "echo hi"], {
          encoding: "utf8",
          env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, SBX_RUN_DIR: run, SBX_ROOT_DIR: "/sbx-root" },
        })
      const viaNs = enter()
      expect(viaNs.status).toBe(0)
      expect(viaNs.stdout).toBe(`nsenter|--mount=${run}/sbx-ns/mnt|--|bash|-c|echo hi|claimed`)
      writeFileSync(join(run, "sbx-root-chroot"), "")
      expect(enter().stdout).toBe("chroot|/sbx-root|bash|-c|echo hi|claimed")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("launch.sh reaches the sandbox's filesystem only through its own mount namespace", () => {
    const launchSh = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
    expect(launchSh.match(/chroot "\$ROOT"/g)).toEqual(['chroot "$ROOT"'])
    expect(launchSh).toContain("pivot_root . run/.sbx-old-root")
    expect(launchSh).toContain("/proc/sys/user/max_user_namespaces")
  })

  test.skipIf(process.platform !== "linux")("_sbx_make_root_ns uses FD-7 symlink without mount, closes FD 7 in background helpers and teardown, and fails fast", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-rootns-"))
    try {
      const run = join(dir, "run")
      const root = join(dir, "root")
      const disk = join(dir, "disk")
      const bin = join(dir, "bin")
      const mountLog = join(dir, "mount.log")
      const reapMarker = join(dir, "reap.marker")
      mkdirSync(join(root, "run"), { recursive: true })
      mkdirSync(run, { recursive: true })
      mkdirSync(disk, { recursive: true })
      mkdirSync(bin, { recursive: true })

      writeFileSync(join(bin, "mount"), `#!/bin/sh\necho "$*" >> ${JSON.stringify(mountLog)}\nexit 1\n`, { mode: 0o755 })
      writeFileSync(
        join(bin, "unshare"),
        `#!/usr/bin/env bash\n[ "\${FAIL_UNSHARE:-0}" = "1" ] && exit 1\nwhile [ $# -gt 0 ]; do\n  if [ "$1" = "--" ]; then shift; break; fi\n  shift\ndone\nprintf '%s\\n' "$$"\nexec sleep 60 >/dev/null 2>&1\n`,
        { mode: 0o755 },
      )
      for (const tool of ["nsenter", "pivot_root", "umount"]) {
        writeFileSync(join(bin, tool), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      }
      writeFileSync(
        join(bin, "rm"),
        `#!/usr/bin/env bash\nif [[ "$*" == *".rb-trash"* ]]; then\n  if [ -e "/proc/self/fd/7" ]; then echo LEAK > ${JSON.stringify(reapMarker)}; else echo CLEAN > ${JSON.stringify(reapMarker)}; fi\nfi\nexec /bin/rm "$@"\n`,
        { mode: 0o755 },
      )

      const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
      const script = `
        set -u
        export SBX_LAUNCH_LIB_ONLY=1
        . ${JSON.stringify(launchPath)}
        _sbx_make_root_ns || { echo "MAKE_FAIL=$_SBX_ROOT_NS_INFO"; exit 10; }
        echo "LINK=$(readlink "$ROOT_NS")"
        echo "PID=$$"
        _sbx_start_timeout 10
        sleep 0.05
        if [ -e "/proc/$timeout_pid/fd/7" ]; then echo "TIMEOUT_FD7=LEAK"; else echo "TIMEOUT_FD7=CLEAN"; fi
        _sbx_stop_timeout
        trash="$DISK/.rb-trash.test"
        mkdir -p "$trash"
        _sbx_reap_trash_dir "$trash"
        for _ in $(seq 1 40); do [ -s ${JSON.stringify(reapMarker)} ] && break; sleep 0.02; done
        _sbx_umount_root_ns 1 || { echo "UMOUNT_FAIL"; exit 11; }
        if [ -e "$ROOT_NS" ] || [ -L "$ROOT_NS" ]; then echo "ROOT_NS_STALE"; exit 12; fi
        if [ -e "/proc/$$/fd/7" ]; then echo "SELF_FD7=LEAK"; else echo "SELF_FD7=CLEAN"; fi
      `
      const ok = spawnSync("bash", ["-c", script], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, SBX_RUN_DIR: run, SBX_ROOT_DIR: root, SBX_DISK_DIR: disk },
        timeout: 5000,
      })
      expect(ok.status).toBe(0)
      const pidMatch = ok.stdout.match(/^PID=(\d+)$/m)
      const linkMatch = ok.stdout.match(/^LINK=(.+)$/m)
      expect(pidMatch).not.toBeNull()
      expect(linkMatch?.[1]).toBe(`/proc/${pidMatch![1]}/fd/7`)
      expect(ok.stdout).toContain("TIMEOUT_FD7=CLEAN")
      expect(ok.stdout).toContain("SELF_FD7=CLEAN")
      expect(existsSync(mountLog)).toBe(false)
      expect(readFileSync(reapMarker, "utf8").trim()).toBe("CLEAN")

      const t0 = Date.now()
      const bad = spawnSync(
        "bash",
        ["-c", `export SBX_LAUNCH_LIB_ONLY=1; . ${JSON.stringify(launchPath)}; if _sbx_make_root_ns; then echo UNEXPECTED_OK; exit 1; else echo "INFO=$_SBX_ROOT_NS_INFO"; fi`],
        {
          encoding: "utf8",
          env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, FAIL_UNSHARE: "1", SBX_RUN_DIR: run, SBX_ROOT_DIR: root, SBX_DISK_DIR: disk },
          timeout: 5000,
        },
      )
      expect(bad.status).toBe(0)
      expect(bad.stdout.trim()).toBe("INFO=the namespace was not made")
      expect(Date.now() - t0).toBeLessThan(1000)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("launch.sh --sync-ca surgically installs, rotates, and removes CA with openssl -CAfile and -CApath verification", () => {
    const { ensureSbxNfsBin } = require("./helpers/daemon-bin.ts") as typeof import("./helpers/daemon-bin.ts")
    const nfsBin = ensureSbxNfsBin()
    if (!nfsBin) return
    const env = { ...process.env, SBX_NFS_BIN: nfsBin }
    const dir = mkdtempSync(join(tmpdir(), "sbx-sync-ca-"))
    try {
      const root = join(dir, "root")
      mkdirSync(join(root, "etc/ssl/certs"), { recursive: true })
      const baseCa = generateEphemeralCa("baseline-ca")
      const ca1 = generateEphemeralCa("egress-ca-1")
      const ca2 = generateEphemeralCa("egress-ca-2")
      writeFileSync(join(root, "etc/ssl/certs/ca-certificates.crt"), baseCa.caCert)

      const signLeaf = (ca: { caKey: string; caCert: string }, tag: string) => {
        writeFileSync(join(dir, `${tag}-ca.key`), ca.caKey)
        writeFileSync(join(dir, `${tag}-ca.crt`), ca.caCert)
        const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, `${tag}.key`), "-subj", "/CN=api.github.com"], { encoding: "utf8" })
        const leaf = spawnSync("openssl", ["x509", "-req", "-CA", join(dir, `${tag}-ca.crt`), "-CAkey", join(dir, `${tag}-ca.key`), "-CAcreateserial", "-days", "5"], { input: req.stdout, encoding: "utf8" })
        const leafPath = join(dir, `${tag}-leaf.crt`)
        writeFileSync(leafPath, leaf.stdout)
        return leafPath
      }
      const leaf1 = signLeaf(ca1, "c1")
      const leaf2 = signLeaf(ca2, "c2")
      const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")

      const r1 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "c1-ca.crt")], { encoding: "utf8", env })
      expect(r1.status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf1], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf1], { encoding: "utf8" }).status).toBe(0)

      const r2 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "c2-ca.crt")], { encoding: "utf8", env })
      expect(r2.status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf2], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf2], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf1], { encoding: "utf8" }).status).not.toBe(0)
      expect(readFileSync(join(root, "etc/ssl/certs/ca-certificates.crt"), "utf8")).not.toContain(ca1.caCert.trim())

      const r3 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "missing.crt")], { encoding: "utf8", env })
      expect(r3.status).toBe(0)
      expect(existsSync(join(root, "usr/local/share/ca-certificates/sbx-nitro-egress.crt"))).toBe(false)
      expect(existsSync(join(root, "etc/ssl/certs/sbx-nitro-egress.pem"))).toBe(false)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf2], { encoding: "utf8" }).status).not.toBe(0)
      expect(readFileSync(join(root, "etc/ssl/certs/ca-certificates.crt"), "utf8")).toContain(baseCa.caCert.trim())

      writeFileSync(join(dir, "multi-ca.crt"), `${ca1.caCert.trim()}\n${ca2.caCert.trim()}\n`)
      const rMulti = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "multi-ca.crt")], { encoding: "utf8", env })
      expect(rMulti.status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf1], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf2], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf1], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf2], { encoding: "utf8" }).status).toBe(0)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("reserve HOLD_COMMAND exits promptly on SIGTERM and reserve pre-warms deduplicated companion images in initContainers", async () => {
    const t0 = performance.now()
    const proc = spawn(HOLD_COMMAND[0], HOLD_COMMAND.slice(1), { stdio: "ignore" })
    const exited =
      proc.exitCode !== null || proc.signalCode !== null
        ? Promise.resolve({ code: proc.exitCode, signal: proc.signalCode })
        : new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit) =>
            proc.once("exit", (code, signal) => resolveExit({ code, signal })),
          )
    await new Promise((r) => setTimeout(r, 150))
    if (proc.exitCode === null && proc.signalCode === null) proc.kill("SIGTERM")
    const exitInfo = await exited
    expect(exitInfo).toEqual({ code: 0, signal: null })
    expect(performance.now() - t0).toBeLessThan(1500)

    const fake = fakeNitro()
    const opts = resolveNitroOptions({ ...REGION, reserve: 2 })
    const aws = (await import("../src/providers/nitro/aws.ts")).createAwsServices(opts, fake.transport)
    const images = createImageBuilder(opts, aws, fake.transport)
    const cluster = createCluster(opts, aws, images, fake.transport)
    const held = createReservations(opts, cluster, images, fake.transport)
    const commands = reserveCommands(opts, held)

    const sidecarImg = { base: "python:3.12-slim", steps: [{ id: "edge", order: 1, commands: ["RUN true"] }] }
    const ctx = {
      profile: { name: "work", flags: "-p work" },
      settings: { cpu: 2, memoryMiB: 4096 },
      imageSpec: () => IMAGE,
      companionSpecs: async () => ({ sidecarImages: [IMAGE, sidecarImg, sidecarImg], hasEgress: true }),
      say: () => {},
    }
    const id = await (async () => {
      const printed: string[] = []
      const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
      try {
        await commands[0]!.run(ctx as never, { values: { count: "1" }, positionals: [] })
      } finally {
        log.mockRestore()
      }
      return printed[0]!
    })()

    const pod = fake.the("pod", `hold-${id}-1`)!
    expect(pod.spec.enableServiceLinks).toBe(false)
    expect(pod.spec.initContainers).toEqual([
      {
        name: "warm-1",
        image: `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(sidecarImg, "linux/arm64")}`,
        command: ["true"],
        resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
      },
      {
        name: "warm-2",
        image: "public.ecr.aws/docker/library/python:3.12-slim-trixie",
        command: ["true"],
        resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
      },
    ])
  })
})

describe("direct K8s WebSocket exec, fast sleep, batch ls, and legacy concurrent destroy", () => {
  const go = <A, E>(e: Effect.Effect<A, E>) =>
    Effect.runPromiseExit(e).then((exit) => {
      if (Exit.isSuccess(exit)) return exit.value
      throw Cause.squash(exit.cause)
    })

  test("direct WebSocket exec handles stdout streaming, stderr, non-zero exit, stdin v5 EOF, 401 retry, directExec 404 fallback, and v4 fallback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-ws-"))
    const ca = generateEphemeralCa("k8s-ws-ca")
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "srv.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "srv.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    const signed = spawnSync(
      "openssl",
      ["x509", "-req", "-in", join(dir, "srv.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", join(dir, "ext.cnf")],
      { encoding: "utf8" },
    )
    expect(signed.status).toBe(0)

    const objects = new Map<string, Record<string, any>>([
      ["pods/sbx/sbx-api", { kind: "Pod", metadata: { name: "sbx-api", namespace: "sbx", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/sandbox": "sbx-api", "sbxctl.dev/role": "sandbox", "sbxctl.dev/boot": "b1" } }, status: { phase: "Running", podIP: "10.0.0.2", containerStatuses: [{ state: { running: {} } }] } }],
      ["persistentvolumeclaims/sbx/sbx-api-disk", { kind: "PersistentVolumeClaim", metadata: { name: "sbx-api-disk", namespace: "sbx", annotations: { "sbxctl.dev/booted": "b1" } } }],
    ])

    let force401Once = false
    let forceV4Once = false
    let credExports = 0
    const kubectlCalls: string[][] = []
    const wsExecCommands: Array<{ cmds: string[]; stdinClosed: boolean; stdinText: string; protocol: string }> = []

    const finish = (ws: { data: { cmds: string[]; protocol: string; stdinBuf: Uint8Array[]; stdinClosed: boolean }; send: (d: Uint8Array) => void; close: (c?: number) => void }) => {
      const joined = ws.data.cmds.join(" ")
      const stdinText = Buffer.concat(ws.data.stdinBuf).toString("utf8")
      wsExecCommands.push({ cmds: ws.data.cmds, stdinClosed: ws.data.stdinClosed, stdinText, protocol: ws.data.protocol })
      if (joined.includes("exit-seven")) {
        ws.send(new Uint8Array([1, ...Buffer.from("part-1\n")]))
        ws.send(new Uint8Array([2, ...Buffer.from("bad thing\n")]))
        ws.send(new Uint8Array([3, ...Buffer.from(JSON.stringify({ status: "Failure", reason: "NonZeroExitCode", message: "command terminated with exit code 7", details: { causes: [{ reason: "ExitCode", message: "7" }] } }))]))
      } else if (joined.includes("need-stdin")) {
        ws.send(new Uint8Array([1, ...Buffer.from(`stdin=${stdinText}`)]))
        ws.send(new Uint8Array([3, ...Buffer.from(JSON.stringify({ status: "Success" }))]))
      } else {
        ws.send(new Uint8Array([1, ...Buffer.from("ws-ok\n")]))
        ws.send(new Uint8Array([3, ...Buffer.from(JSON.stringify({ status: "Success" }))]))
      }
      ws.close(1000)
    }

    const server = Bun.serve<{ cmds: string[]; protocol: string; stdinBuf: Uint8Array[]; stdinClosed: boolean }>({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "srv.key"), "utf8") },
      fetch(req, srv) {
        const url = new URL(req.url)
        if (url.pathname.endsWith("/exec")) {
          if (force401Once) {
            force401Once = false
            return Response.json({ status: "Failure", reason: "Unauthorized", code: 401 }, { status: 401 })
          }
          const parts = url.pathname.split("/")
          const podName = parts[parts.indexOf("pods") + 1]!
          if (!objects.has(`pods/sbx/${podName}`)) {
            return Response.json({ status: "Failure", reason: "NotFound", code: 404 }, { status: 404 })
          }
          const reqProto = req.headers.get("sec-websocket-protocol") ?? "v5.channel.k8s.io"
          const chosen = forceV4Once ? "v4.channel.k8s.io" : reqProto.split(",")[0]!.trim()
          if (forceV4Once) forceV4Once = false
          const cmds = url.searchParams.getAll("command")
          if (srv.upgrade(req, { headers: { "sec-websocket-protocol": chosen }, data: { cmds, protocol: chosen, stdinBuf: [], stdinClosed: false } })) return undefined
          return new Response("upgrade failed", { status: 400 })
        }
        if (req.method === "GET" && url.pathname.endsWith("/pods")) {
          const items = [...objects.entries()].filter(([k]) => k.startsWith("pods/sbx/")).map(([, v]) => v)
          return Response.json({ kind: "List", metadata: { resourceVersion: "10" }, items })
        }
        if (req.method === "GET" && url.pathname.includes("/pods/")) {
          const name = url.pathname.split("/").pop()!
          const found = objects.get(`pods/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "GET" && url.pathname.includes("/persistentvolumeclaims/")) {
          const name = url.pathname.split("/").pop()!
          const found = objects.get(`persistentvolumeclaims/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        return Response.json({ status: "Success" })
      },
      websocket: {
        open(ws) {
          const joined = ws.data.cmds.join(" ")
          if (!joined.includes("need-stdin")) {
            finish(ws)
          }
        },
        message(ws, msg) {
          const b = typeof msg === "string" ? Buffer.from(msg) : new Uint8Array(msg)
          if (b[0] === 0) ws.data.stdinBuf.push(b.slice(1))
          if (b[0] === 255 && b[1] === 0) {
            ws.data.stdinClosed = true
            finish(ws)
          }
        },
      },
    })

    const clusterName = `ws-test-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const transport: NitroTransport = {
        ...defaultNitroTransport,
        sleep: async () => {},
        forward: async () => 40000,
        exec: async (cmd, args, opts) => {
          if (cmd === "aws" && args[0] === "configure" && args[1] === "export-credentials") {
            credExports++
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAWS", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          if (cmd === "kubectl") {
            kubectlCalls.push([...args])
            opts?.onStdout?.("kubectl-fallback\n")
            return { code: 0, stdout: "kubectl-fallback\n", stderr: "" }
          }
          return { code: 1, stdout: "", stderr: `unexpected ${cmd}` }
        },
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          const mk = (body: unknown, status = 200) => ({ status, headers: new Headers(), text: async () => JSON.stringify(body), body: null })
          if (url.startsWith("https://eks.")) {
            return mk({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } })
          }
          if (url.startsWith("https://sts.")) {
            return mk({ GetCallerIdentityResponse: { GetCallerIdentityResult: { Account: "123456789012", Arn: "arn:aws:iam::123456789012:user/test" } } })
          }
          if (url.includes(".s3.")) {
            return mk({ Code: "NoSuchKey" }, 404)
          }
          return mk({})
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const store = new state.Store(":memory:")
      const engine = await go(
        makeEngine({ name: "work", base: "work", dir: join(dir, "work"), source: "test", shared: false, settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} }, provider: def, plugins: [] }, store).pipe(Effect.provide(def.layer)),
      )
      store.create("api", "work", null, null, "/work/work", { owner: "alice", kind: "dev" })
      store.update("api", { status: "awake", instanceId: "nitro:pod:sbx-api:b1" })

      const inst = (await go(service.find("nitro:pod:sbx-api:b1")))!
      const streamed: string[] = []
      const resErr = await go(inst.exec("exit-seven", { onStdout: (t) => streamed.push(t) }))
      expect(streamed).toEqual(["part-1\n"])
      expect(resErr).toEqual({ code: 7, stdout: "part-1\n", stderr: "bad thing\n" })
      expect(kubectlCalls).toEqual([])

      force401Once = true
      const exportsBefore = credExports
      const resStdin = await go(inst.exec("need-stdin", { stdin: "hello-ws" }))
      expect(resStdin).toEqual({ code: 0, stdout: "stdin=hello-ws", stderr: "" })
      expect(wsExecCommands.at(-1)!.stdinClosed).toBe(true)
      expect(credExports).toBe(exportsBefore + 1)

      forceV4Once = true
      const resV4 = await go(inst.exec("need-stdin", { stdin: "via-kubectl" }))
      expect(resV4.stdout).toBe("kubectl-fallback\n")
      expect(kubectlCalls).toHaveLength(1)

      objects.delete("pods/sbx/sbx-api")
      await expect(go(engine.run("api", "echo hi"))).rejects.toThrow(/api is asleep/)
      expect(store.get("api")).toMatchObject({ status: "asleep", snapshotId: "nitro:disk:sbx-api-disk" })
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("sbx sleep skips duplicate sync exec when stop.sh prints stopped, falls back when stop.sh omits it, and sbx ls batches listRunning", async () => {
    let listRunningCalls = 0
    let findCalls = 0
    const execCmds: string[] = []
    let stopScriptResult: { code: number; stdout: string; stderr: string } = { code: 0, stdout: "stopped\n", stderr: "" }
    let snapshotCalls = 0
    const destroyedOrder: string[] = []

    const fakeProvider: SandboxProviderShape = {
      name: "fake-fast",
      description: "Fast test provider",
      app: "sbx",
      capabilities: new Set(["snapshots"]),
      check: Effect.void,
      listRunning: Effect.sync(() => {
        listRunningCalls++
        return new Set(["inst-1", "inst-2"])
      }),
      create: () => Effect.fail(new SbxError({ message: "unused" })),
      find: (id) =>
        Effect.sync(() => {
          findCalls++
          if (id === "inst-3") return null
          return {
            id,
            exec: (cmd) =>
              Effect.sync(() => {
                execCmds.push(cmd)
                return cmd.includes("stop.sh") ? stopScriptResult : { code: 0, stdout: "", stderr: "" }
              }),
            alive: Effect.succeed(true),
            snapshot: Effect.sync(() => (snapshotCalls++, `snap-${id}`)),
            snapshotSynced: Effect.succeed(`snap-${id}`),
            terminate: Effect.void,
            destroy: Effect.sync(() => {
              destroyedOrder.push(id)
            }),
            tunnelUrl: () => Effect.fail(new SbxError({ message: "none" })),
            connectToken: () => Effect.fail(new SbxError({ message: "none" })),
            sidecarExec: () => Effect.fail(new SbxError({ message: "none" })),
          }
        }),
      deleteSnapshot: () => Effect.void,
      exitSnapshot: (id) => Effect.succeed({ snapshot: `exit-${id}` }),
      discardExitSnapshot: () => Effect.void,
      hasSecret: () => Effect.succeed(false),
      putSecret: () => Effect.void,
      readSecret: () => Effect.succeed({}),
      identity: () => Effect.succeed({ issuer: "", audience: "", subjects: [], account: "" }),
    }
    const def = { kind: "provider" as const, name: "fake-fast", description: "Fast test provider", layer: Layer.succeed(SandboxProvider, fakeProvider) }
    const store = new state.Store(":memory:")
    const dir = mkdtempSync(join(tmpdir(), "sbx-engine-fast-"))
    try {
      const engine = await go(
        makeEngine({ name: "work", base: "work", dir, source: "test", shared: false, settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} }, provider: def, plugins: [] }, store).pipe(Effect.provide(def.layer)),
      )
      for (const [name, id] of [["one", "inst-1"], ["two", "inst-2"], ["three", "inst-3"]] as const) {
        store.create(name, "work", null, null, "/work/work", { owner: "alice", kind: "dev" })
        store.update(name, { status: "awake", instanceId: id })
      }

      await go(engine.check.pipe(Effect.provide(def.layer)))
      expect(listRunningCalls).toBe(1)
      expect(findCalls).toBe(1)
      expect(store.get("one")?.status).toBe("awake")
      expect(store.get("two")?.status).toBe("awake")
      expect(store.get("three")).toMatchObject({ status: "asleep", snapshotId: "exit-inst-3" })

      await go(engine.sleep("one").pipe(Effect.provide(def.layer)))
      expect(snapshotCalls).toBe(0)
      expect(store.get("one")).toMatchObject({ status: "asleep", snapshotId: "snap-inst-1" })

      stopScriptResult = { code: 0, stdout: "", stderr: "" }
      await go(engine.sleep("two").pipe(Effect.provide(def.layer)))
      expect(snapshotCalls).toBe(1)
      expect(store.get("two")).toMatchObject({ status: "asleep", snapshotId: "snap-inst-2" })
      void execCmds
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("Nitro destroy on legacy PVC sandbox starts pod and PVC deletion concurrently", async () => {
    const events: string[] = []
    let releasePodDelete!: () => void
    const podDeleteGate = new Promise<void>((r) => (releasePodDelete = r))

    const dir = mkdtempSync(join(tmpdir(), "sbx-destroy-"))
    const ca = generateEphemeralCa("destroy-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const objects = new Map<string, Record<string, any>>([
      ["persistentvolumeclaims/sbx/sbx-api-disk", { kind: "PersistentVolumeClaim", metadata: { name: "sbx-api-disk", namespace: "sbx", annotations: { "sbxctl.dev/image": "img:1", "sbxctl.dev/arch": "arm64", "sbxctl.dev/booted": "b0" } } }],
    ])
    const seededDestroy = seedMap(objects, "node-1")
    let svcSeq = 1
    let rv = 1

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNs = parts[2] === "namespaces" && parts.length >= 5
        const nsName = isNs ? parts[3]! : ""
        const plural = isNs ? (parts[4] ?? "") : (parts[2] ?? "")
        const name = isNs ? parts[5] : parts[3]
        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          const stream = new ReadableStream({
            start(controller) {
              const pod = objects.get("pods/sbx/sbx-api")
              if (pod) {
                pod.status = { phase: "Running", podIP: "10.0.0.9", containerStatuses: [{ state: { running: {} } }] }
                controller.enqueue(new TextEncoder().encode(JSON.stringify({ type: "MODIFIED", object: pod }) + "\n"))
              }
            },
          })
          return new Response(stream, { status: 200 })
        }
        if (req.method === "GET" && !name) {
          const prefix = isNs ? `${plural}/${nsName}/` : `${plural}//`
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items: [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o) })
        }
        if (req.method === "GET" && name) {
          const k = plural === "namespaces" ? `namespace//${name}` : `${plural}/${isNs ? nsName : ""}/${name}`
          const found = objects.get(k)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.1.${++svcSeq}`
          if (plural === "pods") {
            obj.status = { phase: "Running", podIP: "10.0.0.9", containerStatuses: [{ ready: true, state: { running: {} } }] }
            obj.spec.nodeName ??= "node-1"
          }
          objects.set(`${plural}/${nsName}/${obj.metadata.name}`, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "DELETE") {
          events.push(url.pathname)
          if (url.pathname.endsWith("/pods") || url.pathname.endsWith("/pods/sbx-api")) {
            await podDeleteGate
            return Response.json({ kind: "List", items: [] })
          }
          if (url.pathname.includes("/persistentvolumeclaims/")) {
            releasePodDelete()
            return Response.json({ kind: "Status", status: "Success" })
          }
          return Response.json({ kind: "List", items: [] })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })
    const clusterName = `destroy-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const transport: NitroTransport = {
        ...defaultNitroTransport,
        sleep: async () => {},
        sharedProxyClient: seededDestroy.sharedProxyClient,
        agentClient: seededDestroy.agentClient,
        exec: async (cmd) => {
          if (cmd === "aws") return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIA", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          return { code: 0, stdout: "", stderr: "" }
        },
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
          if (url.startsWith("https://eks.")) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
          }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const inst = await create(service, { image: { snapshot: "nitro:disk:sbx-api-disk" } })
      await go(inst.destroy!)
      expect(events.some((p) => p.endsWith("/persistentvolumeclaims/sbx-api-disk"))).toBe(true)
      expect(events.some((p) => p.includes("/pods"))).toBe(true)
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("exportAwsCredentials caches credentials across processes on disk and invalidates cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-aws-diskcache-"))
    const binDir = join(dir, "bin")
    const stateDir = join(dir, "state")
    const awsConfig = join(dir, "config")
    const awsCreds = join(dir, "credentials")
    const logFile = join(dir, "calls.log")
    mkdirSync(binDir, { recursive: true })
    writeFileSync(awsConfig, "[profile testprof]\nregion = us-west-2\n")
    writeFileSync(awsCreds, "[testprof]\n")
    const fakeAws = `#!/usr/bin/env bash
echo "called" >> ${JSON.stringify(logFile)}
cat <<'EOF'
{"AccessKeyId":"AKIADISK1","SecretAccessKey":"secdisk1","SessionToken":"tokdisk1","Expiration":"2099-01-01T00:00:00Z"}
EOF
`
    writeFileSync(join(binDir, "aws"), fakeAws, { mode: 0o755 })

    const runScript = (code: string) => {
      const res = spawnSync(process.execPath, ["-e", code], {
        cwd: resolve(import.meta.dir, ".."),
        env: {
          ...process.env,
          PATH: `${binDir}:${process.env.PATH ?? ""}`,
          SBX_STATE_DIR: stateDir,
          AWS_CONFIG_FILE: awsConfig,
          AWS_SHARED_CREDENTIALS_FILE: awsCreds,
          AWS_EC2_METADATA_DISABLED: "true",
        },
        encoding: "utf8",
      })
      expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
      return res.stdout.trim()
    }

    try {
      const importPath = JSON.stringify(resolve(import.meta.dir, "../src/core/aws-sigv4.ts"))
      const out1 = runScript(`import { exportAwsCredentials } from ${importPath}; const c = await exportAwsCredentials("testprof", undefined, { allowEnv: false }); console.log(c.AccessKeyId);`)
      const out2 = runScript(`import { exportAwsCredentials } from ${importPath}; const c = await exportAwsCredentials("testprof", undefined, { allowEnv: false }); console.log(c.AccessKeyId);`)
      expect([out1, out2]).toEqual(["AKIADISK1", "AKIADISK1"])
      expect(readFileSync(logFile, "utf8").trim().split("\n")).toHaveLength(1)

      // Invalidation removes the disk cache and forces a fresh export on the next process.
      runScript(`import { invalidateAwsCredentials, exportAwsCredentials } from ${importPath}; invalidateAwsCredentials("testprof"); const c = await exportAwsCredentials("testprof", undefined, { allowEnv: false }); console.log(c.AccessKeyId);`)
      expect(readFileSync(logFile, "utf8").trim().split("\n")).toHaveLength(2)

      // Editing AWS config invalidates the key hash on the next process too.
      writeFileSync(awsConfig, "[profile testprof]\nregion = us-east-1\noutput = json\n")
      runScript(`import { exportAwsCredentials } from ${importPath}; const c = await exportAwsCredentials("testprof", undefined, { allowEnv: false }); console.log(c.AccessKeyId);`)
      expect(readFileSync(logFile, "utf8").trim().split("\n")).toHaveLength(3)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("Nitro sleep uses single-exec --stop-first --snapshot and skips leftovers/discardExitSnapshot S3 GETs", async () => {
    const fake = fakeNitro()
    fake.onExec = (cmd) => (cmd.includes("/run/sbx/state") ? { code: 0, stdout: "S:ready\n", stderr: "" } : { code: 0, stdout: "", stderr: "" })
    const def = nitroWith(REGION, { transport: fake.transport })
    const store = new state.Store(":memory:")
    const dir = mkdtempSync(join(tmpdir(), "sbx-single-sleep-"))
    try {
      const engine = await Effect.runPromise(
        makeEngine(
          {
            name: "work",
            base: "work",
            dir,
            source: "test",
            shared: false,
            settings: { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "", email: "" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} },
            provider: def,
            plugins: [],
          },
          store,
        ).pipe(Effect.provide(def.layer), Effect.provideService(Clock.Clock, realClock)),
      )
      const on = <A>(eff: Effect.Effect<A, SbxError, SandboxProvider>) => Effect.runPromise(eff.pipe(Effect.provide(def.layer), Effect.provideService(Clock.Clock, realClock)))

      await on(engine.up("api", { open: false }))
      fake.execs.length = 0
      fake.calls.length = 0

      await on(engine.sleep("api"))
      expect(fake.execs.some((e) => e.command.startsWith("--snapshot ") && !e.inSandbox)).toBe(true)
      expect(fake.execs.some((e) => e.command.includes("/run/sbx/stop.sh"))).toBe(false)
      expect((store.get("api")!.plugins.core as Record<string, unknown>).leftovers).toBeUndefined()

      await on(engine.up("api", { open: false }))
      await on(engine.rm("api", { force: true }))
      expect(fake.calls.some((c) => c.cmd === "aws" && c.args.some((a) => a.includes("exits/sbx-api/")))).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("cluster.create waits via Watch when existing pod is terminating, then creates fresh pod without NameInUse", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-wait-del-"))
    const ca = generateEphemeralCa("wait-del-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const oldPod = {
      kind: "Pod",
      metadata: {
        name: "sbx-api",
        namespace: "sbx",
        resourceVersion: "10",
        deletionTimestamp: new Date().toISOString(),
        labels: { "sbxctl.dev/sandbox": "sbx-api", "sbxctl.dev/boot": "old" },
      },
      status: { phase: "Running" },
    }
    const objects = new Map<string, Record<string, any>>([["pods/sbx/sbx-api", oldPod]])
    const seededWait = seedMap(objects, "node-1")
    let rv = 10
    let svcSeq = 1
    let watchedDeletion = false

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNs = parts[2] === "namespaces" && parts.length >= 5
        const nsName = isNs ? parts[3]! : ""
        const plural = isNs ? (parts[4] ?? "") : (parts[2] ?? "")
        const name = isNs ? parts[5] : parts[3]
        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          const stream = new ReadableStream({
            start(controller) {
              const enc = new TextEncoder()
              const existing = objects.get("pods/sbx/sbx-api")
              if (existing?.metadata?.deletionTimestamp) {
                watchedDeletion = true
                setTimeout(() => {
                  objects.delete("pods/sbx/sbx-api")
                  try {
                    controller.enqueue(enc.encode(JSON.stringify({ type: "DELETED", object: existing }) + "\n"))
                  } catch {}
                }, 20)
                return
              }
              if (existing) {
                setTimeout(() => {
                  existing.status = { phase: "Running", podIP: "10.0.0.9", containerStatuses: [{ ready: true, state: { running: {} } }] }
                  existing.spec.nodeName ??= "node-1"
                  try {
                    controller.enqueue(enc.encode(JSON.stringify({ type: "MODIFIED", object: existing }) + "\n"))
                  } catch {}
                }, 20)
              }
            },
          })
          return new Response(stream, { status: 200 })
        }
        if (req.method === "GET" && name) {
          const k = plural === "namespaces" ? `namespace//${name}` : `${plural}/${isNs ? nsName : ""}/${name}`
          const found = objects.get(k)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${plural}/${nsName}/${obj.metadata.name}`
          if (objects.has(k)) return Response.json({ status: "Failure", reason: "AlreadyExists", code: 409 }, 409)
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.2.${++svcSeq}`
          if (plural === "pods") obj.status = { phase: "Pending", containerStatuses: [] }
          objects.set(k, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "PATCH") {
          const cur = objects.get(`${plural}/${nsName}/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const patch = JSON.parse(await req.text()) as Record<string, any>
          if (patch.metadata?.annotations) cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...patch.metadata.annotations }
          return Response.json(cur)
        }
        if (req.method === "GET" && !name) {
          const prefix = isNs ? `${plural}/${nsName}/` : `${plural}//`
          const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })
    const clusterName = `waitdel-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const fake = fakeNitro()
      fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      const transport: NitroTransport = {
        ...fake.transport,
        sleep: async () => {},
        sharedProxyClient: seededWait.sharedProxyClient,
        agentClient: seededWait.agentClient,
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAWD", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          return fake.transport.exec(cmd, args)
        },
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
          if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const made = await create(service)
      expect(watchedDeletion).toBe(true)
      expect(made.id).toStartWith("nitro:pod:sbx-api:")
      expect(objects.get("pods/sbx/sbx-api")?.metadata?.labels?.["sbxctl.dev/boot"]).not.toBe("old")

      // A live non-terminating pod still refuses with NameInUse.
      const dup = await Effect.runPromiseExit(service.create(request(), { announceBuild: () => {} }))
      expect(Exit.isFailure(dup) && Cause.squash(dup.cause) instanceof NameInUse).toBe(true)
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("launch.sh --restore delegates to sbx-nfs restore with 503/ECONNREFUSED retry, cache hit, and proxy fallback on cache miss", async () => {
    const { ensureSbxNfsBin } = require("./helpers/daemon-bin.ts") as typeof import("./helpers/daemon-bin.ts")
    const nfsBin = ensureSbxNfsBin()
    if (!nfsBin) return
    const dir = mkdtempSync(join(tmpdir(), "sbx-fast-restore-"))
    const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
    try {
      const mkArchive = (name: string, relDir: string, fileName: string, body: string) => {
        const src = join(dir, `src-${name}`)
        mkdirSync(join(src, relDir), { recursive: true })
        writeFileSync(join(src, relDir, fileName), body)
        const out = join(dir, `${name}.tar.zst`)
        const packed = spawnSync("bash", ["-c", `tar --numeric-owner -cf - -C ${JSON.stringify(src)} ${relDir} | zstd -q -1 -o ${JSON.stringify(out)}`], { encoding: "utf8" })
        expect(packed.status).toBe(0)
        return readFileSync(out)
      }
      const baseBlob = mkArchive("base", "upper", "base.txt", "base-v1\n")
      const deltaBlob = mkArchive("delta", "upper", "delta.txt", "delta-v2\n")

      const restoreJson = join(dir, "restore.json")
      const tokenFile = join(dir, "token")
      writeFileSync(restoreJson, JSON.stringify({ base: { compression: "zstd" }, delta: { compression: "zstd" } }))
      writeFileSync(tokenFile, "tok123")

      // Reserve an ephemeral port, close it so initial connects get ECONNREFUSED,
      // then start the server returning one 503 before 200 to test both retry paths.
      const probe = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("init") })
      const port = probe.port!
      probe.stop(true)

      let missDelta = false
      let baseCalls = 0
      const startServer = () =>
        Bun.serve({
          hostname: "127.0.0.1",
          port,
          fetch(req) {
            const url = new URL(req.url)
            if (url.pathname === "/health") return new Response("ok\n")
            if (url.pathname === "/presign/restore") {
              const part = url.searchParams.get("part")
              const origin = url.origin
              if (part === "base") {
                baseCalls += 1
                if (baseCalls === 1) return new Response("warming", { status: 503 })
                return Response.json({ part: "base", compression: "zstd", sizeBytes: baseBlob.length, url: `${origin}/s3/base.tar.zst`, cacheUrl: `${origin}/cache/base.tar.zst` })
              }
              if (part === "delta") {
                return Response.json({ part: "delta", compression: "zstd", sizeBytes: deltaBlob.length, url: `${origin}/s3/delta.tar.zst`, cacheUrl: `${origin}/cache/delta.tar.zst` })
              }
            }
            if (url.pathname === "/cache/base.tar.zst") return new Response(baseBlob)
            if (url.pathname === "/cache/delta.tar.zst") return missDelta ? new Response("miss", { status: 404 }) : new Response(deltaBlob)
            if (url.pathname === "/s3/base.tar.zst") return new Response(baseBlob)
            if (url.pathname === "/s3/delta.tar.zst") return new Response(deltaBlob)
            return new Response("not found", { status: 404 })
          },
        })

      const disk1 = join(dir, "disk1")
      const hitProc = Bun.spawn(["bash", launchPath, "--restore", disk1, restoreJson, `http://127.0.0.1:${port}`, tokenFile, nfsBin], {
        stderr: "pipe",
        stdout: "pipe",
      })
      await new Promise((r) => setTimeout(r, 120))
      const server = startServer()

      try {
        const [hitCode, hitStderr] = await Promise.all([hitProc.exited, new Response(hitProc.stderr).text()])
        expect({ status: hitCode, stderr: hitStderr }).toMatchObject({ status: 0 })
        expect(baseCalls).toBeGreaterThanOrEqual(2)
        expect(hitStderr).toContain("mode=cache")
        expect(readFileSync(join(disk1, "base/upper/base.txt"), "utf8")).toBe("base-v1\n")
        expect(readFileSync(join(disk1, "upper/delta.txt"), "utf8")).toBe("delta-v2\n")

        missDelta = true
        const disk2 = join(dir, "disk2")
        const missProc = Bun.spawn(["bash", launchPath, "--restore", disk2, restoreJson, `http://127.0.0.1:${server.port}`, tokenFile, nfsBin], {
          stderr: "pipe",
          stdout: "pipe",
        })
        const [missCode, missStderr] = await Promise.all([missProc.exited, new Response(missProc.stderr).text()])
        expect({ missCode, missStderr }).toMatchObject({ missCode: 0 })
        expect(missStderr).toContain("part=base mode=cache")
        expect(missStderr).toContain("part=delta mode=presigned_single")
        expect(readFileSync(join(disk2, "base/upper/base.txt"), "utf8")).toBe("base-v1\n")
        expect(readFileSync(join(disk2, "upper/delta.txt"), "utf8")).toBe("delta-v2\n")
      } finally {
        server.stop(true)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("Tier 2 warm standby pods and direct client-signed restore", () => {
  const go = <A, E>(e: Effect.Effect<A, E>) =>
    Effect.runPromiseExit(e).then((exit) => {
      if (Exit.isSuccess(exit)) return exit.value
      throw Cause.squash(exit.cause)
    })

  test("presignS3GetUrl generates virtual-hosted SigV4 query URLs with canonical query ordering", () => {
    const fixed = new Date("2026-12-08T01:02:03.000Z")
    const withTok = presignS3GetUrl({
      bucket: "sbx-snapshots-123456789012-us-west-2",
      key: "/snapshots/sbx my-snap.tar.zst",
      region: "us-west-2",
      credentials: { AccessKeyId: "AKIATEST", SecretAccessKey: "secretkey", SessionToken: "tok/+=1" },
      expiresSeconds: 300,
      now: fixed,
    })
    const u = new URL(withTok)
    expect(u.hostname).toBe("sbx-snapshots-123456789012-us-west-2.s3.us-west-2.amazonaws.com")
    expect(u.pathname).toBe("/snapshots/sbx%20my-snap.tar.zst")
    expect([...u.searchParams.keys()]).toEqual([
      "X-Amz-Algorithm",
      "X-Amz-Credential",
      "X-Amz-Date",
      "X-Amz-Expires",
      "X-Amz-Security-Token",
      "X-Amz-SignedHeaders",
      "X-Amz-Signature",
    ])
    expect(u.searchParams.get("X-Amz-Expires")).toBe("300")
    expect(u.searchParams.get("X-Amz-SignedHeaders")).toBe("host")
    expect(u.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/)

    const noTok = presignS3GetUrl({
      bucket: "bkt",
      key: "a/b.tar.zst",
      region: "us-west-2",
      credentials: { AccessKeyId: "AKIAONLY", SecretAccessKey: "secretonly" },
      now: fixed,
    })
    expect(new URL(noTok).searchParams.has("X-Amz-Security-Token")).toBe(false)
  })

  test("launch.sh --standby wakes on go / exits on SIGTERM, --claim rejects double claim, and --restore handles direct-restore cache hit & standby direct_s3 miss", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-tier2-launch-"))
    const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
    try {
      // 1. Real --standby process startup + prompt SIGTERM shutdown.
      const standbyRun = join(dir, "s-run")
      const standbyBin = join(dir, "s-bin")
      const standbyDisk = join(dir, "s-disk")
      const standbyRoot = join(dir, "s-root")
      mkdirSync(standbyRun, { recursive: true })
      stageGuestRuntime(standbyBin, ["launch.sh"])

      const t0 = performance.now()
      const standbyProc = Bun.spawn(["bash", launchPath, "--standby", "60", "1"], {
        env: {
          ...process.env,
          SBX_RUN_DIR: standbyRun,
          SBX_DISK_DIR: standbyDisk,
          SBX_ROOT_DIR: standbyRoot,
          SBX_STANDBY_BIN_DIR: standbyBin,
        },
        stderr: "pipe",
        stdout: "pipe",
      })
      for (let i = 0; i < 100 && !existsSync(join(standbyRun, "sbx-standby-disk-ready")); i++) {
        await new Promise((r) => setTimeout(r, 20))
      }
      expect(existsSync(join(standbyRun, "sbx-standby-disk-ready"))).toBe(true)
      standbyProc.kill("SIGTERM")
      const [standbyCode, standbyStderr] = await Promise.all([standbyProc.exited, new Response(standbyProc.stderr).text()])
      expect(standbyCode).toBe(0)
      expect(performance.now() - t0).toBeLessThan(3000)
      expect(standbyStderr).toContain("phase=standby_ready")

      // 2. --claim populates files, signals FIFO, and rejects concurrent double claim with exit 2.
      const cRun = join(dir, "c-run")
      const cNitro = join(cRun, "sbx-nitro")
      const cSnap = join(cRun, "sbx-snapshot")
      mkdirSync(cRun, { recursive: true })
      expect(spawnSync("mkfifo", ["-m", "600", join(cRun, "sbx-claim-fifo")]).status).toBe(0)
      writeFileSync(join(cRun, "sbx-standby-disk-ready"), "")

      const reader = Bun.spawn(["bash", "-c", `cat ${JSON.stringify(join(cRun, "sbx-claim-fifo"))}`], { stdout: "pipe" })
      const multilineCmd = ["bash", "-c", "printf '%s\\n' 'line1'\nprintf '%s\\n' 'line2'"]
      const claimPayload = JSON.stringify({
        diskMode: "ephemeral",
        diskGib: 30,
        hosts: "10.0.0.2 side\n",
        snapshotUrl: "",
        exitId: "warm-abc-1-boot1-exit",
        restoreJson: JSON.stringify({ base: { compression: "zstd" } }),
        token: "tok-claim",
        directRestoreJson: "{\"base\":{}}",
        env: { FOO_VAR: "bar 'baz'", EMPTY_VAR: "" },
        command: multilineCmd,
      })
      const claim1 = Bun.spawn(["bash", launchPath, "--claim"], {
        stdin: Buffer.from(claimPayload),
        env: { ...process.env, SBX_RUN_DIR: cRun, SBX_NITRO_DIR: cNitro, SBX_SNAPSHOT_DIR: cSnap },
        stdout: "pipe",
        stderr: "pipe",
      })
      const [claimCode, fifoOut, claimErr] = await Promise.all([
        claim1.exited,
        new Response(reader.stdout).text(),
        new Response(claim1.stderr).text(),
      ])
      expect({ claimCode, fifoOut, claimErr }).toEqual({ claimCode: 0, fifoOut: "go\n", claimErr: "" })
      expect(existsSync(join(cRun, "sbx-standby-claimed"))).toBe(true)
      expect(readFileSync(join(cSnap, "token"), "utf8")).toBe("tok-claim")
      expect(lstatSync(join(cSnap, "token")).mode & 0o777).toBe(0o400)
      expect(lstatSync(join(cSnap, "direct-restore.json")).mode & 0o777).toBe(0o400)
      expect(readFileSync(join(cRun, "sbx-claim-env.sh"), "utf8")).toContain("export FOO_VAR=")
      expect(JSON.parse(readFileSync(join(cRun, "sbx-claim-command.json"), "utf8"))).toEqual(multilineCmd)
      expect(existsSync(join(cNitro, "env.sh"))).toBe(false)
      // Verify launch.sh's NUL-delimited standby_cmd parser keeps embedded newlines intact.
      const parsedCmd = spawnSync(
        "bash",
        [
          "-c",
          `standby_cmd=(); while IFS= read -r -d '' _sbx_arg; do standby_cmd+=("$_sbx_arg"); done < <(jq -j '.[] + "\\u0000"' ${JSON.stringify(join(cRun, "sbx-claim-command.json"))}); printf '%d|%s' "\${#standby_cmd[@]}" "\${standby_cmd[2]}"`,
        ],
        { encoding: "utf8" },
      )
      expect(parsedCmd.status).toBe(0)
      expect(parsedCmd.stderr).toBe("")
      expect(parsedCmd.stdout).toBe(`3|${multilineCmd[2]}`)

      const claim2 = Bun.spawn(["bash", launchPath, "--claim"], {
        stdin: Buffer.from("{}"),
        env: { ...process.env, SBX_RUN_DIR: cRun, SBX_NITRO_DIR: cNitro, SBX_SNAPSHOT_DIR: cSnap },
        stdout: "pipe",
        stderr: "pipe",
      })
      expect(await claim2.exited).toBe(2)

      // 3. --restore with direct-restore.json: zero-sidecar cache hit and standby direct_s3 miss + POST /warm.
      const mkArchive = (name: string, relDir: string, fileName: string, body: string) => {
        const src = join(dir, `src-${name}`)
        mkdirSync(join(src, relDir), { recursive: true })
        writeFileSync(join(src, relDir, fileName), body)
        const out = join(dir, `${name}.tar.zst`)
        expect(spawnSync("bash", ["-c", `tar --numeric-owner -cf - -C ${JSON.stringify(src)} ${relDir} | zstd -q -1 -o ${JSON.stringify(out)}`]).status).toBe(0)
        return readFileSync(out)
      }
      const baseBlob = mkArchive("base", "upper", "base.txt", "direct-base\n")
      const deltaBlob = mkArchive("delta", "upper", "delta.txt", "direct-delta\n")

      let baseCacheMiss = false
      let deltaCacheMiss = false
      let s3Hits = 0
      const warmPosts: Array<{ path: string; body: string }> = []
      const srv = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        async fetch(req) {
          const url = new URL(req.url)
          if (url.pathname === "/health") return new Response("ok\n")
          if (url.pathname === "/blobs/base.tar.zst") return baseCacheMiss ? new Response("miss", { status: 404 }) : new Response(baseBlob)
          if (url.pathname === "/blobs/delta.tar.zst") return deltaCacheMiss ? new Response("miss", { status: 404 }) : new Response(deltaBlob)
          if (url.pathname === "/s3/base.tar.zst") {
            s3Hits += 1
            return new Response(baseBlob)
          }
          if (url.pathname === "/s3/delta.tar.zst") {
            s3Hits += 1
            return new Response(deltaBlob)
          }
          if (url.pathname.startsWith("/warm/")) {
            warmPosts.push({ path: url.pathname, body: await req.text() })
            return new Response("accepted", { status: 202 })
          }
          return new Response("unexpected", { status: 500 })
        },
      })
      try {
        const origin = `http://127.0.0.1:${srv.port}`
        const directJson = join(dir, "direct.json")
        const restoreJson = join(dir, "restore.json")
        const tok = join(dir, "tok")
        writeFileSync(tok, "t")
        writeFileSync(restoreJson, JSON.stringify({ base: { compression: "zstd" }, delta: { compression: "zstd" } }))
        writeFileSync(
          directJson,
          JSON.stringify({
            base: {
              compression: "zstd",
              sizeBytes: baseBlob.length,
              cacheUrl: `${origin}/blobs/base.tar.zst`,
              s3Url: `${origin}/s3/base.tar.zst`,
              cacheWarmUrl: `${origin}/warm/base.tar.zst`,
            },
            delta: {
              compression: "zstd",
              sizeBytes: deltaBlob.length,
              cacheUrl: `${origin}/blobs/delta.tar.zst`,
              s3Url: `${origin}/s3/delta.tar.zst`,
              cacheWarmUrl: `${origin}/warm/delta.tar.zst`,
            },
          }),
        )

        const { ensureSbxNfsBin } = require("./helpers/daemon-bin.ts") as typeof import("./helpers/daemon-bin.ts")
        const nfsBin = ensureSbxNfsBin()
        if (!nfsBin) return
        const hitDisk = join(dir, "disk-hit")
        const pHit = Bun.spawn(["bash", launchPath, "--restore", hitDisk, restoreJson, "", tok, nfsBin, directJson], {
          env: { ...process.env, SBX_RUN_DIR: join(dir, "no-standby-run") },
          stderr: "pipe",
          stdout: "pipe",
        })
        const [cHit, eHit] = await Promise.all([pHit.exited, new Response(pHit.stderr).text()])
        expect({ cHit, eHit }).toMatchObject({ cHit: 0 })
        expect(eHit).toContain("mode=cache")
        expect(s3Hits).toBe(0)
        expect(readFileSync(join(hitDisk, "base/upper/base.txt"), "utf8")).toBe("direct-base\n")
        expect(readFileSync(join(hitDisk, "upper/delta.txt"), "utf8")).toBe("direct-delta\n")

        // Mixed cache hit/miss on non-standby run: base stays in cache while delta falls back to direct S3.
        deltaCacheMiss = true
        const mixedDisk = join(dir, "disk-mixed")
        const pMixed = Bun.spawn(["bash", launchPath, "--restore", mixedDisk, restoreJson, "http://127.0.0.1:9", tok, nfsBin, directJson], {
          env: { ...process.env, SBX_RUN_DIR: join(dir, "no-standby-run-2") },
          stderr: "pipe",
          stdout: "pipe",
        })
        const [cMixed, eMixed] = await Promise.all([pMixed.exited, new Response(pMixed.stderr).text()])
        expect({ cMixed, eMixed }).toMatchObject({ cMixed: 0 })
        expect(eMixed).toContain("part=base mode=cache")
        expect(eMixed).toContain("part=delta mode=direct_single")
        expect(s3Hits).toBe(1)
        expect(readFileSync(join(mixedDisk, "base/upper/base.txt"), "utf8")).toBe("direct-base\n")
        expect(readFileSync(join(mixedDisk, "upper/delta.txt"), "utf8")).toBe("direct-delta\n")
        for (let i = 0; i < 50 && warmPosts.length < 1; i++) await new Promise((r) => setTimeout(r, 20))
        expect(warmPosts.map((w) => JSON.parse(w.body).url)).toEqual([`${origin}/s3/delta.tar.zst`])

        s3Hits = 0
        warmPosts.length = 0
        baseCacheMiss = true
        deltaCacheMiss = true
        const missDisk = join(dir, "disk-miss")
        const pMiss = Bun.spawn(["bash", launchPath, "--restore", missDisk, restoreJson, "", tok, nfsBin, directJson], {
          env: { ...process.env, SBX_RUN_DIR: cRun },
          stderr: "pipe",
          stdout: "pipe",
        })
        const [cMiss, eMiss] = await Promise.all([pMiss.exited, new Response(pMiss.stderr).text()])
        expect({ cMiss, eMiss }).toMatchObject({ cMiss: 0 })
        expect(eMiss).toContain("mode=direct_single")
        expect(s3Hits).toBe(2)
        expect(readFileSync(join(missDisk, "base/upper/base.txt"), "utf8")).toBe("direct-base\n")
        expect(readFileSync(join(missDisk, "upper/delta.txt"), "utf8")).toBe("direct-delta\n")
        for (let i = 0; i < 50 && warmPosts.length < 2; i++) await new Promise((r) => setTimeout(r, 20))
        expect(warmPosts.length).toBe(2)
        expect(warmPosts.map((w) => JSON.parse(w.body).url).sort()).toEqual([`${origin}/s3/base.tar.zst`, `${origin}/s3/delta.tar.zst`])
      } finally {
        srv.stop(true)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("sbx reserve --warm validates disk/flags, builds standby pods, excludes claimed pods from reserve rm", async () => {
    const fake = fakeNitro()
    const { createAwsServices } = await import("../src/providers/nitro/aws.ts")
    const makeHarness = (extra: NitroOptions = {}) => {
      const opts = resolveNitroOptions({ ...REGION, reserve: 4, ...extra })
      const aws = createAwsServices(opts, fake.transport)
      const images = createImageBuilder(opts, aws, fake.transport)
      const cluster = createCluster(opts, aws, images, fake.transport)
      const held = createReservations(opts, cluster, images, fake.transport)
      const commands = reserveCommands(opts, held)
      const ctx = {
        profile: { name: "work", flags: "-p work" },
        settings: { cpu: 2, memoryMiB: 4096 },
        imageSpec: () => IMAGE,
        companionSpecs: async () => ({ sidecarImages: [], hasEgress: true }),
        say: () => {},
      }
      const runCmd = async (name: string, values: Record<string, string | boolean>) => {
        const printed: string[] = []
        const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
        try {
          await commands.find((c) => c.name === name)!.run(ctx as never, { values, positionals: [] })
        } finally {
          log.mockRestore()
        }
        return printed.at(-1) ?? ""
      }
      return { runCmd }
    }

    const ebsHarness = makeHarness({ disk: "ebs" })
    await expect(ebsHarness.runCmd("reserve", { count: "1", warm: true })).rejects.toThrow('disk = "ephemeral"')

    const ephHarness = makeHarness()
    await expect(ephHarness.runCmd("reserve", { count: "1", warm: true, "no-image": true })).rejects.toThrow("--no-image")

    const regJson = JSON.parse(await ephHarness.runCmd("reserve", { count: "1", "no-image": true, json: true }))
    expect(regJson.warm).toBeUndefined()

    const warmJson = JSON.parse(await ephHarness.runCmd("reserve", { count: "2", ttl: "1h", warm: true, wait: true, json: true }))
    expect(warmJson).toMatchObject({ warm: true, slots: 2, ready: 2, cpu: 2, memoryMiB: 4096 })

    const cmNames = fake.names("configmap").filter((n) => n.startsWith("sbx-runtime-"))
    expect(cmNames).toHaveLength(1)
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.metadata.labels["sbxctl.dev/role"]).toBe("standby")
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.spec.priorityClassName).toBeUndefined()
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.spec.containers[0].command).toEqual([
      "bash",
      "/run/sbx-runtime/launch.sh",
      "--standby",
      "3600",
      "30",
    ])
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.metadata.annotations["sandbox.amazonaws.com/ingress-bandwidth"]).toBe("2G")

    const listed = JSON.parse(await ephHarness.runCmd("reserve ls", { json: true }))
    expect(listed.reservations.find((r: any) => r.id === warmJson.id)).toMatchObject({ warm: true, slots: 2 })

    // Simulate claiming slot 1 by changing role -> sandbox; reserve rm must leave it untouched.
    fake.the("pod", `warm-${warmJson.id}-1`)!.metadata.labels["sbxctl.dev/role"] = "sandbox"
    fake.the("pod", `warm-${warmJson.id}-1`)!.metadata.labels["sbxctl.dev/sandbox"] = "sbx-api"
    const rmJson = JSON.parse(await ephHarness.runCmd("reserve rm", { json: true, all: true }))
    expect(rmJson.removed).toContain(warmJson.id)
    expect(fake.the("pod", `warm-${warmJson.id}-1`)).toBeDefined()
    expect(fake.the("pod", `warm-${warmJson.id}-2`)).toBeUndefined()
  })

  test("cluster.create atomically claims matching standby pod on 409 retry, excludes snapshot from companions, enforces NameInUse, and stop removes all", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-claim-cluster-"))
    const ca = generateEphemeralCa("claim-cluster-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const standbyCfgHash = STANDBY_CFG_HASH
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)

    const mkStandby = (name: string, ts: string) => ({
      kind: "Pod",
      metadata: {
        name,
        namespace: "sbx",
        resourceVersion: "5",
        creationTimestamp: ts,
        labels: {
          "sbxctl.dev/app": "sbx",
          "sbxctl.dev/role": "standby",
          "sbxctl.dev/image-hash": imgHash,
          "sbxctl.dev/arch": "arm64",
          "sbxctl.dev/cpu": "2",
          "sbxctl.dev/mem": "4096",
          "sbxctl.dev/disk-gib": "30",
          "sbxctl.dev/standby-cfg": standbyCfgHash,
        },
        annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
      },
      spec: { activeDeadlineSeconds: 90000, nodeName: "node-a" },
      status: { phase: "Running", podIP: "10.0.0.21", startTime: ts, containerStatuses: [{ ready: true, state: { running: {} } }] },
    })

    const nowMs = Date.now()
    const objects = new Map<string, Record<string, any>>([
      ["services/sbx/sbx-blob-cache", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" }, spec: { clusterIP: "172.20.8.8" } }],
      ["secrets/sbx/sbx-blob-cache-auth", { kind: "Secret", metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" }, data: { token: Buffer.from("cache-hmac-secret").toString("base64") } }],
      ["pods/sbx/warm-aa-2", mkStandby("warm-aa-2", new Date(nowMs - 1000).toISOString())],
      ["pods/sbx/warm-aa-1", mkStandby("warm-aa-1", new Date(nowMs - 2000).toISOString())],
    ])
    const seededClaim = seedMap(objects, "node-a", { withBlobCache: false })
    let rv = 20
    let svcSeq = 10
    let patchAttempts = 0
    let allowWarm2 = false
    const execCalls: Array<{ pod: string; command: ReadonlyArray<string>; stdin?: string }> = []

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNs = parts[2] === "namespaces" && parts.length >= 5
        const nsName = isNs ? parts[3]! : ""
        const plural = isNs ? (parts[4] ?? "") : (parts[2] ?? "")
        const name = isNs ? parts[5] : parts[3]
        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          return new Response(new ReadableStream({ start() {} }), { status: 200 })
        }
        if (req.method === "GET" && !name) {
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          const prefix = isNs ? `${plural}/${nsName}/` : `${plural}//`
          const items = [...objects.entries()]
            .filter(([k, o]) => k.startsWith(prefix) && sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv))
            .map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (req.method === "GET" && name) {
          const k = plural === "namespaces" ? `namespace//${name}` : `${plural}/${isNs ? nsName : ""}/${name}`
          const found = objects.get(k)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${plural}/${nsName}/${obj.metadata.name}`
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.9.${++svcSeq}`
          if (plural === "pods") obj.status = { phase: "Pending", containerStatuses: [] }
          objects.set(k, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "PATCH") {
          patchAttempts += 1
          if (name === "warm-aa-2" && !allowWarm2) {
            return Response.json({ status: "Failure", reason: "Conflict", message: "test mismatch" }, 409)
          }
          const cur = objects.get(`${plural}/${nsName}/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const ops = JSON.parse(await req.text()) as Array<{ op: string; path: string; value?: any }>
          for (const op of ops) {
            if (op.op === "replace" || op.op === "add") {
              if (op.path.startsWith("/metadata/labels/")) {
                const lk = op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")
                cur.metadata.labels[lk] = op.value
              } else if (op.path.startsWith("/metadata/annotations/")) {
                const ak = op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")
                cur.metadata.annotations[ak] = op.value
              }
            }
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (req.method === "DELETE") {
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          for (const [k, o] of [...objects.entries()]) {
            if (!k.startsWith(`${plural}/${nsName}/`)) continue
            if (name ? o.metadata.name === name : sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv)) {
              objects.delete(k)
            }
          }
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    const clusterName = `claim-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const fake = fakeNitro()
      fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      const transport: NitroTransport = {
        ...fake.transport,
        sleep: async () => {},
        sharedProxyClient: seededClaim.sharedProxyClient,
        agentClient: seededClaim.agentClient,
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIACLAIM", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          }
          return fake.transport.exec(cmd, args)
        },
        execWs: async (url, opts) => {
          const u = new URL(url)
          const podName = u.pathname.split("/").filter(Boolean)[5]!
          const command = u.searchParams.getAll("command")
          execCalls.push({ pod: podName, command, ...(opts?.stdin !== undefined ? { stdin: typeof opts.stdin === "string" ? opts.stdin : Buffer.from(opts.stdin).toString("utf8") } : {}) })
          return { code: 0, stdout: "", stderr: "" }
        },
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
          if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
          if (url.includes("/snapshots/snap-wake1.json")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () =>
                JSON.stringify({
                  version: 2,
                  kind: "base",
                  id: "snap-wake1",
                  image: imgUri,
                  arch: "arm64",
                  compression: "zstd",
                  dataKey: "snapshots/snap-wake1.tar.zst",
                  sizeBytes: 1234,
                  nfsAbi: SBX_NFS_ABI,
                  sandbox: "sbx-api",
                  createdAt: new Date().toISOString(),
                }),
              body: null,
            }
          }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const made = await create(service)
      expect(patchAttempts).toBe(2)
      expect(made.id).toStartWith("nitro:pod:warm-aa-1:")
      expect(made.awaitSidecars).toBeUndefined()
      expect(execCalls).toHaveLength(1)
      expect(execCalls[0]!.pod).toBe("warm-aa-1")
      expect(execCalls[0]!.command).toEqual(["bash", "/run/sbx-runtime/launch.sh", "--claim"])
      const sent = JSON.parse(execCalls[0]!.stdin!)
      expect(sent.env).toEqual({ GIT_TERMINAL_PROMPT: "0" })
      expect(sent.command).toEqual(["bash", "-c", "echo runner"])
      expect(sent.snapshotUrl).toBe("http://172.20.8.10:8080")
      expect([...seededClaim.sessions.values()].some((s) => s.payload.podName === "warm-aa-1")).toBe(true)

      const snapOut = await go(made.snapshot)
      expect(snapOut).toStartWith("nitro:s3:warm-aa-1-")
      const snapExec = execCalls.find((c) => c.command.includes("--snapshot"))
      expect(snapExec?.pod).toBe("warm-aa-1")
      expect(snapExec?.command).toEqual(["bash", "/run/sbx-nitro/launch.sh", "--snapshot", snapOut.replace(/^nitro:s3:/, "")])

      // NameInUse rejects a second create() for the same sandbox name even though pod name is warm-aa-1.
      const dup = await Effect.runPromiseExit(service.create(request(), { announceBuild: () => {} }))
      expect(Exit.isFailure(dup) && Cause.squash(dup.cause) instanceof NameInUse).toBe(true)

      await go(made.terminate)
      expect(objects.has("pods/sbx/warm-aa-1")).toBe(false)
      expect(objects.has("pods/sbx/warm-aa-2")).toBe(true)

      // Waking from an S3 snapshot claims warm-aa-2 and populates signed directRestoreJson.
      allowWarm2 = true
      const woken = await create(service, { image: { snapshot: s3SnapshotId("snap-wake1") } })
      expect(woken.id).toStartWith("nitro:pod:warm-aa-2:")
      const wakeClaim = JSON.parse(execCalls.find((c) => c.pod === "warm-aa-2" && c.command.includes("--claim"))!.stdin!)
      const direct = JSON.parse(wakeClaim.directRestoreJson)
      expect(direct.base.compression).toBe("zstd")
      expect(direct.base.cacheUrl).toMatch(/^http:\/\/172\.20\.8\.8:8081\/blobs\/snapshots\/snap-wake1\.tar\.zst\?exp=/)
      expect(direct.base.s3Url).toContain("X-Amz-Signature=")
      expect(direct.base.cacheWarmUrl).toMatch(/^http:\/\/172\.20\.8\.8:8081\/warm\/snapshots\/snap-wake1\.tar\.zst\?exp=/)
      await go(woken.terminate)
      expect(objects.has("pods/sbx/warm-aa-2")).toBe(false)
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe("PR 5: shared proxies, direct agent, cold-agent, rollback, #76, #84, and 852c96a", () => {
  const makePr5Harness = async (opts: { readonly deferPatch?: boolean; readonly podStartsPending?: boolean; readonly sharedNamespace?: string } = {}) => {
    const fake = fakeNitro()
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)

    const [blobCacheKey, adminKey, snapAdminKey, agentMasterKey] = [randomBytes(32).toString("hex"), randomBytes(32).toString("hex"), randomBytes(32).toString("hex"), randomBytes(32).toString("hex")]
    const edgeCa = generateEphemeralCa("profile-edge-ca")
    const secretsByName = new Map<string, Record<string, string>>([
      ["sbx-edge-ca", { SBX_CA_CERT: edgeCa.caCert, SBX_CA_KEY: edgeCa.caKey }],
      ["sbx-github-cole", { SBX_GH_TOKEN_COLE: "ghp_cole_initial", SBX_GH_LOGIN_COLE: "cole" }],
      ["egress-api", { API_KEY: "sk-live-secret" }],
    ])

    let patchGateResolve: (() => void) | null = null
    let patchGatePromise: Promise<void> | null = opts.deferPatch ? new Promise<void>((res) => (patchGateResolve = res)) : null
    let [failPatchNext, returnDeletingOnPatch, failProxyAuthOnce, failDelete401Once] = [false, false, false, false]
    const ns = opts.sharedNamespace ?? "sbx"

    const srv = createFakeK8sServer({
      initialNodes: [mkNode("node-w2", { cpu: "64", memory: "128Gi", zone: "us-west-2a", internalIp: "10.0.2.10", images: [imgUri] })],
      newPodPhase: opts.podStartsPending ? "Pending" : "Running",
      newPodNodeName: "node-w2",
      onPatchPod: async (_name, _ops, cur) => {
        if (patchGatePromise) await patchGatePromise
        if (failPatchNext) { failPatchNext = false; return Response.json({ status: "Failure", reason: "InternalError", message: "simulated patch failure" }, { status: 500 }) }
        if (returnDeletingOnPatch && cur) cur.metadata.deletionTimestamp = new Date().toISOString()
        return null
      },
      onDeletePod: (name) => (stubs.orderEvents.push(`k8s:delete:${name}`), null),
    })
    const seeded = seedSharedProxiesOnFakeK8s(srv, { namespace: ns, nodeNames: ["node-w2"], adminKey, snapshotAdminKey: snapAdminKey, agentMasterKey, blobCacheKey })

    const claimHandlers: Array<(target: AgentTarget, payload: Record<string, unknown>, onLine: (l: string) => void, signal?: AbortSignal) => Promise<AgentClaimStreamResult>> = []
    const rollbackHandlers: Array<(target: AgentTarget, payload: Record<string, unknown>, onLine?: (l: string) => void) => Promise<AgentClaimStreamResult>> = []
    let onAgentExec: ((target: AgentTarget, req: any) => Promise<AgentExecResult>) | null = null
    const emitReady = async (prefix: string, ip: string, pairPath: string, onLine?: (l: string) => void) => {
      onLine?.(`S:${prefix}`); onLine?.(`E:ts:ip=${ip}`); onLine?.(`P:https://pair.example/${pairPath}`); onLine?.("S:ready")
    }
    const stubs = makeStubProxyAndAgentClients(srv, {
      onPutSession: async () => { if (failProxyAuthOnce) { failProxyAuthOnce = false; throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct") } },
      onDeleteSession: async () => { if (failDelete401Once) { failDelete401Once = false; stubs.orderEvents.push("proxy:delete:401"); throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct") } },
      onClaimStream: async (t, p, onLine, s) => {
        const custom = claimHandlers.shift()
        return custom ? custom(t, p, onLine, s) : { status: 200, topology: "direct", done: emitReady("booting", "100.64.0.9", "abc", onLine) }
      },
      onRollbackStream: async (t, p, onLine) => {
        const custom = rollbackHandlers.shift()
        return custom ? custom(t, p, onLine) : { status: 200, topology: "direct", done: emitReady("restoring", "100.64.0.9", "rb", onLine) }
      },
      onExec: async (t, req) => onAgentExec ? onAgentExec(t, req) : { code: 0, stdout: `agent:${req.cmd.join(" ")}`, stderr: "" },
    })
    delete (stubs.agentClient as any).claimWithSession

    const wsExecCalls: Array<{ pod: string; command: ReadonlyArray<string>; stdin?: string }> = []
    const wsPortForwardCalls: number[] = []
    const clusterName = `pr5-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    const transport = makeK8sTransport(srv, fake, {
      sharedProxyClient: stubs.sharedProxyClient,
      agentClient: stubs.agentClient,
      execWs: async (url, execOpts) => {
        const u = new URL(url)
        const command = u.searchParams.getAll("command")
        wsExecCalls.push({ pod: u.pathname.split("/").filter(Boolean)[5]!, command, ...(execOpts?.stdin !== undefined ? { stdin: typeof execOpts.stdin === "string" ? execOpts.stdin : Buffer.from(execOpts.stdin).toString("utf8") } : {}) })
        const out = command.includes("--stream") ? "S:booting\nS:ready\n" : ""
        if (out) execOpts?.onStdout?.(out)
        return { code: 0, stdout: out, stderr: "" }
      },
      portForwardWs: async () => (wsPortForwardCalls.push(1), { localPort: 45555 }),
      onAwsFetch: async (url, init) => {
        if (url.startsWith("https://sts.") || url.startsWith("https://eks.") || (url.startsWith("https://s3.") && url.includes("?location"))) return null
        if (url.startsWith("https://secretsmanager.")) {
          const { SecretId } = JSON.parse(String(init?.body ?? "{}")) as { SecretId?: string }
          const sec = secretsByName.get((SecretId ?? "").replace(/^sbx\/secret\//, ""))
          return sec
            ? { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify(sec) }), body: null }
            : { status: 404, headers: new Headers(), text: async () => JSON.stringify({ __type: "ResourceNotFoundException" }), body: null }
        }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
    })

    const fullEdgeEgressSpec: SandboxSpec = {
      env: { AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00", AWS_SECRET_ACCESS_KEY: "placeholder", GIT_TERMINAL_PROMPT: "0" },
      sidecars: [{
        name: "edge",
        image: { base: "debian:bookworm-slim", steps: [{ id: "edge-step", order: 1, commands: ["RUN echo edge"] }] },
        command: ["python3", "/opt/sbx/edge.py"],
        env: { SBX_INTERCEPT: "amazonaws.com,github.com", SBX_GITHUB_DOMAINS: "github.com,githubusercontent.com", AWS_REGION: "us-west-2", AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/sbx-edge-role" },
        secrets: ["sbx-edge-ca", "sbx-github-cole"], identityToken: true, memoryMiB: 512, ports: [443],
      }],
      egress: [{ domain: "api.anthropic.com", secret: "egress-api", headers: { "x-api-key": "$API_KEY" } }],
    }

    return {
      fake, srv, imgUri, imgHash, runtimeCfgHash: STANDBY_CFG_HASH, transport, clusterName, fullEdgeEgressSpec,
      shared: {
        adminKey, agentMasterKey, blobCacheKey, blobCacheIp: srv.pods.get("sbx-blob-cache-node-w2")!.status.podIP as string,
        egressCaHash: seeded.egressCaHash, edgeSvcIp: seeded.edgeSvcIp, egressSvcIp: seeded.egressSvcIp, snapshotSvcIp: seeded.snapshotSvcIp,
        nodeProxyPod: srv.pods.get("sbx-node-proxy-node-w2")!, snapshotProxyPod: srv.pods.get("sbx-snapshot-proxy-node-w2")!,
      },
      orderEvents: stubs.orderEvents, proxyCalls: stubs.proxyCalls, agentCalls: stubs.agentCalls,
      claimHandlers, rollbackHandlers, wsExecCalls, wsPortForwardCalls,
      emitPodWatchEvent: (type: "ADDED" | "MODIFIED" | "DELETED", obj: Record<string, any>) => srv.emitWatchEvent("pod", type, obj),
      releasePatch: () => { patchGateResolve?.(); patchGatePromise = null },
      setFailPatchNext: (v: boolean) => { failPatchNext = v },
      setReturnDeletingOnPatch: (v: boolean) => { returnDeletingOnPatch = v },
      setFailProxyAuthOnce: (v: boolean) => { failProxyAuthOnce = v },
      setFailDelete401Once: (v: boolean) => { failDelete401Once = v },
      setOnAgentExec: (fn: typeof onAgentExec) => { onAgentExec = fn },
      cleanup: () => {
        srv.stop(); setInProcessNitroScheduler(null)
        for (const ext of [".kubeconfig", ".token", ".shared-proxies.json", ".blob-cache.json"]) rmSync(`${ownPrefix}${ext}`, { force: true })
      },
    }
  }

  type Pr5Harness = Awaited<ReturnType<typeof makePr5Harness>>
  /** A standby pod that came meanwhile: there once the scheduler has seen it, however slow the machine is. */
  const addPr5Standby = async (h: Pr5Harness, reg: NitroSchedulerRegistry, pod: Record<string, any>) => {
    const name = String(pod.metadata.name)
    h.srv.pods.set(name, pod)
    h.emitPodWatchEvent("ADDED", pod)
    await waitUntil(() => reg.getPod(`us-west-2:${h.clusterName}:sbx`, name) !== undefined, 10_000, 5)
  }
  const mkPr5Standby = (h: Pr5Harness, name: string, ip: string, nonce: string, ts = new Date().toISOString()) =>
    mkStandbyPod(name, {
      image: h.imgUri, imageHash: h.imgHash, standbyCfgHash: h.runtimeCfgHash, nodeName: "node-w2", podIP: ip, resourceVersion: "50",
      creationTimestamp: ts, startTime: ts, activeDeadlineSeconds: 90000, expires: new Date(Date.now() + 300_000).toISOString(), annotations: { [AGENT_NONCE_ANN]: nonce },
    })
  const pr5Req = (h: Pr5Harness, name: string, bundleB64: string, extra: Partial<CreateRequest> = {}): CreateRequest => ({
    name, image: { spec: IMAGE }, cpu: 2, memoryMiB: 4096, timeoutSeconds: 3600, command: ["sleep", "infinity"], spec: h.fullEdgeEgressSpec, getCompactBundle: async () => bundleB64, ...extra,
  })
  const provideSvc = (h: Pr5Harness, transport = h.transport) =>
    Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport }).layer)))
  const slowClaimHandler = async (_t: AgentTarget, _p: Record<string, unknown>, onLine: (l: string) => void, signal?: AbortSignal): Promise<AgentClaimStreamResult> => ({
    status: 200, topology: "direct", done: (async () => { onLine("S:booting"); await Bun.sleep(40); if (!signal?.aborted) onLine("S:ready") })(),
  })

  test("refuses create() explicitly when direct k8s or required shared proxies are missing and releases standby lease", async () => {
    const fakeNoK8s = fakeNitro()
    const svcNoK8s = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(REGION, { transport: fakeNoK8s.kubectlTransport }).layer)))
    await expect(Effect.runPromise(svcNoK8s.create(request(), { announceBuild: () => {} }))).rejects.toThrow(/requires direct EKS HTTPS access/)

    const h = await makePr5Harness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      h.srv.pods.set("warm-leak-guard", mkPr5Standby(h, "warm-leak-guard", "10.77.2.199", "nonce-lg"))
      h.srv.others.delete("secrets/sbx/sbx-agent-master")
      const service = await provideSvc(h)
      await expect(Effect.runPromise(service.create(request(), { announceBuild: () => {} }))).rejects.toThrow(/shared Nitro proxies/)
      expect(reg.snapshotState(`us-west-2:${h.clusterName}:sbx`)?.standbyLeases).toEqual([])
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("warm-standby + AgentClient: 0 blocking EKS calls, 409 retry, async PATCH off hot path, find/alive while gated, S4 pre-delete, and C2 race", async () => {
    const h = await makePr5Harness({ deferPatch: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const now = Date.now()
      h.srv.pods.set("warm-w2-2", mkPr5Standby(h, "warm-w2-2", "10.77.2.202", "nonce-w2-2", new Date(now - 1000).toISOString()))
      h.srv.pods.set("warm-w2-1", mkPr5Standby(h, "warm-w2-1", "10.77.2.201", "nonce-w2-1", new Date(now - 2000).toISOString()))

      const service = await provideSvc(h)
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const awsSvc = createAwsServices(cfg, h.transport)
      const cluster = createCluster(cfg, awsSvc, createImageBuilder(cfg, awsSvc, h.transport), h.transport)
      await cluster.loadSharedProxyInfo()

      h.claimHandlers.push(async () => ({ status: 409, topology: "direct" }))
      h.claimHandlers.push(async (_t, _p, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          onLine("E:ts:ip=100.64.0.7")
          onLine("P:https://pair.example/xyz")
          onLine("S:ready")
        })(),
      }))

      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      reg.updateSnapshot(clusterKey, [...h.srv.nodes.values()], [...h.srv.pods.values()])
      const reqBefore = h.srv.requests.length

      const created = await Effect.runPromise(service.create(pr5Req(h, "sbx-fast", "H4sIAAAAAAAA/warm-bundle", { command: ["bash", "-c", "echo hi"] }), { announceBuild: () => {} }))
      expect(created.id).toStartWith("nitro:pod:warm-w2-1:")
      expect(created.bundleDelivered).toBe(true)
      expect(h.srv.requests.slice(reqBefore).filter((c) => c.method === "POST")).toEqual([])
      const claims = h.agentCalls.filter((c) => c.op === "claimStream")
      expect(claims).toHaveLength(2)
      expect(claims[1]!.target.podToken).toBe(derivePodAgentToken(h.shared.agentMasterKey, "sbx", "warm-w2-1", "nonce-w2-1").podToken)
      expect(claims[1]!.payload.env.AWS_ACCESS_KEY_ID).toMatch(/^AKIASBX[A-Z2-7]{13}$/)

      // streamBoot, find(), and alive() succeed while async K8s PATCH is still gated!
      const seenLines: string[] = []
      expect((await Effect.runPromise(created.streamBoot!("", (l) => seenLines.push(l)))).ok).toBe(true)
      expect(seenLines).toEqual(["S:booting", "E:ts:ip=100.64.0.7", "P:https://pair.example/xyz", "S:ready"])
      expect(await Effect.runPromise(service.find(created.id))).not.toBeNull()
      expect(await Effect.runPromise(created.alive)).toBe(true)

      h.releasePatch()
      await waitUntil(() => h.srv.pods.get("warm-w2-1")?.metadata?.labels?.["sbxctl.dev/role"] === "sandbox")
      expect(h.srv.pods.get("warm-w2-1")!.metadata.labels["sbxctl.dev/sandbox"]).toBe("sbx-fast")
      expect(h.srv.pods.get("warm-w2-1")!.metadata.annotations[SHARED_PROXY_ANN]).toBe("1")

      // S4: terminate retries 401 and deletes proxy sessions BEFORE single DELETE /pods/warm-w2-1!
      h.orderEvents.length = 0
      h.setFailDelete401Once(true)
      await Effect.runPromise(created.terminate)
      const k8sDelIdx = h.orderEvents.indexOf("k8s:delete:warm-w2-1")
      expect(h.orderEvents[0]).toBe("proxy:delete:401")
      expect(h.orderEvents.slice(0, k8sDelIdx).some((e) => e.startsWith("proxy:delete:8"))).toBe(true)
      expect(k8sDelIdx).toBeGreaterThan(0)

      // Mid-boot PATCH failure rejects streamBoot & deletes the pod cleanly.
      h.srv.pods.delete("warm-w2-2")
      reg.removePod(clusterKey, "warm-w2-2")
      const w3 = mkPr5Standby(h, "warm-w2-3", "10.77.2.203", "nonce-w2-3")
      await addPr5Standby(h, reg, w3)
      h.claimHandlers.push(slowClaimHandler)
      h.setFailPatchNext(true)
      const failing = await Effect.runPromise(service.create(pr5Req(h, "sbx-patch-fail", "H4sIAAAAAAAA/fail"), { announceBuild: () => {} }))
      expect(failing.id).toStartWith("nitro:pod:warm-w2-3:")
      await expect(Effect.runPromise(failing.streamBoot!("", () => {}))).rejects.toThrow(/updating claimed standby pod/)
      await waitUntil(() => !h.srv.pods.has("warm-w2-3"))
      expect(h.srv.pods.has("warm-w2-3")).toBe(false)

      // C2: deleting pod (deletionTimestamp set during claim PATCH) refuses streamBoot and cleans up!
      const wDel = mkPr5Standby(h, "warm-w2-del", "10.77.2.204", "nonce-w2-del")
      await addPr5Standby(h, reg, wDel)
      h.claimHandlers.push(slowClaimHandler)
      h.setReturnDeletingOnPatch(true)
      const deletingInst = await Effect.runPromise(service.create(pr5Req(h, "sbx-c2-del", "H4sIAAAAAAAA/c2"), { announceBuild: () => {} }))
      await expect(Effect.runPromise(deletingInst.streamBoot!("", () => {}))).rejects.toThrow(/terminating/)
      await waitUntil(() => !h.srv.pods.has("warm-w2-del"))
      expect(h.srv.pods.has("warm-w2-del")).toBe(false)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("cold --cold-agent + #76: single POST, 0 WATCH, ephemeral-storage+2Gi, unpackedBytes in session/directRestore, and exitSnapshot no-PVC guard", async () => {
    const h = await makePr5Harness({ podStartsPending: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const snapId = "snap-76-unpacked"
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${snapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ version: 2, kind: "base", id: snapId, image: h.imgUri, arch: "arm64", compression: "zstd", dataKey: "snapshots/snap-76.tar.zst", sizeBytes: 1024, unpackedBytes: 2_147_483_648, createdAt: new Date().toISOString() }), body: null }
          }
          return origFetch(url, init)
        },
      }
      const service = await provideSvc(h, transport)

      h.claimHandlers.push(async () => { throw new AgentUnavailableError("agent claim unavailable (HTTP 503): starting") })
      h.claimHandlers.push(async (_t, _p, onLine) => ({ status: 200, topology: "direct", done: (async () => onLine("S:ready"))() }))

      const createP = Effect.runPromise(service.create(pr5Req(h, "sbx-cold-76", "H4sIAAAAAAAA/cold", { image: { snapshot: s3SnapshotId(snapId) }, command: ["bash", "-c", "echo hi"] }), { announceBuild: () => {} }))
      await waitUntil(() => h.srv.pods.has("sbx-cold-76"))
      const coldPod = h.srv.pods.get("sbx-cold-76")!
      coldPod.spec.nodeName = "node-w2"
      coldPod.status = { phase: "Running", podIP: "10.77.2.55", containerStatuses: [{ ready: true, state: { running: {} } }] }
      h.emitPodWatchEvent("MODIFIED", coldPod)

      const created = await createP
      expect(coldPod.spec.containers[0].resources.requests["ephemeral-storage"]).toBe("32Gi")
      expect(h.srv.requests.filter((r) => r.path.endsWith("/pods") && r.query.includes("fieldSelector=metadata.name"))).toEqual([])
      expect(h.proxyCalls.find((c) => c.op === "put" && c.target.port === 8081)!.body.restoreBase.unpackedBytes).toBe(2_147_483_648)
      const direct = JSON.parse(String(h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!.payload.directRestoreJson))
      expect(direct.base.unpackedBytes).toBe(2_147_483_648)

      // Second cold create = literally 1 POST /pods!
      const reqBefore2 = h.srv.requests.length
      const create2P = Effect.runPromise(service.create(pr5Req(h, "sbx-cold-2", "H4sIAAAAAAAA/cold2"), { announceBuild: () => {} }))
      await waitUntil(() => h.srv.pods.has("sbx-cold-2"))
      const cold2 = h.srv.pods.get("sbx-cold-2")!
      cold2.spec.nodeName = "node-w2"
      cold2.status = { phase: "Running", podIP: "10.77.2.56", containerStatuses: [{ ready: true, state: { running: {} } }] }
      h.emitPodWatchEvent("MODIFIED", cold2)
      const created2 = await create2P
      expect(h.srv.requests.slice(reqBefore2).filter((c) => c.method === "POST").map((r) => ({ method: r.method, path: r.path, query: r.query }))).toEqual([
        { method: "POST", path: "/api/v1/namespaces/sbx/pods", query: "" },
      ])

      // #76: abandoned legacy PVC with matching BOOTED must NOT be returned when shared-proxy exited pod had no PVC mount!
      const boot = created.id.split(":").pop()!
      h.srv.others.set("persistentvolumeclaims/sbx/sbx-cold-76-disk", {
        kind: "PersistentVolumeClaim",
        metadata: { name: "sbx-cold-76-disk", namespace: "sbx", annotations: { "sbxctl.dev/booted": boot } },
      })
      coldPod.status.phase = "Succeeded"
      expect(await Effect.runPromise(service.exitSnapshot(created.id, { waitSeconds: 1 }))).toEqual({ none: "its pod stopped without leaving a snapshot in S3" })
      await Effect.runPromise(created2.terminate)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("direct exec, stopAndSnapshot blob report, openDirectTunnel, DaemonSet restart bulk re-sync, & Topology C fallback", async () => {
    const h = await makePr5Harness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const service = await provideSvc(h)
      h.setFailProxyAuthOnce(true)
      const created = await Effect.runPromise(service.create(pr5Req(h, "sbx-ops", "H4sIAAAAAAAA/ops"), { announceBuild: () => {} }))

      const reqBeforeExec = h.srv.requests.length
      h.wsExecCalls.length = 0
      expect((await Effect.runPromise(created.exec("echo hello"))).stdout).toBe("agent:bash -c echo hello")
      expect((await Effect.runPromise(service.directExec!(created.id, "uname -a")))?.stdout).toBe("agent:bash -c uname -a")
      expect(h.wsExecCalls).toHaveLength(0)
      expect(h.srv.requests.slice(reqBeforeExec)).toEqual([])

      h.setOnAgentExec(async () => ({ exitCode: 0, stdout: `${JSON.stringify({ localFlushedKeys: ["snapshots/wt-1.tar.zst"] })}\n`, stderr: "", topology: "direct" as const }))
      await Effect.runPromise(created.snapshot)
      expect(reg.findPeerBlobHost(`us-west-2:${h.clusterName}:sbx`, "snapshots/wt-1.tar.zst", "node-other", "sbx")?.podIp).toBe(h.shared.blobCacheIp)
      h.setOnAgentExec(null)

      const tun = await created.openDirectTunnel!(22)
      expect(tun).not.toBeNull()
      const rx = await new Promise<string>((r) => {
        tun!.onData((c) => r(Buffer.from(c).toString("utf8")))
        tun!.send(Buffer.from("ping"))
      })
      expect(rx).toBe("echo:ping")
      tun!.close()
      expect((await Effect.runPromise(created.connectToken(8080, "meta"))).url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)

      // DaemonSet restart triggers automatic POST /admin/sessions/bulk re-sync including admitted person `ada`!
      h.proxyCalls.length = 0
      const np2 = structuredClone(h.shared.nodeProxyPod)
      np2.metadata.uid = "uid-np-restarted"
      np2.status.podIP = "10.77.9.99"
      h.emitPodWatchEvent("MODIFIED", np2)
      const sp2 = structuredClone(h.shared.snapshotProxyPod)
      sp2.status.containerStatuses[0]!.restartCount = 1
      h.emitPodWatchEvent("MODIFIED", sp2)
      await waitUntil(() => h.proxyCalls.filter((c) => c.op === "bulk").length >= 2)
      const bulks = h.proxyCalls.filter((c) => c.op === "bulk")
      expect(bulks).toHaveLength(2)
      // The session goes back as it was made: the maker's credentials only (no one is added to it later).
      expect(bulks.find((b) => b.target.port === 8445)!.body[0].edge).toBeDefined()
      await Effect.runPromise(created.terminate)

      // Topology C AgentUnavailableError falls back cleanly to K8s WS `--claim --stream`.
      const tcPod = mkPr5Standby(h, "warm-topoc", "10.77.2.77", "nonce-tc")
      await addPr5Standby(h, reg, tcPod)
      h.claimHandlers.push(async () => { throw new AgentUnavailableError("gateway unreachable") })
      const tc = await Effect.runPromise(service.create(pr5Req(h, "sbx-topoc", "H4sIAAAAAAAA/tc"), { announceBuild: () => {} }))
      expect(tc.id).toStartWith("nitro:pod:warm-topoc:")
      expect(h.wsExecCalls[0]!.command).toEqual(["bash", "/run/sbx-runtime/launch.sh", "--claim", "--stream"])
      await Effect.runPromise(tc.terminate)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2: peerUrl signing in direct-restore.json and prewarmSnapshotBlobs direct -> portForward fallback", async () => {
    const h = await makePr5Harness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    const pfReceived: Array<{ path: string; body: Record<string, any> }> = []
    const pfServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        pfReceived.push({ path: `${u.pathname}${u.search}`, body: JSON.parse(await req.text()) })
        return Response.json({ status: "warming" }, { status: 202 })
      },
    })
    let pfOpened = 0
    let pfClosed = 0
    try {
      h.srv.nodes.set("node-peer", mkNode("node-peer", { zone: "us-west-2a", internalIp: "10.0.2.20" }))
      h.srv.pods.set("sbx-blob-cache-node-peer", {
        kind: "Pod",
        metadata: { name: "sbx-blob-cache-node-peer", namespace: "sbx", uid: "uid-bc-peer", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" } },
        spec: { nodeName: "node-peer" },
        status: { phase: "Running", podIP: "10.77.19.12", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }] },
      })
      h.srv.pods.set("warm-peer-1", mkPr5Standby(h, "warm-peer-1", "10.77.2.220", "nonce-p1"))

      const snapId = "snap-peer-delta-1"
      const manifest = {
        version: 2,
        kind: "delta",
        id: snapId,
        image: h.imgUri,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/delta-2.tar.zst",
        sizeBytes: 2048,
        base: { id: "base-1", dataKey: "snapshots/base-1.tar.zst", compression: "zstd", sizeBytes: 8192 },
        dockerKey: "snapshots/docker-2.tar.zst",
        dockerCompression: "zstd",
        dockerSizeBytes: 4096,
        createdAt: new Date().toISOString(),
      }
      const origFetch = h.transport.fetch!
      const directWarmUrls: string[] = []
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${snapId}.json`)) return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          if (url.startsWith(`http://${h.shared.blobCacheIp}:8081/warm/`)) throw new Error("ECONNREFUSED")
          if (url.startsWith("http://10.77.19.12:8081/warm/")) {
            directWarmUrls.push(url)
            return { status: 202, headers: new Headers(), text: async () => JSON.stringify({ status: "warming" }), body: null }
          }
          if (url.startsWith(`http://127.0.0.1:${pfServer.port}/`)) {
            const r = await fetch(url, { method: init?.method ?? "POST", headers: init?.headers, body: init?.body })
            return { status: r.status, headers: r.headers, text: () => r.text(), body: r.body }
          }
          return origFetch(url, init)
        },
        portForwardWs: async () => {
          pfOpened++
          return { localPort: pfServer.port!, close: () => { pfClosed++ } }
        },
      }
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      reg.report(clusterKey, { nodeName: "node-w2", blobs: ["snapshots/base-1.tar.zst"] })
      reg.report(clusterKey, { nodeName: "node-peer", blobs: ["snapshots/delta-2.tar.zst", "snapshots/docker-2.tar.zst"] })

      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const aws = createAwsServices(cfg, transport)
      const cluster = createCluster(cfg, aws, createImageBuilder(cfg, aws, transport), transport)
      const service = await provideSvc(h, transport)

      const inst = await Effect.runPromise(service.create(pr5Req(h, "sbx-peer", "H4sIAAAAAAAA/peer", { image: { snapshot: s3SnapshotId(snapId) } }), { announceBuild: () => {} }))
      const direct = JSON.parse(String(h.agentCalls.find((c) => c.op === "claimStream")!.payload.directRestoreJson))
      expect(direct.base.peerUrl).toBeUndefined()
      expect(String(direct.delta.peerUrl)).toContain("http://10.77.19.12:8081/blobs/snapshots/delta-2.tar.zst")
      expect(typeof direct.delta.peerSig).toBe("string")
      expect(String(direct.docker.peerUrl)).toContain("http://10.77.19.12:8081/blobs/snapshots/docker-2.tar.zst")
      await Effect.runPromise(inst.terminate)

      expect(await cluster.prewarmSnapshotBlobs(["snapshots/eks-pf-base.tar.zst", "snapshots/eks-pf-docker.tar.zst"], { pin: true })).toEqual({ warmed: 4, failed: 0 })
      expect(directWarmUrls).toHaveLength(2)
      expect(pfOpened).toBe(1)
      expect(pfClosed).toBe(1)
      expect(pfReceived).toHaveLength(2)
      // The two are sent at once, so either may arrive first.
      const base = pfReceived.find((r) => r.path.startsWith("/warm/snapshots/eks-pf-base.tar.zst?"))!
      expect(pfReceived.some((r) => r.path.startsWith("/warm/snapshots/eks-pf-docker.tar.zst?"))).toBe(true)
      const u = new URL(base.path, "http://127.0.0.1:8081")
      const oh = createHash("sha256").update(base.body.url, "utf8").digest("hex")
      expect(u.searchParams.get("sig")).toBe(createHmac("sha256", h.shared.blobCacheKey).update(`WARM:pin\nsnapshots/eks-pf-base.tar.zst\n${oh}\n${u.searchParams.get("exp") ?? ""}`, "utf8").digest("hex"))
    } finally {
      pfServer.stop(true)
      reg.stop()
      h.cleanup()
    }
  })

  test("validateRestoreSnapshot & rollbackInPlace: 0 EKS on same base, session updates, mismatch/unreachable null, and #84 scale-from-0", async () => {
    const h = await makePr5Harness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const snapId = "sbx-rb-delta-2"
      const initSnapId = "sbx-rb-init-1"
      const crossBaseId = "sbx-rb-base-2"
      const manifests = new Map<string, any>([
        [initSnapId, { version: 2, id: initSnapId, kind: "base", image: h.imgUri, arch: "arm64", dataKey: "snapshots/rb-base-1.tar.zst", compression: "zstd", sizeBytes: 8192, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" }],
        [snapId, { version: 2, id: snapId, kind: "delta", image: h.imgUri, arch: "arm64", dataKey: "snapshots/rb-delta-2.tar.zst", compression: "zstd", sizeBytes: 2048, nfsAbi: SBX_NFS_ABI, base: { id: "sbx-rb-base-1", dataKey: "snapshots/rb-base-1.tar.zst", compression: "zstd", sizeBytes: 8192 }, createdAt: "2026-12-09T00:00:00Z" }],
        [crossBaseId, { version: 2, id: crossBaseId, kind: "base", image: h.imgUri, arch: "arm64", dataKey: "snapshots/rb-base-2.tar.zst", compression: "zstd", sizeBytes: 8192, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" }],
        ["snap-wrong-arch", { version: 2, id: "snap-wrong-arch", kind: "base", image: h.imgUri, arch: "amd64", dataKey: "snapshots/amd64.tar.zst", compression: "zstd", sizeBytes: 1024, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" }],
      ])
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          const m = /snapshots\/([^/?]+)\.json/.exec(url)
          if (m && manifests.has(m[1]!)) return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifests.get(m[1]!)!), body: null }
          if (m) return { status: 404, headers: new Headers(), text: async () => "", body: null }
          return origFetch(url, init)
        },
      }
      const service = await provideSvc(h, transport)

      await Effect.runPromise(service.validateRestoreSnapshot!(s3SnapshotId(initSnapId)))
      manifests.delete(initSnapId)
      expect(Exit.isFailure(await Effect.runPromiseExit(service.validateRestoreSnapshot!(s3SnapshotId(initSnapId))))).toBe(true)
      manifests.set(initSnapId, { version: 2, id: initSnapId, kind: "base", image: h.imgUri, arch: "arm64", dataKey: "snapshots/rb-base-1.tar.zst", compression: "zstd", sizeBytes: 8192, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" })
      expect(Exit.isFailure(await Effect.runPromiseExit(service.validateRestoreSnapshot!(diskSnapshotId("sbx-old-disk"))))).toBe(true)

      const inst = await Effect.runPromise(service.create(pr5Req(h, "sbx-rb-fast", "H4sIAAAAAAAA/init", { image: { snapshot: s3SnapshotId(initSnapId) } }), { announceBuild: () => {} }))
      await Effect.runPromise(inst.streamBoot!("", () => {}))

      const reqBeforeRb = h.srv.requests.length
      const proxyBefore = h.proxyCalls.length
      const events: string[] = []
      expect(await Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: h.fullEdgeEgressSpec, getCompactBundle: async () => "H4sIAAAAAAAA/rb", onEvent: (e) => events.push(e) }))).toEqual({ restored: true })
      expect(h.srv.requests.slice(reqBeforeRb)).toEqual([])
      expect(events).toEqual(["S:restoring", "E:ts:ip=100.64.0.9", "P:https://pair.example/rb", "S:ready"])
      expect(h.proxyCalls.slice(proxyBefore).find((c) => c.op === "put" && c.target.port === 8445)).toBeDefined()

      // Arch mismatch returns null cleanly; 409 rollback throws!
      expect(await Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId("snap-wrong-arch"), spec: h.fullEdgeEgressSpec, getCompactBundle: async () => "H4sIAAAAAAAA/bad" }))).toBeNull()
      h.rollbackHandlers.push(async () => ({ status: 409, topology: "direct" }))
      await expect(Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: h.fullEdgeEgressSpec, getCompactBundle: async () => "H4sIAAAAAAAA/409" }))).rejects.toThrow(/409|already/)

      // Cross-base rollback patches BASE_SNAPSHOT_ANN!
      const reqBeforeCross = h.srv.requests.length
      await Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId(crossBaseId), spec: { env: {}, sidecars: [], egress: [] }, getCompactBundle: async () => "H4sIAAAAAAAA/cbase" }))
      await waitUntil(() => h.srv.requests.slice(reqBeforeCross).some((r) => r.method === "PATCH"), 1000, 5)
      expect(h.srv.pods.get(inst.id.split(":")[2]!)?.metadata?.annotations?.[BASE_SNAPSHOT_ANN]).toBe("snapshots/rb-base-2.tar.zst")
      await Effect.runPromise(inst.terminate)
    } finally {
      reg.stop()
      h.cleanup()
    }

    // #84: scale-from-0 cluster (0 nodes / 0 DaemonSet pods until sandbox POST) preserves cold-agent mode!
    const hz = await makePr5Harness({ sharedNamespace: "sbx-system" })
    try {
      setInProcessNitroScheduler(null)
      const [savedNode, savedNp, savedSp] = ["node-w2", "sbx-node-proxy-node-w2", "sbx-snapshot-proxy-node-w2"].map((k) =>
        structuredClone((k === "node-w2" ? hz.srv.nodes : hz.srv.pods).get(k)!),
      ) as [any, any, any]
      hz.srv.nodes.delete("node-w2")
      hz.srv.pods.delete("sbx-node-proxy-node-w2")
      hz.srv.pods.delete("sbx-snapshot-proxy-node-w2")
      hz.srv.others.set("namespaces//sbx-system", { apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx-system" } })
      const origFetchZ = hz.transport.fetch!
      const transportZ: NitroTransport = {
        ...hz.transport,
        fetch: async (url, init) => {
          if (init?.method === "POST" && new URL(url).pathname === "/api/v1/namespaces/sbx/pods") {
            hz.srv.nodes.set("node-w2", savedNode)
            hz.srv.pods.set("sbx-node-proxy-node-w2", savedNp)
            hz.srv.pods.set("sbx-snapshot-proxy-node-w2", savedSp)
          }
          return origFetchZ(url, init)
        },
      }
      const svcZ = await provideSvc(hz, transportZ)
      const zeroInst = await Effect.runPromise(svcZ.create(pr5Req(hz, "zero-node", "H4sIAAAAAAAA/z0"), { announceBuild: () => {} }))
      expect(hz.srv.pods.get("zero-node")?.metadata?.annotations?.[SHARED_PROXY_ANN]).toBe("1")
      expect(hz.proxyCalls.some((c) => c.op === "put" && c.target.port === 8445 && c.target.namespace === "sbx-system")).toBe(true)
      await Effect.runPromise(zeroInst.terminate)
    } finally {
      hz.cleanup()
    }
  })

  test("852c96a: tryClaimStandbyViaAgent claimWithSession fresh autoStart, :8081 failure cleanup, restore autoStart:false, & 404 fallback", async () => {
    const h = await makePr5Harness({ deferPatch: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const gwRequests: Array<{ path: string; body: any }> = []
      const gwQueue: Array<(path: string, body: any) => Response> = []
      const realClient = new AgentClient({
        gatewayHmacKey: h.shared.agentMasterKey,
        tcpProbe: async () => true,
        fetch: async (input, init) => {
          const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url)
          const path = `${u.pathname}${u.search}`
          const parsedBody = init?.body ? JSON.parse(String(init.body)) : null
          gwRequests.push({ path, body: parsedBody })
          return (gwQueue.shift() ?? (() => new Response(JSON.stringify({ ok: true }), { status: 200 })))(path, parsedBody)
        },
      })

      let failSnapPutOnce = false
      const baseProxy = h.transport.sharedProxyClient!
      const wrappedProxyClient = {
        ...baseProxy,
        putSession: async (target: SharedProxyTarget, sessionId: string, payload: Record<string, unknown>) => {
          if (failSnapPutOnce && target.port === 8081) { failSnapPutOnce = false; throw new SharedProxyError("snap fail", 500, "err", "direct") }
          return baseProxy.putSession(target, sessionId, payload)
        },
      } as SharedProxyClient

      const restoreSnapId = "snap-cs-restore-1"
      const restoreManifest = { version: 2, kind: "delta", id: restoreSnapId, image: h.imgUri, arch: "arm64", compression: "zstd", dataKey: "snapshots/cs-delta.tar.zst", sizeBytes: 1024, nfsAbi: SBX_NFS_ABI, base: { id: "base-cs-1", dataKey: "snapshots/cs-base.tar.zst", compression: "zstd", sizeBytes: 4096 }, createdAt: new Date().toISOString() }
      const origFetch = h.transport.fetch!
      const service = await provideSvc(h, {
        ...h.transport, sharedProxyClient: wrappedProxyClient, agentClient: realClient,
        fetch: async (url, init) => url.includes(`snapshots/${restoreSnapId}.json`) ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(restoreManifest), body: null } : origFetch(url, init),
      })

      const addStandby = async (name: string, ip: string, nonce: string) => {
        const pod = mkPr5Standby(h, name, ip, nonce)
        await addPr5Standby(h, reg, pod)
      }

      // 1a. Fresh boot: autoStart: true skips :8445 PUT & /v1/start!
      h.srv.pods.set("warm-cs-1", mkPr5Standby(h, "warm-cs-1", "10.77.2.230", "nonce-cs-1"))
      reg.updateSnapshot(`us-west-2:${h.clusterName}:sbx`, [...h.srv.nodes.values()], [...h.srv.pods.values()])
      gwQueue.push((_p, body) => (expect(body.autoStart).toBe(true), new Response("S:booting\nS:ready\n", { status: 200, headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" } })))
      const fresh = await Effect.runPromise(service.create(pr5Req(h, "sbx-cs-fresh", "H4sIAAAAAAAA/cs1"), { announceBuild: () => {} }))
      expect(gwRequests.map((r) => r.path)).toEqual(["/pods/10.77.2.230/v1/claim-session?stream=1"])
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8445)).toBe(false)
      const freshBootP = Effect.runPromise(fresh.streamBoot!("", () => {}))
      h.releasePatch()
      expect((await freshBootP).ok).toBe(true)
      h.proxyCalls.length = 0
      await Effect.runPromise(fresh.terminate)
      expect(h.proxyCalls.filter((c) => c.op === "delete").map((c) => c.target.port).sort()).toEqual([8081, 8445])

      // 1b. :8081 failure cleans up pod + :8445 session cleanly
      await addStandby("warm-cs-fail", "10.77.2.231", "nonce-cs-f")
      failSnapPutOnce = true
      gwQueue.push(() => new Response("S:ready\n", { status: 200, headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" } }))
      const failInst = await Effect.runPromise(service.create(pr5Req(h, "sbx-cs-fail", "H4sIAAAAAAAA/fail"), { announceBuild: () => {} }))
      await expect(Effect.runPromise(failInst.streamBoot!("", () => {}))).rejects.toThrow(/snap fail/)
      expect(h.srv.pods.has("warm-cs-fail")).toBe(false)
      expect(h.proxyCalls.some((c) => c.op === "delete" && c.target.port === 8445)).toBe(true)

      // 2. Restore boot (autoStart: false): registers :8081 AFTER claimWithSession and BEFORE /v1/start!
      await addStandby("warm-cs-restore", "10.77.2.232", "nonce-cs-r")
      h.orderEvents.length = 0; gwRequests.length = 0
      gwQueue.push((_p, body) => (expect(body.autoStart).toBe(false), h.orderEvents.push("gw:claim-session"), new Response("S:ready\n", { status: 200, headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "0" } })))
      gwQueue.push((p) => (expect(p).toBe("/pods/10.77.2.232/v1/start"), h.orderEvents.push("gw:start"), new Response("{}", { status: 200 })))
      const restored = await Effect.runPromise(service.create(pr5Req(h, "sbx-cs-restore", "H4sIAAAAAAAA/csr", { image: { snapshot: s3SnapshotId(restoreSnapId) } }), { announceBuild: () => {} }))
      expect((await Effect.runPromise(restored.streamBoot!("", () => {}))).ok).toBe(true)
      expect(h.orderEvents.slice(0, 3)).toEqual(["gw:claim-session", "proxy:put:8081", "gw:start"])
      await Effect.runPromise(restored.terminate)

      // 3. 404 fallback + negative cache
      await addStandby("warm-cs-404a", "10.77.2.233", "nonce-cs-4a")
      gwRequests.length = 0; h.proxyCalls.length = 0
      gwQueue.push(() => new Response('{"error":"not found"}', { status: 404 }), () => new Response("S:ready\n", { status: 200 }), () => new Response("{}", { status: 200 }))
      const fb1 = await Effect.runPromise(service.create(pr5Req(h, "sbx-cs-404a", "H4sIAAAAAAAA/404a"), { announceBuild: () => {} }))
      expect((await Effect.runPromise(fb1.streamBoot!("", () => {}))).ok).toBe(true)
      expect(gwRequests.map((r) => r.path)).toEqual(["/pods/10.77.2.233/v1/claim-session?stream=1", "/pods/10.77.2.233/v1/claim?stream=1", "/pods/10.77.2.233/v1/start"])
      expect(h.proxyCalls.filter((c) => c.op === "put").map((c) => c.target.port).sort()).toEqual([8081, 8445])
      await Effect.runPromise(fb1.terminate)

      realClient.close()
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("reserveKey listPods fallback claims standby via agent, and cluster.watchPods syncs scheduler", async () => {
    const h = await makePr5Harness({ deferPatch: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const gwRequests: Array<{ path: string; body: any }> = []
      const realClient = new AgentClient({
        gatewayHmacKey: h.shared.agentMasterKey,
        tcpProbe: async () => true,
        fetch: async (input, init) => {
          const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url)
          gwRequests.push({ path: `${u.pathname}${u.search}`, body: init?.body ? JSON.parse(String(init.body)) : null })
          return new Response("S:booting\nS:ready\n", {
            status: 200,
            headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" },
          })
        },
      })
      const service = await provideSvc(h, { ...h.transport, agentClient: realClient })
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const awsSvc = createAwsServices(cfg, h.transport)
      const cluster = createCluster(cfg, awsSvc, createImageBuilder(cfg, awsSvc, h.transport), h.transport)
      await cluster.loadSharedProxyInfo()

      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      const nowIso = new Date().toISOString()
      const rkStandby = mkStandbyPod("warm-rk-1", {
        image: h.imgUri, imageHash: h.imgHash, standbyCfgHash: h.runtimeCfgHash, nodeName: "node-w2", podIP: "10.77.2.240",
        resourceVersion: "55", creationTimestamp: nowIso, startTime: nowIso, activeDeadlineSeconds: 90000,
        expires: new Date(Date.now() + 300_000).toISOString(), key: "bench-key",
        annotations: { [AGENT_NONCE_ANN]: "nonce-rk-1" },
      })
      // Put pod in k8s API ONLY (stale scheduler snapshot has zero standby pods).
      h.srv.pods.set("warm-rk-1", rkStandby)
      reg.updateSnapshot(clusterKey, [...h.srv.nodes.values()], [...h.srv.pods.values()].filter((p) => p.metadata?.name !== "warm-rk-1"))

      const created = await Effect.runPromise(
        service.create(pr5Req(h, "sbx-rk-fast", "H4sIAAAAAAAA/rk1", { reserveKey: "bench-key" }), { announceBuild: () => {} }),
      )
      expect(gwRequests.map((r) => r.path)).toEqual(["/pods/10.77.2.240/v1/claim-session?stream=1"])
      const bootP = Effect.runPromise(created.streamBoot!("", () => {}))
      h.releasePatch()
      expect((await bootP).ok).toBe(true)
      await Effect.runPromise(created.terminate)

      // Verify cluster.watchPods upserts ADDED/MODIFIED and removes DELETED pods in the scheduler.
      const rkWatchPod = mkStandbyPod("warm-rk-watch", {
        image: h.imgUri, imageHash: h.imgHash, standbyCfgHash: h.runtimeCfgHash, nodeName: "node-w2", podIP: "10.77.2.241",
        resourceVersion: "60", creationTimestamp: nowIso, startTime: nowIso, activeDeadlineSeconds: 90000,
        expires: new Date(Date.now() + 300_000).toISOString(), key: "watch-key",
        annotations: { [AGENT_NONCE_ANN]: "nonce-rk-w" },
      })
      const watchAdd = cluster.watchPods!("sbxctl.dev/reservation-key=watch-key", (ev) => (ev.type === "MODIFIED" ? true : undefined), 5000)
      await Bun.sleep(10)
      h.srv.pods.set("warm-rk-watch", rkWatchPod)
      h.emitPodWatchEvent("MODIFIED", rkWatchPod)
      await watchAdd
      const planReq = {
        podName: "probe-watch",
        app: "sbx",
        arch: "arm64",
        cpu: 2,
        memoryMiB: 4096,
        image: h.imgUri,
        reserveKey: "watch-key",
        standbyFilter: { imageHash: h.imgHash, diskGiB: 30, standbyCfgHash: h.runtimeCfgHash, timeoutSeconds: 3600 },
      }
      const planned = reg.planCreate(clusterKey, planReq)
      expect(planned.standbyPods.some((p) => p.metadata?.name === "warm-rk-watch")).toBe(true)

      const watchDel = cluster.watchPods!("sbxctl.dev/reservation-key=watch-key", (ev) => (ev.type === "DELETED" ? true : undefined), 5000)
      await Bun.sleep(10)
      h.srv.pods.delete("warm-rk-watch")
      h.emitPodWatchEvent("DELETED", rkWatchPod)
      await watchDel
      const afterDel = reg.planCreate(clusterKey, planReq)
      expect(afterDel.standbyPods.some((p) => p.metadata?.name === "warm-rk-watch")).toBe(false)

      realClient.close()
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("PR #100 fixes: RUNTIME_CFG_HASH covers all 4 scripts, rollbackInPlace CA guard + best-effort deleteSession, doctor 403 vs 404 & proxy checks", async () => {
    const guestDir = join(import.meta.dir, "..", "src", "providers", "nitro", "guest")
    const expectedHash = createHash("sha256")
      .update(
        ["launch.sh", "launch-disk.sh", "launch-restore.sh", "agent.py"]
          .map((f) => readFileSync(join(guestDir, f), "utf8"))
          .join("\0"),
      )
      .digest("hex")
      .slice(0, 12)
    expect(RUNTIME_CFG_HASH).toBe(expectedHash)

    // doctor: 403 Forbidden on sysNs serviceaccounts emits info + still runs Pod Identity; missing agent-gateway/agent-master/pod readiness emits fix
    const fake403 = fakeNitro()
    fake403.objects.delete("serviceaccount/sbx/sbx-sidecar")
    fake403.objects.delete("serviceaccount/sbx/sbx-snapshot")
    const origFetch403 = fake403.transport.fetch!
    const svc403 = await makeService(REGION, {
      ...fake403,
      transport: {
        ...fake403.transport,
        fetch: async (url, init) => {
          if (url.includes("/namespaces/sbx-system/serviceaccounts/")) {
            return { status: 403, headers: new Headers(), text: async () => JSON.stringify({ kind: "Status", code: 403, reason: "Forbidden", message: "forbidden" }), body: null }
          }
          return origFetch403(url, init)
        },
      },
    } as FakeNitro)
    const findings403 = await run(svc403.service.doctor!)
    expect(findings403.filter((f) => f.level === "fix")).toEqual([])
    expect(findings403.some((f) => f.level === "info" && f.label.includes("service account sbx-sidecar") && f.label.includes("403 Forbidden"))).toBe(true)
    expect(findings403.some((f) => f.level === "info" && f.label.includes("service account sbx-snapshot") && f.label.includes("403 Forbidden"))).toBe(true)
    expect(findings403.some((f) => f.level === "ok" && f.label === "pod identity for sbx-snapshot")).toBe(true)

    const fakeMissingGw = fakeNitro()
    fakeMissingGw.objects.delete("service/sbx-system/sbx-agent-gateway")
    fakeMissingGw.objects.delete("secret/sbx-system/sbx-agent-master")
    fakeMissingGw.objects.get("pod/sbx-system/sbx-node-proxy-node-1")!.status = { phase: "Pending" }
    const svcMissingGw = await makeService(REGION, fakeMissingGw)
    const missingFix = (await run(svcMissingGw.service.doctor!)).find((f) => f.level === "fix" && f.label.startsWith("shared node proxies"))
    expect(missingFix?.label).toContain("sbx-agent-gateway")
    expect(missingFix?.label).toContain("sbx-agent-master")
    expect(missingFix?.label).toContain("sbx-node-proxy pod")

    // Scale-to-zero: 0 matching sandbox nodes (and 0 proxy pods) passes doctor; 1 sandbox node with missing pods still reports fix
    const fakeScaledToZero = fakeNitro()
    fakeScaledToZero.objects.delete("node//node-1")
    fakeScaledToZero.objects.delete("pod/sbx-system/sbx-node-proxy-node-1")
    fakeScaledToZero.objects.delete("pod/sbx-system/sbx-snapshot-proxy-node-1")
    const svcScaledToZero = await makeService(REGION, fakeScaledToZero)
    const scaledFindings = await run(svcScaledToZero.service.doctor!)
    expect(scaledFindings.filter((f) => f.level === "fix")).toEqual([])
    expect(scaledFindings.find((f) => f.label.startsWith("shared node proxies"))?.label).toBe(
      "shared node proxies (sbx-snapshot, sbx-edge, sbx-egress, sbx-agent-gateway; 0 sandbox nodes up — DaemonSets start when a node launches)",
    )

    const fakeOneSandboxNodeMissingPod = fakeNitro()
    fakeOneSandboxNodeMissingPod.objects.set(
      "node//node-1",
      mkNode("node-1", { internalIp: "10.0.1.10", labels: { "sbxctl.dev/app": "sbx", "eks.amazonaws.com/nitro-sandbox": "true" } }),
    )
    fakeOneSandboxNodeMissingPod.objects.delete("pod/sbx-system/sbx-node-proxy-node-1")
    fakeOneSandboxNodeMissingPod.objects.delete("pod/sbx-system/sbx-snapshot-proxy-node-1")
    const svcOneNode = await makeService(REGION, fakeOneSandboxNodeMissingPod)
    const oneNodeFix = (await run(svcOneNode.service.doctor!)).find((f) => f.level === "fix" && f.label.startsWith("shared node proxies"))
    expect(oneNodeFix?.label).toContain("sbx-node-proxy pod")
    expect(oneNodeFix?.label).toContain("sbx-snapshot-proxy pod")

    // Upgraded cluster: stale sbx/sbx-snapshot (without Pod Identity) coexists with sbx-system/sbx-snapshot (with Pod Identity)
    const fakeUpgraded = fakeNitro()
    fakeUpgraded.objects.set("serviceaccount/sbx-system/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx-system" } })
    fakeUpgraded.podIdentities.delete("sbx/sbx/sbx-snapshot")
    const svcUpgraded = await makeService(REGION, fakeUpgraded)
    const upgradedFindings = await run(svcUpgraded.service.doctor!)
    expect(upgradedFindings.filter((f) => f.level === "fix")).toEqual([])
    expect(upgradedFindings.some((f) => f.level === "ok" && f.label === "pod identity for sbx-snapshot")).toBe(true)

    // Upgraded cluster under SystemControlRole (403 on sbx-system SAs) + stale sbx/sbx-snapshot still resolves Pod Identity on sbx-system
    const fakeUpgraded403 = fakeNitro()
    fakeUpgraded403.objects.set("serviceaccount/sbx-system/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx-system" } })
    fakeUpgraded403.podIdentities.delete("sbx/sbx/sbx-snapshot")
    const origUpgradedFetch = fakeUpgraded403.transport.fetch!
    const svcUpgraded403 = await makeService(REGION, {
      ...fakeUpgraded403,
      transport: {
        ...fakeUpgraded403.transport,
        fetch: async (url, init) => {
          if (url.includes("/namespaces/sbx-system/serviceaccounts/")) {
            return { status: 403, headers: new Headers(), text: async () => JSON.stringify({ kind: "Status", code: 403, reason: "Forbidden", message: "forbidden" }), body: null }
          }
          return origUpgradedFetch(url, init)
        },
      },
    } as FakeNitro)
    const upgraded403Findings = await run(svcUpgraded403.service.doctor!)
    expect(upgraded403Findings.filter((f) => f.level === "fix")).toEqual([])
    expect(upgraded403Findings.some((f) => f.level === "info" && f.label.includes("service account sbx-snapshot") && f.label.includes("403 Forbidden"))).toBe(true)
    expect(upgraded403Findings.some((f) => f.level === "ok" && f.label === "pod identity for sbx-snapshot")).toBe(true)

    // collectProxyPodsByNode prefers sbx-system blob-cache pod over a newer stale sbx blob-cache pod on the same node
    const sysBlobPod = projectPod({
      metadata: {
        name: "sbx-blob-cache-sys",
        namespace: "sbx-system",
        uid: "uid-sys",
        creationTimestamp: "2026-12-13T01:00:00Z",
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
      },
      spec: { nodeName: "node-1" },
      status: { podIP: "10.0.1.50", conditions: [{ type: "Ready", status: "True" }] },
    })
    const staleLegacyBlobPod = projectPod({
      metadata: {
        name: "sbx-blob-cache-old",
        namespace: "sbx",
        uid: "uid-old",
        creationTimestamp: "2026-12-13T02:00:00Z",
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
      },
      spec: { nodeName: "node-1" },
      status: { podIP: "10.0.1.99", conditions: [{ type: "Ready", status: "True" }] },
    })
    const collectedOrderA = collectProxyPodsByNode([sysBlobPod, staleLegacyBlobPod], new Map(), "sbx")
    const collectedOrderB = collectProxyPodsByNode([staleLegacyBlobPod, sysBlobPod], new Map(), "sbx")
    expect(collectedOrderA.blobCacheByNode["node-1"]).toMatchObject({ podName: "sbx-blob-cache-sys", namespace: "sbx-system", podIp: "10.0.1.50" })
    expect(collectedOrderB.blobCacheByNode["node-1"]).toMatchObject({ podName: "sbx-blob-cache-sys", namespace: "sbx-system", podIp: "10.0.1.50" })

    // rollbackInPlace: missing egressCaCert/Hash returns null; stale deleteSession 500 does not fail rollback
    const h = await makePr5Harness({ sharedNamespace: "sbx-system" })
    try {
      const snapId = "snap-rb-pr100"
      const manifest = { version: 2, id: snapId, kind: "base", image: h.imgUri, arch: "arm64", dataKey: "snapshots/rb-pr100.tar.zst", compression: "zstd", sizeBytes: 4096, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" }
      const origFetch = h.transport.fetch!
      let failDeleteSessionOnce = false
      const baseProxy = h.transport.sharedProxyClient!
      const wrappedProxy: SharedProxyClient = {
        ...baseProxy,
        deleteSession: async (target, sid, opts) => {
          if (failDeleteSessionOnce) {
            failDeleteSessionOnce = false
            throw new SharedProxyError("node-proxy 500", 500, "err", "direct")
          }
          return baseProxy.deleteSession(target, sid, opts)
        },
      } as SharedProxyClient
      const svc = await provideSvc(h, {
        ...h.transport,
        sharedProxyClient: wrappedProxy,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetch(url, init),
      })
      const inst = await Effect.runPromise(svc.create(pr5Req(h, "sbx-rb-p100", "H4sIAAAAAAAA/p100", { image: { snapshot: s3SnapshotId(snapId) } }), { announceBuild: () => {} }))
      await Effect.runPromise(inst.streamBoot!("", () => {}))

      // Stale deleteSession failure does not abort rollback
      failDeleteSessionOnce = true
      expect(await Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: { env: {}, sidecars: [], egress: [] }, getCompactBundle: async () => "H4sIAAAAAAAA/rb1" }))).toEqual({ restored: true })

      // Missing egressCaCert / egressCaHash causes rollbackInPlace with egress rules to fall back (return null)
      h.srv.others.delete("configmaps/sbx-system/sbx-egress-ca-pub")
      // Fresh cluster/service sees empty CA cache
      const svcNoCa = await provideSvc(h, {
        ...h.transport,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetch(url, init),
      })
      const foundNoCa = await Effect.runPromise(svcNoCa.find(inst.id))
      expect(foundNoCa).not.toBeNull()
      expect(await Effect.runPromise(foundNoCa!.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: h.fullEdgeEgressSpec, getCompactBundle: async () => "H4sIAAAAAAAA/rb2" }))).toBeNull()
      await Effect.runPromise(inst.terminate)
    } finally {
      h.cleanup()
    }

    // Cross-PR #98/#100 identity(): legacy cluster without sbx-system emits ns, and custom identityToken fails fast when ns SA is missing
    const legacyFake = fakeNitro()
    legacyFake.objects.delete("namespace//sbx-system")
    const legacySvc = await makeService(REGION, legacyFake)
    expect(await run(legacySvc.service.identity("edge"))).toMatchObject({ subjects: ["system:serviceaccount:sbx:sbx-sidecar"] })

    const noNsSaFake = fakeNitro()
    noNsSaFake.objects.delete("serviceaccount/sbx/sbx-sidecar")
    const noNsSaSvc = await makeService(REGION, noNsSaFake)
    await expect(create(noNsSaSvc.service, {
      name: "sbx-missing-sa",
      spec: { env: {}, egress: [], sidecars: [{ name: "helper", image: IMAGE, command: ["python3", "/opt/h.py"], identityToken: true, memoryMiB: 256, ports: [8080] }] },
    })).rejects.toThrow(/requires ServiceAccount "sbx-sidecar" in namespace "sbx".*isolated in "sbx-system"/)

    // Fresh CLI rollbackInPlace: extracts AGENT_CERT_SHA256_ANN into AgentTarget.certSha256 when podRuntimeMeta is empty
    const hPin = await makePr5Harness({ sharedNamespace: "sbx-system" })
    try {
      const snapId = "snap-rb-cert-pin"
      const expectedCert = "ab".repeat(32)
      const manifest = { version: 2, id: snapId, kind: "base", image: hPin.imgUri, arch: "arm64", dataKey: "snapshots/rb-pin.tar.zst", compression: "zstd", sizeBytes: 4096, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z" }
      const origFetchPin = hPin.transport.fetch!
      const seenTargets: AgentTarget[] = []
      const baseAgent = hPin.transport.agentClient!
      const wrappedAgent: AgentClient = {
        ...baseAgent,
        rollbackStream: async (target, payload, onLine, signal, opts) => {
          seenTargets.push(target)
          return baseAgent.rollbackStream(target, payload, onLine, signal, opts)
        },
      } as AgentClient
      const svcCreate = await provideSvc(hPin, {
        ...hPin.transport,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetchPin(url, init),
      })
      const created = await Effect.runPromise(svcCreate.create(pr5Req(hPin, "sbx-rb-pin", "H4sIAAAAAAAA/pin", { image: { snapshot: s3SnapshotId(snapId) } }), { announceBuild: () => {} }))
      await Effect.runPromise(created.streamBoot!("", () => {}))
      const freshCliSvc = await provideSvc(hPin, {
        ...hPin.transport,
        agentClient: wrappedAgent,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetchPin(url, init),
      })
      const foundFresh = await Effect.runPromise(freshCliSvc.find(created.id))
      expect(foundFresh).not.toBeNull()
      // Set AGENT_CERT_SHA256_ANN after find() so rollbackInPlace itself must extract it from podObj when meta/running lack it.
      const podObj = hPin.srv.pods.get("sbx-rb-pin")!
      podObj.metadata.annotations = { ...(podObj.metadata.annotations ?? {}), [AGENT_CERT_SHA256_ANN]: expectedCert }
      expect(await Effect.runPromise(foundFresh!.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: { env: {}, sidecars: [], egress: [] }, getCompactBundle: async () => "H4sIAAAAAAAA/rbpin" }))).toEqual({ restored: true })
      expect(seenTargets.at(-1)?.certSha256).toBe(expectedCert)
      await Effect.runPromise(created.terminate)

      // Immediate wake (no custom sidecars) skips waiting on a prior Terminating `warm-*` pod and claims fresh standby.
      const priorTerminating = {
        ...mkPr5Standby(hPin, "warm-prior-term", "10.77.2.219", "nonce-prior-term"),
        metadata: {
          name: "warm-prior-term",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-wake-fast", "sbxctl.dev/boot": "old1" },
          deletionTimestamp: new Date().toISOString(),
        },
        status: { phase: "Running", podIP: "10.77.2.219" },
      }
      hPin.srv.pods.set("warm-prior-term", priorTerminating)
      hPin.srv.pods.set("warm-wake-next", mkPr5Standby(hPin, "warm-wake-next", "10.77.2.220", "nonce-wake-next"))
      const reqCountBeforeWake = hPin.srv.requests.length
      const wokeFast = await Effect.runPromise(svcCreate.create(pr5Req(hPin, "sbx-wake-fast", "H4sIAAAAAAAA/wakefast"), { announceBuild: () => {} }))
      expect(wokeFast.id).toStartWith("nitro:pod:warm-wake-next:")
      expect(hPin.srv.requests.slice(reqCountBeforeWake).some((r) => r.query.includes("warm-prior-term"))).toBe(false)
      await Effect.runPromise(wokeFast.terminate)
    } finally {
      hPin.cleanup()
    }
  })

  test("egress.allowlist enforces NetworkPolicy, port 3128 proxy, sidecar domains/ca, and proxy env", async () => {
    const { fake, service } = await makeService()
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    const made = await create(service, {
      name: "sbx-locked",
      spec: {
        env: { FOO: "bar" },
        egress: [{ domain: "api.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" }],
        sidecars: [
          {
            name: "broker",
            image: IMAGE,
            command: ["python3", "/opt/sbx/broker.py"],
            domains: ["api.acme.example", "auth.acme.example"],
            ca: true,
            memoryMiB: 256,
            ports: [8443],
          },
        ],
        outbound: { only: true, allow: ["pypi.org", "*.github.com", "203.0.113.0/24", "169.254.169.254/32"] },
      },
    })

    const pod = fake.the("pod", "sbx-locked")!
    expect(pod.metadata.labels["sbxctl.dev/egress"]).toBe("only")
    const egressSvc = fake.the("service", "sbx-locked-egress")!
    expect(egressSvc.spec.ports).toEqual([
      { name: "https", port: 443, targetPort: 443 },
      { name: "proxy", port: 3128, targetPort: 3128 },
    ])
    const egressCfg = JSON.parse(fake.the("secret", "sbx-locked-egress")!.stringData["config.json"])
    expect(egressCfg.allow_only).toBe(true)
    expect(egressCfg.proxy_port).toBe(3128)
    expect(egressCfg.allow).toEqual(["pypi.org", "*.github.com", "203.0.113.0/24", "169.254.169.254/32"])
    expect(egressCfg.sidecar_routes).toEqual({
      "api.acme.example": "sbx-locked-broker.sbx.svc.cluster.local:8443",
      "auth.acme.example": "sbx-locked-broker.sbx.svc.cluster.local:8443",
    })
    const sideSecret = fake.the("secret", "sbx-locked-broker")!.stringData
    expect(sideSecret.SBX_EGRESS_CA_CERT).toContain("BEGIN CERTIFICATE")
    expect(sideSecret.SBX_EGRESS_CA_KEY).toContain("BEGIN")

    const claim = fake.claims.at(-1)!.claim as Record<string, any>
    expect(claim.egressCaCrt).toContain(sideSecret.SBX_EGRESS_CA_CERT.trim())
    expect(claim.egressCaCrt).toContain(egressCfg.ca_cert.trim())
    expect(claim.egressCaHash).toBe("")
    expect(JSON.stringify(claim)).not.toContain("PRIVATE KEY")

    const brokerIp = fake.the("service", "sbx-locked-broker")!.spec.clusterIP
    const egressIp = egressSvc.spec.clusterIP
    expect(claim.hosts).toContain(`${brokerIp} broker api.acme.example auth.acme.example # sbx-nitro`)
    expect(claim.hosts).toContain(`${egressIp} api.github.com # sbx-nitro`)

    const envMap = claim.env as Record<string, string>
    expect(envMap.FOO).toBe("bar")
    expect(envMap.HTTP_PROXY).toBe(`http://${egressIp}:3128`)
    expect(envMap.HTTPS_PROXY).toBe(`http://${egressIp}:3128`)
    expect(envMap.ALL_PROXY).toBe(`http://${egressIp}:3128`)
    expect(envMap.NO_PROXY).toContain("api.acme.example")
    expect(envMap.NO_PROXY).toContain("api.github.com")
    expect(envMap.NO_PROXY).toContain(brokerIp)

    expect(fake.the("networkpolicy", "sbx-locked")!.spec.ingress[0].from).toEqual([
      { podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-locked", "sbxctl.dev/role": "sandbox" } } },
      { podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-locked", "sbxctl.dev/role": "egress" } } },
    ])
    const onlyPolicy = fake.the("networkpolicy", "sbx-locked-egress-only")!.spec
    expect(onlyPolicy.policyTypes).toEqual(["Egress"])
    expect(onlyPolicy.egress).toContainEqual({ to: [{ podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-locked" } } }] })
    expect(onlyPolicy.egress).toContainEqual({ to: [{ ipBlock: { cidr: "203.0.113.0/24" } }] })
    expect(onlyPolicy.egress).not.toContainEqual({ to: [{ ipBlock: { cidr: "169.254.169.254/32" } }] })
    const selects = (want: Record<string, string>, labels: Record<string, string>) => Object.entries(want).every(([k, v]) => labels[k] === v)
    const peer = onlyPolicy.egress[0].to[0].podSelector.matchLabels as Record<string, string>
    for (const [svcName, podName] of [["sbx-locked-egress", "sbx-locked-egress"], ["sbx-locked-broker", "sbx-locked-broker"]] as const) {
      const selector = fake.the("service", svcName)!.spec.selector as Record<string, string>
      expect(selects(selector, fake.the("pod", podName)!.metadata.labels)).toBe(true)
      expect(selects(peer, selector)).toBe(true)
      expect(selector["sbxctl.dev/app"]).toBe(pod.metadata.labels["sbxctl.dev/app"])
      expect(["egress", "sidecar"]).toContain(selector["sbxctl.dev/role"] ?? "")
    }
    await run(made.terminate!)
    expect(fake.the("networkpolicy", "sbx-locked-egress-only")).toBeUndefined()
  })

  test("egress-allowlist.py allows CIDR/sidecar_routes and blocks unlisted domains and IMDS/RFC1918", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-egress-proxy-"))
    const ca = generateEphemeralCa("egress-proxy-test")
    const echoServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      res.writeHead(200, { "content-type": "text/plain" })
      res.end(`ok:${req.url}`)
    })
    await new Promise<void>((r) => echoServer.listen(0, "127.0.0.1", r))
    const echoPort = (echoServer.address() as { port: number }).port

    const readyFile = join(dir, "ready")
    const cfgPath = join(dir, "config.json")
    writeFileSync(
      cfgPath,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        proxy_port: 0,
        ca_dir: dir,
        ca_cert: ca.caCert,
        ca_key: ca.caKey,
        routes: {},
        allow_only: true,
        allow: ["allowed.example.com", "*.sub.example.com", "127.0.0.1/32"],
        sidecar_routes: { "sidecar.internal": `127.0.0.1:${echoPort}` },
        ready_file: readyFile,
      }),
    )

    const proc = spawn("python3", [resolve(import.meta.dir, "../src/providers/nitro/guest/egress-allowlist.py"), cfgPath], { stdio: "pipe" })
    try {
      const deadline = Date.now() + 5000
      while (!existsSync(readyFile) || !readFileSync(readyFile, "utf8").trim()) {
        if (Date.now() > deadline) throw new Error("egress-allowlist.py proxy did not become ready")
        await new Promise((r) => setTimeout(r, 25))
      }
      const [, proxyPortStr] = readFileSync(readyFile, "utf8").trim().split(/\s+/)
      const proxyPort = Number(proxyPortStr)

      const rawHttp = (payload: string): Promise<string> =>
        new Promise((resolveHttp, rejectHttp) => {
          const { createConnection } = require("node:net") as typeof import("node:net")
          const sock = createConnection(proxyPort, "127.0.0.1", () => sock.write(payload))
          let buf = ""
          sock.setEncoding("utf8")
          sock.on("data", (chunk: string) => {
            buf += chunk
            if (buf.includes("\r\n\r\n") && !payload.startsWith("GET ")) sock.end()
          })
          sock.on("end", () => resolveHttp(buf))
          sock.on("error", rejectHttp)
        })

      expect(await rawHttp(`GET http://127.0.0.1:${echoPort}/hello HTTP/1.1\r\nHost: 127.0.0.1:${echoPort}\r\nConnection: close\r\n\r\n`)).toContain("200 OK")
      expect(await rawHttp(`CONNECT sidecar.internal:${echoPort} HTTP/1.1\r\nHost: sidecar.internal:${echoPort}\r\n\r\n`)).toContain("200 Connection Established")
      expect(await rawHttp("CONNECT sidecar.internal:443 HTTP/1.1\r\nHost: sidecar.internal:443\r\n\r\n")).toContain("200 Connection Established")
      expect(await rawHttp("CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")).toContain("403 Forbidden")
      expect(await rawHttp("CONNECT sub.example.com:443 HTTP/1.1\r\nHost: sub.example.com:443\r\n\r\n")).toContain("403 Forbidden")
      expect(await rawHttp("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")).toContain("403 Forbidden")
      expect(await rawHttp("CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1:443\r\n\r\n")).toContain("403 Forbidden")
      expect(await rawHttp("GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")).toContain("403 Forbidden")
    } finally {
      proc.kill("SIGTERM")
      await new Promise<void>((r) => proc.once("exit", () => r()))
      echoServer.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("shared-namespace profile (app != namespace) reuses sbx-system daemons while isolating sandboxes, holds, and standbys", async () => {
    const sharedOpts: NitroOptions = {
      region: "us-west-2",
      app: "sbx-previews",
      namespace: "sbx",
      ecrRepo: "sbx-images",
      snapshotBucket: "sbx-snapshots-123456789012-us-west-2",
      reserve: 4,
    }

    // 1. doctor & identity("edge"): succeeds when shared infra uses sbx-* in sbx-system and K8s denies sbx-previews-* secrets / system SAs (403 Forbidden)
    const fakeDoc = fakeNitro()
    fakeDoc.objects.delete("serviceaccount/sbx/sbx-sidecar")
    fakeDoc.objects.delete("serviceaccount/sbx/sbx-snapshot")
    fakeDoc.objects.delete("service/sbx/sbx-blob-cache")
    fakeDoc.objects.set("serviceaccount/sbx-system/sbx-sidecar", { kind: "ServiceAccount", metadata: { name: "sbx-sidecar", namespace: "sbx-system" } })
    fakeDoc.objects.set("serviceaccount/sbx-system/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx-system" } })
    const origDocFetch = fakeDoc.transport.fetch!
    const forbiddenDocTransport: NitroTransport = {
      ...fakeDoc.transport,
      fetch: async (url, init) => {
        if (url.includes("/namespaces/sbx-system/serviceaccounts/") || (url.includes("/namespaces/sbx-system/") && url.includes("/sbx-previews-"))) {
          return { status: 403, headers: new Headers(), text: async () => JSON.stringify({ kind: "Status", code: 403, reason: "Forbidden", message: "forbidden" }), body: null }
        }
        return origDocFetch(url, init)
      },
    }
    const docSvc = await makeService(sharedOpts, { ...fakeDoc, transport: forbiddenDocTransport } as FakeNitro)
    const docFindings = await run(docSvc.service.doctor!)
    expect(docFindings.filter((f) => f.level === "fix")).toEqual([])
    expect(docFindings.some((f) => f.level === "ok" && f.label === "priority class sbx-reserve, for sbx reserve")).toBe(true)
    expect(docFindings.some((f) => f.level === "ok" && f.label === "node blob cache sbx-blob-cache")).toBe(true)
    expect(docFindings.some((f) => f.level === "ok" && f.label.includes("sbx-snapshot, sbx-edge, sbx-egress, sbx-agent-gateway"))).toBe(true)
    expect(docFindings.some((f) => f.level === "ok" && f.label === "pod identity for sbx-snapshot")).toBe(true)
    expect(await run(docSvc.service.identity("edge"))).toMatchObject({
      subjects: ["system:serviceaccount:sbx-system:sbx-sidecar"],
    })

    // 2. doctor still reports fix when an explicit custom snapshotServiceAccount is missing
    const customSaSvc = await makeService({ ...sharedOpts, snapshotServiceAccount: "custom-missing-sa" }, fakeDoc)
    const customSaFindings = await run(customSaSvc.service.doctor!)
    expect(customSaFindings.some((f) => f.level === "fix" && f.label === "service account custom-missing-sa")).toBe(true)

    // 3. Full lifecycle (create with edge + egress + S3 snapshot + peer blob cache, exec, rollbackInPlace, find, listRunning, terminate, reserve + warm standby)
    const h = await makePr5Harness({ sharedNamespace: "sbx-system" })
    try {
      const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 })
      setInProcessNitroScheduler(reg)

      const origAwsFetch = h.transport.fetch!
      const baseSnapId = "snap-preview-base"
      const peerKey = "snapshots/preview-base.tar.zst"
      const baseManifest = {
        version: 2, id: baseSnapId, kind: "base", image: h.imgUri, arch: "arm64",
        dataKey: peerKey, compression: "zstd", sizeBytes: 4096, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-09T00:00:00Z",
      }
      const edgeCa = generateEphemeralCa("preview-edge-ca")
      const previewSecrets = new Map<string, Record<string, string>>([
        ["sbx-edge-ca", { SBX_CA_CERT: edgeCa.caCert, SBX_CA_KEY: edgeCa.caKey }],
        ["sbx-github-cole", { SBX_GH_TOKEN_COLE: "ghp_preview_cole", SBX_GH_LOGIN_COLE: "cole" }],
        ["egress-api", { API_KEY: "sk-preview-secret" }],
      ])
      const warmCacheRequests: string[] = []
      const previewTransport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes("/namespaces/sbx-system/") && url.includes("/sbx-previews-")) {
            return { status: 403, headers: new Headers(), text: async () => JSON.stringify({ kind: "Status", code: 403, reason: "Forbidden", message: "forbidden" }), body: null }
          }
          if (url.includes(`snapshots/${baseSnapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(baseManifest), body: null }
          }
          if (url.startsWith("http://10.77.9.10:8081/warm/") || url.startsWith("http://10.77.9.12:8081/warm/")) {
            warmCacheRequests.push(url)
            return { status: 200, headers: new Headers(), text: async () => '{"ok":true}', body: null }
          }
          if (url.startsWith("https://secretsmanager.")) {
            const { SecretId } = JSON.parse(String(init?.body ?? "{}")) as { SecretId?: string }
            if (String(SecretId ?? "").startsWith("sbx-previews/secret/")) {
              const sec = previewSecrets.get(String(SecretId).slice("sbx-previews/secret/".length))
              return sec
                ? { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify(sec) }), body: null }
                : { status: 404, headers: new Headers(), text: async () => JSON.stringify({ __type: "ResourceNotFoundException" }), body: null }
            }
          }
          return origAwsFetch(url, init)
        },
      }

      // Add peer node in same zone with an sbx blob-cache pod + S3 snapshot bucket so S3 restore + peerUrl + prewarm exercise shared sbx-blob-cache
      h.fake.s3Buckets.get(`sbx-snapshots-${h.fake.account}-us-west-2`)!.set(`snapshots/${baseSnapId}.json`, JSON.stringify(baseManifest))
      h.srv.nodes.set("node-peer", mkNode("node-peer", { cpu: "64", memory: "128Gi", zone: "us-west-2a", internalIp: "10.0.2.11", images: [h.imgUri] }))
      h.srv.pods.set("sbx-blob-cache-node-peer", {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: "sbx-blob-cache-node-peer", namespace: "sbx-system", uid: "bc-peer-uid", creationTimestamp: "2026-01-01T00:00:00.000Z", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" } },
        spec: { nodeName: "node-peer" },
        status: { phase: "Running", podIP: "10.77.9.12", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: "blob-cache", ready: true, state: { running: {} }, restartCount: 0 }] },
      })
      h.srv.pods.set("sbx-blob-owner", {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: "sbx-blob-owner", namespace: "sbx", uid: "owner-uid", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox" }, annotations: { [BASE_SNAPSHOT_ANN]: peerKey } },
        spec: { nodeName: "node-peer" },
        status: { phase: "Running", podIP: "10.77.0.88" },
      })
      // Add an sbx-app standby pod & running sandbox pod to prove sbx-previews never claims or lists sbx's pods
      h.srv.pods.set("warm-sbx-isolated", mkPr5Standby(h, "warm-sbx-isolated", "10.77.2.210", "nonce-sbx-iso"))
      h.srv.pods.set("sbx-main-live", {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: "sbx-main-live", namespace: "sbx", uid: "main-live-uid", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-main-live", "sbxctl.dev/boot": "bmain1" } },
        spec: { nodeName: "node-w2" },
        status: { phase: "Running", podIP: "10.77.0.89", containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] },
      })

      const previewOpts: NitroOptions = { ...sharedOpts, cluster: h.clusterName }
      const previewSvc = await Effect.runPromise(
        Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(previewOpts, { transport: previewTransport }).layer)),
      )
      const inst = await Effect.runPromise(
        previewSvc.create(pr5Req(h, "preview-app-1", "H4sIAAAAAAAA/prev", { image: { snapshot: s3SnapshotId(baseSnapId) } }), { announceBuild: () => {} }),
      )
      expect((await Effect.runPromise(inst.streamBoot!("", () => {}))).ok).toBe(true)

      // Did NOT claim sbx's standby pod; launched cold sandbox labeled sbxctl.dev/app: sbx-previews in namespace sbx
      expect(h.srv.pods.get("warm-sbx-isolated")?.metadata?.labels?.["sbxctl.dev/role"]).toBe("standby")
      const createdPod = h.srv.pods.get("preview-app-1")
      expect(createdPod?.metadata?.namespace).toBe("sbx")
      expect(createdPod?.metadata?.labels?.["sbxctl.dev/app"]).toBe("sbx-previews")
      // Registered sessions against sbx-system daemons (8081 & 8445)
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8081 && c.target.namespace === "sbx-system")).toBe(true)
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8445 && c.target.namespace === "sbx-system")).toBe(true)
      // Claim received sbx-blob-cache URL + peerUrl from sbx-system blob-cache
      const claimCall = h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!
      const directRestore = JSON.parse(String(claimCall.payload.directRestoreJson))
      expect(claimCall.target.gatewayNamespace).toBe("sbx-system")
      expect(directRestore.base.cacheUrl).toContain("10.96.1.99:8081/blobs/")
      expect(directRestore.base.peerUrl).toContain("10.77.9.12:8081/blobs/")
      // Agent exec works via sbx-system gateway
      expect(await Effect.runPromise(inst.exec("echo hi"))).toMatchObject({ code: 0, stdout: "agent:bash -c echo hi" })
      // listRunning sees only sbx-previews sandbox, never sbx-main-live
      expect([...(await Effect.runPromise(previewSvc.listRunning!))]).toEqual([inst.id])
      // rollbackInPlace succeeds via sbx-system daemons
      expect(await Effect.runPromise(inst.rollbackInPlace!({ snapshotId: s3SnapshotId(baseSnapId), spec: h.fullEdgeEgressSpec, getCompactBundle: async () => "H4sIAAAAAAAA/prevrb" }))).toEqual({ restored: true })

      // prewarmSnapshotBlobs warms sbx-system sbx-blob-cache pods
      const cfg = resolveNitroOptions(previewOpts)
      const awsSvc = createAwsServices(cfg, previewTransport)
      const cluster = createCluster(cfg, awsSvc, createImageBuilder(cfg, awsSvc, previewTransport), previewTransport)
      expect(await cluster.prewarmSnapshotBlobs([peerKey], { pin: true })).toEqual({ warmed: 2, failed: 0 })
      expect(warmCacheRequests.length).toBe(2)

      // Fresh CLI instance (empty podRuntimeMeta) can find, exec, and terminate cleanly
      const freshSvc = await Effect.runPromise(
        Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(nitroWith(previewOpts, { transport: previewTransport }).layer)),
      )
      const found = await Effect.runPromise(freshSvc.find(inst.id))
      expect(found).not.toBeNull()
      expect(await Effect.runPromise(found!.exec("pwd"))).toMatchObject({ code: 0, stdout: "agent:bash -c pwd" })
      await Effect.runPromise(found!.terminate)
      expect(h.proxyCalls.some((c) => c.op === "delete" && c.target.namespace === "sbx-system")).toBe(true)

      // 4. Reserve: unkeyed hold falls back to sbx-reserve PriorityClass; --warm uses sbx-agent-master & sbx-previews claims its own standby
      h.srv.others.set("priorityclasses//sbx-reserve", { apiVersion: "scheduling.k8s.io/v1", kind: "PriorityClass", metadata: { name: "sbx-reserve" }, value: -10, preemptionPolicy: "Never" })
      const reservations = createReservations(cfg, cluster, createImageBuilder(cfg, awsSvc, previewTransport), previewTransport)
      const held = await reservations.reserve("previews", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096 }, () => {})
      const holdPod = [...h.srv.pods.values()].find((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === held.id)!
      expect(holdPod.metadata.labels["sbxctl.dev/app"]).toBe("sbx-previews")
      expect(holdPod.spec.priorityClassName).toBe("sbx-reserve")
      await cluster.deletePodsByNames([String(holdPod.metadata.name)])

      const warmRes = await reservations.reserve("previews", { count: 1, seconds: 600, cpu: 2, memoryMiB: 4096, image: IMAGE, warm: true }, () => {})
      const warmPod = [...h.srv.pods.values()].find((p) => p.metadata?.labels?.["sbxctl.dev/reservation"] === warmRes.id)!
      expect(warmPod.metadata.labels["sbxctl.dev/app"]).toBe("sbx-previews")
      expect(warmPod.metadata.annotations?.[AGENT_NONCE_ANN]).toBeTruthy()
      const claimedFromWarm = await Effect.runPromise(
        previewSvc.create(pr5Req(h, "preview-app-warm", "H4sIAAAAAAAA/prevw", { image: { spec: { ...IMAGE } } }), { announceBuild: () => {} }),
      )
      expect(claimedFromWarm.id.startsWith(`nitro:pod:${warmPod.metadata.name}:`)).toBe(true)
      expect(h.srv.pods.get("warm-sbx-isolated")?.metadata?.labels?.["sbxctl.dev/role"]).toBe("standby")
      if (claimedFromWarm.streamBoot) await Effect.runPromise(claimedFromWarm.streamBoot("", () => {}))
      await Effect.runPromise(claimedFromWarm.terminate)

      // 5. Dedicated sbx-previews-* secrets/services take precedence over sbx-* and do NOT fall back to sbx-* pods when sbx-previews pods are absent
      const fakeDed = fakeNitro()
      fakeDed.objects.delete("serviceaccount/sbx/sbx-sidecar")
      fakeDed.objects.delete("serviceaccount/sbx/sbx-snapshot")
      fakeDed.objects.set("serviceaccount/sbx-system/sbx-sidecar", { kind: "ServiceAccount", metadata: { name: "sbx-sidecar", namespace: "sbx-system" } })
      fakeDed.objects.set("serviceaccount/sbx-system/sbx-snapshot", { kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx-system" } })
      // Seed sbx-previews secrets/services in sbx-system (WITHOUT sbx-previews pods), while sbx-* pods still exist in sbx-system
      const dedCa = generateEphemeralCa("sbx-previews-egress-ca")
      fakeDed.objects.set("secret/sbx-system/sbx-previews-node-proxy-auth", { apiVersion: "v1", kind: "Secret", metadata: { name: "sbx-previews-node-proxy-auth", namespace: "sbx-system" }, data: { token: Buffer.from("ded-np-key").toString("base64") } })
      fakeDed.objects.set("secret/sbx-system/sbx-previews-snapshot-proxy-auth", { apiVersion: "v1", kind: "Secret", metadata: { name: "sbx-previews-snapshot-proxy-auth", namespace: "sbx-system" }, data: { token: Buffer.from("ded-sp-key").toString("base64") } })
      fakeDed.objects.set("secret/sbx-system/sbx-previews-agent-master", { apiVersion: "v1", kind: "Secret", metadata: { name: "sbx-previews-agent-master", namespace: "sbx-system" }, data: { token: Buffer.from("ded-am-key").toString("base64") } })
      fakeDed.objects.set("configmap/sbx-system/sbx-previews-egress-ca-pub", { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "sbx-previews-egress-ca-pub", namespace: "sbx-system" }, data: { "ca.crt": dedCa.caCert, "ca.hash": dedCa.caHash } })
      for (const [svcName, ip] of [["snapshot", "172.20.9.10"], ["edge", "172.20.9.11"], ["egress", "172.20.9.12"], ["agent-gateway", "172.20.9.13"]] as const) {
        fakeDed.objects.set(`service/sbx-system/sbx-previews-${svcName}`, { apiVersion: "v1", kind: "Service", metadata: { name: `sbx-previews-${svcName}`, namespace: "sbx-system" }, spec: { clusterIP: ip } })
      }
      fakeDed.objects.set("node//node-1", mkNode("node-1", { internalIp: "10.0.1.10", labels: { "sbxctl.dev/app": "sbx-previews", "eks.amazonaws.com/nitro-sandbox": "true" } }))

      const dedCfg = resolveNitroOptions(sharedOpts)
      const dedAws = createAwsServices(dedCfg, fakeDed.transport)
      const dedCluster = createCluster(dedCfg, dedAws, createImageBuilder(dedCfg, dedAws, fakeDed.transport), fakeDed.transport)
      const loadedDedInfo = await dedCluster.loadSharedProxyInfo()
      expect(loadedDedInfo).toMatchObject({
        adminKey: "ded-np-key",
        snapshotAdminKey: "ded-sp-key",
        agentMasterKey: "ded-am-key",
        snapshotSvcIp: "172.20.9.10",
        proxyApp: "sbx-previews",
        proxyPrefix: "sbx-previews",
      })
      const dedSvc = await makeService(sharedOpts, fakeDed)
      const dedFix = (await run(dedSvc.service.doctor!)).find((f) => f.level === "fix" && f.label.startsWith("shared node proxies"))
      expect(dedFix?.label).toContain("sbx-previews-node-proxy pod")
      expect(dedFix?.label).toContain("sbx-previews-snapshot-proxy pod")

      // Even with an informer holding sbx pods, reconcileDedicatedProxyMaps + create must NOT fall back to sbx-* pods
      setInProcessNitroScheduler(null)
      const dedReg = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000 })
      setInProcessNitroScheduler(dedReg)
      dedReg.updateSnapshot(`us-west-2:${dedCfg.cluster}:sbx`, [fakeDed.the("node", "node-1")!], [
        fakeDed.the("pod", "sbx-node-proxy-node-1", "sbx-system")!,
        fakeDed.the("pod", "sbx-snapshot-proxy-node-1", "sbx-system")!,
      ])
      const realNow = Date.now()
      let tick = 0
      const nowSpy = spyOn(Date, "now").mockImplementation(() => realNow + (tick++) * 5_000)
      try {
        await expect(dedCluster.create(request({ name: "ded-no-pod" }), () => {})).rejects.toThrow(/shared snapshot-proxy pod not found/)
      } finally {
        nowSpy.mockRestore()
        dedReg.stop()
        setInProcessNitroScheduler(null)
      }

      // Adding dedicated sbx-previews pods alongside sbx-* pods resolves exclusively to sbx-previews pods
      fakeDed.objects.set("pod/sbx-system/sbx-previews-node-proxy-node-1", {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: "sbx-previews-node-proxy-node-1", namespace: "sbx-system", uid: "ded-np-uid", labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "node-proxy" } },
        spec: { nodeName: "node-1" },
        status: { phase: "Running", podIP: "10.77.19.11", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: "node-proxy", ready: true, state: { running: {} } }] },
      })
      fakeDed.objects.set("pod/sbx-system/sbx-previews-snapshot-proxy-node-1", {
        apiVersion: "v1", kind: "Pod",
        metadata: { name: "sbx-previews-snapshot-proxy-node-1", namespace: "sbx-system", uid: "ded-sp-uid", labels: { "sbxctl.dev/app": "sbx-previews", "sbxctl.dev/role": "snapshot-proxy" } },
        spec: { nodeName: "node-1" },
        status: { phase: "Running", podIP: "10.77.19.10", conditions: [{ type: "Ready", status: "True" }], containerStatuses: [{ name: "snapshot-proxy", ready: true, state: { running: {} } }] },
      })
      const dedOkFindings = await run(dedSvc.service.doctor!)
      expect(dedOkFindings.some((f) => f.level === "fix" && f.label.startsWith("shared node proxies"))).toBe(false)
      const dedInst = await Effect.runPromise(dedSvc.service.create(request({ name: "ded-with-pods" }), { announceBuild: () => {} }))
      expect([...fakeDed.sessions.values()].some((s) => s.target.podName === "sbx-previews-snapshot-proxy-node-1")).toBe(true)
      expect([...fakeDed.sessions.values()].some((s) => s.target.podName === "sbx-snapshot-proxy-node-1")).toBe(false)
      await Effect.runPromise(dedInst.terminate)
    } finally {
      h.cleanup()
    }
  })

  test("rolling upgrade: derives SBX_NFS_IMAGE_STEP only when S3 manifest or legacy PVC lacks current nfsAbi", async () => {
    const { fake, service } = await makeService()
    const bucket = fake.s3Buckets.get("sbx-snapshots-123456789012-us-west-2")!
    const oldImg = "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:pre-v2"
    bucket.set("snapshots/old-s3.json", JSON.stringify({
      version: 2, kind: "base", id: "old-s3", image: oldImg, arch: "arm64",
      compression: "zstd", dataKey: "snapshots/old-s3.tar.zst", sizeBytes: 12, createdAt: "2026-12-01T00:00:00Z",
    }))
    bucket.set("snapshots/cur-s3.json", JSON.stringify({
      version: 2, kind: "base", id: "cur-s3", image: oldImg, arch: "arm64",
      compression: "zstd", dataKey: "snapshots/cur-s3.tar.zst", sizeBytes: 12, nfsAbi: SBX_NFS_ABI, createdAt: "2026-12-01T00:00:00Z",
    }))

    // S3 manifest with current nfsAbi builds nothing.
    const curWoken = await create(service, { name: "sbx-cur-s3", image: { snapshot: s3SnapshotId("cur-s3") } })
    expect(fake.dockerBuilds).toHaveLength(0)
    expect(fake.the("pod", "sbx-cur-s3")!.spec.containers[0].image).toBe(oldImg)
    await run(curWoken.terminate)

    // Pre-upgrade S3 manifest without nfsAbi derives SBX_NFS_IMAGE_STEP.
    const oldWoken = await create(service, { name: "sbx-old-s3", image: { snapshot: s3SnapshotId("old-s3") } })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(fake.dockerBuilds[0]!.dockerfile).toContain(SBX_NFS_IMAGE_STEP.commands[0]!.slice(0, 24))
    expect(fake.the("pod", "sbx-old-s3")!.spec.containers[0].image).not.toBe(oldImg)
    await run(oldWoken.terminate)

    // Legacy PVC annotated with current NFS_ABI builds nothing.
    fake.objects.set("pvc/sbx/sbx-cur-pvc", {
      kind: "PersistentVolumeClaim",
      metadata: { name: "sbx-cur-pvc", namespace: "sbx", annotations: { "sbxctl.dev/image": oldImg, "sbxctl.dev/arch": "arm64", [NFS_ABI]: SBX_NFS_ABI } },
      spec: {},
    })
    const curPvcWoken = await create(service, { name: "sbx-cur-pvc", image: { snapshot: diskSnapshotId("sbx-cur-pvc") } })
    expect(fake.dockerBuilds).toHaveLength(1)
    await run(curPvcWoken.terminate)

    // Legacy PVC without NFS_ABI derives SBX_NFS_IMAGE_STEP (unique base URI so a new build runs).
    const oldPvcImg = "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:pre-v2-pvc"
    fake.objects.set("pvc/sbx/sbx-old-pvc", {
      kind: "PersistentVolumeClaim",
      metadata: { name: "sbx-old-pvc", namespace: "sbx", annotations: { "sbxctl.dev/image": oldPvcImg, "sbxctl.dev/arch": "arm64" } },
      spec: {},
    })
    const oldPvcWoken = await create(service, { name: "sbx-old-pvc", image: { snapshot: diskSnapshotId("sbx-old-pvc") } })
    expect(fake.dockerBuilds).toHaveLength(2)
    expect(fake.the("pod", "sbx-old-pvc")!.spec.containers[0].image).not.toBe(oldPvcImg)
    await run(oldPvcWoken.terminate)

    // Image tag encoding prevents I0 -> I1 -> I2 rebuild loops when an unrolled Python daemon omits nfsAbi.
    const taggedSpec = { base: oldImg, prebuilt: oldImg, steps: [SBX_NFS_IMAGE_STEP] }
    const taggedName = imageTagFor(taggedSpec, "linux/arm64")
    expect(taggedName).toStartWith(`sbx-${SBX_NFS_ABI}-`)
    const taggedUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:${taggedName}`
    expect(imageHasCurrentNfsAbi(taggedUri)).toBe(true)
    expect(imageHasCurrentNfsAbi(`${taggedUri}@sha256:${"a".repeat(64)}`)).toBe(true)
    expect(imageHasCurrentNfsAbi(oldImg)).toBe(false)
    bucket.set("snapshots/v2-no-field.json", JSON.stringify({
      version: 2, kind: "base", id: "v2-no-field", image: taggedUri, arch: "arm64",
      compression: "zstd", dataKey: "snapshots/v2-no-field.tar.zst", sizeBytes: 12, createdAt: "2026-12-01T00:00:00Z",
    }))
    const v2NoFieldWoken = await create(service, { name: "sbx-v2-nofield", image: { snapshot: s3SnapshotId("v2-no-field") } })
    expect(fake.dockerBuilds).toHaveLength(2)
    expect(fake.the("pod", "sbx-v2-nofield")!.spec.containers[0].image).toBe(taggedUri)
    await run(v2NoFieldWoken.terminate)
  })

  test("rolling upgrade: rollbackInPlace and prepare() return null for pre-PR-#189 v1 pods lacking NFS_ABI", async () => {
    const h = await makePr5Harness({ sharedNamespace: "sbx-system" })
    try {
      const snapId = "snap-v1-guard"
      const v1Img = "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-legacyv1"
      const manifest = { version: 2, id: snapId, kind: "base", image: v1Img, arch: "arm64", dataKey: "snapshots/v1-guard.tar.zst", compression: "zstd", sizeBytes: 4096, createdAt: "2026-12-01T00:00:00Z" }
      const origFetch = h.transport.fetch!
      const svc = await provideSvc(h, {
        ...h.transport,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetch(url, init),
      })
      const podName = "sbx-v1-live"
      const boot = "v1boot12"
      h.srv.pods.set(podName, {
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: podName,
          namespace: "sbx",
          uid: "uid-v1-live",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": podName, "sbxctl.dev/boot": boot },
          annotations: { [AGENT_NONCE_ANN]: "nonce-v1", [SHARED_PROXY_ANN]: "1" },
        },
        spec: { nodeName: "node-w2", nodeSelector: { "kubernetes.io/arch": "arm64" }, containers: [{ name: "sandbox", image: v1Img }] },
        status: { phase: "Running", podIP: "10.77.2.210", containerStatuses: [{ name: "sandbox", ready: true, state: { running: {} } }] },
      })
      const found = await Effect.runPromise(svc.find(`nitro:pod:${podName}:${boot}`))
      expect(found).not.toBeNull()
      expect(await Effect.runPromise(found!.rollbackInPlace!({ snapshotId: s3SnapshotId(snapId), spec: { env: {}, sidecars: [], egress: [] }, getCompactBundle: async () => "H4sIAAAAAAAA/v1" }))).toBeNull()
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8081)).toBe(false)

      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const aws = createAwsServices(cfg, {
        ...h.transport,
        fetch: async (url, init) => url.includes(`snapshots/${snapId}.json`)
          ? { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          : origFetch(url, init),
      })
      const cluster = createCluster(cfg, aws, createImageBuilder(cfg, aws, h.transport), h.transport)
      const prepared = await cluster.prepare!({
        name: podName,
        currentInstanceId: `nitro:pod:${podName}:${boot}`,
        baseSnapshotId: s3SnapshotId(snapId),
        cpu: 2,
        memoryMiB: 4096,
        timeoutSeconds: 3600,
        spec: { env: {}, sidecars: [], egress: [] },
      }, () => {})
      expect(prepared).toBeNull()
    } finally {
      h.cleanup()
    }
  })

  test("standbyPodSpec and coldAgentPodSpec set SBX_SNAPSHOT_WARM_URL and _sbx_prewarm_snapshot_proxy hits /livez asynchronously", async () => {
    const cfg = resolveNitroOptions({ region: "us-west-2", cluster: "acme" })
    const builders = createPodBuilders({
      config: cfg,
      ns: "sbx",
      aws: {} as ReturnType<typeof createAwsServices>,
      apply: async () => "",
    })
    const envOf = (pod: Record<string, any>) =>
      Object.fromEntries(((pod.spec?.containers?.[0]?.env ?? []) as Array<{ name: string; value?: string }>).map((e) => [e.name, e.value]))

    const baseStandby = {
      reservationId: "r1",
      slotIndex: 1,
      profileLabel: "bare",
      ownerLabel: "u",
      ttlSeconds: 600,
      expires: "2030-01-01T00:00:00.000Z",
      cpu: 2,
      memoryMiB: 2048,
      image: "img:1",
      arch: "arm64",
    }
    expect(envOf(builders.standbyPodSpec({ ...baseStandby, snapshotSvcIp: "172.20.1.10" })).SBX_SNAPSHOT_WARM_URL).toBe("http://172.20.1.10:8080")
    expect(envOf(builders.standbyPodSpec({ ...baseStandby, snapshotSvcIp: "fd00::10" })).SBX_SNAPSHOT_WARM_URL).toBe("http://[fd00::10]:8080")
    expect(envOf(builders.standbyPodSpec({ ...baseStandby, snapshotSvcIp: null })).SBX_SNAPSHOT_WARM_URL).toBeUndefined()

    const baseCold = {
      podName: "sbx-1",
      boot: "b1",
      image: "img:1",
      arch: "arm64",
      cpu: 2,
      memoryMiB: 2048,
      lifetimeSeconds: 600,
      diskMode: "ephemeral" as const,
      agentNonce: "aa",
      podTokenHash: "bb",
      hasCustomSidecars: false,
    }
    expect(envOf(builders.coldAgentPodSpec({ ...baseCold, snapshotSvcIp: "172.20.1.10" })).SBX_SNAPSHOT_WARM_URL).toBe("http://172.20.1.10:8080")
    expect(envOf(builders.coldAgentPodSpec({ ...baseCold, snapshotSvcIp: "fd00::10" })).SBX_SNAPSHOT_WARM_URL).toBe("http://[fd00::10]:8080")
    expect(envOf(builders.coldAgentPodSpec({ ...baseCold })).SBX_SNAPSHOT_WARM_URL).toBeUndefined()

    expect(readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/agent.py"), "utf8")).toContain('"SBX_SNAPSHOT_WARM_URL"')

    const hits: string[] = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        hits.push(new URL(req.url).pathname)
        return new Response("ok\n", { status: 200 })
      },
    })
    const dir = mkdtempSync(join(tmpdir(), "sbx-prewarm-"))
    try {
      const launchPath = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
      const nitroDir = join(dir, "nitro")
      const runDir = join(dir, "run")
      const rootDir = join(dir, "root")
      const diskDir = join(dir, "disk")
      mkdirSync(nitroDir, { recursive: true })
      mkdirSync(runDir, { recursive: true })
      mkdirSync(rootDir, { recursive: true })
      mkdirSync(diskDir, { recursive: true })

      const runBash = async (cmd: string, extraEnv: Record<string, string> = {}) => {
        const proc = Bun.spawn(["bash", "-c", cmd], {
          env: { ...process.env, SBX_RUN_DIR: runDir, SBX_NITRO_DIR: nitroDir, SBX_ROOT_DIR: rootDir, SBX_DISK_DIR: diskDir, ...extraEnv },
          stdout: "pipe",
          stderr: "pipe",
        })
        const [stdout, exitCode] = await Promise.all([new Response(proc.stdout).text(), proc.exited])
        return { status: exitCode, stdout }
      }

      // 1) Prefers ${NITRO_DIR}/snapshot-url over fallback arg.
      writeFileSync(join(nitroDir, "snapshot-url"), `http://127.0.0.1:${srv.port}/`)
      const res1 = await runBash(
        `export SBX_LAUNCH_LIB_ONLY=1; . ${JSON.stringify(launchPath)}; _sbx_prewarm_snapshot_proxy "http://127.0.0.1:1"; unset SBX_SNAPSHOT_WARM_URL; echo "AFTER=\${SBX_SNAPSHOT_WARM_URL:-unset}"; wait`,
        { SBX_SNAPSHOT_WARM_URL: "http://127.0.0.1:1" },
      )
      expect(res1.status).toBe(0)
      expect(res1.stdout.trim()).toBe("AFTER=unset")
      expect(hits).toEqual(["/livez"])

      // 2) Falls back to arg when snapshot-url is absent.
      rmSync(join(nitroDir, "snapshot-url"))
      const res2 = await runBash(
        `export SBX_LAUNCH_LIB_ONLY=1; . ${JSON.stringify(launchPath)}; _sbx_prewarm_snapshot_proxy "http://127.0.0.1:${srv.port}"; wait`,
      )
      expect(res2.status).toBe(0)
      expect(hits).toEqual(["/livez", "/livez"])
    } finally {
      srv.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
