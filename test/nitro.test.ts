/**
 * The AWS Nitro Sandboxes provider (`src/providers/nitro`) against an account and a cluster in
 * memory (fake-nitro.ts): its options and config.toml, what it keeps in the account, a sandbox's
 * life on the cluster, what `sbx doctor` says of a setup with a piece missing, and the engine on top.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Cause, Clock, Duration, Effect, Exit, Layer, ManagedRuntime } from "effect"
import { exportAwsCredentials, invalidateAwsCredentials, presignEksToken, presignS3GetUrl } from "../src/core/aws-sigv4.ts"
import { awsStateDir } from "../src/core/aws-sigv4.ts"
import { STATE_DIR } from "../src/core/host.ts"
import type { CoreSettings, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import { layered, profileInput, repoTomlRoot } from "../src/core/toml.ts"
import { base as basePlugin } from "../src/plugins/base/index.ts"
import { image as imagePlugin } from "../src/plugins/image/index.ts"
import { secondsLeft } from "../src/plugins/ssh/fast.ts"
import { ssh } from "../src/plugins/ssh/index.ts"
import {
  AgentClient,
  AgentRequestError,
  AgentUnavailableError,
  derivePodAgentToken,
  SharedProxyClient,
  SharedProxyError,
  signSbxAdminRequest,
  type AgentClaimStreamResult,
  type AgentExecResult,
  type AgentTarget,
  type AgentTunnel,
  type SharedProxyResponse,
  type SharedProxyTarget,
} from "../src/providers/nitro/agent-client.ts"
import { createAwsServices, generateEphemeralCa, x509SubjectHash } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { diskSnapshotId, dockerfileOf, getInProcessNitroScheduler, imageHash, nitro, nitroWith, resolveNitroOptions, s3SnapshotId, setInProcessNitroScheduler, type NitroOptions } from "../src/providers/nitro/index.ts"
import { createK8sClient, KubeStatusError } from "../src/providers/nitro/k8s.ts"
import { createReservations, HOLD_COMMAND, reserveCommands } from "../src/providers/nitro/reserve.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  createInProcessSchedulerClient,
  createNitroSchedulerClient,
  isReadyHoldMatch,
  NitroSchedulerRegistry,
  OVERLAY_ANN,
  parseCpuMilli,
  parseMemoryMiB,
  podRequests,
  projectNode,
  projectPod,
  rankNodes,
  rankStandbyCandidates,
  schedulerClientFromEnv,
  startNitroSchedulerServer,
} from "../src/providers/nitro/scheduler.ts"
import { AGENT_CONTROL_PORT, AgentPortForbiddenError, buildNodeProxySessionPayload, createSharedProxyManager } from "../src/providers/nitro/shared-proxies.ts"
import { AGENT_NONCE_ANN, defaultNitroTransport, nitroPortForwardWs, RESERVATION_KEY, SHARED_PROXY_ANN, type NitroTransport } from "../src/providers/nitro/types.ts"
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
    expect(container.command).toEqual(["bash", "/run/sbx-nitro/launch.sh", "bash", "-c", "echo runner"])
    expect(container.securityContext).toEqual({ privileged: true })
    expect(container.resources.limits).toEqual({ cpu: "2", memory: "4096Mi" })

    // Default running disk uses emptyDir + sparse loopback ext4 (zero EBS provisioning wait), plus snapshot sidecar.
    expect(fake.names("pvc")).toEqual([])
    const diskVol = pod.spec.volumes.find((v: Record<string, any>) => v.name === "disk")
    expect(diskVol).toEqual({ name: "disk", emptyDir: { sizeLimit: "30Gi" } })
    expect(container.volumeMounts.find((m: Record<string, any>) => m.name === "disk")?.mountPath).toBe("/sbx-disk-backing")
    expect(fake.the("pod", "sbx-api-snapshot")!.spec.serviceAccountName).toBe("sbx-snapshot")
    expect(fake.the("pod", "sbx-api-snapshot")!.spec.automountServiceAccountToken).toBe(false)
    expect(fake.the("pod", "sbx-api-snapshot")!.metadata.annotations).toMatchObject(EXPECTED_THROTTLES)
    const snapContainer = fake.the("pod", "sbx-api-snapshot")!.spec.containers[0]
    expect(snapContainer.readinessProbe).toBeUndefined()
    expect(snapContainer.volumeMounts).toContainEqual({ name: "cache-auth", mountPath: "/etc/sbx-cache", readOnly: true })
    expect(fake.the("pod", "sbx-api-snapshot")!.spec.volumes).toContainEqual({
      name: "cache-auth",
      secret: { secretName: "sbx-blob-cache-auth", optional: true, defaultMode: 0o400 },
    })
    expect(pod.spec.volumes.some((v: Record<string, any>) => String(v.name).includes("cache") || v.secret?.secretName === "sbx-blob-cache-auth")).toBe(false)
    const snapToken = fake.the("secret", "sbx-api-snapshot-token")!.stringData.token
    expect(snapToken).toMatch(/^[0-9a-f]{64}$/)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["snapshot-url"]).toBe(`http://${fake.the("service", "sbx-api-snapshot")!.spec.clusterIP}:8080`)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["disk-mode"]).toBe("ephemeral")
    expect(fake.the("configmap", "sbx-api-cfg")!.data["disk-gib"]).toBe("30")
    expect(fake.the("configmap", "sbx-api-cfg")!.data["layer.py"]).toContain("plan_snapshot")
    const launchShText = fake.the("configmap", "sbx-api-cfg")!.data["launch.sh"]
    expect(launchShText).toContain('[ "$disk_mode" != "ephemeral" ] && sync')
    expect(launchShText).toMatch(/_sbx_http_health "\$\{snap_url\}\/health"[\s\S]*stop\.sh/)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["restore-compression"]).toBe("")
    expect(JSON.stringify(fake.the("configmap", "sbx-api-cfg")!.data)).not.toContain(snapToken)
    expect(fake.the("networkpolicy", "sbx-api")!.spec.podSelector.matchExpressions[0].values).toEqual(["sidecar", "egress", "snapshot"])
    expect(fake.names("namespace")).toEqual(["sbx"])
    expect(fake.names("storageclass")).toEqual(["sbx"])
    await run(made.awaitSidecars!)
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
    expect(fake.the("configmap", "sbx-ebs-cfg")!.data["disk-mode"]).toBe("ebs")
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
      podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-api" }, matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sidecar", "egress", "snapshot"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { "sbxctl.dev/sandbox": "sbx-api", "sbxctl.dev/role": "sandbox" } } }] }],
    })
    expect(fake.the("pod", "sbx-api")!.metadata.labels["sbxctl.dev/role"]).toBe("sandbox")
    expect(side.metadata.labels["sbxctl.dev/role"]).toBe("sidecar")
    expect(side.metadata.annotations["sandbox.amazonaws.com/ingress-bandwidth"]).toBe("2G")
    expect(fake.the("pod", "sbx-api-egress")!.metadata.annotations["sandbox.amazonaws.com/egress-packets-per-second"]).toBe("200000")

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
    expect([fake.names("service"), fake.names("secret"), fake.names("networkpolicy"), fake.names("configmap"), fake.names("pvc")]).toEqual([["sbx-blob-cache"], [], [], [], []])
    expect(await run(service.find(made.id))).toBeNull()

    // Waking builds nothing: the S3 manifest says which image it runs, and for which kind of machine,
    // whatever this machine would build for.
    const elsewhere = (await makeService({ ...REGION, platform: "linux/amd64" }, fake)).service
    const woken = await create(elsewhere, { image: { snapshot }, spec: GUARDED })
    expect(fake.the("pod", "sbx-api")!.spec.nodeSelector).toEqual({ "kubernetes.io/arch": "arm64" })
    expect(fake.the("pod", "sbx-api-edge")!.spec.nodeSelector).toEqual({ "kubernetes.io/arch": "arm64" })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(fake.the("pod", "sbx-api")!.spec.containers[0].image).toBe(image)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["restore-compression"]).toBe("zstd")
    expect(JSON.parse(fake.the("secret", "sbx-api-snapshot")!.stringData["config.json"]).restore_key).toBe(`snapshots/${snapId}.tar.zst`)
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
    expect(fake.names("pod")).toEqual(["sbx-api", "sbx-api-snapshot"])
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
      "info shared node proxies: not installed (optional; sandboxes use per-sandbox companions; infra/nitro adds them)",
      "ok locality-aware scheduling: 0 cluster nodes visible",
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
    const noCache = await doctor((fake) => void fake.objects.delete("service/sbx/sbx-blob-cache"))
    expect(fixes(noCache.findings)).toEqual([])
    expect(noCache.findings.find((f) => f.level === "info")?.label).toContain("node blob cache sbx-blob-cache: not installed")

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
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash({ base: "python:3.12-slim-bookworm", steps: [] }, "linux/arm64")}`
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
    expect(JSON.parse(fake.the("secret", "sbx-a-snapshot")!.stringData["config.json"]).restore_key).toBe(`snapshots/${bakedSnapId}.tar.zst`)
    expect(JSON.parse(fake.the("secret", "sbx-b-snapshot")!.stringData["config.json"]).restore_key).toBe(`snapshots/${bakedSnapId}.tar.zst`)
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
      fake.onExec = (cmd) => {
        if (cmd === "bash -s") {
          return {
            code: 0,
            stdout: "__SBX_UPLOADED__\nE:ssh:ready\nE:t3:pair-url:http://127.0.0.1:37730/pair?token=p1\nS:ready\n",
            stderr: "",
          }
        }
        return { code: 0, stdout: "", stderr: "" }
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
      expect(fake.execs.map((e) => e.command)).toEqual(["bash -s"])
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

// ---------------------------------------------------------------- Python layer.py overlayfs, throwaways, plan & merge

describe("layer.py helper", () => {
  const LAYER_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "layer.py")
  const hasPython = spawnSync("python3", ["--version"]).status === 0
  const runPy = (args: string[]) => {
    const out = spawnSync("python3", [LAYER_PY, ...args], { encoding: "utf8" })
    if (out.status !== 0) throw new Error(`layer.py ${args[0]} failed (${out.status}): ${out.stderr}\n${out.stdout}`)
    return out.stdout.trim()
  }

  test.skipIf(!hasPython)("excludes throwaways, triggers rebase on large deltas, and merges base + delta", () => {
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
      const p0 = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(p0).toMatchObject({ kind: "base", reason: "initial", needs_merge: false, docker_mode: "none", upper_bytes: 125 })

      // 2. Docker present + matching digest -> docker_mode = "inherit" on small delta.
      writeFileSync(join(disk, "docker", "image.db"), "d1")
      const digest = runPy(["docker-digest", join(disk, "docker")])
      expect(digest).toMatch(/^[0-9a-f]{64}$/)
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 1000, has_docker: true, docker_digest: digest }))
      const pDelta = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDelta).toMatchObject({ kind: "delta", reason: "delta", needs_merge: false, docker_mode: "inherit" })

      // Docker changed -> docker_mode = "new".
      writeFileSync(join(disk, "docker", "container.json"), "{}")
      const pDockerChanged = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDockerChanged).toMatchObject({ kind: "delta", docker_mode: "new" })

      // 3. Rebase triggers: large_delta (>= --rebase-delta-bytes) and large_delta_ratio (>= 50% of base_bytes).
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 10000, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "100", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "large_delta", needs_merge: true,
      })
      writeFileSync(meta, JSON.stringify({ has_base: true, base_bytes: 200, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))).toMatchObject({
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
      runPy(["merge", "--disk", disk, "--dest", stage, "--opaque-xattr", "user.overlay.opaque", "--whiteout-xattr", "user.overlay.whiteout"])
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

// ---------------------------------------------------------------- Python snapshot.py sidecar against mock Pod Identity & S3

describe("snapshot.py sidecar", () => {
  const SNAPSHOT_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "snapshot.py")
  const LAYER_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "layer.py")
  const BLOB_CACHE_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "blob-cache.py")
  const spawnBlobCache = (cfgPath: string) => {
    const bin = process.env.SBX_BLOB_CACHE_BIN?.trim()
    return bin
      ? spawn(bin, ["blob-cache", cfgPath], { stdio: ["ignore", "pipe", "pipe"] })
      : spawn("python3", [BLOB_CACHE_PY, cfgPath], { stdio: ["ignore", "pipe", "pipe"] })
  }
  const hasPython = Bun.spawnSync(["python3", "--version"]).exitCode === 0

  const startHttp = (handler: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void | boolean) =>
    new Promise<{ readonly port: number; readonly close: () => Promise<void> }>((resolve) => {
      const server = createServer((req, res) => {
        const chunks: Buffer[] = []
        req.on("data", (c: Buffer) => chunks.push(c))
        req.on("end", () => {
          handler(req, res, Buffer.concat(chunks))
        })
      })
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address() as { port: number }
        resolve({ port: addr.port, close: () => new Promise<void>((done) => server.close(() => done())) })
      })
    })

  const encodeAws = (s: string, slash = true) =>
    encodeURIComponent(s)
      .replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
      .replace(/%2F/gi, slash ? "%2F" : "/")

  const signAws = (secretKey: string, dateStamp: string, region: string, sts: string) => {
    const hmac = (k: string | Buffer, d: string) => createHmac("sha256", k).update(d).digest()
    return createHmac("sha256", hmac(hmac(hmac(hmac(`AWS4${secretKey}`, dateStamp), region), "s3"), "aws4_request")).update(sts).digest("hex")
  }

  const verifySigV4 = (req: IncomingMessage, body: Buffer, secretKey: string, region: string, expectedToken?: string) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1")
    if (url.searchParams.has("X-Amz-Algorithm")) {
      const alg = url.searchParams.get("X-Amz-Algorithm")
      const cred = url.searchParams.get("X-Amz-Credential") ?? ""
      const amzDate = url.searchParams.get("X-Amz-Date") ?? ""
      const signedHeaders = url.searchParams.get("X-Amz-SignedHeaders") ?? ""
      const sig = url.searchParams.get("X-Amz-Signature") ?? ""
      const secTok = url.searchParams.get("X-Amz-Security-Token") ?? ""
      if (alg !== "AWS4-HMAC-SHA256") return `bad presign algorithm: ${alg}`
      if (expectedToken && secTok !== expectedToken) return `presign missing/bad security token`
      const [, dateStamp, sigRegion] = cred.split("/")
      if (!dateStamp || sigRegion !== region) return `presign region mismatch: ${sigRegion}`
      const query = [...url.searchParams.entries()]
        .filter(([k]) => k !== "X-Amz-Signature")
        .map(([k, v]) => [encodeAws(k), encodeAws(v)] as const)
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1].localeCompare(b[1])))
        .map(([k, v]) => `${k}=${v}`)
        .join("&")
      const canonicalHeaders = signedHeaders.split(";").map((h) => `${h}:${String(req.headers[h] ?? "").trim()}\n`).join("")
      const canonical = [req.method, url.pathname, query, canonicalHeaders, signedHeaders, "UNSIGNED-PAYLOAD"].join("\n")
      const scope = `${dateStamp}/${region}/s3/aws4_request`
      const sts = ["AWS4-HMAC-SHA256", amzDate, scope, createHash("sha256").update(canonical).digest("hex")].join("\n")
      return sig === signAws(secretKey, dateStamp, region, sts) ? null : `presign signature mismatch`
    }

    const auth = req.headers.authorization ?? ""
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]+)$/.exec(auth)
    if (!m) return `bad auth header: ${auth}`
    const [, , dateStamp, sigRegion, signedHeaders, sig] = m
    if (sigRegion !== region) return `region mismatch: ${sigRegion}`
    if (expectedToken && req.headers["x-amz-security-token"] !== expectedToken) return `missing security token`
    const query = [...url.searchParams.entries()]
      .map(([k, v]) => [encodeAws(k), encodeAws(v)] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1].localeCompare(b[1])))
      .map(([k, v]) => `${k}=${v}`)
      .join("&")
    const canonicalHeaders = signedHeaders!.split(";").map((h) => `${h}:${String(req.headers[h] ?? "").trim()}\n`).join("")
    const hdrHash = String(req.headers["x-amz-content-sha256"] ?? "")
    const payloadHash = hdrHash === "UNSIGNED-PAYLOAD" ? "UNSIGNED-PAYLOAD" : createHash("sha256").update(body).digest("hex")
    const canonical = [req.method, url.pathname, query, canonicalHeaders, signedHeaders, payloadHash].join("\n")
    const amzDate = String(req.headers["x-amz-date"] ?? "")
    const scope = `${dateStamp}/${region}/s3/aws4_request`
    const sts = ["AWS4-HMAC-SHA256", amzDate, scope, createHash("sha256").update(canonical).digest("hex")].join("\n")
    return sig === signAws(secretKey, dateStamp!, region, sts) ? null : `signature mismatch`
  }

  const runPy = (args: string[]) =>
    new Promise<{ status: number; stdout: string; stderr: string }>((resolve) => {
      const child = spawn("python3", args, { stdio: ["ignore", "pipe", "pipe"] })
      let out = ""
      let errOut = ""
      child.stdout.on("data", (d) => (out += String(d)))
      child.stderr.on("data", (d) => (errOut += String(d)))
      child.once("exit", (code) => resolve({ status: code ?? 1, stdout: out, stderr: errOut }))
    })

  const runPyWithStdin = (args: string[], input: Buffer) =>
    new Promise<{ status: number; stdout: string; stderr: string }>((resolve) => {
      const child = spawn("python3", args, { stdio: ["pipe", "pipe", "pipe"] })
      let out = ""
      let errOut = ""
      child.stdout.on("data", (d) => (out += String(d)))
      child.stderr.on("data", (d) => (errOut += String(d)))
      child.once("exit", (code) => resolve({ status: code ?? 1, stdout: out, stderr: errOut }))
      child.stdin.end(input)
    })

  const waitReadyFile = async (readyFile: string, proc?: ReturnType<typeof spawn>, getErr?: () => string) => {
    for (const deadline = Date.now() + 10_000; Date.now() < deadline; ) {
      try {
        const text = await Bun.file(readyFile).text()
        if (text.trim()) return Number(text.trim())
      } catch {}
      if (proc && (proc.exitCode !== null || proc.signalCode !== null)) {
        const err = getErr?.().trim() ?? ""
        throw new Error(`process exited (${proc.exitCode ?? proc.signalCode}) before ${readyFile}${err ? `: ${err}` : ""}`)
      }
      await Bun.sleep(50)
    }
    throw new Error(`timeout waiting for ${readyFile}`)
  }

  const stopChild = async (proc: ReturnType<typeof spawn> | null) => {
    if (!proc || proc.exitCode !== null || proc.signalCode !== null) return
    const done = new Promise<void>((r) => proc.once("exit", () => r()))
    proc.kill("SIGTERM")
    if (proc.exitCode !== null || proc.signalCode !== null) return
    await done
  }

  test.skipIf(!hasPython)("serves /health, enforces token, validates ids, signs single & multipart S3 uploads, restores, and aborts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-snap-py-"))
    const objects = new Map<string, Buffer>()
    const uploads = new Map<string, { key: string; parts: Map<number, { etag: string; data: Buffer }> }>()
    const aborted: string[] = []
    const sigErrors: string[] = []
    const AK = "AKIAFAKEKEY123"
    const SK = "secretFakeKey456"
    const TOK = "sessionToken789"
    const POD_ID_TOKEN = "pod-identity-bearer-xyz"
    let podAuthHeader = ""
    let uploadSeq = 0

    const idSrv = await startHttp((req, res) => {
      podAuthHeader = String(req.headers.authorization ?? "")
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ AccessKeyId: AK, SecretAccessKey: SK, Token: TOK, Expiration: new Date(Date.now() + 3600_000).toISOString() }))
    })
    const s3Srv = await startHttp((req, res, body) => {
      const sigErr = verifySigV4(req, body, SK, "us-west-2", TOK)
      if (sigErr) sigErrors.push(`${req.method} ${req.url}: ${sigErr}`)
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      const key = decodeURIComponent(url.pathname.replace(/^\/test-bucket\//, ""))
      if (req.method === "HEAD") {
        const val = objects.get(key)
        if (!val) return void (res.writeHead(404), res.end())
        res.writeHead(200, { "Content-Length": String(val.length) })
        res.end()
        return
      }
      if (req.method === "POST" && url.searchParams.has("uploads")) {
        // Include +, /, ~ to exercise SigV4 encoding of special query characters.
        const uploadId = `up+load/id~${++uploadSeq}`
        uploads.set(uploadId, { key, parts: new Map() })
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
        return
      }
      if (req.method === "PUT" && url.searchParams.has("uploadId")) {
        const up = uploads.get(url.searchParams.get("uploadId")!)
        if (!up) return void (res.writeHead(404), res.end())
        const num = Number(url.searchParams.get("partNumber"))
        const etag = `"etag-${num}"`
        up.parts.set(num, { etag, data: body })
        res.writeHead(200, { ETag: etag })
        res.end()
        return
      }
      if (req.method === "POST" && url.searchParams.has("uploadId")) {
        const uid = url.searchParams.get("uploadId")!
        const up = uploads.get(uid)
        if (!up) return void (res.writeHead(404), res.end())
        const combined = Buffer.concat([...up.parts.entries()].sort((a, b) => a[0] - b[0]).map(([, p]) => p.data))
        objects.set(up.key, combined)
        uploads.delete(uid)
        res.writeHead(200, { "Content-Type": "application/xml" })
        res.end(`<CompleteMultipartUploadResult><Key>${up.key}</Key></CompleteMultipartUploadResult>`)
        return
      }
      if (req.method === "DELETE" && url.searchParams.has("uploadId")) {
        const uid = url.searchParams.get("uploadId")!
        aborted.push(uid)
        uploads.delete(uid)
        res.writeHead(204)
        res.end()
        return
      }
      if (req.method === "PUT") {
        if (req.headers["if-none-match"] === "*" && objects.has(key)) {
          res.writeHead(412)
          res.end("<Error><Code>PreconditionFailed</Code></Error>")
          return
        }
        objects.set(key, body)
        res.writeHead(200)
        res.end()
        return
      }
      if (req.method === "GET") {
        const val = objects.get(key)
        if (!val) return void (res.writeHead(404), res.end())
        const range = req.headers.range
        if (range) {
          const rm = /^bytes=(\d+)-(\d*)$/.exec(String(range))
          if (rm) {
            const start = Number(rm[1])
            const end = rm[2] ? Math.min(Number(rm[2]), val.length - 1) : val.length - 1
            const slice = val.subarray(start, end + 1)
            res.writeHead(206, { "Content-Range": `bytes ${start}-${end}/${val.length}`, "Content-Length": String(slice.length) })
            res.end(slice)
            return
          }
        }
        res.writeHead(200, { "Content-Length": String(val.length) })
        res.end(val)
        return
      }
      res.writeHead(400)
      res.end()
    })

    const tokenFile = join(dir, "pod-token")
    const cfgFile = join(dir, "config.json")
    const readyFile = join(dir, "ready")
    const snapToken = "sidecar-secret-token"
    const layer0Src = join(dir, "l0-src")
    const layer1Src = join(dir, "l1-src")
    const dockerSrc = join(dir, "docker-src")
    mkdirSync(join(layer0Src, "upper"), { recursive: true })
    mkdirSync(join(layer1Src, "upper"), { recursive: true })
    mkdirSync(join(dockerSrc, "docker"), { recursive: true })
    writeFileSync(join(layer0Src, "upper", "from-b0.txt"), "base-hello")
    writeFileSync(join(layer1Src, "upper", "from-d1.txt"), "delta-world")
    writeFileSync(join(dockerSrc, "docker", "state.txt"), "docker-data")
    const makeTgz = (cwd: string, target: string) => {
      const r = spawnSync("tar", ["-czf", "-", "-C", cwd, target])
      if (r.status !== 0) throw new Error(`tar failed: ${r.stderr}`)
      return Buffer.from(r.stdout)
    }
    objects.set("snapshots/b0.tar.gz", makeTgz(layer0Src, "upper"))
    objects.set("snapshots/d1.tar.gz", makeTgz(layer1Src, "upper"))
    objects.set("snapshots/b0.docker.tar.gz", makeTgz(dockerSrc, "docker"))
    writeFileSync(tokenFile, POD_ID_TOKEN)
    writeFileSync(
      cfgFile,
      JSON.stringify({
        listen: "127.0.0.1",
        port: 0,
        bucket: "test-bucket",
        region: "us-west-2",
        pod: "sbx-api",
        boot: "a1b2c3d4",
        image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-1",
        arch: "arm64",
        sandbox: "api",
        token: snapToken,
        exit_id: "sbx-api-a1b2c3d4-exit",
        restore_base: { id: "b0", data_key: "snapshots/b0.tar.gz", compression: "gzip", size_bytes: objects.get("snapshots/b0.tar.gz")!.length },
        restore_delta: { id: "d1", data_key: "snapshots/d1.tar.gz", compression: "gzip", size_bytes: objects.get("snapshots/d1.tar.gz")!.length },
        restore_docker: {
          key: "snapshots/b0.docker.tar.gz",
          compression: "gzip",
          size_bytes: objects.get("snapshots/b0.docker.tar.gz")!.length,
          owner: "b0",
          digest: "deadbeef",
        },
        part_size_bytes: 1024,
        s3_endpoint: `http://127.0.0.1:${s3Srv.port}`,
        ready_file: readyFile,
      }),
    )

    const proc = spawn("python3", [SNAPSHOT_PY, cfgFile], {
      env: {
        PATH: process.env.PATH ?? "",
        AWS_CONTAINER_CREDENTIALS_FULL_URI: `http://127.0.0.1:${idSrv.port}/v1/credentials`,
        AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: tokenFile,
      },
      stdio: ["ignore", "pipe", "pipe"],
    })
    let pyOut = ""
    let pyErr = ""
    proc.stdout.on("data", (d) => (pyOut += String(d)))
    proc.stderr.on("data", (d) => (pyErr += String(d)))

    try {
      const port = await waitReadyFile(readyFile, proc, () => pyErr)
      expect(port).toBeGreaterThan(0)
      const base = `http://127.0.0.1:${port}`
      const hdr = { "X-Sbx-Snapshot-Token": snapToken }

      // /health returns 200 immediately without waiting on credentials, auth enforced on other endpoints
      expect(await (await fetch(`${base}/health`)).text()).toBe("ok\n")
      expect((await fetch(`${base}/restore`)).status).toBe(403)
      expect((await fetch(`${base}/upload?id=sbx-api-1&compression=zstd`, { method: "PUT", headers: { "X-Sbx-Snapshot-Token": "wrong" }, body: "x" })).status).toBe(403)
      expect((await fetch(`${base}/upload?id=other-pod-1&compression=zstd`, { method: "PUT", headers: hdr, body: "x" })).status).toBe(400)
      expect((await fetch(`${base}/upload?id=sbx-api-bad&compression=lz4`, { method: "PUT", headers: hdr, body: "x" })).status).toBe(400)

      // /restore streams base, delta (directly into upper/), and docker archive in parallel via layer.py restore
      const snapTokenFile = join(dir, "snap-token")
      const restoreJsonFile = join(dir, "restore.json")
      const restoredDisk = join(dir, "restored-disk")
      writeFileSync(snapTokenFile, snapToken)
      writeFileSync(restoreJsonFile, JSON.stringify({ base: { compression: "gzip" }, delta: { compression: "gzip" }, docker: { compression: "gzip" } }))
      const restoreRes = await runPy([LAYER_PY, "restore", "--url", base, "--token-file", snapTokenFile, "--disk", restoredDisk, "--restore-json", restoreJsonFile])
      expect({ status: restoreRes.status, stderr: restoreRes.stderr }).toMatchObject({ status: 0 })
      expect(restoreRes.stderr).toContain("sbx-timing: phase=restore_part")
      expect(restoreRes.stderr).toContain("mode=presigned_single")
      expect(readFileSync(join(restoredDisk, "base", "upper", "from-b0.txt"), "utf8")).toBe("base-hello")
      expect(readFileSync(join(restoredDisk, "upper", "from-d1.txt"), "utf8")).toBe("delta-world")
      expect(readFileSync(join(restoredDisk, "docker", "state.txt"), "utf8")).toBe("docker-data")
      expect((await fetch(`${base}/restore?part=unknown`, { headers: hdr })).status).toBe(400)
      expect(podAuthHeader).toBe(POD_ID_TOKEN)

      // Single-PUT small base snapshot (< 1024 bytes) + commit -> v2 base manifest
      const small = Buffer.from("small-tar-zst-payload")
      expect((await fetch(`${base}/upload?id=sbx-api-small&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: small })).status).toBe(200)
      expect(objects.has("snapshots/sbx-api-small.json")).toBe(false)
      expect((await fetch(`${base}/commit?id=sbx-api-small&kind=base&docker=none`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get("snapshots/sbx-api-small.tar.zst")).toEqual(small)
      expect(JSON.parse(objects.get("snapshots/sbx-api-small.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "base", id: "sbx-api-small", compression: "zstd", dataKey: "snapshots/sbx-api-small.tar.zst", sizeBytes: small.length, sandbox: "api",
      })
      // Duplicate commit refused with 409
      expect((await fetch(`${base}/commit?id=sbx-api-small`, { method: "POST", headers: hdr })).status).toBe(409)

      // Depth-1 delta upload inheriting docker writes refs/ only to base b0 (never to previous delta d1).
      expect((await fetch(`${base}/upload?id=sbx-api-delta&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: Buffer.from("delta-payload") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-delta&kind=delta&docker=inherit`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(JSON.parse(objects.get("snapshots/sbx-api-delta.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "delta", base: { id: "b0" }, dockerOwner: "b0", dockerKey: "snapshots/b0.docker.tar.gz", dockerDigest: "deadbeef",
      })
      expect(objects.has("refs/b0/sbx-api-delta")).toBe(true)
      expect(objects.has("refs/d1/sbx-api-delta")).toBe(false)

      // Depth-1 delta with changed docker uploads part=docker and claims docker ownership while referencing base b0.
      expect((await fetch(`${base}/upload?id=sbx-api-d2&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: Buffer.from("d2-u") })).status).toBe(200)
      expect((await fetch(`${base}/upload?id=sbx-api-d2&compression=zstd&part=docker`, { method: "PUT", headers: hdr, body: Buffer.from("d2-docker") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-d2&kind=delta&docker=new&docker_digest=cafebabe`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get("snapshots/sbx-api-d2.docker.tar.zst")?.toString("utf8")).toBe("d2-docker")
      expect(JSON.parse(objects.get("snapshots/sbx-api-d2.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "delta", base: { id: "b0" }, dockerOwner: "sbx-api-d2", dockerDigest: "cafebabe", dockerKey: "snapshots/sbx-api-d2.docker.tar.zst",
      })
      expect(objects.has("refs/b0/sbx-api-d2")).toBe(true)

      // Large multipart snapshot (> 2 * 1024 bytes) via streamed body + commit
      const large = Buffer.alloc(2500, 0xab)
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(large.subarray(0, 900))
          controller.enqueue(large.subarray(900, 2100))
          controller.enqueue(large.subarray(2100))
          controller.close()
        },
      })
      expect((await fetch(`${base}/upload?id=sbx-api-big&compression=gzip`, { method: "PUT", headers: hdr, body: stream, duplex: "half" } as RequestInit)).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-big`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get("snapshots/sbx-api-big.tar.gz")).toEqual(large)
      expect(JSON.parse(objects.get("snapshots/sbx-api-big.json")!.toString("utf8")).sizeBytes).toBe(2500)

      // Abort cancels multipart upload without writing manifest
      expect((await fetch(`${base}/upload?id=sbx-api-abortme&compression=zstd`, { method: "PUT", headers: hdr, body: Buffer.alloc(1500, 0x11) })).status).toBe(200)
      expect((await fetch(`${base}/abort?id=sbx-api-abortme`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(aborted.length).toBe(1)
      expect(objects.has("snapshots/sbx-api-abortme.json")).toBe(false)

      // Exit snapshot writes both manifest and exits/<pod>/<boot>.json, and is idempotent on repeat
      expect((await fetch(`${base}/upload?id=sbx-api-a1b2c3d4-exit&compression=zstd`, { method: "PUT", headers: hdr, body: Buffer.from("exit") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-a1b2c3d4-exit&exit=1`, { method: "POST", headers: hdr })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-a1b2c3d4-exit&exit=1`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(JSON.parse(objects.get("exits/sbx-api/a1b2c3d4.json")!.toString("utf8"))).toMatchObject({ snapshot: "nitro:s3:sbx-api-a1b2c3d4-exit" })

      // Pre-existing S3 manifest cannot be overwritten (If-None-Match: * -> 409)
      objects.set("snapshots/sbx-api-conflict.json", Buffer.from("{}"))
      expect((await fetch(`${base}/upload?id=sbx-api-conflict&compression=zstd`, { method: "PUT", headers: hdr, body: Buffer.from("x") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-conflict`, { method: "POST", headers: hdr })).status).toBe(409)

      expect(sigErrors).toEqual([])
      expect(pyOut).toContain("sbx-timing: phase=creds_warmup")
      expect(pyOut).toContain("ok=1")
      expect(pyErr).toBe("")
    } finally {
      await stopChild(proc)
      await idSrv.close()
      await s3Srv.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test.skipIf(!hasPython)("presigned direct S3 upload/ranged-restore, chunk stall retry, proxy fallback, and Tier 2 blob-cache", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-cache-e2e-"))
    const objects = new Map<string, Buffer>()
    const uploads = new Map<string, { key: string; parts: Map<number, { etag: string; data: Buffer }> }>()
    const sigErrors: string[] = []
    const AK = "AKIAFAKEKEY123"
    const SK = "secretFakeKey456"
    const TOK = "sessionToken789"
    const POD_ID_TOKEN = "pod-identity-bearer-xyz"
    const CACHE_SECRET = "super-secret-cache-hmac-key"
    let uploadSeq = 0
    let s3GetCount = 0
    let stallRangeStart: number | null = null
    let stalledOnce = false
    let blockDirectS3 = false
    let sawUnsignedPayload = false

    const idSrv = await startHttp((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ AccessKeyId: AK, SecretAccessKey: SK, Token: TOK, Expiration: new Date(Date.now() + 3600_000).toISOString() }))
    })
    const s3Srv = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      if (blockDirectS3 && url.searchParams.has("X-Amz-Algorithm")) {
        req.socket.destroy()
        return
      }
      const chunks: Buffer[] = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        const body = Buffer.concat(chunks)
        if (req.headers["x-amz-content-sha256"] === "UNSIGNED-PAYLOAD") sawUnsignedPayload = true
        const sigErr = verifySigV4(req, body, SK, "us-west-2", TOK)
        if (sigErr) sigErrors.push(`${req.method} ${req.url}: ${sigErr}`)
        const key = decodeURIComponent(url.pathname.replace(/^\/test-bucket\//, ""))
        if (req.method === "HEAD") {
          const val = objects.get(key)
          if (!val) return void (res.writeHead(404), res.end())
          res.writeHead(200, { "Content-Length": String(val.length) })
          res.end()
          return
        }
        if (req.method === "POST" && url.searchParams.has("uploads")) {
          const uploadId = `mp-${++uploadSeq}`
          uploads.set(uploadId, { key, parts: new Map() })
          res.writeHead(200, { "Content-Type": "application/xml" })
          res.end(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`)
          return
        }
        if (req.method === "PUT" && url.searchParams.has("uploadId")) {
          const up = uploads.get(url.searchParams.get("uploadId")!)
          if (!up) return void (res.writeHead(404), res.end())
          const num = Number(url.searchParams.get("partNumber"))
          const etag = `"etag-${num}"`
          up.parts.set(num, { etag, data: body })
          res.writeHead(200, { ETag: etag })
          res.end()
          return
        }
        if (req.method === "POST" && url.searchParams.has("uploadId")) {
          const uid = url.searchParams.get("uploadId")!
          const up = uploads.get(uid)
          if (!up) return void (res.writeHead(404), res.end())
          const combined = Buffer.concat([...up.parts.entries()].sort((a, b) => a[0] - b[0]).map(([, p]) => p.data))
          objects.set(up.key, combined)
          uploads.delete(uid)
          res.writeHead(200, { "Content-Type": "application/xml" })
          res.end(`<CompleteMultipartUploadResult><Key>${up.key}</Key></CompleteMultipartUploadResult>`)
          return
        }
        if (req.method === "DELETE" && url.searchParams.has("uploadId")) {
          uploads.delete(url.searchParams.get("uploadId")!)
          res.writeHead(204)
          res.end()
          return
        }
        if (req.method === "PUT") {
          objects.set(key, body)
          res.writeHead(200)
          res.end()
          return
        }
        if (req.method === "GET") {
          s3GetCount += 1
          const val = objects.get(key)
          if (!val) return void (res.writeHead(404), res.end())
          const range = req.headers.range
          if (range) {
            const rm = /^bytes=(\d+)-(\d*)$/.exec(String(range))
            if (rm) {
              const start = Number(rm[1])
              const end = rm[2] ? Math.min(Number(rm[2]), val.length - 1) : val.length - 1
              if (stallRangeStart !== null && start === stallRangeStart && !stalledOnce) {
                stalledOnce = true
                // Deliberately hold connection open without sending headers so read_timeout triggers retry.
                setTimeout(() => { if (!res.writableEnded) res.destroy() }, 1500)
                return
              }
              const slice = val.subarray(start, end + 1)
              res.writeHead(206, { "Content-Range": `bytes ${start}-${end}/${val.length}`, "Content-Length": String(slice.length) })
              res.end(slice)
              return
            }
          }
          res.writeHead(200, { "Content-Length": String(val.length) })
          res.end(val)
          return
        }
        res.writeHead(400)
        res.end()
      })
    })
    await new Promise<void>((r) => s3Srv.listen(0, "127.0.0.1", r))
    const s3Port = (s3Srv.address() as { port: number }).port

    // Build a real compressed tar archive (> 20 KiB so multi-batch presigned multipart + ranged GET exercise).
    const bigSrc = join(dir, "big-src")
    mkdirSync(join(bigSrc, "upper"), { recursive: true })
    const pseudoRandom = randomBytes(64 * 1024)
    writeFileSync(join(bigSrc, "upper", "payload.bin"), pseudoRandom)
    const zstCheck = spawnSync("zstd", ["--version"])
    const useZstd = zstCheck.status === 0
    const comp = useZstd ? "zstd" : "gzip"
    const ext = useZstd ? "zst" : "gz"
    const tarR = spawnSync("bash", ["-c", useZstd ? `tar -cf - -C '${bigSrc}' upper | zstd -T0 -1 -c` : `tar -czf - -C '${bigSrc}' upper`])
    expect(tarR.status).toBe(0)
    const archiveBytes = Buffer.from(tarR.stdout)
    expect(archiveBytes.length).toBeGreaterThan(20_000)

    const cacheDir = join(dir, "cache")
    const cacheCfg = join(dir, "cache-cfg.json")
    const cacheReady = join(dir, "cache-ready")
    const cacheKeyFile = join(dir, "cache-key")
    writeFileSync(cacheKeyFile, CACHE_SECRET)
    writeFileSync(cacheCfg, JSON.stringify({ listen: "127.0.0.1", port: 0, cache_dir: cacheDir, max_bytes: 2 * 1024 * 1024, hmac_key_file: cacheKeyFile, ready_file: cacheReady, allow_insecure_origin: true, allow_private_origin: true }))

    const cacheProc = spawnBlobCache(cacheCfg)
    let cacheOut = ""
    let cacheErr = ""
    cacheProc.stdout.on("data", (d) => (cacheOut += String(d)))
    cacheProc.stderr.on("data", (d) => (cacheErr += String(d)))

    let snapProc: ReturnType<typeof spawn> | null = null
    let snapOut = ""
    let snapErr = ""
    try {
      const cachePort = await waitReadyFile(cacheReady, cacheProc, () => cacheErr)
      const cacheBase = `http://127.0.0.1:${cachePort}`

      // Standalone blob-cache HMAC auth, key validation, and Range checks
      expect(await (await fetch(`${cacheBase}/health`)).text()).toBe("ok\n")
      expect((await fetch(`${cacheBase}/blobs/snapshots/foo.tar.zst`)).status).toBe(403)
      expect((await fetch(`${cacheBase}/blobs/snapshots/bad..key?exp=9999999999&sig=00`)).status).toBe(400)
      expect((await fetch(`${cacheBase}/blobs/other/bad.bin?exp=9999999999&sig=00`)).status).toBe(400)
      const traversalStatus = await new Promise<number>((resolve, reject) => {
        import("node:http").then(({ request }) => {
          const r = request({ hostname: "127.0.0.1", port: cachePort, path: "/blobs/../etc/passwd?exp=9999999999&sig=00", method: "GET" }, (resp) => {
            resp.resume()
            resolve(resp.statusCode ?? 0)
          })
          r.on("error", reject)
          r.end()
        })
      })
      expect(traversalStatus).toBe(400)
      expect((await fetch(`${cacheBase}/blobs/snapshots/foo.tar.zst?exp=1&sig=deadbeef`)).status).toBe(403)

      const seedKey = `snapshots/cold-base.tar.${ext}`
      objects.set(seedKey, archiveBytes)

      const podTokenFile = join(dir, "pod-token")
      const snapToken = "sidecar-secret-token"
      const snapTokenFile = join(dir, "snap-token")
      const snapCfg = join(dir, "snap-cfg.json")
      const snapReady = join(dir, "snap-ready")
      writeFileSync(podTokenFile, POD_ID_TOKEN)
      writeFileSync(snapTokenFile, snapToken)
      writeFileSync(
        snapCfg,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          bucket: "test-bucket",
          region: "us-west-2",
          pod: "sbx-cache",
          boot: "b00t1234",
          image: "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-1",
          arch: "arm64",
          sandbox: "cache-sbx",
          token: snapToken,
          exit_id: "sbx-cache-b00t1234-exit",
          restore_base: { id: "cold-base", data_key: seedKey, compression: comp, size_bytes: 0 },
          part_size_bytes: 1024,
          unsigned_payload: true,
          cache_url: cacheBase,
          cache_key_file: cacheKeyFile,
          s3_endpoint: `http://127.0.0.1:${s3Port}`,
          ready_file: snapReady,
        }),
      )

      const spawnedSnap = spawn("python3", [SNAPSHOT_PY, snapCfg], {
        env: {
          PATH: process.env.PATH ?? "",
          AWS_CONTAINER_CREDENTIALS_FULL_URI: `http://127.0.0.1:${idSrv.port}/v1/credentials`,
          AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: podTokenFile,
        },
        stdio: ["ignore", "pipe", "pipe"],
      })
      snapProc = spawnedSnap
      spawnedSnap.stdout.on("data", (d) => (snapOut += String(d)))
      spawnedSnap.stderr.on("data", (d) => (snapErr += String(d)))
      const snapPort = await waitReadyFile(snapReady, spawnedSnap, () => snapErr)
      const snapBase = `http://127.0.0.1:${snapPort}`
      const hdr = { "X-Sbx-Snapshot-Token": snapToken }

      // 1. Cold restore: misses cache -> parallel ranged S3 GET with simulated stall on chunk 1 -> retries=1 -> warms cache!
      const restoreJson = join(dir, "restore.json")
      writeFileSync(restoreJson, JSON.stringify({ base: { compression: comp } }))
      const d1 = join(dir, "disk-1")
      stallRangeStart = 8192
      stalledOnce = false
      const r1 = await runPy([
        LAYER_PY, "restore", "--url", snapBase, "--token-file", snapTokenFile, "--disk", d1, "--restore-json", restoreJson,
        "--range-threshold-bytes", "4096", "--range-chunk-bytes", "8192", "--read-timeout", "0.35",
      ])
      expect(r1.status).toBe(0)
      expect(r1.stderr).toContain("mode=presigned_range")
      expect(r1.stderr).toContain("retries=1")
      expect(readFileSync(join(d1, "base", "upper", "payload.bin"))).toEqual(pseudoRandom)
      const getsAfterCold = s3GetCount
      expect(getsAfterCold).toBeGreaterThanOrEqual(2)

      // Poll GET <cacheUrl> directly until background cache warm completes, then restore once with zero S3 GETs.
      const presignInfo = await (await fetch(`${snapBase}/presign/restore?part=base`, { headers: hdr })).json() as { cacheUrl: string }
      let warmed = false
      for (let attempt = 0; attempt < 40; attempt++) {
        if ((await fetch(presignInfo.cacheUrl)).status === 200) {
          warmed = true
          break
        }
        await Bun.sleep(50)
      }
      expect(warmed).toBe(true)
      const getsBeforeHit = s3GetCount
      const d2 = join(dir, "disk-2")
      const rHit = await runPy([
        LAYER_PY, "restore", "--url", snapBase, "--token-file", snapTokenFile, "--disk", d2, "--restore-json", restoreJson,
        "--range-threshold-bytes", "4096", "--range-chunk-bytes", "8192",
      ])
      expect(rHit.status).toBe(0)
      expect(rHit.stderr).toContain("mode=cache")
      expect(readFileSync(join(d2, "base", "upper", "payload.bin"))).toEqual(pseudoRandom)
      expect(s3GetCount).toBe(getsBeforeHit)

      const signCacheGet = (blobKey: string) => {
        const exp = Math.floor(Date.now() / 1000) + 300
        const sig = createHmac("sha256", CACHE_SECRET).update(`GET\n${blobKey}\n\n${exp}`).digest("hex")
        return `${cacheBase}/blobs/${blobKey}?exp=${exp}&sig=${sig}`
      }
      const waitCachedBytes = async (blobKey: string, expected: Buffer) => {
        const getUrl = signCacheGet(blobKey)
        for (let i = 0; i < 60; i++) {
          const resp = await fetch(getUrl)
          if (resp.status === 200) {
            expect(Buffer.from(await resp.arrayBuffer()).equals(expected)).toBe(true)
            return
          }
          await Bun.sleep(50)
        }
        throw new Error(`timeout waiting for cache warm of ${blobKey}`)
      }

      // 2. /presign/upload/init must not return cacheUrl (no synchronous write-through from sandbox).
      const initProbe = await (await fetch(
        `${snapBase}/presign/upload/init?id=sbx-cache-initcheck&compression=${comp}&part=upper&mode=single`,
        { method: "POST", headers: hdr },
      )).json() as Record<string, unknown>
      expect(initProbe.cacheUrl).toBeUndefined()
      expect((await fetch(`${snapBase}/abort?id=sbx-cache-initcheck&part=upper`, { method: "POST", headers: hdr })).status).toBe(200)

      // Presigned direct multipart upload (> 16 parts) + async POST /warm after commit (no synchronous cache write-through).
      const up1 = await runPyWithStdin(
        [LAYER_PY, "upload", "--url", snapBase, "--token-file", snapTokenFile, "--id", "sbx-cache-up1", "--compression", comp, "--part", "upper", "--part-size-bytes", "1024"],
        archiveBytes,
      )
      expect(up1.status).toBe(0)
      expect(up1.stderr).toContain("mode=presigned_multipart")
      expect(up1.stderr).not.toContain("cache=")
      expect((await fetch(`${snapBase}/commit?id=sbx-cache-up1&kind=base&docker=none`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get(`snapshots/sbx-cache-up1.tar.${ext}`)).toEqual(archiveBytes)
      await waitCachedBytes(`snapshots/sbx-cache-up1.tar.${ext}`, archiveBytes)

      // Single-PUT presigned upload + async POST /warm on upper + docker=new after commit.
      const smallBuf = Buffer.from("tiny-delta-zst")
      const dockerBuf = Buffer.from("docker-state-blob")
      const upSingle = await runPyWithStdin(
        [LAYER_PY, "upload", "--url", snapBase, "--token-file", snapTokenFile, "--id", "sbx-cache-small", "--compression", comp, "--part", "upper", "--part-size-bytes", "1024"],
        smallBuf,
      )
      expect(upSingle.status).toBe(0)
      expect(upSingle.stderr).toContain("mode=presigned_single")
      expect(upSingle.stderr).not.toContain("cache=")
      const upDocker = await runPyWithStdin(
        [LAYER_PY, "upload", "--url", snapBase, "--token-file", snapTokenFile, "--id", "sbx-cache-small", "--compression", comp, "--part", "docker", "--part-size-bytes", "1024"],
        dockerBuf,
      )
      expect(upDocker.status).toBe(0)
      expect((await fetch(`${snapBase}/commit?id=sbx-cache-small&kind=base&docker=new&docker_digest=cafebabe`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get(`snapshots/sbx-cache-small.tar.${ext}`)).toEqual(smallBuf)
      expect(objects.get(`snapshots/sbx-cache-small.docker.tar.${ext}`)).toEqual(dockerBuf)
      await waitCachedBytes(`snapshots/sbx-cache-small.tar.${ext}`, smallBuf)
      await waitCachedBytes(`snapshots/sbx-cache-small.docker.tar.${ext}`, dockerBuf)

      expect(snapOut).toContain("cache_warm=ok")
      expect(cacheOut).toContain("phase=cache_warm")
      expect(cacheOut).not.toContain("phase=cache_put")

      // 3. Proxy fallback: when direct S3 from sandbox fails, upload (single & multipart) and restore seamlessly fall back to sidecar proxy!
      blockDirectS3 = true
      const upProxyMp = await runPyWithStdin(
        [LAYER_PY, "upload", "--url", snapBase, "--token-file", snapTokenFile, "--id", "sbx-cache-fallback-mp", "--compression", comp, "--part", "upper", "--part-size-bytes", "1024"],
        archiveBytes,
      )
      expect(upProxyMp.status).toBe(0)
      expect(upProxyMp.stderr).toContain("mode=proxy")
      expect(sawUnsignedPayload).toBe(true)
      expect((await fetch(`${snapBase}/commit?id=sbx-cache-fallback-mp&kind=base&docker=none`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get(`snapshots/sbx-cache-fallback-mp.tar.${ext}`)).toEqual(archiveBytes)

      const upProxySingle = await runPyWithStdin(
        [LAYER_PY, "upload", "--url", snapBase, "--token-file", snapTokenFile, "--id", "sbx-cache-fallback-sm", "--compression", comp, "--part", "upper", "--part-size-bytes", "1024"],
        smallBuf,
      )
      expect(upProxySingle.status).toBe(0)
      expect(upProxySingle.stderr).toContain("mode=proxy")
      expect((await fetch(`${snapBase}/commit?id=sbx-cache-fallback-sm&kind=base&docker=none`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get(`snapshots/sbx-cache-fallback-sm.tar.${ext}`)).toEqual(smallBuf)

      // Force proxy fallback on restore too (--proxy-only exercises /restore directly against snapshot.py ranged/chunked S3).
      const dProxy = join(dir, "disk-proxy")
      const rProxy = await runPy([
        LAYER_PY, "restore", "--url", snapBase, "--token-file", snapTokenFile, "--disk", dProxy, "--restore-json", restoreJson, "--proxy-only",
      ])
      expect(rProxy.status).toBe(0)
      expect(rProxy.stderr).toContain("mode=proxy")
      expect(readFileSync(join(dProxy, "base", "upper", "payload.bin"))).toEqual(pseudoRandom)

      expect(sigErrors).toEqual([])
      expect(cacheErr).toBe("")
      expect(snapErr).toBe("")
    } finally {
      await stopChild(cacheProc)
      await stopChild(snapProc)
      await idSrv.close()
      await new Promise<void>((done) => s3Srv.close(() => done()))
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test.skipIf(!hasPython)("blob-cache.py enforces HMAC, immutability, Range, and LRU eviction", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-lru-"))
    const key = "test-hmac-key"
    const cacheDir = join(dir, "cache")
    const cfg = join(dir, "cfg.json")
    const ready = join(dir, "ready")
    writeFileSync(cfg, JSON.stringify({ listen: "127.0.0.1", port: 0, cache_dir: cacheDir, max_bytes: 20, hmac_key: key, ready_file: ready }))
    const proc = spawnBlobCache(cfg)
    let errOut = ""
    proc.stderr.on("data", (d) => (errOut += String(d)))

    const signUrl = (op: string, blobKey: string, exp: number, origin = "") => {
      const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
      const sig = createHmac("sha256", key).update(`${op}\n${blobKey}\n${originHash}\n${exp}`).digest("hex")
      return { exp, sig }
    }

    try {
      const port = await waitReadyFile(ready, proc, () => errOut)
      const base = `http://127.0.0.1:${port}`
      const future = Math.floor(Date.now() / 1000) + 300

      // Put 12-byte blob k1
      const s1Put = signUrl("PUT", "snapshots/k1.tar.zst", future)
      expect((await fetch(`${base}/blobs/snapshots/k1.tar.zst?exp=${s1Put.exp}&sig=${s1Put.sig}`, { method: "PUT", body: "0123456789ab" })).status).toBe(200)
      // Immutable: second PUT to k1 with different content leaves original bytes intact
      const put2 = await fetch(`${base}/blobs/snapshots/k1.tar.zst?exp=${s1Put.exp}&sig=${s1Put.sig}`, { method: "PUT", body: "XXXXXXXXXXXX" })
      expect(await put2.json()).toMatchObject({ cached: true, existed: true })
      const s1Get = signUrl("GET", "snapshots/k1.tar.zst", future)
      const rangeResp = await fetch(`${base}/blobs/snapshots/k1.tar.zst?exp=${s1Get.exp}&sig=${s1Get.sig}`, { headers: { Range: "bytes=2-5" } })
      expect(rangeResp.status).toBe(206)
      expect(rangeResp.headers.get("content-range")).toBe("bytes 2-5/12")
      expect(await rangeResp.text()).toBe("2345")

      // Warm auth refuses wrong origin URL signature
      const sWarmBad = signUrl("WARM", "snapshots/k2.tar.zst", future, "http://evil.invalid/x")
      expect((await fetch(`${base}/warm/snapshots/k2.tar.zst?exp=${sWarmBad.exp}&sig=${sWarmBad.sig}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: "http://other.invalid/y" }),
      })).status).toBe(403)

      // Oversized blob > max_bytes rejected with 413
      const sBigPut = signUrl("PUT", "snapshots/big.tar.zst", future)
      expect((await fetch(`${base}/blobs/snapshots/big.tar.zst?exp=${sBigPut.exp}&sig=${sBigPut.sig}`, { method: "PUT", body: "a".repeat(25) })).status).toBe(413)

      // Put 12-byte blob k2 (12 + 12 = 24 > 20 max_bytes -> evicts k1 LRU!)
      const s2Put = signUrl("PUT", "snapshots/k2.tar.zst", future)
      expect((await fetch(`${base}/blobs/snapshots/k2.tar.zst?exp=${s2Put.exp}&sig=${s2Put.sig}`, { method: "PUT", body: "abcdefghijkl" })).status).toBe(200)
      expect((await fetch(`${base}/blobs/snapshots/k1.tar.zst?exp=${s1Get.exp}&sig=${s1Get.sig}`)).status).toBe(404)
      const s2Get = signUrl("GET", "snapshots/k2.tar.zst", future)
      expect(await (await fetch(`${base}/blobs/snapshots/k2.tar.zst?exp=${s2Get.exp}&sig=${s2Get.sig}`)).text()).toBe("abcdefghijkl")
      expect(errOut).toBe("")
    } finally {
      await stopChild(proc)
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
      const clusterWide = new Set(["namespace", "runtimeclass", "storageclass", "nodepool", "priorityclass"])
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
          if (plural === "services" && objName) serviceGetCount++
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
      await run(made.awaitSidecars!)

      const cfg = objects.get("configmaps/sbx/sbx-api-cfg")!
      expect(cfg.data.hosts).toContain("172.20.99.")
      expect(cfg.data["snapshot-url"]).toMatch(/^http:\/\/172\.20\.99\.\d+:8080$/)
      expect(objects.get("pods/sbx/sbx-api")!.spec.enableServiceLinks).toBe(false)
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
      expect([...objects.keys()].filter((k) => k.startsWith("services/"))).toEqual([])
      expect([...objects.keys()].filter((k) => k.startsWith("pods/"))).toEqual([])

      objects.set("services/sbx/sbx-blob-cache", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" } })
      objects.set("services/sbx/sbx-snapshot", { kind: "Service", metadata: { name: "sbx-snapshot", namespace: "sbx" } })
      objects.set("services/sbx/sbx-edge", { kind: "Service", metadata: { name: "sbx-edge", namespace: "sbx" } })
      objects.set("services/sbx/sbx-egress", { kind: "Service", metadata: { name: "sbx-egress", namespace: "sbx" } })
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
  test("launch.sh --sync-ca surgically installs, rotates, and removes CA with openssl -CAfile and -CApath verification", () => {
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

      const r1 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "c1-ca.crt")], { encoding: "utf8" })
      expect(r1.status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf1], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf1], { encoding: "utf8" }).status).toBe(0)

      const r2 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "c2-ca.crt")], { encoding: "utf8" })
      expect(r2.status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf2], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CApath", join(root, "etc/ssl/certs"), leaf2], { encoding: "utf8" }).status).toBe(0)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf1], { encoding: "utf8" }).status).not.toBe(0)
      expect(readFileSync(join(root, "etc/ssl/certs/ca-certificates.crt"), "utf8")).not.toContain(ca1.caCert.trim())

      const r3 = spawnSync("bash", [launchPath, "--sync-ca", root, join(dir, "missing.crt")], { encoding: "utf8" })
      expect(r3.status).toBe(0)
      expect(existsSync(join(root, "usr/local/share/ca-certificates/sbx-nitro-egress.crt"))).toBe(false)
      expect(existsSync(join(root, "etc/ssl/certs/sbx-nitro-egress.pem"))).toBe(false)
      expect(spawnSync("openssl", ["verify", "-CAfile", join(root, "etc/ssl/certs/ca-certificates.crt"), leaf2], { encoding: "utf8" }).status).not.toBe(0)
      expect(readFileSync(join(root, "etc/ssl/certs/ca-certificates.crt"), "utf8")).toContain(baseCa.caCert.trim())
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("egress.py EgressProxy generates a single multi-SAN EC certificate covering localhost and all routes", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-egress-san-"))
    try {
      const ca = generateEphemeralCa("egress-san-test")
      const py = `
import importlib.util, glob, json
spec = importlib.util.spec_from_file_location("egress_mod", ${JSON.stringify(resolve(import.meta.dir, "../src/providers/nitro/guest/egress.py"))})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
proxy = mod.EgressProxy({
  "ca_dir": ${JSON.stringify(dir)},
  "ca_cert": ${JSON.stringify(ca.caCert)},
  "ca_key": ${JSON.stringify(ca.caKey)},
  "routes": {"api.github.com": [], "api.anthropic.com": [], "uploads.github.com": [], "127.0.0.1": []},
})
crts = glob.glob(${JSON.stringify(join(dir, "certs/*.crt"))})
print(json.dumps({"certs": crts, "shared": proxy.contexts["api.github.com"] is proxy.base}))
`
      const out = spawnSync("python3", ["-c", py], { encoding: "utf8" })
      expect({ status: out.status, stderr: out.stderr }).toEqual({ status: 0, stderr: "" })
      const parsed = JSON.parse(out.stdout) as { certs: string[]; shared: boolean }
      expect(parsed.certs).toHaveLength(1)
      expect(parsed.shared).toBe(true)
      const ext = spawnSync("openssl", ["x509", "-in", parsed.certs[0]!, "-noout", "-ext", "subjectAltName"], { encoding: "utf8" })
      expect(ext.stdout).toContain("DNS:localhost")
      expect(ext.stdout).toContain("DNS:api.github.com")
      expect(ext.stdout).toContain("DNS:api.anthropic.com")
      expect(ext.stdout).toContain("DNS:uploads.github.com")
      expect(ext.stdout).toContain("IP Address:127.0.0.1")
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
        image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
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
    let svcSeq = 1
    let rv = 1

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const plural = parts[4] ?? ""
        const name = parts[5]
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
        if (req.method === "GET" && name) {
          const found = objects.get(`${plural}/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.1.${++svcSeq}`
          if (plural === "pods") obj.status = { phase: "Running", podIP: "10.0.0.9", containerStatuses: [{ state: { running: {} } }] }
          objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "DELETE") {
          events.push(url.pathname)
          if (url.pathname.endsWith("/pods")) {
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
      expect(events.some((p) => p.endsWith("/pods"))).toBe(true)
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
      expect(fake.calls.some((c) => c.cmd === "kubectl" && c.args.includes("--stop-first") && c.args.includes("--snapshot"))).toBe(true)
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
        const plural = parts[4] ?? ""
        const name = parts[5]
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
                  existing.status = { phase: "Running", podIP: "10.0.0.9", containerStatuses: [{ state: { running: {} } }] }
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
          const found = objects.get(`${plural}/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${plural}/sbx/${obj.metadata.name}`
          if (objects.has(k)) return Response.json({ status: "Failure", reason: "AlreadyExists", code: 409 }, 409)
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.2.${++svcSeq}`
          if (plural === "pods") obj.status = { phase: "Pending", containerStatuses: [] }
          objects.set(k, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "PATCH") {
          const cur = objects.get(`${plural}/sbx/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const patch = JSON.parse(await req.text()) as Record<string, any>
          if (patch.metadata?.annotations) cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...patch.metadata.annotations }
          return Response.json(cur)
        }
        if (req.method === "GET" && !name) {
          const items = [...objects.entries()].filter(([k]) => k.startsWith(`${plural}/sbx/`)).map(([, o]) => o)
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

  test("launch.sh --restore uses zero-Python curl cache fast path on hit and falls back to layer.py on cache miss", async () => {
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
      const fallbackLog = join(dir, "fallback.log")
      const fakeLayerPy = join(dir, "layer.py")
      writeFileSync(
        fakeLayerPy,
        `import os, sys\nopen(${JSON.stringify(fallbackLog)}, "a").write("called\\n")\ndisk = sys.argv[sys.argv.index("--disk") + 1]\nos.makedirs(os.path.join(disk, "upper"), exist_ok=True)\nos.makedirs(os.path.join(disk, "base", "upper"), exist_ok=True)\nopen(os.path.join(disk, "upper", "fallback.txt"), "w").write("from-layer-py\\n")\n`,
      )

      const restoreJson = join(dir, "restore.json")
      const tokenFile = join(dir, "token")
      writeFileSync(restoreJson, JSON.stringify({ base: { compression: "zstd" }, delta: { compression: "zstd" } }))
      writeFileSync(tokenFile, "tok123")

      // Reserve an ephemeral port, close it so the initial curls get ECONNREFUSED ("000"),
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
                return Response.json({ part: "base", compression: "zstd", sizeBytes: baseBlob.length, url: "http://unused", cacheUrl: `${origin}/cache/base.tar.zst` })
              }
              if (part === "delta") {
                return Response.json({ part: "delta", compression: "zstd", sizeBytes: deltaBlob.length, url: "http://unused", cacheUrl: `${origin}/cache/delta.tar.zst` })
              }
            }
            if (url.pathname === "/cache/base.tar.zst") return new Response(baseBlob)
            if (url.pathname === "/cache/delta.tar.zst") return missDelta ? new Response("miss", { status: 404 }) : new Response(deltaBlob)
            return new Response("not found", { status: 404 })
          },
        })

      const disk1 = join(dir, "disk1")
      const hitProc = Bun.spawn(["bash", launchPath, "--restore", disk1, restoreJson, `http://127.0.0.1:${port}`, tokenFile, fakeLayerPy], {
        stderr: "pipe",
        stdout: "pipe",
      })
      await new Promise((r) => setTimeout(r, 120))
      const server = startServer()

      try {
        const [hitCode, hitStderr] = await Promise.all([hitProc.exited, new Response(hitProc.stderr).text()])
        expect({ status: hitCode, stderr: hitStderr }).toMatchObject({ status: 0 })
        expect(baseCalls).toBeGreaterThanOrEqual(2)
        expect(hitStderr).toContain("fast=1")
        expect(readFileSync(join(disk1, "base/upper/base.txt"), "utf8")).toBe("base-v1\n")
        expect(readFileSync(join(disk1, "upper/delta.txt"), "utf8")).toBe("delta-v2\n")
        expect(existsSync(fallbackLog)).toBe(false)

        missDelta = true
        const disk2 = join(dir, "disk2")
        const missProc = Bun.spawn(["bash", launchPath, "--restore", disk2, restoreJson, `http://127.0.0.1:${server.port}`, tokenFile, fakeLayerPy], {
          stderr: "pipe",
          stdout: "pipe",
        })
        const missCode = await missProc.exited
        expect(missCode).toBe(0)
        expect(existsSync(join(disk2, "base/upper/base.txt"))).toBe(false)
        expect(existsSync(fallbackLog)).toBe(true)
        expect(readFileSync(join(disk2, "upper/fallback.txt"), "utf8")).toBe("from-layer-py\n")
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
      mkdirSync(standbyBin, { recursive: true })
      writeFileSync(join(standbyBin, "launch.sh"), readFileSync(launchPath, "utf8"), { mode: 0o755 })
      writeFileSync(join(standbyBin, "layer.py"), "# stub layer.py\n")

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

        const hitDisk = join(dir, "disk-hit")
        const pHit = Bun.spawn(["bash", launchPath, "--restore", hitDisk, restoreJson, "", tok, "/nonexistent/layer.py", directJson], {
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

        // Mixed cache hit/miss on non-standby run: 105MB-like base stays in cache while small delta falls back to direct_s3.
        deltaCacheMiss = true
        const mixedDisk = join(dir, "disk-mixed")
        const pMixed = Bun.spawn(["bash", launchPath, "--restore", mixedDisk, restoreJson, "http://127.0.0.1:9", tok, "/nonexistent/layer.py", directJson], {
          env: { ...process.env, SBX_RUN_DIR: join(dir, "no-standby-run-2") },
          stderr: "pipe",
          stdout: "pipe",
        })
        const [cMixed, eMixed] = await Promise.all([pMixed.exited, new Response(pMixed.stderr).text()])
        expect({ cMixed, eMixed }).toMatchObject({ cMixed: 0 })
        expect(eMixed).toContain("part=base mode=cache")
        expect(eMixed).toContain("part=delta mode=direct_s3")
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
        const pMiss = Bun.spawn(["bash", launchPath, "--restore", missDisk, restoreJson, "", tok, "/nonexistent/layer.py", directJson], {
          env: { ...process.env, SBX_RUN_DIR: cRun },
          stderr: "pipe",
          stdout: "pipe",
        })
        const [cMiss, eMiss] = await Promise.all([pMiss.exited, new Response(pMiss.stderr).text()])
        expect({ cMiss, eMiss }).toMatchObject({ cMiss: 0 })
        expect(eMiss).toContain("mode=direct_s3")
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

    const launchSh = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
    const layerPy = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/layer.py"), "utf8")
    const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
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
      status: { phase: "Running", podIP: "10.0.0.21", startTime: ts, containerStatuses: [{ state: { running: {} } }] },
    })

    const nowMs = Date.now()
    const objects = new Map<string, Record<string, any>>([
      ["services/sbx/sbx-blob-cache", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" }, spec: { clusterIP: "172.20.8.8" } }],
      ["secrets/sbx/sbx-blob-cache-auth", { kind: "Secret", metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" }, data: { token: Buffer.from("cache-hmac-secret").toString("base64") } }],
      ["pods/sbx/warm-aa-2", mkStandby("warm-aa-2", new Date(nowMs - 1000).toISOString())],
      ["pods/sbx/warm-aa-1", mkStandby("warm-aa-1", new Date(nowMs - 2000).toISOString())],
    ])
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
        const plural = parts[4] ?? ""
        const name = parts[5]
        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          return new Response(new ReadableStream({ start() {} }), { status: 200 })
        }
        if (req.method === "GET" && !name) {
          const sel = url.searchParams.get("labelSelector")?.split(",").map((s) => s.split("=") as [string, string]) ?? []
          const items = [...objects.entries()]
            .filter(([k, o]) => k.startsWith(`${plural}/sbx/`) && sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv))
            .map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (req.method === "GET" && name) {
          const found = objects.get(`${plural}/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${plural}/sbx/${obj.metadata.name}`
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
          const cur = objects.get(`${plural}/sbx/${name}`)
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
          const sel = url.searchParams.get("labelSelector")?.split(",").map((s) => s.split("=") as [string, string]) ?? []
          for (const [k, o] of [...objects.entries()]) {
            if (!k.startsWith(`${plural}/sbx/`)) continue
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
          execCalls.push({ pod: podName, command, ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}) })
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
      expect(execCalls[0]!.command).toEqual(["bash", "/run/sbx-standby-bin/launch.sh", "--claim"])
      const sent = JSON.parse(execCalls[0]!.stdin!)
      expect(sent.env).toEqual({ GIT_TERMINAL_PROMPT: "0" })
      expect(sent.command).toEqual(["bash", "-c", "echo runner"])
      expect(sent.snapshotUrl).toMatch(/^http:\/\/172\.20\.9\.\d+:8080$/)

      const snapPodKeys = [...objects.keys()].filter((k) => /^pods\/sbx\/sbx-api-sn-[0-9a-f]{8}$/.test(k))
      expect(snapPodKeys).toHaveLength(1)
      expect(objects.get(snapPodKeys[0]!)?.spec?.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]?.preference?.matchExpressions?.[0]).toEqual({
        key: "kubernetes.io/hostname",
        operator: "In",
        values: ["node-a"],
      })
      expect(JSON.parse(objects.get("secrets/sbx/sbx-api-snapshot")!.stringData["config.json"]).pod).toBe("warm-aa-1")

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
      expect(objects.has(snapPodKeys[0]!)).toBe(false)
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


// ---------------------------------------------------------------- keyed reservations & control plane integration

describe("keyed reservations and control plane integration (sbx reserve --key)", () => {

  const makeMockK8s = async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-keyed-k8s-"))
    const ca = generateEphemeralCa("keyed-k8s-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const objects = new Map<string, Record<string, any>>()
    let rv = 10
    let svcSeq = 10
    let postPhase: "Running" | "Pending" = "Running"
    const patches: Array<{ name: string; ops: Array<{ op: string; path: string; value?: any }> }> = []
    const opOrder: string[] = []
    let rejectPatchOnce: string | null = null
    let onWatch: ((url: URL, send: (ev: Record<string, unknown>) => void, close: () => void) => void) | undefined

    const matchesSelectors = (url: URL, plural: string, key: string, o: Record<string, any>) => {
      if (!key.startsWith(`${plural}/sbx/`)) return false
      const lsel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
      const fsel = url.searchParams.get("fieldSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
      return (
        lsel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv) &&
        fsel.every(([fk, fv]) => (fk === "metadata.name" ? o.metadata?.name === fv : true))
      )
    }

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const plural = parts[4] ?? ""
        const name = parts[5]
        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          let timer: ReturnType<typeof setTimeout> | undefined
          return new Response(
            new ReadableStream({
              start(controller) {
                const enc = new TextEncoder()
                const send = (ev: Record<string, unknown>) => controller.enqueue(enc.encode(`${JSON.stringify(ev)}\n`))
                const close = () => {
                  if (timer) clearTimeout(timer)
                  try {
                    controller.close()
                  } catch {}
                }
                if (onWatch) onWatch(url, send, close)
              },
              cancel() {
                if (timer) clearTimeout(timer)
              },
            }),
            { status: 200 },
          )
        }
        if (req.method === "GET" && !name) {
          const items = [...objects.entries()].filter(([k, o]) => matchesSelectors(url, plural, k, o)).map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (req.method === "GET" && name) {
          const found = objects.get(`${plural}/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${plural}/sbx/${obj.metadata.name}`
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.9.${++svcSeq}`
          if (plural === "pods") {
            obj.status = { phase: postPhase, ...(postPhase === "Running" ? { podIP: `10.0.0.${++svcSeq}`, containerStatuses: [{ state: { running: {} } }] } : { containerStatuses: [] }) }
            opOrder.push(`create:${obj.metadata.name}`)
          }
          objects.set(k, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "PATCH") {
          if (rejectPatchOnce && name === rejectPatchOnce) {
            rejectPatchOnce = null
            return Response.json({ status: "Failure", reason: "Conflict", message: "test mismatch" }, 409)
          }
          const cur = objects.get(`${plural}/sbx/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const patchBody = JSON.parse(await req.text()) as
            | Array<{ op: string; path: string; value?: any }>
            | { metadata?: { labels?: Record<string, string>; annotations?: Record<string, string> } }
          if (Array.isArray(patchBody)) {
            patches.push({ name: name!, ops: patchBody })
            for (const op of patchBody) {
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
          } else if (patchBody.metadata) {
            if (patchBody.metadata.labels) Object.assign(cur.metadata.labels, patchBody.metadata.labels)
            if (patchBody.metadata.annotations) Object.assign(cur.metadata.annotations, patchBody.metadata.annotations)
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (req.method === "DELETE") {
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          for (const [k, o] of [...objects.entries()]) {
            if (!k.startsWith(`${plural}/sbx/`)) continue
            if (name ? o.metadata.name === name : sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv)) {
              if (plural === "pods") opOrder.push(`delete:${o.metadata.name}`)
              objects.delete(k)
            }
          }
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    const clusterName = `keyed-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    const fake = fakeNitro()
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    const transport: NitroTransport = {
      ...fake.transport,
      sleep: async () => {},
      exec: async (cmd, args) => {
        if (cmd === "aws" && args[0] === "configure") {
          return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAKEYED", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
        }
        return fake.transport.exec(cmd, args)
      },
      execWs: async () => ({ code: 0, stdout: "", stderr: "" }),
      fetch: async (url, init) => {
        if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
        if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
        if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
    }
    const opts = { region: "us-west-2", cluster: clusterName, reserve: 4 }
    const def = nitroWith(opts, { transport })
    const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
    return {
      fake,
      objects,
      patches,
      opOrder,
      def,
      service,
      setRejectPatchOnce: (n: string | null) => {
        rejectPatchOnce = n
      },
      setWatch: (fn: typeof onWatch) => {
        onWatch = fn
      },
      bumpRv: () => ++rv,
      cleanup: () => {
        server.stop(true)
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
        rmSync(dir, { recursive: true, force: true })
      },
    }
  }

  test("keyed warm standby: isolates from unkeyed & mismatched keys, retries 409, and reserve rm --key excludes claimed sandboxes", async () => {
    const k = await makeMockK8s()
    try {
      const launchSh = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
      const layerPy = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/layer.py"), "utf8")
      const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
      const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
      const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
      const mkStandby = (name: string, ts: string, key = "eval-1") => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          resourceVersion: String(k.bumpRv()),
          creationTimestamp: ts,
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            [RESERVATION_KEY]: key,
            "sbxctl.dev/image-hash": imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": standbyCfgHash,
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-warm-1" },
        status: { phase: "Running", podIP: "10.0.0.21", startTime: ts, containerStatuses: [{ state: { running: {} } }] },
      })

      const now = Date.now()
      k.objects.set("pods/sbx/warm-k1-2", mkStandby("warm-k1-2", new Date(now - 1000).toISOString(), "eval-1"))
      k.objects.set("pods/sbx/warm-k1-1", mkStandby("warm-k1-1", new Date(now - 2000).toISOString(), "eval-1"))

      // 1. Unkeyed create must NOT claim keyed standby pods.
      const unkeyed = await create(k.service, { name: "cold-unkeyed" })
      expect(unkeyed.id).toStartWith("nitro:pod:cold-unkeyed:")
      expect(k.objects.get("pods/sbx/warm-k1-1")?.metadata.labels["sbxctl.dev/role"]).toBe("standby")
      expect(k.objects.get("pods/sbx/warm-k1-2")?.metadata.labels["sbxctl.dev/role"]).toBe("standby")
      await run(unkeyed.terminate)

      // 2. Wrong key fails instead of falling back to cold or other keys.
      expect(await refused(k.service.create(request({ name: "wrong-key", reserveKey: "other" }), { announceBuild: () => {} }))).toContain(
        'no reserved slots are available for key "other"',
      )

      // 3. Matching key atomically claims warm-k1-1 on 409 conflict on warm-k1-2 and keeps RESERVATION_KEY.
      k.setRejectPatchOnce("warm-k1-2")
      const claimed = await create(k.service, { name: "right-key", reserveKey: "eval-1" })
      expect(claimed.id).toStartWith("nitro:pod:warm-k1-1:")
      expect(k.objects.get("pods/sbx/warm-k1-1")?.metadata.labels).toMatchObject({
        "sbxctl.dev/role": "sandbox",
        "sbxctl.dev/sandbox": "right-key",
        [RESERVATION_KEY]: "eval-1",
      })
      await run(claimed.terminate)
    } finally {
      k.cleanup()
    }

    // 4. reserve --warm --key, reserve ls --key, reserve rm --key excludes claimed role=sandbox pods.
    const fake = fakeNitro()
    const def = nitroWith({ ...REGION, reserve: 4 }, { transport: fake.transport })
    const printed: string[] = []
    const ctx = {
      profile: { name: "work", flags: "-p work" },
      settings: { cpu: 2, memoryMiB: 4096 },
      imageSpec: () => IMAGE,
      say: () => {},
    }
    const callCmd = async (name: string, values: Record<string, string | boolean>) => {
      const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
      try {
        await def.commands!.find((c) => c.name === name)!.run(ctx as never, { values, positionals: [] })
      } finally {
        log.mockRestore()
      }
      return JSON.parse(printed.pop() ?? "{}")
    }
    const res1 = await callCmd("reserve", { count: "2", warm: true, wait: true, key: "eval-1", json: true })
    await callCmd("reserve", { count: "1", warm: true, wait: true, key: "other", json: true })
    expect(res1).toMatchObject({ warm: true, key: "eval-1", slots: 2 })
    expect(fake.the("pod", `warm-${res1.id}-1`)!.metadata.labels[RESERVATION_KEY]).toBe("eval-1")

    const lsKeyed = await callCmd("reserve ls", { key: "eval-1", json: true })
    expect(lsKeyed.reservations).toHaveLength(1)
    expect(lsKeyed.reservations[0]).toMatchObject({ id: res1.id, key: "eval-1" })

    // Simulate slot 1 claimed as sandbox; reserve rm --key eval-1 must leave it untouched.
    fake.the("pod", `warm-${res1.id}-1`)!.metadata.labels["sbxctl.dev/role"] = "sandbox"
    const rmKey = await callCmd("reserve rm", { key: "eval-1", json: true })
    expect(rmKey).toMatchObject({ removed: [res1.id], key: "eval-1" })
    expect(fake.the("pod", `warm-${res1.id}-1`)).toBeDefined()
    expect(fake.the("pod", `warm-${res1.id}-2`)).toBeUndefined()
  })

  test("keyed node holds: priorityClassName omission, k8s & kubectl claim, nodeAffinity, Pending->Running wait, and sizing errors", async () => {
    // 1. Hold pod priorityClassName & labels check
    const fake = fakeNitro()
    const def = nitroWith({ ...REGION, reserve: 4 }, { transport: fake.transport })
    const printed: string[] = []
    const ctx = { profile: { name: "work", flags: "-p work" }, settings: { cpu: 2, memoryMiB: 4096 }, imageSpec: () => IMAGE, say: () => {} }
    const callCmd = async (name: string, values: Record<string, string | boolean>, positionals: string[] = []) => {
      const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
      try {
        await def.commands!.find((c) => c.name === name)!.run(ctx as never, { values, positionals })
      } finally {
        log.mockRestore()
      }
      return JSON.parse(printed.pop() ?? "{}")
    }
    const unkeyed = await callCmd("reserve", { count: "1", json: true })
    const keyed = await callCmd("reserve", { count: "1", key: "eval-1", json: true })
    expect(fake.the("pod", `hold-${unkeyed.id}-1`)!.spec.priorityClassName).toBe("sbx-reserve")
    const keyedHold = fake.the("pod", `hold-${keyed.id}-1`)!
    expect(keyedHold.spec.priorityClassName).toBeUndefined()
    expect(keyedHold.metadata.labels).toMatchObject({
      [RESERVATION_KEY]: "eval-1",
      "sbxctl.dev/arch": "arm64",
      "sbxctl.dev/cpu": "2",
      "sbxctl.dev/mem": "4096",
    })

    // 2. Sized mismatch fails with clear message before touching slots
    const { service: kubectlSvc } = await makeService({ ...REGION, reserve: 4 }, fake)
    expect(await refused(kubectlSvc.create(request({ name: "too-big", cpu: 8, reserveKey: "eval-1" }), { announceBuild: () => {} }))).toContain("none match this sandbox")

    // 3. !k8s kubectl path claims & deletes keyed hold pod, labels sandboxPod, applies nodeAffinity
    const kubectlMade = await create(kubectlSvc, { name: "sbx-held-kubectl", reserveKey: "eval-1" })
    expect(fake.the("pod", `hold-${keyed.id}-1`)).toBeUndefined()
    const kubectlPod = fake.the("pod", "sbx-held-kubectl")!
    expect(kubectlPod.metadata.labels[RESERVATION_KEY]).toBe("eval-1")
    expect(kubectlPod.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].preference.matchExpressions[0].values).toEqual(["node-1"])
    await run(kubectlMade.terminate)

    // 4. !k8s Pending -> Running hold wait
    fake.newPodPhase = "Pending"
    const waitRes = await callCmd("reserve", { count: "1", key: "eval-wait", json: true })
    fake.newPodPhase = "Running"
    let slept = 0
    const waitTransport: NitroTransport = {
      ...fake.transport,
      sleep: async () => {
        if (++slept === 1) {
          const p = fake.the("pod", `hold-${waitRes.id}-1`)!
          p.status = { phase: "Running", podIP: "10.77.0.99", containerStatuses: [{ state: { running: {} } }] }
          p.spec = { ...p.spec, nodeName: "node-wait-kubectl" }
        }
      },
    }
    const { service: waitSvc } = await makeService({ ...REGION, reserve: 4 }, Object.assign(fake, {}))
    const waitDef = nitroWith({ ...REGION, reserve: 4 }, { transport: waitTransport })
    const waitService = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(waitDef.layer)))
    void waitSvc
    const waitedKubectl = await create(waitService, { name: "sbx-waited-kubectl", reserveKey: "eval-wait" })
    expect(fake.the("pod", "sbx-waited-kubectl")!.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].preference.matchExpressions[0].values).toEqual(["node-wait-kubectl"])
    await run(waitedKubectl.terminate)

    // 5. TLS K8s API (k8s path): atomic patch role=claimed + delete before Wave 3 + nodeAffinity on sandbox & companions + Pending watch
    const k = await makeMockK8s()
    try {
      const holdObj = (name: string, key: string, phase: "Running" | "Pending", nodeName?: string) => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          resourceVersion: String(k.bumpRv()),
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "reservation",
            "sbxctl.dev/reservation": "hh1",
            [RESERVATION_KEY]: key,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { ...(nodeName ? { nodeName } : {}) },
        status: phase === "Running" ? { phase: "Running", containerStatuses: [{ state: { running: {} } }] } : { phase: "Pending", containerStatuses: [] },
      })
      k.objects.set("pods/sbx/hold-hh-1", holdObj("hold-hh-1", "eval-1", "Running", "node-hold-1"))
      const companionSpec: SandboxSpec = {
        env: {},
        egress: [],
        sidecars: [{ name: "edge", image: IMAGE, command: ["echo", "edge"], secrets: [], memoryMiB: 256, ports: [8080] }],
      }
      const k8sMade = await create(k.service, { name: "sbx-held-k8s", spec: companionSpec, reserveKey: "eval-1" })
      expect(k.patches.some((p) => p.name === "hold-hh-1" && p.ops.some((o) => o.path.includes("role") && o.value === "claimed"))).toBe(true)
      expect(k.patches.some((p) => p.name === "hold-hh-1" && p.ops.some((o) => o.path.includes("sandbox") && o.value === "sbx-held-k8s"))).toBe(true)
      expect(k.opOrder.indexOf("delete:hold-hh-1")).toBeGreaterThan(-1)
      expect(k.opOrder.indexOf("delete:hold-hh-1")).toBeLessThan(k.opOrder.indexOf("create:sbx-held-k8s"))

      const sbxPod = k.objects.get("pods/sbx/sbx-held-k8s")!
      expect(sbxPod.metadata.labels[RESERVATION_KEY]).toBe("eval-1")
      expect(sbxPod.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].preference.matchExpressions[0].values).toEqual(["node-hold-1"])
      const edgePod = k.objects.get("pods/sbx/sbx-held-k8s-edge")!
      expect(edgePod.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].preference.matchExpressions[0].values).toEqual(["node-hold-1"])
      await run(k8sMade.terminate)

      // Pending -> Running via k8s watch stream
      const pendingHold = holdObj("hold-watch-1", "eval-watch", "Pending")
      k.objects.set("pods/sbx/hold-watch-1", pendingHold)
      k.setWatch((url, send, close) => {
        if (url.searchParams.get("labelSelector")?.includes(`${RESERVATION_KEY}=eval-watch`)) {
          setTimeout(() => {
            pendingHold.status = { phase: "Running", containerStatuses: [{ state: { running: {} } }] }
            pendingHold.spec = { nodeName: "node-watch-1" }
            pendingHold.metadata.resourceVersion = String(k.bumpRv())
            send({ type: "MODIFIED", object: pendingHold })
            close()
          }, 20)
        }
      })
      const watchMade = await create(k.service, { name: "sbx-watched-k8s", reserveKey: "eval-watch" })
      expect(k.objects.get("pods/sbx/sbx-watched-k8s")!.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].preference.matchExpressions[0].values).toEqual([
        "node-watch-1",
      ])
      await run(watchMade.terminate)
    } finally {
      k.cleanup()
    }
  })

  test("reserve uses ctx.startSpec() and enforces served ownership on reserve rm", async () => {
    const fake = fakeNitro()
    const def = nitroWith({ ...REGION, reserve: 4 }, { transport: fake.transport })
    const printed: string[] = []
    const customSpec = { base: "ubuntu:24.04", steps: [{ id: "start-only", order: 10, commands: ["RUN echo from-start-spec"] }] }
    const ctx = {
      profile: { name: "work", flags: "-p work" },
      settings: { cpu: 2, memoryMiB: 4096 },
      imageSpec: () => {
        throw new Error("imageSpec must not be called when startSpec is present")
      },
      startSpec: async () => customSpec,
      say: () => {},
    }
    const callCmd = async (name: string, values: Record<string, string | boolean>, positionals: string[] = []) => {
      const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
      try {
        await def.commands!.find((c) => c.name === name)!.run(ctx as never, { values, positionals })
      } finally {
        log.mockRestore()
      }
      return JSON.parse(printed.pop() ?? "{}")
    }

    const prevServed = process.env.SBX_SERVED
    const prevUser = process.env.SBX_USER
    const prevAdmin = process.env.SBX_PERSON_ADMIN
    try {
      process.env.SBX_SERVED = "1"
      process.env.SBX_USER = "alice"
      delete process.env.SBX_PERSON_ADMIN

      const made = await callCmd("reserve", { count: "1", key: "eval-own", json: true })
      const holdPod = fake.the("pod", `hold-${made.id}-1`)!
      expect(holdPod.spec.containers[0].image).toContain(imageHash(customSpec, "linux/arm64"))

      process.env.SBX_USER = "bob"
      await expect(callCmd("reserve rm", { json: true }, [made.id])).rejects.toThrow("was made by alice, not you")
      await expect(callCmd("reserve rm", { key: "eval-own", json: true })).rejects.toThrow("was made by alice, not you")

      process.env.SBX_USER = "ada"
      process.env.SBX_PERSON_ADMIN = "1"
      const removed = await callCmd("reserve rm", { key: "eval-own", json: true })
      expect(removed).toMatchObject({ removed: [made.id], key: "eval-own" })
    } finally {
      if (prevServed === undefined) delete process.env.SBX_SERVED
      else process.env.SBX_SERVED = prevServed
      if (prevUser === undefined) delete process.env.SBX_USER
      else process.env.SBX_USER = prevUser
      if (prevAdmin === undefined) delete process.env.SBX_PERSON_ADMIN
      else process.env.SBX_PERSON_ADMIN = prevAdmin
    }
  })
})

describe("locality-aware Nitro scheduling", () => {
  const mkNode = (
    name: string,
    opts: {
      cpu?: string
      memory?: string
      pods?: string
      arch?: string
      ready?: boolean
      unschedulable?: boolean
      taints?: Array<{ key: string; effect: string }>
      images?: string[]
    } = {},
  ) => ({
    kind: "Node",
    metadata: { name, labels: { "kubernetes.io/arch": opts.arch ?? "arm64" } },
    spec: {
      ...(opts.unschedulable ? { unschedulable: true } : {}),
      ...(opts.taints ? { taints: opts.taints } : {}),
    },
    status: {
      conditions: [{ type: "Ready", status: opts.ready === false ? "False" : "True" }],
      allocatable: { cpu: opts.cpu ?? "8", memory: opts.memory ?? "32Gi", pods: opts.pods ?? "110" },
      images: (opts.images ?? []).map((img) => ({ names: [img] })),
    },
  })

  const mkPod = (
    name: string,
    nodeName: string,
    opts: {
      cpu?: string
      memory?: string
      phase?: string
      role?: string
      priorityClassName?: string
      image?: string
      initImages?: string[]
      labels?: Record<string, string>
      annotations?: Record<string, string>
    } = {},
  ) => ({
    kind: "Pod",
    metadata: {
      name,
      namespace: "sbx",
      labels: { ...(opts.role ? { "sbxctl.dev/role": opts.role } : {}), ...(opts.labels ?? {}) },
      ...(opts.annotations ? { annotations: opts.annotations } : {}),
    },
    spec: {
      nodeName,
      ...(opts.priorityClassName ? { priorityClassName: opts.priorityClassName } : {}),
      ...(opts.initImages?.length
        ? { initContainers: opts.initImages.map((img, i) => ({ name: `init-${i}`, image: img, resources: { requests: { cpu: "50m", memory: "64Mi" } } })) }
        : {}),
      containers: [
        {
          name: "main",
          image: opts.image ?? "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:other",
          resources: { requests: { cpu: opts.cpu ?? "2", memory: opts.memory ?? "4Gi" } },
        },
      ],
    },
    status: { phase: opts.phase ?? "Running" },
  })

  test("parses CPU/memory quantities, filters schedulable nodes, and handles reservation preemption vs standby usage", () => {
    expect(parseCpuMilli("4")).toBe(4000)
    expect(parseCpuMilli("1500m")).toBe(1500)
    expect(parseCpuMilli("250000u")).toBe(250)
    expect(parseMemoryMiB("16Gi")).toBe(16384)
    expect(parseMemoryMiB("4096Mi")).toBe(4096)
    expect(parseMemoryMiB("1048576Ki")).toBe(1024)

    const img = "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-abc"
    const nodes = [
      mkNode("cordoned", { unschedulable: true, images: [img] }),
      mkNode("not-ready", { ready: false, images: [img] }),
      mkNode("wrong-arch", { arch: "amd64", images: [img] }),
      mkNode("tainted", { taints: [{ key: "CriticalAddonsOnly", effect: "NoSchedule" }], images: [img] }),
      mkNode("full-warm", { cpu: "4", memory: "8Gi", images: [img] }),
      mkNode("warm-with-hold", { cpu: "4", memory: "8Gi" }),
      mkNode("cold-empty", { cpu: "8", memory: "32Gi" }),
    ]
    const pods = [
      // Consumes capacity on full-warm (warm standby / running sandbox).
      mkPod("sbx-busy", "full-warm", { cpu: "3", memory: "4Gi", role: "sandbox" }),
      // Reservation hold pod IS preemptible so its 3 CPU don't reduce free capacity, AND its image counts as cached.
      mkPod("hold-1", "warm-with-hold", { cpu: "3", memory: "6Gi", role: "reservation", priorityClassName: "sbx-reserve", image: img }),
    ]

    const ranked = rankNodes(nodes, pods, {
      podName: "sbx-new",
      arch: "arm64",
      cpuMilli: 2000,
      memoryMiB: 4096,
      image: img,
      reservePriorityClass: "sbx-reserve",
    })
    expect(ranked.map((r) => [r.nodeName, r.tier, r.hasImage])).toEqual([
      ["warm-with-hold", 2, true],
      ["cold-empty", 1, false],
    ])
    expect(buildLocalityNodeAffinity(ranked)?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution).toEqual([
      { weight: 60, preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["warm-with-hold"] }] } },
      { weight: 18, preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["cold-empty"] }] } },
    ])
  })

  test("ranks image + overlay -> image -> no image with base blob and bin-pack tie-breaking", () => {
    const img = "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-abc"
    const overlayKey = "snapshots/ov-1.tar.zst"
    const baseKey = "snapshots/base-1.tar.zst"
    const nodes = [
      mkNode("cold-node", { cpu: "8", memory: "32Gi" }),
      mkNode("img-only-empty", { cpu: "16", memory: "64Gi", images: [img] }),
      mkNode("img-only-baseblob", { cpu: "16", memory: "64Gi", images: [img] }),
      mkNode("img-and-overlay", { cpu: "8", memory: "32Gi", images: [img] }),
      mkNode("overlay-no-img", { cpu: "8", memory: "32Gi" }),
    ]
    const pods = [
      mkPod("p-ov", "img-and-overlay", { cpu: "2", memory: "4Gi", annotations: { [OVERLAY_ANN]: overlayKey } }),
      mkPod("p-base", "img-only-baseblob", { cpu: "2", memory: "4Gi", annotations: { [BASE_SNAPSHOT_ANN]: baseKey } }),
      mkPod("p-ov-noimg", "overlay-no-img", { cpu: "2", memory: "4Gi", annotations: { [OVERLAY_ANN]: overlayKey } }),
    ]

    const ranked = rankNodes(nodes, pods, {
      podName: "sbx-new",
      arch: "arm64",
      cpuMilli: 2000,
      memoryMiB: 4096,
      image: img,
      baseSnapshotKey: baseKey,
      overlayKey,
    })
    expect(ranked.map((r) => [r.nodeName, r.tier])).toEqual([
      ["img-and-overlay", 3],
      ["img-only-baseblob", 2],
      ["img-only-empty", 2],
      ["overlay-no-img", 1],
      ["cold-node", 1],
    ])
    expect(ranked[0]!.weight).toBe(100)
    expect(ranked[1]!.weight).toBeGreaterThan(ranked[3]!.weight)

    // Warm standby ranking prefers standby pod on the node that has the overlay / base blob cached.
    const standby = rankStandbyCandidates(
      [
        { name: "warm-cold", nodeName: "cold-node", createdAtMs: 3000 },
        { name: "warm-base", nodeName: "img-only-baseblob", createdAtMs: 2000 },
        { name: "warm-ov", nodeName: "img-and-overlay", createdAtMs: 1000 },
      ],
      pods,
      { baseSnapshotKey: baseKey, overlayKey },
    )
    expect(standby.map((s) => s.name)).toEqual(["warm-ov", "warm-base", "warm-cold"])
  })

  test("NitroSchedulerRegistry prevents concurrent oversubscription via leases, remembers evicted node images/blobs, and enforces bearer auth", async () => {
    const img = "123.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-abc"
    const srv = startNitroSchedulerServer({ snapshotTtlMs: 5_000, leaseTtlMs: 30_000 })
    try {
      expect((await fetch(`${srv.url}/v1/snapshot-fresh?clusterKey=c1`)).status).toBe(401)
      expect(srv.registry.isSnapshotFresh("c1")).toBe(false)

      const nodes = [
        mkNode("n-warm", { cpu: "4", memory: "8Gi", images: [img] }),
        mkNode("n-cold", { cpu: "8", memory: "32Gi" }),
      ]
      const first = srv.registry.schedule("c1", {
        podName: "sbx-1",
        arch: "arm64",
        cpuMilli: 4000,
        memoryMiB: 4096,
        image: img,
      }, { snapshot: { nodes, pods: [] } })
      expect(first.stale).toBe(false)
      expect(first.topNode).toBe("n-warm")

      // Concurrent launch hits the fresh cache and sees n-warm leased by sbx-1, so it lands on n-cold.
      expect(srv.registry.isSnapshotFresh("c1")).toBe(true)
      const second = srv.registry.schedule("c1", {
        podName: "sbx-2",
        arch: "arm64",
        cpuMilli: 4000,
        memoryMiB: 4096,
        image: img,
      })
      expect(second.topNode).toBe("n-cold")

      // Once sbx-1 appears scheduled in K8s pods, its lease is NOT double-counted; after sbx-1 terminates,
      // persistent node history still remembers its image & blob.
      srv.registry.report("c1", { podName: "sbx-1", nodeName: "n-warm", image: img, blobs: ["snapshots/b1.tar.zst"] })
      srv.registry.updateSnapshot("c1", [
        mkNode("n-warm", { cpu: "4", memory: "8Gi" }), // suppose kubelet truncated status.images
        mkNode("n-cold", { cpu: "8", memory: "32Gi" }),
      ], [])
      const afterExit = srv.registry.schedule("c1", {
        podName: "sbx-3",
        arch: "arm64",
        cpuMilli: 2000,
        memoryMiB: 4096,
        image: img,
        baseSnapshotKey: "snapshots/b1.tar.zst",
      })
      expect(afterExit.topNode).toBe("n-warm")
      expect(afterExit.preferredNodes[0]?.tier).toBe(2)

      // Removing a node prunes its remembered images/blobs.
      srv.registry.updateSnapshot("c1", [mkNode("n-cold", { cpu: "8", memory: "32Gi" })], [])
      expect(srv.registry.snapshotState("c1")?.images["n-warm"]).toBeUndefined()
    } finally {
      srv.stop()
    }
  })

  test("cluster.create applies locality nodeAffinity, degrades gracefully on 403 nodes RBAC, and shares persistent scheduler across processes", async () => {
    const fake = fakeNitro()
    const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    fake.objects.set("node//node-cold", {
      kind: "Node",
      metadata: { name: "node-cold", labels: { "kubernetes.io/arch": "arm64" } },
      status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "16", memory: "64Gi", pods: "110" } },
    })
    fake.objects.set("node//node-warm", {
      kind: "Node",
      metadata: { name: "node-warm", labels: { "kubernetes.io/arch": "arm64" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        images: [{ names: [img] }],
      },
    })

    const schedSrv = startNitroSchedulerServer()
    const prevUrl = process.env.SBX_NITRO_SCHEDULER_URL
    const prevTok = process.env.SBX_NITRO_SCHEDULER_TOKEN
    process.env.SBX_NITRO_SCHEDULER_URL = schedSrv.url
    process.env.SBX_NITRO_SCHEDULER_TOKEN = schedSrv.token
    try {
      const { service } = await makeService(REGION, fake)
      await create(service, { name: "sbx-local" })
      const pod = fake.the("pod", "sbx-local")!
      expect(pod.spec.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]).toEqual({
        weight: 60,
        preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["node-warm"] }] },
      })
      const snapPod = fake.the("pod", "sbx-local-snapshot")!
      expect(snapPod.spec.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]).toEqual({
        weight: 100,
        preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["node-warm"] }] },
      })
      expect((await run(service.doctor!)).find((f) => f.label.startsWith("locality-aware scheduling"))).toEqual({
        level: "ok",
        label: "locality-aware scheduling: 2 cluster nodes visible",
      })

      // 403 Forbidden on nodes still creates pods cleanly without blocking doctor.
      const restricted = fakeNitro()
      restricted.denyNodes = true
      restricted.clusters.set("restricted", {
        status: "ACTIVE",
        version: "1.37",
        oidcIssuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123",
      })
      restricted.podIdentities.add("restricted/sbx/sbx-snapshot")
      restricted.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      const { service: noNodesSvc } = await makeService({ ...REGION, cluster: "restricted" }, restricted)
      await create(noNodesSvc, { name: "sbx-noperms" })
      expect(restricted.the("pod", "sbx-noperms")?.spec?.affinity).toBeUndefined()
      const doc = await run(noNodesSvc.doctor!)
      expect(doc.some((f) => f.level === "fix")).toBe(false)
      expect(doc.find((f) => f.label.startsWith("locality-aware scheduling"))).toMatchObject({ level: "info" })

      // Standalone (no control-plane scheduler env) still performs stateless direct-K8s locality ranking.
      delete process.env.SBX_NITRO_SCHEDULER_URL
      delete process.env.SBX_NITRO_SCHEDULER_TOKEN
      const standalone = fakeNitro()
      standalone.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      standalone.objects.set("node//n-cold", {
        kind: "Node",
        metadata: { name: "n-cold", labels: { "kubernetes.io/arch": "arm64" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } },
      })
      standalone.objects.set("node//n-warm", {
        kind: "Node",
        metadata: { name: "n-warm", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
          images: [{ names: [img] }],
        },
      })
      const { service: standaloneSvc } = await makeService(REGION, standalone)
      await create(standaloneSvc, { name: "sbx-direct" })
      expect(standalone.the("pod", "sbx-direct")?.spec?.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]).toEqual({
        weight: 60,
        preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["n-warm"] }] },
      })
    } finally {
      if (prevUrl === undefined) delete process.env.SBX_NITRO_SCHEDULER_URL
      else process.env.SBX_NITRO_SCHEDULER_URL = prevUrl
      if (prevTok === undefined) delete process.env.SBX_NITRO_SCHEDULER_TOKEN
      else process.env.SBX_NITRO_SCHEDULER_TOKEN = prevTok
      schedSrv.stop()
    }
  })

  test("treats keyed hold pods as non-preemptible and ranks keyed holds by node locality", async () => {
    const { isPreemptibleReservation, rankHoldCandidates } = await import("../src/providers/nitro/scheduler.ts")
    const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const overlayKey = "snapshots/ov-keyed.tar.zst"
    const baseKey = "snapshots/base-keyed.tar.zst"
    const nodes = [
      mkNode("n-cold-fit", { cpu: "8", memory: "32Gi" }),
      mkNode("n-keyed-busy", { cpu: "4", memory: "8Gi", images: [img] }),
      mkNode("n-unkeyed-busy", { cpu: "4", memory: "8Gi", images: [img] }),
      mkNode("n-hold-cold", { cpu: "8", memory: "32Gi" }),
      mkNode("n-hold-img", { cpu: "8", memory: "32Gi", images: [img] }),
      mkNode("n-hold-ov", { cpu: "8", memory: "32Gi", images: [img] }),
    ]
    const pods = [
      // Unkeyed hold pod IS preemptible for normal scheduling; keyed hold pod MUST NOT be preempted.
      mkPod("hold-unkeyed", "n-unkeyed-busy", { cpu: "2", memory: "4Gi", role: "reservation" }),
      mkPod("hold-keyed-busy", "n-keyed-busy", { cpu: "4", memory: "8Gi", role: "reservation", labels: { [RESERVATION_KEY]: "eval-1" } }),
      mkPod("p-ov", "n-hold-ov", { cpu: "1", memory: "2Gi", annotations: { [OVERLAY_ANN]: overlayKey } }),
      mkPod("p-base", "n-hold-img", { cpu: "1", memory: "2Gi", annotations: { [BASE_SNAPSHOT_ANN]: baseKey } }),
    ]

    expect(isPreemptibleReservation(pods[0]!)).toBe(true)
    expect(isPreemptibleReservation(pods[1]!)).toBe(false)

    const unkeyedRank = rankNodes(nodes, pods, {
      podName: "sbx-unkeyed",
      arch: "arm64",
      cpuMilli: 2000,
      memoryMiB: 4096,
      image: img,
    })
    expect(unkeyedRank.some((r) => r.nodeName === "n-keyed-busy")).toBe(false)
    expect(unkeyedRank.some((r) => r.nodeName === "n-unkeyed-busy")).toBe(true)

    const rankedHolds = rankHoldCandidates(
      [
        { name: "hold-cold", nodeName: "n-hold-cold", createdAtMs: 5000 },
        { name: "hold-img", nodeName: "n-hold-img", createdAtMs: 2000 },
        { name: "hold-ov", nodeName: "n-hold-ov", createdAtMs: 1000 },
      ],
      nodes,
      pods,
      { image: img, baseSnapshotKey: baseKey, overlayKey },
    )
    expect(rankedHolds.map((h) => h.name)).toEqual(["hold-ov", "hold-img", "hold-cold"])

    // cluster.create with reserveKey picks the keyed hold pod on the warmer node and uses weight-100 affinity.
    const fake = fakeNitro()
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    fake.objects.set("node//node-cold", {
      kind: "Node",
      metadata: { name: "node-cold", labels: { "kubernetes.io/arch": "arm64" } },
      status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } },
    })
    fake.objects.set("node//node-warm", {
      kind: "Node",
      metadata: { name: "node-warm", labels: { "kubernetes.io/arch": "arm64" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        images: [{ names: [img] }],
      },
    })
    const nowIso = new Date().toISOString()
    fake.objects.set("pod/sbx/hold-k-cold", {
      kind: "Pod",
      metadata: {
        name: "hold-k-cold",
        namespace: "sbx",
        creationTimestamp: new Date(Date.now() + 5000).toISOString(),
        resourceVersion: "1",
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "reservation", [RESERVATION_KEY]: "eval-loc", "sbxctl.dev/standby-arch": "arm64", "sbxctl.dev/standby-cpu": "2", "sbxctl.dev/standby-mem": "4096" },
      },
      spec: { nodeName: "node-cold" },
      status: { phase: "Running", containerStatuses: [{ state: { running: {} } }] },
    })
    fake.objects.set("pod/sbx/hold-k-warm", {
      kind: "Pod",
      metadata: {
        name: "hold-k-warm",
        namespace: "sbx",
        creationTimestamp: nowIso,
        resourceVersion: "2",
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "reservation", [RESERVATION_KEY]: "eval-loc", "sbxctl.dev/standby-arch": "arm64", "sbxctl.dev/standby-cpu": "2", "sbxctl.dev/standby-mem": "4096" },
      },
      spec: { nodeName: "node-warm" },
      status: { phase: "Running", containerStatuses: [{ state: { running: {} } }] },
    })
    const { service } = await makeService(REGION, fake)
    await create(service, { name: "sbx-keyed-local", reserveKey: "eval-loc" })
    const pod = fake.the("pod", "sbx-keyed-local")!
    expect(pod.metadata.labels?.[RESERVATION_KEY]).toBe("eval-loc")
    expect(pod.spec.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution).toEqual([
      { weight: 100, preference: { matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["node-warm"] }] } },
    ])
  })
})

describe("Track 3: Nitro informer/planCreate, Wave 1 dedup, companion fast path, WS port-forward, and in-process CA", () => {
  test("in-process EC P-256 CA matches openssl x509 -subject_hash without spawning openssl, and readSnapshotManifest caches & invalidates", async () => {
    const t0 = performance.now()
    const ca = generateEphemeralCa("sbx-fast-ca egress")
    const elapsedMs = performance.now() - t0
    expect(ca.caCert).toContain("BEGIN CERTIFICATE")
    expect(ca.caKey).toContain("BEGIN PRIVATE KEY")
    expect(ca.caHash).toBe(x509SubjectHash("sbx-fast-ca egress"))
    expect(ca.caHash).toMatch(/^[0-9a-f]{8}$/)
    expect(elapsedMs).toBeLessThan(100)

    const opensslHash = spawnSync("openssl", ["x509", "-noout", "-subject_hash"], { input: ca.caCert, encoding: "utf8" })
    expect(opensslHash.status).toBe(0)
    expect(opensslHash.stdout.trim()).toBe(ca.caHash)

    // Snapshot manifest caching in aws.ts: second read hits memory cache, deleteS3Snapshot invalidates it.
    const fake = fakeNitro()
    const snapId = `snap-cache-${Date.now()}`
    const bucket = "sbx-snapshots-123456789012-us-west-2"
    const manifest = {
      version: 2,
      kind: "base",
      id: snapId,
      image: "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:test",
      arch: "arm64",
      compression: "zstd",
      dataKey: `snapshots/${snapId}.tar.zst`,
      sizeBytes: 123,
      sandbox: "api",
      createdAt: new Date().toISOString(),
    }
    fake.s3Buckets.get(bucket)!.set(`snapshots/${snapId}.json`, JSON.stringify(manifest))
    const aws = createAwsServices(resolveNitroOptions(REGION), fake.transport)
    const beforeCalls = fake.calls.filter((c) => c.cmd === "aws" && c.args.includes("cp")).length
    const m1 = await aws.readSnapshotManifest(bucket, snapId)
    const m2 = await aws.readSnapshotManifest(bucket, snapId)
    const afterReads = fake.calls.filter((c) => c.cmd === "aws" && c.args.includes("cp")).length
    expect(m1?.id).toBe(snapId)
    expect(m2?.id).toBe(snapId)
    expect(afterReads - beforeCalls).toBe(1)

    await aws.deleteS3Snapshot(bucket, snapId)
    const m3 = await aws.readSnapshotManifest(bucket, snapId)
    expect(m3).toBeNull()
  })

  test("NitroSchedulerRegistry informer, projection, planCreate, incremental stop/invalidate, and setInProcessNitroScheduler zero-HTTP seam", async () => {
    const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(img).digest("hex").slice(0, 16)
    const rawNode = {
      kind: "Node",
      metadata: { name: "n-informer-1", labels: { "kubernetes.io/arch": "arm64", "extra/huge": "drop-me" }, managedFields: [{ manager: "kubelet" }] },
      spec: { taints: [] },
      status: {
        conditions: [{ type: "Ready", status: "True" }, { type: "MemoryPressure", status: "False" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        images: [{ names: [img] }],
        addresses: [{ type: "InternalIP", address: "10.0.0.1" }],
      },
    }
    const rawPod = {
      kind: "Pod",
      metadata: {
        name: "sbx-existing",
        namespace: "sbx",
        resourceVersion: "5",
        creationTimestamp: new Date().toISOString(),
        managedFields: [{ manager: "sbx" }],
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/sandbox": "sbx-existing", "sbxctl.dev/role": "sandbox" },
        annotations: { "sbxctl.dev/booted": "abc", "kubectl.kubernetes.io/last-applied-configuration": "HUGE_BLOB" },
      },
      spec: {
        nodeName: "n-informer-1",
        volumes: [{ name: "disk", emptyDir: {} }],
        containers: [{ name: "sandbox", image: img, env: [{ name: "BIG", value: "x".repeat(500) }], resources: { requests: { cpu: "2", memory: "4096Mi" } } }],
      },
      status: { phase: "Running", podIP: "10.0.0.10", containerStatuses: [{ state: { running: {} }, containerID: "containerd://123" }] },
    }
    // Verify projection strips bulky fields while retaining scheduling/standby/NameInUse fields.
    const projN = projectNode(rawNode)
    expect(projN.metadata.managedFields).toBeUndefined()
    expect(projN.status.addresses).toBeUndefined()
    expect(projN.status.images[0].names).toEqual([img])
    const projP = projectPod(rawPod)
    expect(projP.metadata.managedFields).toBeUndefined()
    expect(projP.metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]).toBeUndefined()
    expect(projP.metadata.annotations["sbxctl.dev/booted"]).toBe("abc")
    expect(projP.spec.volumes).toBeUndefined()
    expect(projP.spec.containers[0].env).toBeUndefined()

    const reg = new NitroSchedulerRegistry()
    let listNodeCalls = 0
    let listPodCalls = 0
    let pushPodWatchEvent: ((ev: any) => void) | null = null
    const mockSource = {
      list: async (kind: "node" | "pod") => {
        if (kind === "node") {
          listNodeCalls++
          return { items: [rawNode], resourceVersion: "1" }
        }
        listPodCalls++
        return { items: [rawPod], resourceVersion: "5" }
      },
      watch: async <T>(kind: "node" | "pod", opts: { readonly signal?: AbortSignal }, onEvent: (ev: any) => T | undefined): Promise<T | undefined> => {
        if (kind === "pod") pushPodWatchEvent = onEvent
        await new Promise<void>((resolve) => {
          if (opts.signal?.aborted) return resolve()
          opts.signal?.addEventListener("abort", () => resolve(), { once: true })
        })
        return undefined
      },
    }

    try {
      // Single-flight concurrent ensureInformer calls issue only 1 list("node") + 1 list("pod").
      const [s1, s2] = await Promise.all([reg.ensureInformer("c1", mockSource), reg.ensureInformer("c1", mockSource)])
      expect(s1).toBe(true)
      expect(s2).toBe(true)
      expect(listNodeCalls).toBe(1)
      expect(listPodCalls).toBe(1)

      // Subsequent ensureInformer is instant cache hit (0 extra LIST calls).
      expect(await reg.ensureInformer("c1", mockSource)).toBe(true)
      expect(listNodeCalls).toBe(1)
      expect(listPodCalls).toBe(1)

      // Live watch ADDED event updates standby pool in cache without any LIST.
      pushPodWatchEvent!({
        type: "ADDED",
        object: {
          kind: "Pod",
          metadata: {
            name: "standby-w1",
            resourceVersion: "6",
            creationTimestamp: new Date().toISOString(),
            labels: {
              "sbxctl.dev/app": "sbx",
              "sbxctl.dev/role": "standby",
              "sbxctl.dev/image-hash": imgHash,
              "sbxctl.dev/arch": "arm64",
              "sbxctl.dev/cpu": "2",
              "sbxctl.dev/mem": "4096",
              "sbxctl.dev/disk-gib": "30",
              "sbxctl.dev/standby-cfg": "cfg123",
            },
          },
          spec: { nodeName: "n-informer-1" },
          status: { phase: "Running", podIP: "10.0.0.11", containerStatuses: [{ state: { running: {} } }] },
        },
      })

      // In-process scheduler client seam bypasses HTTP completely.
      setInProcessNitroScheduler(reg)
      expect(getInProcessNitroScheduler()).toBe(reg)
      const client = schedulerClientFromEnv()!
      expect(client).toBeTruthy()
      const plan = (await client.planCreate("c1", {
        podName: "sbx-existing",
        app: "sbx",
        arch: "arm64",
        cpu: 2,
        memoryMiB: 4096,
        image: img,
        standbyFilter: { imageHash: imgHash, diskGiB: 30, standbyCfgHash: "cfg123", timeoutSeconds: 0 },
      }))!
      expect(plan.stale).toBe(false)
      expect(plan.existingPods.map((p) => p.metadata.name)).toEqual(["sbx-existing"])
      expect(plan.standbyPods.map((p) => p.metadata.name)).toEqual(["standby-w1"])
      expect(plan.standbyOrder).toEqual(["standby-w1"])
      expect(plan.topNode).toBe("n-informer-1")

      // Incremental invalidate(clusterKey, podName) removes only that sandbox without wiping snapshot freshness!
      await client.invalidate("c1", "sbx-existing")
      expect(await client.isSnapshotFresh("c1")).toBe(true)
      const planAfterStop = (await client.planCreate("c1", {
        podName: "sbx-existing",
        app: "sbx",
        arch: "arm64",
        cpu: 2,
        memoryMiB: 4096,
        image: img,
      }))!
      expect(planAfterStop.stale).toBe(false)
      expect(planAfterStop.existingPods).toEqual([])
      expect(planAfterStop.topNode).toBe("n-informer-1")

      // HTTP /v1/plan-create and /v1/pod-event endpoints also work cleanly.
      const srv = startNitroSchedulerServer()
      try {
        const httpPlan = await fetch(`${srv.url}/v1/plan-create`, {
          method: "POST",
          headers: { authorization: `Bearer ${srv.token}`, "content-type": "application/json" },
          body: JSON.stringify({
            clusterKey: "c-http",
            snapshot: { nodes: [rawNode], pods: [rawPod] },
            request: { podName: "sbx-new", app: "sbx", arch: "arm64", cpu: 2, memoryMiB: 4096, image: img },
          }),
        }).then((r) => r.json() as Promise<Record<string, any>>)
        expect(httpPlan.stale).toBe(false)
        expect(httpPlan.topNode).toBe("n-informer-1")
        expect(httpPlan.existingPods).toEqual([])
      } finally {
        srv.stop()
      }
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
    }
  })

  test("Wave 1 deduplication, companion runtimeClass omission & Wave 2 chaining, non-blocking keyed hold, direct-restore layers+pullThrough, and standby bundleB64+egressCaHash", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-track3-k8s-"))
    const ca = generateEphemeralCa("track3-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(img).digest("hex").slice(0, 16)
    const launchSh = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
    const layerPy = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/layer.py"), "utf8")
    const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)

    const objects = new Map<string, Record<string, any>>()
    objects.set("nodes//node-t3", {
      kind: "Node",
      metadata: { name: "node-t3", labels: { "kubernetes.io/arch": "arm64" } },
      status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "16", memory: "64Gi", pods: "110" }, images: [{ names: [img] }] },
    })
    objects.set("secrets/sbx/sbx-blob-cache-auth", {
      kind: "Secret",
      metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" },
      data: { token: Buffer.from("cache-secret-key").toString("base64") },
    })
    objects.set("services/sbx/sbx-blob-cache", {
      kind: "Service",
      metadata: { name: "sbx-blob-cache", namespace: "sbx" },
      spec: { clusterIP: "172.20.88.1" },
    })

    let rv = 10
    let svcSeq = 10
    const podLists: string[] = []
    const podGets: string[] = []
    const podWatches: string[] = []
    const createOrder: string[] = []
    const claimPayloads: Array<Record<string, any>> = []

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(httpReq) {
        const url = new URL(httpReq.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNamespaced = parts.includes("namespaces")
        const nsIdx = parts.indexOf("namespaces")
        const plural = isNamespaced ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
        const name = isNamespaced ? parts[nsIdx + 3] : parts[3]

        if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
          if (plural === "pods") podWatches.push(url.search)
          return new Response(
            new ReadableStream({
              start() {
                // Keep informer watch open until aborted
              },
            }),
            { status: 200 },
          )
        }
        if (httpReq.method === "GET" && !name) {
          if (plural === "pods") podLists.push(url.search)
          const prefix = isNamespaced ? `${plural}/sbx/` : `${plural}//`
          const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (httpReq.method === "GET" && name) {
          if (plural === "pods") podGets.push(name)
          const found = objects.get(`${plural}/sbx/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (httpReq.method === "POST") {
          const obj = JSON.parse(await httpReq.text()) as Record<string, any>
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.77.${++svcSeq}`
          if (plural === "pods") {
            obj.status = { phase: "Running", podIP: `10.77.0.${++svcSeq}`, containerStatuses: [{ state: { running: {} } }] }
            obj.spec.nodeName ??= "node-t3"
          }
          createOrder.push(`${plural}:${obj.metadata.name}`)
          objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
          return Response.json(obj, 201)
        }
        if (httpReq.method === "PATCH") {
          const cur = objects.get(`${plural}/sbx/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const body = JSON.parse(await httpReq.text()) as any
          if (Array.isArray(body)) {
            for (const op of body) {
              if (op.op === "replace" || op.op === "add") {
                if (op.path.startsWith("/metadata/labels/")) cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
                if (op.path.startsWith("/metadata/annotations/")) {
                  cur.metadata.annotations ??= {}
                  cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
                }
              }
            }
          } else if (body.metadata?.annotations) {
            cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...body.metadata.annotations }
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (httpReq.method === "DELETE") {
          if (name) objects.delete(`${plural}/sbx/${name}`)
          return Response.json({ status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    const clusterName = `track3-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    const fake = fakeNitro()
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    const snapId = `snap-t3-${Date.now()}`
    const bucket = "sbx-snapshots-123456789012-us-west-2"
    fake.s3Buckets.get(bucket)!.set(
      `snapshots/${snapId}.json`,
      JSON.stringify({
        version: 2,
        kind: "delta",
        id: snapId,
        image: img,
        arch: "arm64",
        compression: "zstd",
        dataKey: `snapshots/${snapId}.tar.zst`,
        sizeBytes: 512,
        base: { id: "base-1", dataKey: "snapshots/base-1.tar.zst", compression: "zstd", sizeBytes: 4096 },
        dockerKey: "snapshots/docker-1.tar.zst",
        dockerCompression: "zstd",
        dockerSizeBytes: 2048,
        sandbox: "sbx-wake",
        createdAt: new Date().toISOString(),
      }),
    )

    const transport: NitroTransport = {
      ...fake.transport,
      sleep: async () => {},
      exec: async (cmd, args) => {
        if (cmd === "aws" && args[0] === "configure") {
          return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAT3", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
        }
        return fake.transport.exec(cmd, args)
      },
      fetch: async (url, init) => {
        if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
        if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
        if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
        if (url.includes(".s3.")) {
          const u = new URL(url)
          const key = decodeURIComponent(u.pathname.replace(/^\/+/, ""))
          const val = fake.s3Buckets.get(bucket)?.get(key)
          return val !== undefined
            ? { status: 200, headers: new Headers(), text: async () => val, body: null }
            : { status: 404, headers: new Headers(), text: async () => "", body: null }
        }
        if (url.startsWith("https://secretsmanager.")) {
          return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify({ token: "secret-val" }) }), body: null }
        }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
      execWs: async (_url, opts) => {
        if (opts?.stdin) claimPayloads.push(JSON.parse(opts.stdin) as Record<string, any>)
        return { code: 0, stdout: "", stderr: "" }
      },
    }

    try {
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: clusterName })
      const aws = createAwsServices(cfg, transport)
      const images = createImageBuilder(cfg, aws, transport)
      const cluster = createCluster(cfg, aws, images, transport)

      // 1. Standalone CLI cold wake with directRestoreJson + sidecar + egress:
      //    - Exactly 1 LIST pod (0 GET pod) in Wave 1
      //    - Companion pods omit runtimeClassName while sandbox keeps isolated-sandbox
      //    - Companion pods chain off their Secrets before Wave 3 ConfigMap/sandboxPod
      //    - <pod>-snapshot excluded from companions when directRestoreJson is populated
      //    - ConfigMap carries egress-ca.hash; direct-restore.json carries pullThrough + layers
      const fullSpec: SandboxSpec = {
        env: {},
        sidecars: [{ name: "edge", image: IMAGE, command: ["echo", "edge"], secrets: [], memoryMiB: 256, ports: [8080] }],
        egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer ${token}" }, secret: "egress-tok" }],
      }
      await aws.putSecret("egress-tok", { token: "secret-val" })

      const wakeRun = await cluster.create(
        {
          name: "sbx-wake",
          image: { snapshot: s3SnapshotId(snapId) },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 0,
          command: ["sleep", "infinity"],
          spec: fullSpec,
        },
        () => {},
      )
      expect(podLists.length).toBe(1)
      expect(podGets.length).toBe(0)
      expect(objects.get("pods/sbx/sbx-wake")!.spec.runtimeClassName).toBe("isolated-sandbox")
      expect(objects.get("pods/sbx/sbx-wake-edge")!.spec.runtimeClassName).toBeUndefined()
      expect(objects.get("pods/sbx/sbx-wake-egress")!.spec.runtimeClassName).toBeUndefined()
      expect(objects.get("pods/sbx/sbx-wake-snapshot")!.spec.runtimeClassName).toBeUndefined()
      // Snapshot pod excluded from companions because directRestoreJson is populated
      expect(wakeRun.companions).toContain("sbx-wake-edge")
      expect(wakeRun.companions).toContain("sbx-wake-egress")
      expect(wakeRun.companions).not.toContain("sbx-wake-snapshot")
      // ConfigMap includes precomputed egress-ca.hash
      const wakeCfg = objects.get("configmaps/sbx/sbx-wake-cfg")!
      expect(wakeCfg.data["egress-ca.hash"]).toMatch(/^[0-9a-f]{8}$/)
      expect(wakeCfg.data["egress-ca.hash"]).toBe(x509SubjectHash("sbx-wake egress"))
      // direct-restore.json includes legacy base/delta/docker + pullThrough + generalized layers
      const directJson = JSON.parse(objects.get("secrets/sbx/sbx-wake-snapshot-token")!.stringData["direct-restore.json"]) as Record<string, any>
      expect(directJson.pullThrough).toBe(true)
      expect(directJson.base.cacheUrl).toBeTruthy()
      expect(directJson.delta.cacheUrl).toBeTruthy()
      expect(directJson.docker.cacheUrl).toBeTruthy()
      expect(directJson.layers.map((l: any) => [l.name, l.phase, l.targetDir])).toEqual([
        ["base", "sync", "base"],
        ["delta", "sync", "."],
        ["docker", "sync", "."],
      ])

      // 2. Keyed hold claim uses non-blocking DELETE (no watch on the hold pod!).
      objects.set("pods/sbx/hold-nb-1", {
        kind: "Pod",
        metadata: {
          name: "hold-nb-1",
          namespace: "sbx",
          resourceVersion: String(++rv),
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "reservation",
            [RESERVATION_KEY]: "nb-key",
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { nodeName: "node-t3" },
        status: { phase: "Running", containerStatuses: [{ state: { running: {} } }] },
      })
      podWatches.length = 0
      await cluster.create(
        {
          name: "sbx-nb-hold",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 0,
          command: ["sleep", "infinity"],
          spec: { env: {}, sidecars: [], egress: [] },
          reserveKey: "nb-key",
        },
        () => {},
      )
      expect(objects.has("pods/sbx/hold-nb-1")).toBe(false)
      expect(podWatches.some((q) => q.includes("hold-nb-1"))).toBe(false)

      // 3. Warm-standby claim with getCompactBundle delivers bundleB64 + egressCaHash and sets bundleDelivered: true.
      objects.set("pods/sbx/standby-b1", {
        kind: "Pod",
        metadata: {
          name: "standby-b1",
          namespace: "sbx",
          resourceVersion: String(++rv),
          creationTimestamp: new Date().toISOString(),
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
        spec: { nodeName: "node-t3" },
        status: { phase: "Running", podIP: "10.77.0.99", containerStatuses: [{ state: { running: {} } }] },
      })
      const standbyRun = await cluster.create(
        {
          name: "sbx-warm-bundle",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 0,
          command: ["sleep", "infinity"],
          spec: fullSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/fake-bundle-b64",
        } satisfies CreateRequest,
        () => {},
      )
      expect(standbyRun.pod).toBe("standby-b1")
      expect(standbyRun.bundleDelivered).toBe(true)
      expect(claimPayloads.length).toBe(1)
      expect(claimPayloads[0]!.bundleB64).toBe("H4sIAAAAAAAA/fake-bundle-b64")
      expect(claimPayloads[0]!.egressCaHash).toBe(x509SubjectHash("sbx-warm-bundle egress"))
    } finally {
      server.stop(true)
      rmSync(`${ownPrefix}.kubeconfig`, { force: true })
      rmSync(`${ownPrefix}.token`, { force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("direct in-process K8s WS portForward strips 2-byte LE port header, bridges TCP<->WS, retries 401, and falls back cleanly on error", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-pf-ws-"))
    const ca = generateEphemeralCa("pf-ws-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    let mode: "ok" | "unauth" | "fail" = "ok"
    const server = Bun.serve<{ port: number }>({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      fetch(httpReq, srv) {
        if (mode === "unauth") return new Response("Unauthorized", { status: 401 })
        if (mode === "fail") return new Response("Internal error", { status: 500 })
        const ok = srv.upgrade(httpReq, {
          headers: { "sec-websocket-protocol": "v4.channel.k8s.io" },
          data: { port: Number(new URL(httpReq.url).searchParams.get("ports") ?? "2222") },
        })
        return ok ? undefined : new Response("upgrade failed", { status: 400 })
      },
      websocket: {
        open(ws) {
          // Kubernetes portforward sends initial 2-byte LE port header on channel 0 (data) and channel 1 (error).
          const port = ws.data.port
          const hdr0 = new Uint8Array([0, port & 0xff, (port >> 8) & 0xff])
          const hdr1 = new Uint8Array([1, port & 0xff, (port >> 8) & 0xff])
          ws.send(hdr0)
          ws.send(hdr1)
        },
        message(ws, msg) {
          const bytes = msg instanceof Uint8Array ? msg : Buffer.from(msg)
          if (bytes[0] === 0) {
            const payload = Buffer.from(bytes.subarray(1)).toString("utf8")
            const reply = Buffer.from(`echo:${payload}`)
            const frame = new Uint8Array(1 + reply.length)
            frame[0] = 0
            frame.set(reply, 1)
            ws.send(frame)
          }
        },
      },
    })

    try {
      const wsUrl = `wss://127.0.0.1:${server.port}/api/v1/namespaces/sbx/pods/sbx-api/portforward?ports=2222`
      const pf = await nitroPortForwardWs(async () => ({ url: wsUrl, headers: { authorization: "Bearer tok" }, ca: ca.caCert }))
      expect(pf.fallbackToKubectl).toBeUndefined()
      expect(pf.localPort).toBeGreaterThan(0)
      try {
        const reply = await new Promise<string>((resolve, reject) => {
          const sock = createConnection({ host: "127.0.0.1", port: pf.localPort! }, () => {
            sock.write("hello-nitro")
          })
          sock.once("data", (chunk) => {
            sock.destroy()
            resolve(chunk.toString("utf8"))
          })
          sock.once("error", reject)
        })
        expect(reply).toBe("echo:hello-nitro")
      } finally {
        pf.close?.()
      }

      // 401 returns upgradeStatus: 401 (so k8s.portForward refreshes token and retries).
      mode = "unauth"
      const unauth = await nitroPortForwardWs(async () => ({ url: wsUrl, headers: { authorization: "Bearer bad" }, ca: ca.caCert }))
      expect(unauth.upgradeStatus).toBe(401)
      expect(unauth.localPort).toBeUndefined()

      // Non-401 error returns fallbackToKubectl: true.
      mode = "fail"
      const failed = await nitroPortForwardWs(async () => ({ url: wsUrl, headers: { authorization: "Bearer tok" }, ca: ca.caCert }))
      expect(failed.fallbackToKubectl).toBe(true)
    } finally {
      server.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("Regression Bug 3 + informer outage hardening: reserve release checks servedAdmin() via AsyncLocalStorage and informer clears informerSynced on consecutive errors", async () => {
    const fake = fakeNitro()
    const cfg = resolveNitroOptions({ ...REGION, reserve: 4 })
    const aws = createAwsServices(cfg, fake.transport)
    const images = createImageBuilder(cfg, aws, fake.transport)
    const cluster = createCluster(cfg, aws, images, fake.transport)
    const res = createReservations(cfg, cluster, images, fake.transport)
    // Seed a reservation slot owned by "bob" directly in fake K8s state.
    const futureIso = new Date(Date.now() + 600_000).toISOString()
    fake.objects.set("pod/sbx/sbx-res-bob1-0", {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: "sbx-res-bob1-0",
        namespace: "sbx",
        labels: {
          "sbxctl.dev/app": "sbx",
          "sbxctl.dev/role": "reservation",
          "sbxctl.dev/reservation": "bob1",
          "sbxctl.dev/profile": "team",
          "sbxctl.dev/owner": "bob",
          "sbxctl.dev/arch": "arm64",
          "sbxctl.dev/cpu": "2",
          "sbxctl.dev/mem": "4096",
        },
        annotations: { "sbxctl.dev/expires": futureIso },
      },
      spec: { containers: [{ name: "hold", image: "img" }] },
      status: { phase: "Running" },
    })

    const { runWithServedContext } = await import("../src/core/served.ts")
    const prevServed = process.env.SBX_SERVED
    const prevUser = process.env.SBX_USER
    const prevAdmin = process.env.SBX_PERSON_ADMIN
    delete process.env.SBX_SERVED
    delete process.env.SBX_USER
    delete process.env.SBX_PERSON_ADMIN
    try {
      // ALS path (used by in-process control plane with SBX_* unset in process.env):
      // Non-admin served caller is blocked; admin served caller succeeds.
      await expect(
        runWithServedContext({ served: true, user: "ada", admin: false }, () => res.release("team", ["bob1"])),
      ).rejects.toThrow(/was made by bob/)

      // Re-verify env fallback path too, then release via ALS admin.
      process.env.SBX_SERVED = "1"
      process.env.SBX_USER = "ada"
      await expect(res.release("team", ["bob1"])).rejects.toThrow(/was made by bob/)
      delete process.env.SBX_SERVED
      delete process.env.SBX_USER

      const released = await runWithServedContext({ served: true, user: "boss", admin: true }, () => res.release("team", ["bob1"]))
      expect(released.map((r) => r.id)).toEqual(["bob1"])
    } finally {
      if (prevServed === undefined) delete process.env.SBX_SERVED
      else process.env.SBX_SERVED = prevServed
      if (prevUser === undefined) delete process.env.SBX_USER
      else process.env.SBX_USER = prevUser
      if (prevAdmin === undefined) delete process.env.SBX_PERSON_ADMIN
      else process.env.SBX_PERSON_ADMIN = prevAdmin
    }

    // Hardening: NitroSchedulerRegistry marks informerSynced=false after consecutive watch loop errors.
    const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 10 })
    let watchCalls = 0
    try {
      const ok = await reg.ensureInformer("c-err", {
        list: async () => ({ items: [], resourceVersion: "1" }),
        watch: async () => {
          watchCalls++
          throw new Error("apiserver unreachable")
        },
      })
      expect(ok).toBe(true)
      expect(reg.snapshotState("c-err")?.informerSynced).toBe(true)
      for (let i = 0; i < 40 && reg.snapshotState("c-err")?.informerSynced; i++) {
        await Bun.sleep(25)
      }
      expect(watchCalls).toBeGreaterThanOrEqual(2)
      expect(reg.snapshotState("c-err")?.informerSynced).toBe(false)
    } finally {
      reg.stop()
    }
  })
})

// ---------------------------------------------------------------- PR 1 Audit Fixes & #58 Standby/RV Regression Tests

describe("PR 1 audit fixes: RBAC, scheduler informer/tombstones/leases/RPC, k8s watch/portForward, aws CA/cache, cluster isolation/holds", () => {
  test("infra/nitro/alchemy.run.ts grants UsersClusterRole get/list/watch on nodes", () => {
    const src = readFileSync(resolve(import.meta.dir, "../infra/nitro/alchemy.run.ts"), "utf8")
    expect(src).toMatch(/resources:\s*\["nodes"\],\s*verbs:\s*\["get",\s*"list",\s*"watch"\]/)
  })

  test("S1/S2/S3: informer stop during list aborts cleanly, node 403 preserves pod informerSynced, waitForPod guards unsynced & DELETED, and INITIAL never resets error backoff", async () => {
    // S1a: stop() during in-flight list() aborts before watch starts and never marks informerSynced=true.
    const regAbort = new NitroSchedulerRegistry()
    let resolvePodList!: (v: { items: Record<string, any>[]; resourceVersion: string }) => void
    let abortWatchStarted = false
    const listPending = regAbort.ensureInformer("c-abort", {
      list: (kind) =>
        kind === "node"
          ? Promise.resolve({ items: [], resourceVersion: "1" })
          : new Promise((r) => {
              resolvePodList = r
            }),
      watch: async () => {
        abortWatchStarted = true
        return undefined
      },
    })
    await Bun.sleep(10)
    regAbort.stop()
    resolvePodList({ items: [], resourceVersion: "2" })
    expect(await listPending).toBe(false)
    expect(abortWatchStarted).toBe(false)
    expect(regAbort.snapshotState("c-abort")?.informerSynced).toBe(false)

    // S1b & S8: node 403 sets nodesForbidden without breaking pod informerSynced, and still records images/blobs from Running pods.
    const reg403 = new NitroSchedulerRegistry()
    try {
      const ok = await reg403.ensureInformer("c-403", {
        list: async (kind) => {
          if (kind === "node") throw Object.assign(new Error("Forbidden"), { status: 403 })
          return {
            items: [
              {
                kind: "Pod",
                metadata: {
                  name: "pod-run",
                  resourceVersion: "10",
                  annotations: { [BASE_SNAPSHOT_ANN]: "snapshots/b1.tar.zst" },
                },
                spec: { nodeName: "n1", containers: [{ image: "img:run" }] },
                status: { phase: "Running" },
              },
              {
                kind: "Pod",
                metadata: {
                  name: "pod-pend",
                  resourceVersion: "11",
                  annotations: { [BASE_SNAPSHOT_ANN]: "snapshots/ignored-pending.tar.zst" },
                },
                spec: { nodeName: "n1", containers: [{ image: "img:pending" }] },
                status: { phase: "Pending" },
              },
            ],
            resourceVersion: "11",
          }
        },
        watch: async (_kind, opts) => {
          await new Promise<void>((r) => {
            if (opts.signal?.aborted) return r()
            opts.signal?.addEventListener("abort", () => r(), { once: true })
          })
          return undefined
        },
      })
      expect(ok).toBe(true)
      const st = reg403.snapshotState("c-403")!
      expect(st.informerSynced).toBe(true)
      expect(st.nodesForbidden).toBe(true)
      expect(st.images["n1"]).toEqual(["img:run"])
      expect(st.blobs["n1"]).toEqual(["snapshots/b1.tar.zst"])

      // S2: getPod does not lazily create cluster entry; waitForPod wakes with pod on upsert and null on DELETED/stop.
      expect(reg403.getPod("never-seen", "x")).toBeUndefined()
      expect(reg403.snapshotState("never-seen")).toBeNull()
      const waitUnsynced = new NitroSchedulerRegistry()
      waitUnsynced.updateSnapshot("c-stale", [], [])
      expect(await waitUnsynced.waitForPod("c-stale", "missing", () => true, 5_000)).toBeNull()

      const wUp = reg403.waitForPod("c-403", "pod-w", (p) => p.status?.phase === "Running", 2_000)
      reg403.upsertPod("c-403", { kind: "Pod", metadata: { name: "pod-w", resourceVersion: "12" }, status: { phase: "Running" } })
      expect((await wUp)?.metadata.name).toBe("pod-w")

      const wDel = reg403.waitForPod("c-403", "pod-del", (p) => Boolean(p.ready), 2_000)
      reg403.removePod("c-403", "pod-del")
      expect(await wDel).toBeNull()

      const wStop = reg403.waitForPod("c-403", "pod-stop", () => true, 2_000)
      reg403.stopInformer("c-403")
      expect(await wStop).toBeNull()
    } finally {
      reg403.stop()
    }

    // S3: INITIAL followed by throw does NOT reset backoff or error counter; informerSynced drops to false after 2 failures.
    const regInitErr = new NitroSchedulerRegistry()
    let podWatchAttempts = 0
    try {
      await regInitErr.ensureInformer("c-init-err", {
        list: async () => ({ items: [], resourceVersion: "1" }),
        watch: async (kind, _opts, onEvent) => {
          if (kind === "node") return undefined
          podWatchAttempts++
          onEvent({ type: "INITIAL", items: [] })
          throw new Error("boom right after INITIAL")
        },
      })
      for (let i = 0; i < 40 && regInitErr.snapshotState("c-init-err")?.informerSynced; i++) await Bun.sleep(25)
      expect(podWatchAttempts).toBeGreaterThanOrEqual(2)
      expect(regInitErr.snapshotState("c-init-err")?.informerSynced).toBe(false)
    } finally {
      regInitErr.stop()
    }
  })

  test("S4: BigInt RV-first stale guard (across UIDs), 60s delete tombstones, and snapshot reconciliation", async () => {
    const reg = new NitroSchedulerRegistry()
    try {
      let pushPodWatch!: (ev: any) => void
      await reg.ensureInformer("c1", {
        list: async () => ({ items: [], resourceVersion: "1" }),
        watch: async (kind, opts, onEvent) => {
          if (kind === "pod") pushPodWatch = onEvent
          await new Promise<void>((r) => {
            if (opts.signal?.aborted) return r()
            opts.signal?.addEventListener("abort", () => r(), { once: true })
          })
          return undefined
        },
      })

      reg.upsertPod("c1", {
        kind: "Pod",
        metadata: { name: "p-rv", uid: "uid-new", resourceVersion: "90071992547409930" },
        status: { phase: "Running" },
      })
      // Strictly lower RV rejected even with a DIFFERENT UID and Running/Succeeded phase!
      reg.upsertPod("c1", {
        kind: "Pod",
        metadata: { name: "p-rv", uid: "uid-old", resourceVersion: "90071992547409925" },
        status: { phase: "Pending" },
      })
      expect(reg.getPod("c1", "p-rv")?.metadata?.resourceVersion).toBe("90071992547409930")

      // INITIAL / updateSnapshot preserves strictly newer cached pod RV.
      reg.updateSnapshot("c1", [], [
        { kind: "Pod", metadata: { name: "p-rv", uid: "uid-new", resourceVersion: "90071992547409928" }, status: { phase: "Pending" } },
      ])
      expect(reg.getPod("c1", "p-rv")?.metadata?.resourceVersion).toBe("90071992547409930")

      // Delete via watch DELETED records 60s tombstone: stale upsert cannot resurrect with <= RV or same UID.
      pushPodWatch({
        type: "DELETED",
        object: { kind: "Pod", metadata: { name: "p-rv", uid: "uid-new", resourceVersion: "90071992547409935" } },
      })
      expect(reg.getPod("c1", "p-rv")).toBeUndefined()
      reg.upsertPod("c1", {
        kind: "Pod",
        metadata: { name: "p-rv", uid: "uid-new", resourceVersion: "90071992547409931" },
        status: { phase: "Running" },
      })
      expect(reg.getPod("c1", "p-rv")).toBeUndefined()

      // Strictly higher RV clears tombstone and upserts the replacement pod.
      reg.upsertPod("c1", {
        kind: "Pod",
        metadata: { name: "p-rv", uid: "uid-reborn", resourceVersion: "90071992547409940" },
        status: { phase: "Running" },
      })
      expect(reg.getPod("c1", "p-rv")?.uid).toBe("uid-reborn")
    } finally {
      reg.stop()
    }
  })

  test("S7/C13: 50 concurrent planCreate zero-collision standby leases, owner guard, expiry, round-robin, terminated existingPods, and holdOrder", async () => {
    const mkNode = (name: string) => ({
      kind: "Node",
      metadata: { name, labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": "us-west-2a" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        images: [{ names: ["img:1"] }],
        addresses: [{ type: "InternalIP", address: "10.0.0.99" }],
      },
    })
    const mkStandby = (name: string, nodeName: string, createdAt: string, extraAnns: Record<string, string> = {}) => ({
      kind: "Pod",
      metadata: {
        name,
        creationTimestamp: createdAt,
        labels: {
          "sbxctl.dev/app": "sbx",
          "sbxctl.dev/role": "standby",
          "sbxctl.dev/image-hash": "img1",
          "sbxctl.dev/arch": "arm64",
          "sbxctl.dev/cpu": "2",
          "sbxctl.dev/mem": "2048",
          "sbxctl.dev/disk-gib": "10",
          "sbxctl.dev/standby-cfg": "cfg1",
        },
        annotations: extraAnns,
      },
      spec: { nodeName },
      status: { phase: "Running", podIP: "10.1.0.2", containerStatuses: [{ state: { running: {} } }] },
    })
    const baseReq = (podName: string) => ({
      podName,
      app: "sbx",
      arch: "arm64",
      cpu: 2,
      memoryMiB: 2048,
      image: "img:1",
      standbyFilter: { imageHash: "img1", diskGiB: 10, standbyCfgHash: "cfg1", timeoutSeconds: 300 },
    })

    const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 30_000, standbyLeaseTtlMs: 5_000 })
    const t0 = 1_700_000_000_000
    const nodes = Array.from({ length: 5 }, (_, i) => mkNode(`n-${i}`))
    const standbys = Array.from({ length: 50 }, (_, i) => mkStandby(`standby-${String(i).padStart(2, "0")}`, `n-${i % 5}`, `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`))
    // Include a terminated Succeeded pod with the same name as caller ("sbx-0") — must NOT block standby lease acquisition (S7)!
    const terminatedExisting = {
      kind: "Pod",
      metadata: { name: "sbx-0", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "sandbox", "sbxctl.dev/sandbox": "sbx-0" } },
      status: { phase: "Succeeded" },
    }
    reg.updateSnapshot("c1", nodes, [...standbys, terminatedExisting], t0)
    const plans = Array.from({ length: 50 }, (_, i) => reg.planCreate("c1", baseReq(`sbx-${i}`), { nowMs: t0 }))
    expect(new Set(plans.map((p) => p.standbyOrder[0]!)).size).toBe(50)
    expect(plans.map((p) => String(p.standbyPods[0]?.metadata?.name ?? ""))).toEqual(plans.map((p) => p.standbyOrder[0]!))

    // Owner check: wrong owner cannot release another worker's standby lease, while matching owner succeeds via RPC too.
    const srv = startNitroSchedulerServer({ snapshotTtlMs: 60_000, standbyLeaseTtlMs: 5_000 })
    try {
      const tNow = Date.now()
      srv.registry.updateSnapshot("c1", [mkNode("node-a"), mkNode("node-b")], [
        mkStandby("s-a", "node-a", "2026-01-01T00:00:01Z", { [BASE_SNAPSHOT_ANN]: "snapshots/b1.tar.zst" }),
        mkStandby("s-b", "node-b", "2026-01-01T00:00:02Z"),
      ], tNow)
      const p1 = srv.registry.planCreate("c1", { ...baseReq("sbx-owner-1"), baseSnapshotKey: "snapshots/b1.tar.zst" }, { nowMs: tNow })
      expect(p1.standbyOrder[0]).toBe("s-a")
      const client = createNitroSchedulerClient(srv.url, srv.token)
      await client.releaseStandbyLease("c1", "s-a", "wrong-owner")
      expect(srv.registry.snapshotState("c1")?.standbyLeases).toContain("s-a")
      await client.releaseStandbyLease("c1", "s-a", "sbx-owner-1")
      expect(srv.registry.snapshotState("c1")?.standbyLeases).not.toContain("s-a")
      expect(await client.fetchNodeInternalIp?.("c1", "node-a")).toBe("10.0.0.99")

      // S10: malformed RPC returns 400 and /v1/health returns 200.
      const health = await fetch(`${srv.url}/v1/health`, { headers: { authorization: `Bearer ${srv.token}` } })
      expect(health.status).toBe(200)
      const badPost = await fetch(`${srv.url}/v1/plan-create`, {
        method: "POST",
        headers: { authorization: `Bearer ${srv.token}`, "content-type": "application/json" },
        body: JSON.stringify({ clusterKey: "c1", request: {} }),
      })
      expect(badPost.status).toBe(400)
    } finally {
      srv.stop()
    }
  })

  test("S8/S9: projectNode preserves zone, scientific notation parsing, per-field podRequests fallback, and NaN hold rejection", () => {
    const pn = projectNode({
      kind: "Node",
      metadata: { name: "nz", labels: { "kubernetes.io/arch": "amd64", "failure-domain.beta.kubernetes.io/zone": "us-east-1b" } },
    })
    expect(pn.metadata.labels["topology.kubernetes.io/zone"]).toBe("us-east-1b")
    expect(parseCpuMilli("1.5e3m")).toBe(1500)
    expect(parseMemoryMiB("2.5e9")).toBe(Math.floor(2.5e9 / (1024 * 1024)))
    const pr = podRequests({
      spec: {
        containers: [{ resources: { requests: { cpu: "500m" }, limits: { memory: "2Gi" } } }],
      },
    })
    expect(pr).toEqual({ cpuMilli: 500, memoryMiB: 2048 })
    expect(
      isReadyHoldMatch(
        {
          kind: "Pod",
          metadata: {
            name: "hold-nan",
            labels: { "sbxctl.dev/role": "reservation", [RESERVATION_KEY]: "k1", "sbxctl.dev/cpu": "not-a-number", "sbxctl.dev/mem": "4096" },
          },
          status: { phase: "Running" },
        },
        { podName: "sbx-1", app: "sbx", arch: "arm64", cpu: 2, memoryMiB: 4096, image: "i", reserveKey: "k1" },
      ),
    ).toBe(false)
  })

  test("S3/C8/C17/C7: k8s watch RV bookmark resume & 410 re-list, portForward 2nd-conn 401 refresh + half-open close, ASCII x509SubjectHash, and manifest bypassCache", async () => {
    // C17: x509SubjectHash matches OpenSSL ASCII-only canonicalization for non-ASCII + tabs/newlines.
    const subj = "Übung \t\n  Test CA"
    const dir = mkdtempSync(join(tmpdir(), "sbx-pr1-audit-"))
    const ca = generateEphemeralCa(subj)
    writeFileSync(join(dir, "subj.crt"), ca.caCert)
    const sslHash = spawnSync("openssl", ["x509", "-noout", "-subject_hash", "-in", join(dir, "subj.crt")], { encoding: "utf8" })
    expect(sslHash.status).toBe(0)
    expect(ca.caHash).toBe(sslHash.stdout.trim())
    expect(x509SubjectHash(subj)).toBe(sslHash.stdout.trim())

    // S3: k8s.watch uses allowWatchBookmarks=true, tracks BOOKMARK RV across EOF without re-listing, and re-lists on 410.
    let listCalls = 0
    let watchStep = 0
    const watchQueries: string[] = []
    const k8sFakeAws = {
      eksToken: async () => `tok-${watchStep}`,
      describeCluster: async () => ({ status: "ACTIVE", endpoint: "https://k8s.test", certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } }),
    } as any
    const pfSocketsSeen: string[] = []
    let tokenCounter = 0
    let firstConnReject401 = false
    let secondConnReject401Once = true
    const pfKeyReq = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "pf.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "pf.csr"), pfKeyReq.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const pfSigned = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "pf.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })
    let rejectProtocolOnce = false

    const pfServer = Bun.serve<{ port: number }>({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: pfSigned.stdout, key: readFileSync(join(dir, "pf.key"), "utf8") },
      fetch(req, srv) {
        const auth = req.headers.get("authorization") ?? ""
        pfSocketsSeen.push(auth)
        if (firstConnReject401) {
          firstConnReject401 = false
          return new Response("Unauthorized", { status: 401 })
        }
        if (pfSocketsSeen.length === 2 && secondConnReject401Once) {
          secondConnReject401Once = false
          return new Response("Unauthorized", { status: 401 })
        }
        const protoHeader = rejectProtocolOnce ? "chat" : "v4.channel.k8s.io"
        rejectProtocolOnce = false
        const ok = srv.upgrade(req, {
          headers: { "sec-websocket-protocol": protoHeader },
          data: { port: 2222 },
        })
        return ok ? undefined : new Response("bad", { status: 400 })
      },
      websocket: {
        open(ws) {
          ws.send(new Uint8Array([0, 0xae, 0x08]))
          ws.send(new Uint8Array([1, 0xae, 0x08]))
        },
        async message(ws, msg) {
          const bytes = msg instanceof Uint8Array ? msg : Buffer.from(msg)
          if (bytes[0] === 0) {
            // Delay slightly so half-closed client FIN arrives before server responds.
            await Bun.sleep(20)
            const body = Buffer.from(`halfopen:${Buffer.from(bytes.subarray(1)).toString("utf8")}`)
            const frame = new Uint8Array(1 + body.length)
            frame[0] = 0
            frame.set(body, 1)
            ws.send(frame)
            ws.close()
          }
        },
      },
    })

    const k8sClient = createK8sClient({
      cluster: "c-test",
      namespace: "sbx",
      ownKubeconfig: join(dir, "kc.json"),
      tokenFile: join(dir, "tok"),
      tokenKeptMs: 60_000,
      aws: {
        ...k8sFakeAws,
        eksToken: async () => `tok-${++tokenCounter}`,
        describeCluster: async () => ({ status: "ACTIVE", endpoint: `https://127.0.0.1:${pfServer.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } }),
      } as any,
      portForwardWs: nitroPortForwardWs,
      fetch: async (url) => {
        const u = new URL(url)
        if (!u.searchParams.has("watch")) {
          listCalls++
          return {
            status: 200,
            headers: new Headers(),
            text: async () => JSON.stringify({ items: [], metadata: { resourceVersion: listCalls === 1 ? "10" : "99" } }),
            body: null,
          }
        }
        watchStep++
        watchQueries.push(u.search)
        if (watchStep === 2) return { status: 410, headers: new Headers(), text: async () => "Gone", body: null }
        const encoder = new TextEncoder()
        const body = new ReadableStream<Uint8Array>({
          start(ctrl) {
            if (watchStep === 1) {
              ctrl.enqueue(encoder.encode(JSON.stringify({ type: "BOOKMARK", object: { metadata: { resourceVersion: "42" } } }) + "\n"))
              ctrl.close()
            } else {
              ctrl.enqueue(encoder.encode(JSON.stringify({ type: "ADDED", object: { metadata: { name: "done", resourceVersion: "100" } } }) + "\n"))
              ctrl.close()
            }
          },
        })
        return { status: 200, headers: new Headers(), text: async () => "", body }
      },
    })

    try {
      const watched = await k8sClient.watch("pod", {}, (ev) => (ev.type === "ADDED" ? ev.object.metadata.name : undefined), 5_000)
      expect(watched).toBe("done")
      // List called twice (initial + after 410); bookmark step 1 resumed at RV=42 without re-listing!
      expect(listCalls).toBe(2)
      expect(watchQueries[0]).toContain("allowWatchBookmarks=true")
      expect(watchQueries[0]).toContain("resourceVersion=10")
      expect(watchQueries[1]).toContain("resourceVersion=42")
      expect(watchQueries[2]).toContain("resourceVersion=99")

      // C8: client half-open (sock.end()) still receives full server response; 2nd TCP connection refreshes 401 token!
      const pf = await k8sClient.portForward!("sbx-pod", 2222)
      expect(pf.localPort).toBeGreaterThan(0)
      try {
        const readHalfOpen = () =>
          new Promise<string>((resolve, reject) => {
            const chunks: Buffer[] = []
            const sock = createConnection({ host: "127.0.0.1", port: pf.localPort! }, () => {
              sock.write("ping")
              sock.end()
            })
            sock.on("data", (c) => chunks.push(typeof c === "string" ? Buffer.from(c) : c))
            sock.once("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
            sock.once("error", reject)
          })
        expect(await readHalfOpen()).toBe("halfopen:ping")
        // 2nd connection hits 401 once, refreshes token, and succeeds!
        expect(await readHalfOpen()).toBe("halfopen:ping")
        expect(pfSocketsSeen.some((h) => h !== pfSocketsSeen[0])).toBe(true)
      } finally {
        pf.close?.()
      }

      // C8: missing/wrong v4.channel.k8s.io protocol is rejected strictly.
      rejectProtocolOnce = true
      const badProto = await nitroPortForwardWs(async () => ({
        url: `wss://127.0.0.1:${pfServer.port}/api/v1/namespaces/sbx/pods/p/portforward?ports=2222`,
        headers: { authorization: "Bearer ok" },
        ca: ca.caCert,
      }))
      expect(badProto.fallbackToKubectl).toBe(true)
      expect(badProto.error).toMatch(/unsupported portforward protocol|protocol/i)

      // C7: readSnapshotManifest bypassCache skips stale memory cache & deleteS3Snapshot invalidates it.
      const fakeC7 = fakeNitro()
      const awsC7 = createAwsServices(resolveNitroOptions(REGION), fakeC7.transport)
      const s3Bucket = await awsC7.snapshotBucket()
      const m1 = { version: 2, kind: "base", id: "snap-c7", image: "img:1", arch: "arm64", compression: "zstd", dataKey: "snapshots/snap-c7.tar.zst", sizeBytes: 10, createdAt: new Date().toISOString() }
      fakeC7.s3Buckets.get(s3Bucket)!.set("snapshots/snap-c7.json", JSON.stringify(m1))
      expect((await awsC7.readSnapshotManifest(s3Bucket, "snap-c7"))?.sizeBytes).toBe(10)
      fakeC7.s3Buckets.get(s3Bucket)!.set("snapshots/snap-c7.json", JSON.stringify({ ...m1, sizeBytes: 22 }))
      expect((await awsC7.readSnapshotManifest(s3Bucket, "snap-c7"))?.sizeBytes).toBe(10)
      expect((await awsC7.readSnapshotManifest(s3Bucket, "snap-c7", { bypassCache: true }))?.sizeBytes).toBe(22)
      await awsC7.deleteS3Snapshot(s3Bucket, "snap-c7")
      expect(await awsC7.readSnapshotManifest(s3Bucket, "snap-c7")).toBeNull()
    } finally {
      pfServer.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("S2/C6/C8: custom sidecars retain runtimeClassName, NameInUse cleans claimedHoldPod, packed holds wait in Wave 2, and stop closes tracked forwards", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-s2-c6-"))
    const ca = generateEphemeralCa("s2-c6-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const objects = new Map<string, Record<string, any>>()
    // Tight node with only 2 vCPU allocatable so a 2-vCPU keyed hold fills it (no spare headroom).
    objects.set("nodes//node-tight", {
      kind: "Node",
      metadata: { name: "node-tight", labels: { "kubernetes.io/arch": "arm64" } },
      status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "2", memory: "4096Mi", pods: "110" } },
    })
    objects.set("pods/sbx/hold-tight-1", {
      kind: "Pod",
      metadata: {
        name: "hold-tight-1",
        namespace: "sbx",
        resourceVersion: "5",
        creationTimestamp: new Date().toISOString(),
        labels: {
          "sbxctl.dev/app": "sbx",
          "sbxctl.dev/role": "reservation",
          [RESERVATION_KEY]: "tight-k",
          "sbxctl.dev/arch": "arm64",
          "sbxctl.dev/cpu": "2",
          "sbxctl.dev/mem": "4096",
        },
        annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
      },
      spec: { nodeName: "node-tight" },
      status: { phase: "Running", containerStatuses: [{ state: { running: {} } }] },
    })
    let rv = 10
    let svcSeq = 1
    let force409OnSandboxPod = false
    const podWatches: string[] = []
    const eventsOrder: string[] = []
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(httpReq) {
        const url = new URL(httpReq.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNs = parts.includes("namespaces")
        const nsIdx = parts.indexOf("namespaces")
        const plural = isNs ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
        const name = isNs ? parts[nsIdx + 3] : parts[3]
        if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
          podWatches.push(url.search)
          return new Response(new TextEncoder().encode(JSON.stringify({ type: "DELETED", object: { metadata: { name: "hold-tight-1" } } }) + "\n"), { status: 200 })
        }
        if (httpReq.method === "GET" && !name) {
          const prefix = isNs ? `${plural}/sbx/` : `${plural}//`
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items: [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o) })
        }
        if (httpReq.method === "GET" && name) {
          const f = objects.get(`${plural}/sbx/${name}`)
          return f ? Response.json(f) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (httpReq.method === "POST") {
          const obj = JSON.parse(await httpReq.text()) as Record<string, any>
          if (plural === "pods" && obj.metadata.name === "sbx-race-409" && force409OnSandboxPod) {
            return Response.json({ kind: "Status", status: "Failure", reason: "AlreadyExists", code: 409, message: "exists" }, { status: 409 })
          }
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.99.${++svcSeq}`
          if (plural === "pods") {
            eventsOrder.push(`post:${obj.metadata.name}`)
            obj.status = { phase: "Running", podIP: `10.99.0.${++svcSeq}`, containerStatuses: [{ state: { running: {} } }] }
          }
          objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
          return Response.json(obj, 201)
        }
        if (httpReq.method === "PATCH") {
          const cur = objects.get(`${plural}/sbx/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const ops = JSON.parse(await httpReq.text()) as any[]
          if (Array.isArray(ops)) {
            for (const op of ops) {
              if (op.op === "replace" || op.op === "add") cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
            }
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (httpReq.method === "DELETE") {
          if (name) {
            eventsOrder.push(`del:${name}`)
            objects.delete(`${plural}/sbx/${name}`)
          }
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    let pfClosed = false
    const fake = fakeNitro()
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    const clusterName = `s2c6-${Date.now()}`
    const transport: NitroTransport = {
      ...fake.transport,
      sleep: async () => {},
      exec: async (cmd, args) =>
        cmd === "aws" && args[0] === "configure"
          ? { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIA", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
          : fake.transport.exec(cmd, args),
      portForwardWs: async () => ({
        localPort: 44444,
        close: () => {
          pfClosed = true
        },
      }),
      fetch: async (url, init) => {
        if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
        if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
        if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${srv.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
    }
    const cfg = resolveNitroOptions({ ...REGION, cluster: clusterName })
    const aws = createAwsServices(cfg, transport)
    const cluster = createCluster(cfg, aws, createImageBuilder(cfg, aws, transport), transport)

    try {
      const customSidecar = { name: "custom", image: IMAGE, command: ["echo", "hi"], secrets: [], memoryMiB: 128, ports: [9000] }
      const run = await cluster.create(
        {
          name: "sbx-tight",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 0,
          command: ["sleep", "infinity"],
          spec: { env: {}, sidecars: [customSidecar], egress: [] },
          reserveKey: "tight-k",
        },
        () => {},
      )
      // S2: custom plugin sidecar retains Nitro isolation runtimeClassName!
      expect(objects.get("pods/sbx/sbx-tight-custom")!.spec.runtimeClassName).toBe("isolated-sandbox")
      // C6: packed tight node had no spare headroom, so Wave 2 deleted hold-tight-1 (wait: true) BEFORE Wave 3 POST /pods/sbx-tight!
      expect(objects.has("pods/sbx/hold-tight-1")).toBe(false)
      expect(eventsOrder.indexOf("del:hold-tight-1")).toBeGreaterThanOrEqual(0)
      expect(eventsOrder.indexOf("del:hold-tight-1")).toBeLessThan(eventsOrder.indexOf("post:sbx-tight"))

      // C8: tracked loopback port-forward closed when stop(pod) runs.
      expect(await cluster.forward(run.pod, 9000)).toBe(44444)
      await cluster.stop(run.pod)
      expect(pfClosed).toBe(true)

      // C6: claimedHoldPod is deleted even when createPod throws NameInUse (409 on non-deleting pod)!
      objects.set("pods/sbx/hold-race-1", {
        kind: "Pod",
        metadata: {
          name: "hold-race-1",
          namespace: "sbx",
          resourceVersion: String(++rv),
          creationTimestamp: new Date().toISOString(),
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "reservation", [RESERVATION_KEY]: "race-k", "sbxctl.dev/arch": "arm64", "sbxctl.dev/cpu": "2", "sbxctl.dev/mem": "4096" },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { nodeName: "node-tight" },
        status: { phase: "Running", containerStatuses: [{ state: { running: {} } }] },
      })
      force409OnSandboxPod = true
      await expect(
        cluster.create(
          {
            name: "sbx-race-409",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 0,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            reserveKey: "race-k",
          },
          () => {},
        ),
      ).rejects.toThrow(NameInUse)
      expect(objects.has("pods/sbx/hold-race-1")).toBe(false)
    } finally {
      srv.stop(true)
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test("PR #63 review fixes: 404 claim retry, stale snapshot rejection, watch 403/ERROR backoff, bounded node artifacts, and keyed reserve release", async () => {
    // 1. Scheduler: stale snapshot rejection (informerSynced / fetchedAtMs / RV), bounded nodeImages/nodeBlobs, and post-stop safety.
    const reg = new NitroSchedulerRegistry({ snapshotTtlMs: 5_000 })
    let releaseNodeWatch: () => void = () => {}
    const informerSource = {
      list: async (kind: "node" | "pod") => ({
        items:
          kind === "node"
            ? [{ kind: "Node", metadata: { name: "n1" }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "4", memory: "8Gi", pods: "50" } } }]
            : [{ kind: "Pod", metadata: { name: "pod-live", resourceVersion: "100" }, spec: { nodeName: "n1" }, status: { phase: "Running" } }],
        resourceVersion: kind === "pod" ? "100" : "10",
      }),
      watch: async <T>(kind: "node" | "pod", opts: { readonly signal?: AbortSignal }): Promise<T | undefined> => {
        if (kind === "node") {
          await new Promise<void>((r) => {
            releaseNodeWatch = r
            opts.signal?.addEventListener("abort", () => setTimeout(r, 15), { once: true })
          })
          return undefined
        }
        await new Promise<void>((r) => {
          if (opts.signal?.aborted) return r()
          opts.signal?.addEventListener("abort", () => r(), { once: true })
        })
        return undefined
      },
    }
    try {
      expect(await reg.ensureInformer("c-stale", informerSource)).toBe(true)
      // Pre-build external snapshot must NOT clobber synced informer.
      reg.updateSnapshot("c-stale", [], [{ kind: "Pod", metadata: { name: "pod-old", resourceVersion: "50" }, status: { phase: "Running" } }])
      expect(reg.getPod("c-stale", "pod-live")).toBeDefined()
      expect(reg.getPod("c-stale", "pod-old")).toBeUndefined()

      reg.stopInformer("c-stale")
      releaseNodeWatch()
      await Bun.sleep(30)
      // Stopping informer and unwinding watch loop cleanly must leave nodesSynced & informerSynced false.
      expect(reg.snapshotState("c-stale")?.nodesSynced).toBe(false)
      expect(reg.snapshotState("c-stale")?.informerSynced).toBe(false)

      // Expired fetchedAtMs & older RV external snapshots are rejected even when informerSynced is false.
      const now = Date.now()
      reg.updateSnapshot("c-stale", [], [{ kind: "Pod", metadata: { name: "pod-too-old" }, status: { phase: "Running" } }], now, { fetchedAtMs: now - 10_000 })
      expect(reg.getPod("c-stale", "pod-too-old")).toBeUndefined()
      reg.updateSnapshot("c-stale", [], [{ kind: "Pod", metadata: { name: "pod-rv-old" }, status: { phase: "Running" } }], now, { podsResourceVersion: "99" })
      expect(reg.getPod("c-stale", "pod-rv-old")).toBeUndefined()

      // Bounded nodeImages (256) / nodeBlobs (512) & dead node pruning even when nodesForbidden is true.
      const regCap = new NitroSchedulerRegistry({ snapshotTtlMs: 60_000 })
      for (let i = 0; i < 300; i++) regCap.report("c-cap", { nodeName: "n1", image: `img:${i}` })
      for (let i = 0; i < 600; i++) regCap.report("c-cap", { nodeName: "n1", blobs: [`blobs/${i}`] })
      regCap.report("c-cap", { nodeName: "n-dead", image: "old:1", blobs: ["blobs/dead"] })
      const capState = regCap.snapshotState("c-cap")!
      expect(capState.images["n1"]!.length).toBeLessThanOrEqual(256)
      expect(capState.images["n1"]!).toContain("img:299")
      expect(capState.blobs["n1"]!.length).toBeLessThanOrEqual(512)
      expect(capState.blobs["n1"]!).toContain("blobs/599")
      regCap.updateSnapshot("c-cap", [], [{ kind: "Pod", metadata: { name: "p-n1" }, spec: { nodeName: "n1" }, status: { phase: "Running" } }])
      expect(regCap.snapshotState("c-cap")?.images["n-dead"]).toBeUndefined()
      expect(regCap.snapshotState("c-cap")?.blobs["n-dead"]).toBeUndefined()
    } finally {
      reg.stop()
    }

    // 2. reserve rm --key only releases caller's own reservations when teammate shares the same key.
    {
      const fake = fakeNitro()
      const cfg = resolveNitroOptions({ ...REGION, reserve: 4 })
      const aws = createAwsServices(cfg, fake.transport)
      const images = createImageBuilder(cfg, aws, fake.transport)
      const cluster = createCluster(cfg, aws, images, fake.transport)
      const res = createReservations(cfg, cluster, images, fake.transport)
      const exp = new Date(Date.now() + 600_000).toISOString()
      for (const [id, owner] of [
        ["r-ada", "ada"],
        ["r-bob", "bob"],
      ] as const) {
        fake.objects.set(`pod/sbx/sbx-res-${id}-0`, {
          apiVersion: "v1",
          kind: "Pod",
          metadata: {
            name: `sbx-res-${id}-0`,
            namespace: "sbx",
            labels: {
              "sbxctl.dev/app": "sbx",
              "sbxctl.dev/role": "reservation",
              "sbxctl.dev/reservation": id,
              [RESERVATION_KEY]: "shared-k",
              "sbxctl.dev/profile": "team",
              "sbxctl.dev/owner": owner,
              "sbxctl.dev/arch": "arm64",
              "sbxctl.dev/cpu": "2",
              "sbxctl.dev/mem": "4096",
            },
            annotations: { "sbxctl.dev/expires": exp },
          },
          spec: { containers: [{ name: "hold", image: "img" }] },
          status: { phase: "Running" },
        })
      }
      const prevServed = process.env.SBX_SERVED
      const prevUser = process.env.SBX_USER
      const prevAdmin = process.env.SBX_PERSON_ADMIN
      try {
        process.env.SBX_SERVED = "1"
        process.env.SBX_USER = "ada"
        delete process.env.SBX_PERSON_ADMIN
        const released = await res.release("team", { key: "shared-k" })
        expect(released.map((r) => r.id)).toEqual(["r-ada"])
        expect(fake.objects.has("pod/sbx/sbx-res-r-ada-0")).toBe(false)
        expect(fake.objects.has("pod/sbx/sbx-res-r-bob-0")).toBe(true)

        process.env.SBX_USER = "charlie"
        await expect(res.release("team", { key: "shared-k" })).rejects.toThrow(/was made by bob/)
      } finally {
        if (prevServed === undefined) delete process.env.SBX_SERVED
        else process.env.SBX_SERVED = prevServed
        if (prevUser === undefined) delete process.env.SBX_USER
        else process.env.SBX_USER = prevUser
        if (prevAdmin === undefined) delete process.env.SBX_PERSON_ADMIN
        else process.env.SBX_PERSON_ADMIN = prevAdmin
      }
    }

    // 3. k8s.watch throws KubeStatusError(403) on watch ERROR event and backs off on non-410 ERROR.
    {
      const dir = mkdtempSync(join(tmpdir(), "sbx-k8s-err-"))
      try {
        const mkWatchClient = (watchResponder: (step: number) => { type?: string; object?: any }[]) => {
          let step = 0
          return createK8sClient({
            cluster: "c-err",
            namespace: "sbx",
            ownKubeconfig: join(dir, "kc.json"),
            tokenFile: join(dir, "tok"),
            tokenKeptMs: 60_000,
            aws: {
              snapshotBucket: async () => "b",
              readSnapshotManifest: async () => null,
              readSecret: async () => ({}),
              resolveEgressRoutes: async () => ({}),
              eksToken: async () => "tok-1",
              describeCluster: async () => ({ status: "ACTIVE", endpoint: "https://127.0.0.1:65530", certificateAuthority: { data: Buffer.from("ca").toString("base64") } }),
            } as any,
            fetch: async (url) => {
              const u = new URL(url)
              if (!u.searchParams.has("watch")) {
                return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ items: [], metadata: { resourceVersion: "1" } }), body: null }
              }
              step++
              const enc = new TextEncoder()
              const lines = watchResponder(step)
              const body = new ReadableStream<Uint8Array>({
                start(ctrl) {
                  for (const ev of lines) ctrl.enqueue(enc.encode(JSON.stringify(ev) + "\n"))
                  ctrl.close()
                },
              })
              return { status: 200, headers: new Headers(), text: async () => "", body }
            },
          })
        }
        const c403 = mkWatchClient(() => [{ type: "ERROR", object: { code: 403, reason: "Forbidden", message: "forbidden" } }])
        await expect(c403.watch("pod", {}, () => undefined, 2_000)).rejects.toThrow(KubeStatusError)

        const t0 = Date.now()
        const c500 = mkWatchClient((s) =>
          s === 1
            ? [{ type: "ERROR", object: { code: 500, reason: "InternalError", message: "transient" } }]
            : [{ type: "ADDED", object: { metadata: { name: "ok-pod", resourceVersion: "2" } } }],
        )
        const got = await c500.watch("pod", {}, (ev) => (ev.type === "ADDED" ? ev.object.metadata.name : undefined), 3_000)
        expect(got).toBe("ok-pod")
        expect(Date.now() - t0).toBeGreaterThanOrEqual(150)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }

    // 4. tryClaimStandby skips HTTP 404 (NotFound), evicts vanished slot, and claims next ready standby pod.
    {
      const dir = mkdtempSync(join(tmpdir(), "sbx-claim-404-"))
      const ca = generateEphemeralCa("claim404")
      const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
      writeFileSync(join(dir, "ca.crt"), ca.caCert)
      writeFileSync(join(dir, "ca.key"), ca.caKey)
      writeFileSync(join(dir, "k.csr"), req.stdout)
      writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
      const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })
      const launchSh = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
      const layerPy = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/layer.py"), "utf8")
      const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
      const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
      const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
      let svcSeq = 1
      const objects = new Map<string, Record<string, any>>()
      objects.set("nodes//node-1", {
        kind: "Node",
        metadata: { name: "node-1", labels: { "kubernetes.io/arch": "arm64" } },
        status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } },
      })
      const makeStandbyObj = (name: string) => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          resourceVersion: "5",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            [RESERVATION_KEY]: "k404",
            "sbxctl.dev/image-hash": imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": standbyCfgHash,
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString() },
        },
        spec: { nodeName: "node-1" },
        status: { phase: "Running", podIP: "10.99.0.1", containerStatuses: [{ state: { running: {} } }] },
      })
      objects.set("pods/sbx/standby-gone", makeStandbyObj("standby-gone"))
      objects.set("pods/sbx/standby-ok", makeStandbyObj("standby-ok"))
      const srv = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
        async fetch(httpReq) {
          const url = new URL(httpReq.url)
          const parts = url.pathname.split("/").filter(Boolean)
          const isNs = parts.includes("namespaces")
          const nsIdx = parts.indexOf("namespaces")
          const plural = isNs ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
          const name = isNs ? parts[nsIdx + 3] : parts[3]
          if (httpReq.method === "GET" && !name) {
            const prefix = isNs ? `${plural}/sbx/` : `${plural}//`
            return Response.json({ kind: "List", metadata: { resourceVersion: "10" }, items: [...objects.entries()].filter(([k]) => k.startsWith(prefix)).map(([, o]) => o) })
          }
          if (httpReq.method === "GET" && name) {
            const f = objects.get(`${plural}/sbx/${name}`)
            return f ? Response.json(f) : Response.json({ status: "Failure", reason: "NotFound", code: 404 }, 404)
          }
          if (httpReq.method === "POST") {
            const obj = JSON.parse(await httpReq.text()) as Record<string, any>
            obj.metadata.resourceVersion = "11"
            if (plural === "services") obj.spec.clusterIP = `172.20.99.${++svcSeq}`
            if (plural === "pods") {
              obj.status = { phase: "Running", podIP: `10.99.0.${++svcSeq}`, containerStatuses: [{ state: { running: {} } }] }
            }
            objects.set(`${plural}/sbx/${obj.metadata.name}`, obj)
            return Response.json(obj, 201)
          }
          if (httpReq.method === "PATCH") {
            if (name === "standby-gone") {
              objects.delete("pods/sbx/standby-gone")
              return Response.json({ kind: "Status", status: "Failure", reason: "NotFound", code: 404, message: "not found" }, { status: 404 })
            }
            const cur = objects.get(`${plural}/sbx/${name}`)
            if (!cur) return Response.json({ status: "Failure", reason: "NotFound", code: 404 }, 404)
            const ops = JSON.parse(await httpReq.text()) as any[]
            if (Array.isArray(ops)) {
              for (const op of ops) {
                if ((op.op === "replace" || op.op === "add") && op.path.startsWith("/metadata/labels/")) {
                  cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
                } else if (op.op === "add" && op.path.startsWith("/metadata/annotations/")) {
                  cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
                }
              }
            }
            cur.metadata.resourceVersion = "11"
            return Response.json(cur)
          }
          return Response.json({ kind: "Status", status: "Success" })
        },
      })
      const fake = fakeNitro()
      fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      const transport: NitroTransport = {
        ...fake.transport,
        sleep: async () => {},
        exec: async (cmd, args) =>
          cmd === "aws" && args[0] === "configure"
            ? { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIA", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
            : fake.transport.exec(cmd, args),
        execWs: async () => ({ code: 0, stdout: "", stderr: "" }),
        fetch: async (url, init) => {
          if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
          if (url.startsWith("https://sts.")) return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
          if (url.startsWith("https://eks.")) return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${srv.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
          return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
        },
      }
      const cfg = resolveNitroOptions({ ...REGION, cluster: `c404-${Date.now()}` })
      const aws = createAwsServices(cfg, transport)
      const cluster = createCluster(cfg, aws, createImageBuilder(cfg, aws, transport), transport)
      const schedReg = new NitroSchedulerRegistry({ snapshotTtlMs: 60_000 })
      const clusterKey = `${cfg.region}:${cfg.cluster}:sbx`
      schedReg.updateSnapshot(clusterKey, [objects.get("nodes//node-1")!], [objects.get("pods/sbx/standby-gone")!, objects.get("pods/sbx/standby-ok")!])
      setInProcessNitroScheduler(schedReg)
      try {
        const res = await cluster.create(
          {
            name: "sbx-404",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 0,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            reserveKey: "k404",
          },
          () => {},
        )
        expect(res.pod).toBe("standby-ok")
        expect(schedReg.getPod(clusterKey, "standby-gone")).toBeUndefined()
      } finally {
        setInProcessNitroScheduler(null)
        schedReg.stop()
        srv.stop(true)
        rmSync(dir, { recursive: true, force: true })
      }
    }
  })
})

describe("Wave 2: zero-EKS shared proxies, direct agent, cold-agent, and restart re-sync", () => {
  const makeSharedProxyHarness = async (opts: {
    readonly failPatchOnce?: boolean
    readonly failPatchAlways?: boolean
    readonly deferPatch?: boolean
    readonly podStartsPending?: boolean
  } = {}) => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-w2-k8s-"))
    const ca = generateEphemeralCa("w2-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const fake = fakeNitro()
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)

    const launchShSrc = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh"), "utf8")
    const layerPySrc = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/layer.py"), "utf8")
    const agentPySrc = readFileSync(resolve(import.meta.dir, "../src/providers/nitro/guest/agent.py"), "utf8")
    const runtimeCfgHash = createHash("sha256")
      .update(`${launchShSrc}\0${layerPySrc}\0${agentPySrc}`)
      .digest("hex")
      .slice(0, 12)

    const shared = fake.enableSharedProxies({ nodeName: "node-w2", nodeInternalIp: "10.0.2.10" })
    const objects = new Map<string, Record<string, any>>()
    const pluralMap: Record<string, string> = {
      node: "nodes",
      pod: "pods",
      secret: "secrets",
      configmap: "configmaps",
      service: "services",
      networkpolicy: "networkpolicies",
    }
    for (const [k, v] of fake.objects.entries()) {
      const [kind, ns, name] = k.split("/")
      const plural = pluralMap[kind!] ?? `${kind}s`
      objects.set(`${plural}/${ns}/${name}`, structuredClone(v))
    }
    const edgeCa = generateEphemeralCa("profile-edge-ca")
    const secretsByName = new Map<string, Record<string, string>>([
      ["sbx-edge-ca", { SBX_CA_CERT: edgeCa.caCert, SBX_CA_KEY: edgeCa.caKey }],
      ["sbx-github-cole", { SBX_GH_TOKEN_COLE: "ghp_cole_initial", SBX_GH_LOGIN_COLE: "cole" }],
      ["egress-api", { API_KEY: "sk-live-secret" }],
    ])

    let rv = 100
    let seqIp = 20
    const k8sLog: Array<{ method: string; plural: string; name?: string; query: string }> = []
    const podWatchControllers: Array<ReadableStreamDefaultController<Uint8Array>> = []
    const enc = new TextEncoder()
    const emitPodWatchEvent = (type: "ADDED" | "MODIFIED" | "DELETED", object: Record<string, any>) => {
      const line = enc.encode(`${JSON.stringify({ type, object })}\n`)
      for (const ctrl of [...podWatchControllers]) {
        try {
          ctrl.enqueue(line)
        } catch {
          // closed
        }
      }
    }

    let patchGateResolve: (() => void) | null = null
    let patchGatePromise: Promise<void> | null = opts.deferPatch
      ? new Promise<void>((res) => {
          patchGateResolve = res
        })
      : null
    let failedPatchOnce = false
    let failPatchNext = Boolean(opts.failPatchAlways)
    let failPatchStatusOnce: number | null = null
    let failListPodsOnce = false
    let onBeforePatch: ((name: string) => void) | null = null
    let returnDeletingOnPatch = false
    const orderEvents: string[] = []

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(httpReq) {
        const proxied = await fake.handleProxyPodRequest(httpReq)
        if (proxied) return proxied
        const url = new URL(httpReq.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const isNamespaced = parts.includes("namespaces")
        const nsIdx = parts.indexOf("namespaces")
        const reqNs = isNamespaced ? (parts[nsIdx + 1] ?? "sbx") : ""
        const plural = isNamespaced ? (parts[nsIdx + 2] ?? "") : (parts[2] ?? "")
        const name = isNamespaced ? parts[nsIdx + 3] : parts[3]
        k8sLog.push({ method: httpReq.method, plural, ...(name ? { name } : {}), query: url.search })

        if (httpReq.method === "GET" && url.searchParams.get("watch") === "true") {
          return new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                if (plural === "pods" && !url.searchParams.get("fieldSelector")) {
                  podWatchControllers.push(controller)
                }
              },
            }),
            { status: 200 },
          )
        }
        if (httpReq.method === "GET" && !name) {
          if (plural === "pods" && failListPodsOnce) {
            failListPodsOnce = false
            return Response.json({ status: "Failure", reason: "InternalError", message: "simulated list failure" }, 500)
          }
          const prefix = isNamespaced ? `${plural}/${reqNs}/` : `${plural}//`
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          const fieldSel = url.searchParams.get("fieldSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          const matchField = (o: Record<string, any>, fk: string, fv: string): boolean => {
            if (fk === "spec.nodeName") return o.spec?.nodeName === fv
            if (fk === "metadata.name") return o.metadata?.name === fv
            return true
          }
          const items = [...objects.entries()]
            .filter(
              ([k, o]) =>
                k.startsWith(prefix) &&
                sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv) &&
                fieldSel.every(([fk, fv]) => matchField(o, fk, fv)),
            )
            .map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (httpReq.method === "GET" && name) {
          const found = objects.get(`${plural}/${reqNs}/${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (httpReq.method === "POST") {
          const obj = JSON.parse(await httpReq.text()) as Record<string, any>
          obj.metadata.resourceVersion = String(++rv)
          obj.metadata.uid ??= `uid-${obj.metadata.name}-${rv}`
          if (plural === "pods") {
            if (opts.podStartsPending) {
              obj.status = { phase: "Pending", containerStatuses: [] }
            } else {
              obj.status = { phase: "Running", podIP: `10.77.2.${++seqIp}`, containerStatuses: [{ ready: true, state: { running: {} } }] }
              obj.spec.nodeName ??= "node-w2"
            }
          }
          if (plural === "services") obj.spec.clusterIP ??= `172.20.55.${++seqIp}`
          const targetNs = String(obj.metadata?.namespace ?? (isNamespaced ? reqNs : ""))
          objects.set(`${plural}/${isNamespaced ? targetNs : ""}/${obj.metadata.name}`, obj)
          if (plural === "pods") emitPodWatchEvent("ADDED", obj)
          return Response.json(obj, 201)
        }
        if (httpReq.method === "PATCH") {
          if (patchGatePromise) await patchGatePromise
          if (plural === "pods" && name) onBeforePatch?.(name)
          if (plural === "pods" && failPatchStatusOnce !== null) {
            const st = failPatchStatusOnce
            failPatchStatusOnce = null
            return Response.json({ status: "Failure", reason: st === 409 ? "Conflict" : "Error", code: st, message: `simulated ${st}` }, st)
          }
          if (failPatchNext || (opts.failPatchOnce && !failedPatchOnce)) {
            failedPatchOnce = true
            return Response.json({ status: "Failure", reason: "InternalError", message: "simulated patch failure" }, 500)
          }
          if (name) orderEvents.push(`k8s:patch:${name}`)
          const cur = objects.get(`${plural}/${reqNs}/${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const body = JSON.parse(await httpReq.text()) as any
          if (Array.isArray(body)) {
            for (const op of body) {
              if (op.op === "replace" || op.op === "add") {
                if (op.path.startsWith("/metadata/labels/")) {
                  cur.metadata.labels ??= {}
                  cur.metadata.labels[op.path.slice("/metadata/labels/".length).replaceAll("~1", "/")] = op.value
                } else if (op.path.startsWith("/metadata/annotations/")) {
                  cur.metadata.annotations ??= {}
                  cur.metadata.annotations[op.path.slice("/metadata/annotations/".length).replaceAll("~1", "/")] = op.value
                }
              }
            }
          } else if (body.metadata?.annotations) {
            cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...body.metadata.annotations }
          }
          cur.metadata.resourceVersion = String(++rv)
          if (returnDeletingOnPatch) cur.metadata.deletionTimestamp = new Date().toISOString()
          if (plural === "pods") emitPodWatchEvent("MODIFIED", cur)
          return Response.json(cur)
        }
        if (httpReq.method === "DELETE") {
          if (name) {
            if (plural === "pods") orderEvents.push(`k8s:delete:${name}`)
            const removed = objects.get(`${plural}/${reqNs}/${name}`)
            objects.delete(`${plural}/${reqNs}/${name}`)
            if (plural === "pods" && removed) emitPodWatchEvent("DELETED", removed)
          } else {
            const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
            for (const [k, o] of [...objects.entries()]) {
              if (!k.startsWith(`${plural}/${reqNs}/`)) continue
              if (sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv)) {
                objects.delete(k)
                if (plural === "pods") emitPodWatchEvent("DELETED", o)
              }
            }
          }
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    const proxyCalls: Array<{
      op: "put" | "patchPerson" | "bulk" | "delete"
      target: SharedProxyTarget
      sessionId?: string
      person?: string
      body?: any
    }> = []
    let failProxyAuthOnce = false
    const mockSharedProxyClient = {
      putSession: async (target: SharedProxyTarget, sessionId: string, payload: Record<string, unknown>): Promise<SharedProxyResponse> => {
        if (failProxyAuthOnce) {
          failProxyAuthOnce = false
          throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct")
        }
        orderEvents.push(`proxy:put:${target.port}`)
        proxyCalls.push({ op: "put", target, sessionId, body: structuredClone(payload) })
        return { status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }
      },
      patchEdgePerson: async (target: SharedProxyTarget, sessionId: string, person: string, creds: { token: string; login: string }): Promise<SharedProxyResponse> => {
        proxyCalls.push({ op: "patchPerson", target, sessionId, person, body: creds })
        return { status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }
      },
      bulkSessions: async (target: SharedProxyTarget, sessions: ReadonlyArray<Record<string, unknown>>): Promise<SharedProxyResponse> => {
        proxyCalls.push({ op: "bulk", target, body: structuredClone(sessions) })
        return { status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }
      },
      deleteSession: async (target: SharedProxyTarget, sessionId: string): Promise<SharedProxyResponse> => {
        proxyCalls.push({ op: "delete", target, sessionId })
        return { status: 200, ok: true, transport: "direct", data: { ok: true }, body: '{"ok":true}' }
      },
    } as unknown as SharedProxyClient

    const agentCalls: Array<{
      op: "claimStream" | "rollbackStream" | "exec" | "openTunnel" | "startStandby" | "reserveStandby" | "abortClaim"
      target: AgentTarget
      payload?: any
      port?: number
    }> = []
    const claimHandlers: Array<(target: AgentTarget, payload: Record<string, unknown>, onLine: (l: string) => void, signal?: AbortSignal) => Promise<AgentClaimStreamResult>> = []
    const rollbackHandlers: Array<(target: AgentTarget, payload: Record<string, unknown>, onLine?: (l: string) => void) => Promise<AgentClaimStreamResult>> = []
    let onAgentExec: ((target: AgentTarget, req: any) => Promise<AgentExecResult>) | null = null
    let onAgentTunnel: ((target: AgentTarget, port: number) => Promise<AgentTunnel>) | null = null
    const mockAgentClient = {
      claimStream: async (target: AgentTarget, payload: Record<string, unknown>, onLine: (l: string) => void, signal?: AbortSignal): Promise<AgentClaimStreamResult> => {
        agentCalls.push({ op: "claimStream", target, payload: structuredClone(payload) })
        const handler = claimHandlers.shift()
        if (handler) return handler(target, payload, onLine, signal)
        return {
          status: 200,
          topology: "direct",
          done: (async () => {
            onLine("S:booting")
            onLine("E:ts:ip=100.64.0.9")
            onLine("P:https://pair.example/abc")
            onLine("S:ready")
          })(),
        }
      },
      startStandby: async (target: AgentTarget) => {
        orderEvents.push("agent:startStandby")
        agentCalls.push({ op: "startStandby", target })
        return { topology: "direct" as const }
      },
      reserveStandby: async (target: AgentTarget, reserveToken: string) => {
        orderEvents.push("agent:reserveStandby")
        agentCalls.push({ op: "reserveStandby", target, payload: { reserveToken } })
        return { status: 200 as const, topology: "direct" as const }
      },
      abortClaim: async (target: AgentTarget) => {
        orderEvents.push("agent:abortClaim")
        agentCalls.push({ op: "abortClaim", target })
        return { aborted: true, topology: "direct" as const }
      },
      rollbackStream: async (target: AgentTarget, payload: Record<string, unknown>, onLine?: (l: string) => void): Promise<AgentClaimStreamResult> => {
        agentCalls.push({ op: "rollbackStream", target, payload: structuredClone(payload) })
        const handler = rollbackHandlers.shift()
        if (handler) return handler(target, payload, onLine)
        return {
          status: 200,
          topology: "direct",
          done: (async () => {
            onLine?.("S:restoring")
            onLine?.("E:ts:ip=100.64.0.9")
            onLine?.("P:https://pair.example/rb")
            onLine?.("S:ready")
          })(),
        }
      },
      exec: async (target: AgentTarget, req: any, opts?: { onStdout?: (c: string) => void }): Promise<AgentExecResult> => {
        agentCalls.push({ op: "exec", target, payload: structuredClone(req) })
        if (onAgentExec) return onAgentExec(target, req)
        const out = `agent:${req.cmd.join(" ")}`
        opts?.onStdout?.(out)
        return { exitCode: 0, stdout: out, stderr: "", topology: "direct" }
      },
      openTunnel: async (target: AgentTarget, port: number): Promise<AgentTunnel> => {
        agentCalls.push({ op: "openTunnel", target, port })
        if (onAgentTunnel) return onAgentTunnel(target, port)
        let onDataCb: ((chunk: Uint8Array) => void) | null = null
        const closeCbs: Array<() => void> = []
        return {
          send(data) {
            onDataCb?.(new Uint8Array([...Buffer.from("echo:"), ...data]))
          },
          onData(cb) {
            onDataCb = cb
          },
          onClose(cb) {
            closeCbs.push(cb)
          },
          close() {
            for (const cb of closeCbs.splice(0)) cb()
          },
        }
      },
      invalidateTunnel: () => {},
      close: () => {},
    } as unknown as AgentClient

    const wsExecCalls: Array<{ pod: string; command: ReadonlyArray<string>; stdin?: string }> = []
    const wsPortForwardCalls: number[] = []
    const clusterName = `w2-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    const transport: NitroTransport = {
      ...fake.transport,
      sleep: async () => {},
      sharedProxyClient: mockSharedProxyClient,
      agentClient: mockAgentClient,
      exec: async (cmd, args) => {
        if (cmd === "aws" && args[0] === "configure") {
          return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAW2", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
        }
        return fake.transport.exec(cmd, args)
      },
      execWs: async (url, execOpts) => {
        const u = new URL(url)
        const podName = u.pathname.split("/").filter(Boolean)[5]!
        const command = u.searchParams.getAll("command")
        wsExecCalls.push({ pod: podName, command, ...(execOpts?.stdin !== undefined ? { stdin: execOpts.stdin } : {}) })
        if (command.includes("--stream")) {
          execOpts?.onStdout?.("S:booting\nS:ready\n")
        }
        return { code: 0, stdout: command.includes("--stream") ? "S:booting\nS:ready\n" : "", stderr: "" }
      },
      portForwardWs: async () => {
        wsPortForwardCalls.push(1)
        return { localPort: 45555 }
      },
      fetch: async (url, init) => {
        if (url.startsWith("https://127.0.0.1:")) return defaultNitroTransport.fetch!(url, init)
        if (url.startsWith("https://sts.")) {
          return { status: 200, headers: new Headers(), text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, body: null }
        }
        if (url.startsWith("https://eks.")) {
          return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ cluster: { status: "ACTIVE", version: "1.37", endpoint: `https://127.0.0.1:${server.port}`, certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") } } }), body: null }
        }
        if (url.startsWith("https://secretsmanager.")) {
          const bodyObj = JSON.parse(String(init?.body ?? "{}")) as { SecretId?: string }
          const secKey = (bodyObj.SecretId ?? "").replace(/^sbx\/secret\//, "")
          const sec = secretsByName.get(secKey)
          if (!sec) return { status: 404, headers: new Headers(), text: async () => JSON.stringify({ __type: "ResourceNotFoundException" }), body: null }
          return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ SecretString: JSON.stringify(sec) }), body: null }
        }
        return { status: 200, headers: new Headers(), text: async () => "{}", body: null }
      },
    }

    const fullEdgeEgressSpec: SandboxSpec = {
      env: { AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00", AWS_SECRET_ACCESS_KEY: "placeholder", GIT_TERMINAL_PROMPT: "0" },
      sidecars: [
        {
          name: "edge",
          image: { base: "debian:bookworm-slim", steps: [{ id: "edge-step", order: 1, commands: ["RUN echo edge"] }] },
          command: ["python3", "/opt/sbx/edge.py"],
          env: {
            SBX_INTERCEPT: "amazonaws.com,github.com",
            SBX_GITHUB_DOMAINS: "github.com,githubusercontent.com",
            AWS_REGION: "us-west-2",
            AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/sbx-edge-role",
          },
          secrets: ["sbx-edge-ca", "sbx-github-cole"],
          identityToken: true,
          memoryMiB: 512,
          ports: [443],
        },
      ],
      egress: [{ domain: "api.anthropic.com", secret: "egress-api", headers: { "x-api-key": "$API_KEY" } }],
    }

    return {
      fake,
      shared,
      objects,
      imgUri,
      imgHash,
      runtimeCfgHash,
      k8sLog,
      orderEvents,
      proxyCalls,
      agentCalls,
      claimHandlers,
      rollbackHandlers,
      wsExecCalls,
      wsPortForwardCalls,
      transport,
      clusterName,
      ownPrefix,
      fullEdgeEgressSpec,
      emitPodWatchEvent,
      releasePatch: () => {
        patchGateResolve?.()
        patchGatePromise = null
      },
      setFailPatchNext: (v: boolean) => {
        failPatchNext = v
      },
      setFailPatchStatusOnce: (status: number | null) => {
        failPatchStatusOnce = status
      },
      setFailListPodsOnce: (v: boolean) => {
        failListPodsOnce = v
      },
      setOnBeforePatch: (fn: ((name: string) => void) | null) => {
        onBeforePatch = fn
      },
      setReturnDeletingOnPatch: (v: boolean) => {
        returnDeletingOnPatch = v
      },
      setFailProxyAuthOnce: (v: boolean) => {
        failProxyAuthOnce = v
      },
      setOnAgentExec: (fn: ((target: AgentTarget, req: any) => Promise<AgentExecResult>) | null) => {
        onAgentExec = fn
      },
      setOnAgentTunnel: (fn: ((target: AgentTarget, port: number) => Promise<AgentTunnel>) | null) => {
        onAgentTunnel = fn
      },
      cleanup: () => {
        server.stop(true)
        setInProcessNitroScheduler(null)
        rmSync(`${ownPrefix}.kubeconfig`, { force: true })
        rmSync(`${ownPrefix}.token`, { force: true })
        rmSync(`${ownPrefix}.shared-proxies.json`, { force: true })
        rmSync(`${ownPrefix}.blob-cache.json`, { force: true })
        rmSync(dir, { recursive: true, force: true })
      },
    }
  }

  test("warm-standby with shared proxies + AgentClient: 0 blocking EKS calls, 409 race retry, overlapped async PATCH, live streamBoot, and 1-DELETE stop", async () => {
    const h = await makeSharedProxyHarness({ deferPatch: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const mkStandby = (name: string, ip: string, nonce: string, ts: string) => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          resourceVersion: "50",
          creationTimestamp: ts,
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: nonce,
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: ip, startTime: ts, containerStatuses: [{ ready: true, state: { running: {} } }] },
      })
      const now = Date.now()
      h.objects.set("pods/sbx/warm-w2-2", mkStandby("warm-w2-2", "10.77.2.202", "nonce-w2-2", new Date(now - 1000).toISOString()))
      h.objects.set("pods/sbx/warm-w2-1", mkStandby("warm-w2-1", "10.77.2.201", "nonce-w2-1", new Date(now - 2000).toISOString()))

      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // Warm informer + sharedProxyInfo cache on a priming call, then measure steady-state EKS calls.
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const awsSvc = createAwsServices(cfg, h.transport)
      const imgBuilder = createImageBuilder(cfg, awsSvc, h.transport)
      const cluster = createCluster(cfg, awsSvc, imgBuilder, h.transport)
      await cluster.loadSharedProxyInfo()

      // First standby candidate loses 409 race -> retries second candidate and succeeds!
      h.claimHandlers.push(async () => ({ status: 409, topology: "direct" }))
      h.claimHandlers.push(async (_target, _payload, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          onLine("E:ts:ip=100.64.0.7")
          onLine("P:https://pair.example/xyz")
          onLine("S:ready")
        })(),
      }))

      // Seed informer cleanly before measuring warm steady-state call count.
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      reg.updateSnapshot(
        clusterKey,
        [...h.objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
        [...h.objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
      )
      h.k8sLog.length = 0

      // Even while K8s PATCH pod is blocked on `patchGatePromise`, `create()` returns IMMEDIATELY (0 blocking EKS calls)!
      const created = await Effect.runPromise(
        service.create(
          {
            name: "sbx-fast",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["bash", "-c", "until [ -e /run/sbx/go-1 ]; do sleep 0.01; done; bash /run/sbx/boot.sh"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/warm-bundle",
          },
          { announceBuild: () => {} },
        ),
      )

      // 0 companion Pods/Services/Secrets/NetworkPolicies created, 0 awaitSidecars, 0 EDGE_IMAGE docker builds!
      expect(created.id).toStartWith("nitro:pod:warm-w2-1:")
      expect(created.awaitSidecars).toBeUndefined()
      expect(created.bundleDelivered).toBe(true)
      expect(created.streamBoot).toBeDefined()
      expect(created.admitEdgePerson).toBeDefined()
      expect(h.fake.dockerBuilds).toHaveLength(0)
      expect(h.wsExecCalls).toHaveLength(0)
      expect(h.k8sLog.filter((c) => c.method === "POST")).toEqual([])

      // Verify atomic 409 race retry: 2 claimStream attempts (warm-w2-2 409 -> warm-w2-1 200)
      const claims = h.agentCalls.filter((c) => c.op === "claimStream")
      expect(claims).toHaveLength(2)
      expect(claims[0]!.target.podIp).toBe("10.77.2.202")
      expect(claims[1]!.target.podIp).toBe("10.77.2.201")
      expect(claims[1]!.target.gatewayPodIp).toBe("10.77.9.11")
      expect(claims[1]!.target.nodeInternalIp).toBe("10.0.2.10")
      expect(claims[1]!.target.podToken).toBe(derivePodAgentToken(h.shared.agentMasterKey, "sbx", "warm-w2-1", "nonce-w2-1").podToken)

      // Verify randomized AKIASBX<13 base32> matches between sandbox env and node-proxy session!
      const akid = claims[1]!.payload.env.AWS_ACCESS_KEY_ID as string
      expect(akid).toMatch(/^AKIASBX[A-Z2-7]{13}$/)
      expect(akid).not.toBe("AKIASBXPLACEHOLDER00")
      expect(claims[1]!.payload.hosts).toContain(`${h.shared.edgeSvcIp} edge # sbx-nitro`)
      expect(claims[1]!.payload.hosts).toContain(`${h.shared.egressSvcIp} api.anthropic.com # sbx-nitro`)
      expect(claims[1]!.payload.snapshotUrl).toBe(`http://${h.shared.snapshotSvcIp}:8080`)
      expect(claims[1]!.payload.egressCaHash).toBe(h.shared.egressCaHash)

      // Verify both snapshot-proxy (:8081) and node-proxy (:8445) sessions were registered!
      const snapPut = h.proxyCalls.find((c) => c.op === "put" && c.target.port === 8081)
      const nodePut = h.proxyCalls.find((c) => c.op === "put" && c.target.port === 8445)
      expect(snapPut).toBeDefined()
      expect(snapPut!.body.podIp).toBe("10.77.2.201")
      expect(snapPut!.body.token).toBe(claims[1]!.payload.token)
      expect(nodePut).toBeDefined()
      expect(nodePut!.body.podIp).toBe("10.77.2.201")
      expect(nodePut!.body.edge.aws.placeholderAkid).toBe(akid)
      expect(nodePut!.body.edge.aws.roleArn).toBe("arn:aws:iam::123456789012:role/sbx-edge-role")
      expect(nodePut!.body.edge.github.people.cole).toEqual({ token: "ghp_cole_initial", login: "cole" })
      expect(nodePut!.body.egress.routes["api.anthropic.com"]).toEqual([["x-api-key", "sk-live-secret"]])

      // K8s PATCH is off the hot path: streamBoot resolves immediately on S:ready even while PATCH is still gated,
      // find()/alive() succeed immediately from pendingClaimPatches + optimistic scheduler state, and PATCH finishes asynchronously!
      const seenLines: string[] = []
      let streamSettled = false
      const streamP = Effect.runPromise(created.streamBoot!("", (l) => seenLines.push(l))).then((r) => {
        streamSettled = true
        return r
      })
      await Bun.sleep(20)
      expect(streamSettled).toBe(true)
      const streamRes = await streamP
      expect(streamRes.ok).toBe(true)
      expect(seenLines).toEqual(["S:booting", "E:ts:ip=100.64.0.7", "P:https://pair.example/xyz", "S:ready"])
      expect(await Effect.runPromise(service.find(created.id))).not.toBeNull()
      expect(await Effect.runPromise(created.alive)).toBe(true)

      h.releasePatch()
      for (let i = 0; i < 40 && h.objects.get("pods/sbx/warm-w2-1")?.metadata?.labels?.["sbxctl.dev/role"] !== "sandbox"; i++) {
        await Bun.sleep(10)
      }
      expect(h.objects.get("pods/sbx/warm-w2-1")!.metadata.labels["sbxctl.dev/role"]).toBe("sandbox")
      expect(h.objects.get("pods/sbx/warm-w2-1")!.metadata.labels["sbxctl.dev/sandbox"]).toBe("sbx-fast")
      expect(h.objects.get("pods/sbx/warm-w2-1")!.metadata.annotations[SHARED_PROXY_ANN]).toBe("1")

      // stop() collapses to 1 single DELETE /pods/warm-w2-1 (+ async DELETE /admin/sessions)!
      h.k8sLog.length = 0
      h.proxyCalls.length = 0
      await Effect.runPromise(created.terminate)
      const deletes = h.k8sLog.filter((c) => c.method === "DELETE")
      expect(deletes).toEqual([{ method: "DELETE", plural: "pods", name: "warm-w2-1", query: "" }])
      expect(h.proxyCalls.filter((c) => c.op === "delete").map((c) => c.target.port).sort()).toEqual([8081, 8445])

      // Verify mid-boot PATCH failure fails streamBoot cleanly AND cleans up!
      h.objects.delete("pods/sbx/warm-w2-2")
      h.emitPodWatchEvent("DELETED", { metadata: { name: "warm-w2-2" } })
      h.objects.set("pods/sbx/warm-w2-3", mkStandby("warm-w2-3", "10.77.2.203", "nonce-w2-3", new Date().toISOString()))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-w2-3")!)
      await Bun.sleep(15)
      h.claimHandlers.push(async (_target, _payload, onLine, signal) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          await Bun.sleep(60)
          if (!signal?.aborted) onLine("S:ready")
        })(),
      }))
      h.setFailPatchNext(true)
      const failing = await Effect.runPromise(
        service.create(
          {
            name: "sbx-patch-fail",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/warm-bundle",
          },
          { announceBuild: () => {} },
        ),
      )
      expect(failing.id).toStartWith("nitro:pod:warm-w2-3:")
      await expect(Effect.runPromise(failing.streamBoot!("", () => {}))).rejects.toThrow(/updating claimed standby pod/)
      for (let i = 0; i < 40 && h.objects.has("pods/sbx/warm-w2-3"); i++) await Bun.sleep(10)
      expect(h.objects.has("pods/sbx/warm-w2-3")).toBe(false)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("cold --cold-agent single-POST create: 0 per-sandbox ConfigMaps/Secrets, SBX_AGENT_TOKEN_HASH only, informer waitForPod (0 WATCH), 503 retry, and 1-DELETE stop", async () => {
    const h = await makeSharedProxyHarness({ podStartsPending: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // Simulate agent.py starting up briefly (first claimStream gets HTTP 503, second succeeds!).
      h.claimHandlers.push(async () => {
        throw new AgentUnavailableError("agent claim unavailable (HTTP 503): starting")
      })
      h.claimHandlers.push(async (_target, _payload, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          onLine("S:ready")
        })(),
      }))

      // Transition the Pending cold pod to Running via informer event (0 per-pod WATCH streams!).
      const createP = Effect.runPromise(
        service.create(
          {
            name: "sbx-cold-1",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["bash", "-c", "echo hi"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/cold-bundle",
          },
          { announceBuild: () => {} },
        ),
      )
      // Wait for POST /pods/sbx-cold-1 then push Running MODIFIED event on the informer stream.
      for (let i = 0; i < 40 && !h.objects.has("pods/sbx/sbx-cold-1"); i++) await Bun.sleep(10)
      const coldPod = h.objects.get("pods/sbx/sbx-cold-1")!
      coldPod.spec.nodeName = "node-w2"
      coldPod.status = { phase: "Running", podIP: "10.77.2.55", containerStatuses: [{ ready: true, state: { running: {} } }] }
      h.emitPodWatchEvent("MODIFIED", coldPod)

      const created = await createP
      expect(created.id).toStartWith("nitro:pod:sbx-cold-1:")
      expect(created.awaitSidecars).toBeUndefined()
      expect(created.bundleDelivered).toBe(true)
      expect(created.streamBoot).toBeDefined()

      // 0 per-sandbox ConfigMaps, Secrets, Services, NetworkPolicies, or companion Pods!
      expect(h.objects.has("configmaps/sbx/sbx-cold-1-cfg")).toBe(false)
      expect(h.objects.has("secrets/sbx/sbx-cold-1-snapshot-token")).toBe(false)
      expect(h.objects.has("secrets/sbx/sbx-cold-1-edge")).toBe(false)
      expect(h.objects.has("secrets/sbx/sbx-cold-1-egress")).toBe(false)
      expect(h.objects.has("networkpolicies/sbx/sbx-cold-1")).toBe(false)
      expect(h.objects.has(`configmaps/sbx/sbx-runtime-${h.runtimeCfgHash}`)).toBe(true)

      // Zero-secret Pod env: ONLY SBX_RUNTIME_DIR + SBX_AGENT_TOKEN_HASH (never plaintext token or user env!).
      const container = coldPod.spec.containers[0]
      expect(container.command).toEqual(["bash", "/run/sbx-runtime/launch.sh", "--cold-agent", "30"])
      const envNames = (container.env as Array<{ name: string; value: string }>).map((e) => e.name).sort()
      expect(envNames).toEqual(["SBX_AGENT_TOKEN_HASH", "SBX_RUNTIME_DIR"])
      const nonce = coldPod.metadata.annotations[AGENT_NONCE_ANN] as string
      const expected = derivePodAgentToken(h.shared.agentMasterKey, "sbx", "sbx-cold-1", nonce)
      expect(container.env.find((e: any) => e.name === "SBX_AGENT_TOKEN_HASH").value).toBe(expected.podTokenHash)
      expect(container.env.find((e: any) => e.name === "SBX_AGENT_TOKEN_HASH").value).not.toBe(expected.podToken)

      // 0 per-pod WATCH streams (informer waitForPod handled waitRunning)!
      expect(h.k8sLog.filter((c) => c.plural === "pods" && c.query.includes("fieldSelector=metadata.name"))).toEqual([])

      // Second cold create: 0 runtime ConfigMap calls — literally 1 single POST /pods!
      h.k8sLog.length = 0
      const create2P = Effect.runPromise(
        service.create(
          {
            name: "sbx-cold-2",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["bash", "-c", "echo hi2"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/cold-bundle-2",
          },
          { announceBuild: () => {} },
        ),
      )
      for (let i = 0; i < 40 && !h.objects.has("pods/sbx/sbx-cold-2"); i++) await Bun.sleep(10)
      const coldPod2 = h.objects.get("pods/sbx/sbx-cold-2")!
      coldPod2.spec.nodeName = "node-w2"
      coldPod2.status = { phase: "Running", podIP: "10.77.2.56", containerStatuses: [{ ready: true, state: { running: {} } }] }
      h.emitPodWatchEvent("MODIFIED", coldPod2)
      const created2 = await create2P
      expect(h.k8sLog.filter((c) => c.method === "POST")).toEqual([{ method: "POST", plural: "pods", query: "" }])

      // stop() = 1 DELETE /pods/sbx-cold-2
      h.k8sLog.length = 0
      await Effect.runPromise(created2.terminate)
      expect(h.k8sLog.filter((c) => c.method === "DELETE")).toEqual([{ method: "DELETE", plural: "pods", name: "sbx-cold-2", query: "" }])
      await Effect.runPromise(created.terminate)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("direct exec, directExec, stopAndSnapshot, admitEdgePerson, openDirectTunnel, connectToken, auth-refresh retry, and DaemonSet restart bulk re-sync", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // Trigger one 401 on putSession to verify loadSharedProxyInfo cache invalidation + single retry!
      h.setFailProxyAuthOnce(true)
      const created = await Effect.runPromise(
        service.create(
          {
            name: "sbx-ops",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/ops-bundle",
          },
          { announceBuild: () => {} },
        ),
      )

      // 1. exec() & directExec() route through AgentClient (0 K8s WS exec calls, 0 EKS calls!)
      h.k8sLog.length = 0
      h.wsExecCalls.length = 0
      const execRes = await Effect.runPromise(created.exec("echo hello"))
      expect(execRes.code).toBe(0)
      expect(execRes.stdout).toBe("agent:bash -c echo hello")
      const directRes = await Effect.runPromise(service.directExec!(created.id, "uname -a"))
      expect(directRes?.stdout).toBe("agent:bash -c uname -a")
      expect(h.wsExecCalls).toHaveLength(0)
      expect(h.k8sLog).toEqual([])
      expect(h.agentCalls.filter((c) => c.op === "exec").every((c) => c.payload.inSandbox === true)).toBe(true)

      // 2. stopAndSnapshot() routes `--stop-first --snapshot` via AgentClient (inSandbox: false, 0 K8s WS calls!)
      const snapId = await Effect.runPromise(created.stopAndSnapshot!)
      expect(snapId).toStartWith("nitro:s3:sbx-ops-")
      const snapExecCall = h.agentCalls.filter((c) => c.op === "exec").at(-1)!
      expect(snapExecCall.payload.inSandbox).toBe(false)
      expect(snapExecCall.payload.cmd).toContain("--stop-first")
      expect(snapExecCall.payload.cmd).toContain("--snapshot")
      expect(h.wsExecCalls).toHaveLength(0)

      // 3. admitEdgePerson() routes through PATCH /admin/sessions/{sid}/people/{person} (0 sidecarExec!)
      await Effect.runPromise(created.admitEdgePerson!("ada", { token: "ghp_ada_token", login: "ada-gh" }))
      const patchCall = h.proxyCalls.find((c) => c.op === "patchPerson")
      expect(patchCall).toBeDefined()
      expect(patchCall!.person).toBe("ada")
      expect(patchCall!.body).toEqual({ token: "ghp_ada_token", login: "ada-gh" })
      expect(patchCall!.target.port).toBe(8445)

      // 4. openDirectTunnel() & connectToken() route through AgentClient.openTunnel (0 K8s WS portforward / kubectl!)
      const tunnel = await created.openDirectTunnel!(22)
      expect(tunnel).not.toBeNull()
      const received = await new Promise<string>((resolve) => {
        tunnel!.onData((chunk) => resolve(Buffer.from(chunk).toString("utf8")))
        tunnel!.send(Buffer.from("ping"))
      })
      expect(received).toBe("echo:ping")
      tunnel!.close()

      const conn = await Effect.runPromise(created.connectToken(8080, "meta"))
      expect(conn.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      expect(h.wsPortForwardCalls).toHaveLength(0)
      expect(h.fake.forwards).toHaveLength(0)

      // 5. find() hits warm informer with 0 EKS calls and preserves sharedProxy + agentNonce!
      h.k8sLog.length = 0
      const found = await Effect.runPromise(service.find(created.id))
      expect(found).not.toBeNull()
      expect(found!.admitEdgePerson).toBeDefined()
      expect(h.k8sLog).toEqual([])

      // 6. DaemonSet restart on informer triggers automatic POST /admin/sessions/bulk re-sync (including admitted person `ada`!)
      h.proxyCalls.length = 0
      const restartedNodeProxy = structuredClone(h.shared.nodeProxyPod)
      restartedNodeProxy.metadata.uid = "uid-np-node-w2-restarted"
      restartedNodeProxy.status.podIP = "10.77.9.99"
      h.emitPodWatchEvent("MODIFIED", restartedNodeProxy)
      const restartedSnapProxy = structuredClone(h.shared.snapshotProxyPod)
      restartedSnapProxy.status.containerStatuses[0].restartCount = 1
      h.emitPodWatchEvent("MODIFIED", restartedSnapProxy)
      for (let i = 0; i < 40 && h.proxyCalls.filter((c) => c.op === "bulk").length < 2; i++) await Bun.sleep(10)

      const bulks = h.proxyCalls.filter((c) => c.op === "bulk")
      expect(bulks).toHaveLength(2)
      const nodeBulk = bulks.find((b) => b.target.port === 8445)!
      const snapBulk = bulks.find((b) => b.target.port === 8081)!
      expect(nodeBulk.target.podIp).toBe("10.77.9.99")
      expect(nodeBulk.body[0].edge.github.people.ada).toEqual({ token: "ghp_ada_token", login: "ada-gh" })
      expect(snapBulk.body[0].podName).toBe("sbx-ops")

      await Effect.runPromise(created.terminate)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("Topology C AgentUnavailableError and custom non-edge sidecars fall back cleanly to legacy K8s WS --claim --stream and companions", async () => {
    const h = await makeSharedProxyHarness()
    try {
      // Simulate Topology C (gateway unreachable -> AgentUnavailableError) on a warm-standby pod.
      h.objects.set("pods/sbx/warm-topoc-1", {
        kind: "Pod",
        metadata: {
          name: "warm-topoc-1",
          namespace: "sbx",
          uid: "uid-topoc-1",
          resourceVersion: "77",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: "nonce-topoc-1",
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: "10.77.2.77", containerStatuses: [{ ready: true, state: { running: {} } }] },
      })
      h.claimHandlers.push(async () => {
        throw new AgentUnavailableError("gateway unreachable (Topology C)")
      })

      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const claimed = await Effect.runPromise(
        service.create(
          {
            name: "sbx-topoc",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/topoc-bundle",
          },
          { announceBuild: () => {} },
        ),
      )

      // Fell back cleanly to K8s PATCH pod + WS `--claim --stream` with live streamBoot!
      expect(claimed.id).toStartWith("nitro:pod:warm-topoc-1:")
      expect(claimed.streamBoot).toBeDefined()
      expect(h.wsExecCalls).toHaveLength(1)
      expect(h.wsExecCalls[0]!.command).toEqual(["bash", "/run/sbx-runtime/launch.sh", "--claim", "--stream"])
      const lines: string[] = []
      const res = await Effect.runPromise(claimed.streamBoot!("", (l) => lines.push(l)))
      expect(res.ok).toBe(true)
      expect(lines).toEqual(["S:booting", "S:ready"])
      await Effect.runPromise(claimed.terminate)

      // Custom non-edge sidecar cleanly keeps legacy cold create + fence(pod) + custom sidecar Pod!
      const customSpec: SandboxSpec = {
        env: {},
        sidecars: [{ name: "custom-proxy", image: IMAGE, command: ["echo", "custom"], secrets: [], memoryMiB: 128, ports: [9090] }],
        egress: [],
      }
      const custom = await Effect.runPromise(
        service.create(
          {
            name: "sbx-custom",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: customSpec,
          },
          { announceBuild: () => {} },
        ),
      )
      expect(h.objects.has("pods/sbx/sbx-custom-custom-proxy")).toBe(true)
      expect(h.objects.has("networkpolicies/sbx/sbx-custom")).toBe(true)
      expect(h.objects.has("configmaps/sbx/sbx-custom-cfg")).toBe(true)
      await Effect.runPromise(custom.terminate)
    } finally {
      h.cleanup()
    }
  })

  test("audit regressions: Karpenter wait-for-ready + nodeInternalIp + transient 503 retry, tryAgentExec no double-exec, and standby cleanup on error", async () => {
    const h = await makeSharedProxyHarness({ podStartsPending: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // 1. Karpenter new node: DaemonSet pods on `node-new` start NOT READY, then flip to Ready;
      //    lookupProxyForNode waits for Ready=true AND preserves nodeInternalIp from Node object!
      h.objects.set("nodes//node-new", {
        kind: "Node",
        metadata: { name: "node-new", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "16", memory: "64Gi", pods: "110" },
          addresses: [{ type: "InternalIP", address: "10.0.99.42" }],
        },
      })
      const npNew: Record<string, any> = {
        kind: "Pod",
        metadata: { name: "sbx-node-proxy-node-new", namespace: "sbx", uid: "uid-np-new", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "node-proxy" } },
        spec: { nodeName: "node-new" },
        status: { phase: "Running", podIP: "10.77.99.11", conditions: [{ type: "Ready", status: "False" }], containerStatuses: [{ ready: false, state: { running: {} } }] },
      }
      const spNew: Record<string, any> = {
        kind: "Pod",
        metadata: { name: "sbx-snapshot-proxy-node-new", namespace: "sbx", uid: "uid-sp-new", labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "snapshot-proxy" } },
        spec: { nodeName: "node-new" },
        status: { phase: "Running", podIP: "10.77.99.10", conditions: [{ type: "Ready", status: "False" }], containerStatuses: [{ ready: false, state: { running: {} } }] },
      }
      h.objects.set("pods/sbx/sbx-node-proxy-node-new", npNew)
      h.objects.set("pods/sbx/sbx-snapshot-proxy-node-new", spNew)

      const createP = Effect.runPromise(
        service.create(
          {
            name: "sbx-karpenter",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/karp-bundle",
          },
          { announceBuild: () => {} },
        ),
      )
      for (let i = 0; i < 40 && !h.objects.has("pods/sbx/sbx-karpenter"); i++) await Bun.sleep(10)
      const kPod = h.objects.get("pods/sbx/sbx-karpenter")!
      kPod.spec.nodeName = "node-new"
      kPod.status = { phase: "Running", podIP: "10.77.99.55", containerStatuses: [{ ready: true, state: { running: {} } }] }
      h.emitPodWatchEvent("MODIFIED", kPod)
      // Wait briefly while DaemonSet pods are NOT ready: putSession must NOT be called yet!
      await Bun.sleep(30)
      expect(h.proxyCalls.filter((c) => c.op === "put")).toHaveLength(0)
      // Now mark DaemonSet pods Ready=True
      npNew.status.conditions = [{ type: "Ready", status: "True" }]
      npNew.status.containerStatuses = [{ ready: true, state: { running: {} } }]
      spNew.status.conditions = [{ type: "Ready", status: "True" }]
      spNew.status.containerStatuses = [{ ready: true, state: { running: {} } }]
      h.emitPodWatchEvent("MODIFIED", npNew)
      h.emitPodWatchEvent("MODIFIED", spNew)

      const karpInst = await createP
      const karpClaim = h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!
      expect(karpClaim.target.nodeInternalIp).toBe("10.0.99.42")
      expect(h.proxyCalls.filter((c) => c.op === "put")).toHaveLength(2)

      // 2. tryAgentExec must NOT fall back to K8s WS exec (no double-execution!) when output was already emitted or command timed out!
      h.wsExecCalls.length = 0
      h.setOnAgentExec(async () => {
        const err = new Error("timeout")
        err.name = "TimeoutError"
        throw err
      })
      const timedOut = await Effect.runPromise(karpInst.exec("sleep 999", { timeoutSeconds: 1 }))
      expect(timedOut.code).toBe(124)
      expect(h.wsExecCalls).toHaveLength(0)
      h.setOnAgentExec(null)
      await Effect.runPromise(karpInst.terminate)

      // 3. Warm-standby: if registerSharedSessionsForPod fails after claimStream 200, candName MUST be deleted (no leaked standby pod)!
      //    AND if patchP fails while claimStream is still open (stalled boot), streamBoot MUST fail immediately without hanging!
      h.objects.set("pods/sbx/warm-leak-1", {
        kind: "Pod",
        metadata: {
          name: "warm-leak-1",
          namespace: "sbx",
          uid: "uid-leak-1",
          resourceVersion: "80",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: "nonce-leak-1",
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: "10.77.2.210", containerStatuses: [{ ready: true, state: { running: {} } }] },
      })
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-leak-1")!)
      await Bun.sleep(15)

      // Stall claimStream.done forever AND fail K8s PATCH pod -> streamBoot must reject immediately (< 1s)!
      h.claimHandlers.push(async () => ({
        status: 200,
        topology: "direct",
        done: new Promise<void>(() => {
          // intentionally never resolves to test immediate abort on patchP failure
        }),
      }))
      h.setFailPatchNext(true)
      const stalledInst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-stalled-patch",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/stall-bundle",
          },
          { announceBuild: () => {} },
        ),
      )
      const t0 = Date.now()
      await expect(Effect.runPromise(stalledInst.streamBoot!("", () => {}))).rejects.toThrow(/updating claimed standby pod/)
      expect(Date.now() - t0).toBeLessThan(2000)
      expect(h.objects.has("pods/sbx/warm-leak-1")).toBe(false)
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("PR 5 audit hardening: S1 restart re-sync cross-tenant & TTL, S4 pre-delete cleanup, C2 deleting race, C3 no-bundle & abort, C4 reserve --warm, C10 cache cleanup, C14 cold 504, and aws.bedrock deny", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const mkStandby = (name: string, ip: string, nonce: string) => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          resourceVersion: "50",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(), [AGENT_NONCE_ANN]: nonce },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: ip, containerStatuses: [{ ready: true, state: { running: {} } }] },
      })

      // 1. S4: stop() deletes shared proxy sessions BEFORE DELETE /pods/<name> and retries once on 401.
      const orderEvents: string[] = []
      const origDelete = h.transport.sharedProxyClient!.deleteSession
      let failDeleteOnce = true
      const wrappedTransport: NitroTransport = {
        ...h.transport,
        sharedProxyClient: {
          putSession: h.transport.sharedProxyClient!.putSession,
          patchEdgePerson: h.transport.sharedProxyClient!.patchEdgePerson,
          bulkSessions: h.transport.sharedProxyClient!.bulkSessions,
          deleteSession: async (target: SharedProxyTarget, sessionId: string) => {
            if (failDeleteOnce) {
              failDeleteOnce = false
              orderEvents.push("proxy:delete:401")
              throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct")
            }
            orderEvents.push(`proxy:delete:${target.port}`)
            return origDelete(target, sessionId)
          },
        } as unknown as SharedProxyClient,
        fetch: async (url, init) => {
          if (init?.method === "DELETE" && url.includes("/pods/")) {
            orderEvents.push(`k8s:delete:${new URL(url).pathname.split("/").pop()}`)
          }
          return h.transport.fetch!(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: wrappedTransport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // Boot live pod 1 (will stay alive across proxy restart) and live pod 2 (will test S4 stop order).
      h.objects.set("pods/sbx/warm-s1-1", mkStandby("warm-s1-1", "10.77.2.211", "nonce-s1-1"))
      h.objects.set("pods/sbx/warm-s1-2", mkStandby("warm-s1-2", "10.77.2.212", "nonce-s1-2"))
      h.objects.set("pods/sbx/warm-s1-stale", mkStandby("warm-s1-stale", "10.77.2.213", "nonce-s1-stale"))
      const inst1 = await Effect.runPromise(
        service.create({
          name: "sbx-s1-live",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/live1",
        }, { announceBuild: () => {} }),
      )
      await Effect.runPromise(inst1.streamBoot!("", () => {}))

      // C3: create() without getCompactBundle omits bundleDelivered/streamBoot so engine uploads the bundle instead of deadlocking!
      const instNoBundle = await Effect.runPromise(
        service.create({
          name: "sbx-no-bundle",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
        }, { announceBuild: () => {} }),
      )
      expect(instNoBundle.bundleDelivered).toBeUndefined()
      expect(instNoBundle.streamBoot).toBeUndefined()

      // S4 check on terminating instNoBundle
      orderEvents.length = 0
      await Effect.runPromise(instNoBundle.terminate)
      const k8sDelIdx = orderEvents.findIndex((e) => e.startsWith("k8s:delete:"))
      expect(orderEvents[0]).toBe("proxy:delete:401")
      expect(orderEvents.slice(0, k8sDelIdx).some((e) => e.startsWith("proxy:delete:8"))).toBe(true)
      expect(k8sDelIdx).toBeGreaterThan(0)

      // S1: Boot instStale, then hijack its pod in K8s (new uid, different IP reuse) WITHOUT DELETED event.
      const instStale = await Effect.runPromise(
        service.create({
          name: "sbx-s1-stale",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/stale",
        }, { announceBuild: () => {} }),
      )
      await Effect.runPromise(instStale.streamBoot!("", () => {}))
      const stalePodName = instStale.id.split(":")[2]!
      const replacementPod = structuredClone(h.objects.get(`pods/sbx/${stalePodName}`)!)
      replacementPod.metadata.uid = "uid-tenant-b-hijack"
      replacementPod.metadata.resourceVersion = String(Number(replacementPod.metadata.resourceVersion ?? "100") + 10)
      h.objects.set(`pods/sbx/${stalePodName}`, replacementPod)
      h.emitPodWatchEvent("MODIFIED", replacementPod)
      await Bun.sleep(15)

      const initialNodePut = h.proxyCalls.find((c) => c.op === "put" && c.target.port === 8445 && c.body.podName === inst1.id.split(":")[2])!
      h.proxyCalls.length = 0
      const restartedNodeProxy = structuredClone(h.shared.nodeProxyPod)
      restartedNodeProxy.metadata.uid = "uid-np-s1-restarted"
      restartedNodeProxy.status.podIP = "10.77.9.88"
      h.emitPodWatchEvent("MODIFIED", restartedNodeProxy)
      const restartedSnapProxy = structuredClone(h.shared.snapshotProxyPod)
      restartedSnapProxy.status.containerStatuses[0].restartCount = 2
      h.emitPodWatchEvent("MODIFIED", restartedSnapProxy)
      for (let i = 0; i < 40 && h.proxyCalls.filter((c) => c.op === "bulk").length < 2; i++) await Bun.sleep(10)

      const bulks = h.proxyCalls.filter((c) => c.op === "bulk")
      expect(bulks).toHaveLength(2)
      const nodeBulk = bulks.find((b) => b.target.port === 8445)!
      const snapBulk = bulks.find((b) => b.target.port === 8081)!
      // Hijacked/UID-changed pod must NEVER be re-synced into proxy!
      expect(nodeBulk.body.map((s: any) => s.podName)).toEqual([inst1.id.split(":")[2]])
      expect(snapBulk.body.map((s: any) => s.podName)).toEqual([inst1.id.split(":")[2]])
      expect(nodeBulk.body[0].ttlSeconds).toBeLessThanOrEqual(initialNodePut.body.ttlSeconds)
      expect(nodeBulk.body[0].ttlSeconds).toBeGreaterThan(0)
      await Effect.runPromise(inst1.terminate)

      // 2. C2 + C3: mid-boot deletionTimestamp returned by PATCH aborts claim & rejects streamBoot; PATCH failure aborts in-flight claimStream signal immediately.
      h.objects.set("pods/sbx/warm-c2-1", mkStandby("warm-c2-1", "10.77.2.214", "nonce-c2-1"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-c2-1")!)
      await Bun.sleep(10)
      let c2Aborted = false
      h.claimHandlers.push(async (_target, _payload, onLine, signal) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          await Bun.sleep(60)
          if (signal?.aborted) {
            c2Aborted = true
            return
          }
          onLine("S:ready")
        })(),
      }))
      h.setReturnDeletingOnPatch(true)
      const c2Inst = await Effect.runPromise(
        service.create({
          name: "sbx-c2",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/c2",
        }, { announceBuild: () => {} }),
      )
      await expect(Effect.runPromise(c2Inst.streamBoot!("", () => {}))).rejects.toThrow(/terminating/)
      await Bun.sleep(70)
      expect(c2Aborted).toBe(true)
      h.setReturnDeletingOnPatch(false)

      // 2b. Delayed C2 after S:ready: PATCH off the hot path resolves streamBoot <80ms, find()/alive() work immediately,
      //     and late deletionTimestamp triggers background cleanup (abortClaim, pod delete, proxy session delete, podRuntimeMeta cleared).
      {
        h.objects.set("pods/sbx/warm-c2-late", mkStandby("warm-c2-late", "10.77.2.216", "nonce-c2-late"))
        h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-c2-late")!)
        await Bun.sleep(10)
        const delayedTransportFetch = wrappedTransport.fetch!
        const delayedTransport: NitroTransport = {
          ...wrappedTransport,
          fetch: async (url, init) => {
            if (init?.method === "PATCH" && url.includes("/pods/warm-c2-late")) {
              await Bun.sleep(150)
            }
            return delayedTransportFetch(url, init)
          },
        }
        const delayedOpts = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
        const delayedAws = createAwsServices(delayedOpts, delayedTransport)
        const delayedImages = createImageBuilder(delayedOpts, delayedAws, delayedTransport)
        const delayedCluster = createCluster(delayedOpts, delayedAws, delayedImages, delayedTransport)
        try {
          h.setReturnDeletingOnPatch(true)
          const lateRunning = await delayedCluster.create(
            {
              name: "sbx-c2-late",
              image: { spec: IMAGE },
              cpu: 2,
              memoryMiB: 4096,
              timeoutSeconds: 3600,
              command: ["sleep", "infinity"],
              spec: h.fullEdgeEgressSpec,
              getCompactBundle: async () => "H4sIAAAAAAAA/c2late",
            },
            () => {},
          )
          const tLate = Date.now()
          const lateStream = await lateRunning.bootStream!.consume(() => {})
          expect(lateStream.ok).toBe(true)
          expect(Date.now() - tLate).toBeLessThan(80)
          expect(await delayedCluster.find(`nitro:pod:${lateRunning.pod}:${lateRunning.boot}`)).not.toBeNull()
          expect(await delayedCluster.alive(lateRunning)).toBe(true)

          // Wait for delayed PATCH (~150ms) to return deletionTimestamp and trigger background cleanup
          h.proxyCalls.length = 0
          for (let i = 0; i < 40 && h.objects.has("pods/sbx/warm-c2-late"); i++) await Bun.sleep(15)
          expect(h.objects.has("pods/sbx/warm-c2-late")).toBe(false)
          expect(h.agentCalls.some((c) => c.op === "abortClaim" && c.target.podIp === "10.77.2.216")).toBe(true)
          expect(h.proxyCalls.some((c) => c.op === "delete" && c.target.port === 8081)).toBe(true)
          expect(h.proxyCalls.some((c) => c.op === "delete" && c.target.port === 8445)).toBe(true)
          expect(await delayedCluster.find(`nitro:pod:${lateRunning.pod}:${lateRunning.boot}`)).toBeNull()
        } finally {
          delayedCluster.dispose()
          h.setReturnDeletingOnPatch(false)
        }
      }

      h.objects.set("pods/sbx/warm-c3-abort", mkStandby("warm-c3-abort", "10.77.2.215", "nonce-c3-abort"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-c3-abort")!)
      await Bun.sleep(10)
      let observedSignal: AbortSignal | undefined
      h.claimHandlers.push(async (_target, _payload, _onLine, signal) => {
        observedSignal = signal
        return { status: 200, topology: "direct", done: new Promise<void>(() => {}) }
      })
      h.setFailPatchNext(true)
      const c3Inst = await Effect.runPromise(
        service.create({
          name: "sbx-c3-abort",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/c3abort",
        }, { announceBuild: () => {} }),
      )
      await expect(Effect.runPromise(c3Inst.streamBoot!("", () => {}))).rejects.toThrow(/updating claimed standby pod/)
      expect(observedSignal?.aborted).toBe(true)
      h.setFailPatchNext(false)

      // 3. C4 & C10: direct cluster methods — invalidateSharedProxyInfo deletes BOTH cache files, and reserve --warm reloads sharedProxyInfo.
      const opts = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName, reserve: 4 })
      const aws = createAwsServices(opts, h.transport)
      const images = createImageBuilder(opts, aws, h.transport)
      const c10Transport: NitroTransport = { ...h.transport, exec: defaultNitroTransport.exec }
      const c10Cluster = createCluster(opts, createAwsServices(opts, c10Transport), createImageBuilder(opts, aws, c10Transport), c10Transport)
      const diskHash = createHash("sha256").update(`us-west-2\0${h.clusterName}\0sbx`).digest("hex").slice(0, 12)
      const spCacheFile = join(awsStateDir(), `shared-proxy-${diskHash}.json`)
      const bcCacheFile = join(awsStateDir(), `blob-cache-${diskHash}.json`)
      mkdirSync(awsStateDir(), { recursive: true })
      writeFileSync(spCacheFile, JSON.stringify({ cached: true }))
      writeFileSync(bcCacheFile, JSON.stringify({ cached: true }))
      c10Cluster.invalidateSharedProxyInfo()
      expect(existsSync(spCacheFile)).toBe(false)
      expect(existsSync(bcCacheFile)).toBe(false)

      const cluster = createCluster(opts, aws, images, h.transport)
      const held = createReservations(opts, cluster, images, h.transport)
      const commands = reserveCommands(opts, held)
      const ctx = {
        profile: { name: "work", flags: "-p work" },
        settings: { cpu: 2, memoryMiB: 4096 },
        imageSpec: () => IMAGE,
        companionSpecs: async () => ({ sidecarImages: [], hasEgress: true }),
        say: () => {},
      }
      const printed: string[] = []
      const log = spyOn(console, "log").mockImplementation((l?: unknown) => void printed.push(String(l)))
      try {
        await commands.find((c) => c.name === "reserve")!.run(ctx as never, { values: { warm: true, count: "1", ttl: "60m", json: true }, positionals: [] })
      } finally {
        log.mockRestore()
      }
      c10Cluster.dispose()
      cluster.dispose()
      const resJson = JSON.parse(printed[0]!)
      const warmPod = h.objects.get(`pods/sbx/warm-${resJson.id}-1`)!
      expect(warmPod.metadata.annotations[AGENT_NONCE_ANN]).toBeDefined()
      expect(warmPod.spec.containers[0].env.some((e: any) => e.name === "SBX_AGENT_TOKEN_HASH")).toBe(true)

      // 4. C14: --cold-agent fails fast on HTTP 504 without retrying 12 times.
      for (const [k, obj] of [...h.objects.entries()]) {
        if (k.startsWith("pods/sbx/") && obj.metadata?.labels?.["sbxctl.dev/role"] === "standby") {
          h.objects.delete(k)
          h.emitPodWatchEvent("DELETED", obj)
        }
      }
      await Bun.sleep(15)
      h.agentCalls.length = 0
      h.claimHandlers.push(async () => {
        throw new AgentUnavailableError("gateway timeout", 504)
      })
      await expect(
        Effect.runPromise(
          service.create({
            name: "sbx-c14-504",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["bash", "-c", "echo hi"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/c14",
          }, { announceBuild: () => {} }),
        ),
      ).rejects.toThrow(/504/)
      expect(h.agentCalls.filter((c) => c.op === "claimStream")).toHaveLength(1)

      // 5. aws.bedrock deny wiring: buildNodeProxySessionPayload forwards SBX_AWS_DENY -> edge.aws.deny.
      const denyPayload = await buildNodeProxySessionPayload({
        sessionId: "sid-deny",
        podName: "sbx-deny",
        podUid: "uid-deny",
        podIp: "10.0.0.5",
        sandboxName: "sbx-deny",
        region: "us-west-2",
        lifetimeSeconds: 600,
        edgeSidecar: {
          name: "edge",
          image: IMAGE,
          command: [],
          secrets: ["sbx-edge-ca"],
          memoryMiB: 512,
          ports: [443],
          env: { AWS_REGION: "us-west-2", SBX_AWS_DENY: "bedrock, s3 " },
        },
        readSecret: async () => ({ SBX_CA_CERT: "c", SBX_CA_KEY: "k" }),
      })
      expect((denyPayload.edge as any).aws.deny).toEqual(["bedrock", "s3"])
      const noDenyPayload = await buildNodeProxySessionPayload({
        sessionId: "sid-nodeny",
        podName: "sbx-nodeny",
        podUid: "uid-nodeny",
        podIp: "10.0.0.6",
        sandboxName: "sbx-nodeny",
        region: "us-west-2",
        lifetimeSeconds: 600,
        edgeSidecar: {
          name: "edge",
          image: IMAGE,
          command: [],
          secrets: ["sbx-edge-ca"],
          memoryMiB: 512,
          ports: [443],
          env: { AWS_REGION: "us-west-2", SBX_AWS_DENY: " , " },
        },
        readSecret: async () => ({ SBX_CA_CERT: "c", SBX_CA_KEY: "k" }),
      })
      expect((noDenyPayload.edge as any).aws.deny).toBeUndefined()
    } finally {
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2: scheduler tracks blobCacheByNode, findPeerBlobHost excludes targetNode/unready/cross-AZ/unschedulable peers, round-robins, and works over HTTP /v1/peer-blob", async () => {
    const mkNode = (name: string, ip: string, zone = "us-west-2a", extra?: { unschedulable?: boolean }) => ({
      kind: "Node",
      metadata: { name, labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": zone } },
      ...(extra?.unschedulable ? { spec: { unschedulable: true } } : {}),
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "16", memory: "64Gi", pods: "110" },
        addresses: [{ type: "InternalIP", address: ip }],
      },
    })
    const mkBlobCachePod = (nodeName: string, podIp: string, ready: boolean) => ({
      kind: "Pod",
      metadata: {
        name: `sbx-blob-cache-${nodeName}`,
        namespace: "sbx",
        uid: `uid-bc-${nodeName}`,
        labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
      },
      spec: { nodeName },
      status: {
        phase: "Running",
        podIP: podIp,
        conditions: [{ type: "Ready", status: ready ? "True" : "False" }],
        containerStatuses: [{ ready, restartCount: 0, state: { running: {} } }],
      },
    })

    const nodes = [
      mkNode("node-a", "10.0.1.1", "us-west-2a"),
      mkNode("node-b", "10.0.1.2", "us-west-2a"),
      mkNode("node-c", "10.0.1.3", "us-west-2a"),
      mkNode("node-d", "10.0.1.4", "us-west-2a"),
      mkNode("node-azb", "10.0.2.1", "us-west-2b"),
      mkNode("node-unsched", "10.0.1.9", "us-west-2a", { unschedulable: true }),
    ]
    const pods = [
      mkBlobCachePod("node-a", "10.77.1.10", true),
      mkBlobCachePod("node-b", "10.77.2.10", false), // not ready: must be ignored
      mkBlobCachePod("node-c", "10.77.3.10", true),
      mkBlobCachePod("node-d", "10.77.4.10", true),
      mkBlobCachePod("node-azb", "10.77.5.10", true),
      mkBlobCachePod("node-unsched", "10.77.6.10", true),
    ]

    const srv = startNitroSchedulerServer()
    try {
      const reg = srv.registry
      reg.updateSnapshot("c1", nodes, pods)
      reg.report("c1", { nodeName: "node-a", blobs: ["snapshots/base-1.tar.zst"] })
      reg.report("c1", { nodeName: "node-b", blobs: ["snapshots/base-1.tar.zst", "snapshots/only-b.tar.zst"] })
      reg.report("c1", { nodeName: "node-c", blobs: ["snapshots/base-1.tar.zst", "snapshots/delta-2.tar.zst"] })
      reg.report("c1", { nodeName: "node-azb", blobs: ["snapshots/only-azb.tar.zst", "snapshots/rr-blob.tar.zst"] })
      reg.report("c1", { nodeName: "node-unsched", blobs: ["snapshots/only-unsched.tar.zst", "snapshots/rr-blob.tar.zst"] })
      reg.report("c1", { nodeName: "node-c", blobs: ["snapshots/rr-blob.tar.zst"] })
      reg.report("c1", { nodeName: "node-d", blobs: ["snapshots/rr-blob.tar.zst"] })

      // planCreate & getProxyPods expose blobCacheByNode with 0 extra K8s calls.
      const plan = reg.planCreate("c1", {
        podName: "sbx-new",
        app: "sbx",
        arch: "arm64",
        cpu: 2,
        memoryMiB: 4096,
        image: "img:1",
      })
      expect(Object.keys(plan.blobCacheByNode).sort()).toEqual(["node-a", "node-azb", "node-b", "node-c", "node-d", "node-unsched"])
      expect(plan.blobCacheByNode["node-a"]!.podIp).toBe("10.77.1.10")
      expect(plan.blobCacheByNode["node-b"]!.ready).toBe(false)
      expect(reg.getProxyPods("c1", "sbx").blobCacheByNode["node-c"]!.podIp).toBe("10.77.3.10")

      // In-process findPeerBlobHost: excludes targetNode, skips not-ready node-b, cross-AZ node-azb, unschedulable node-unsched.
      const peerFromA = reg.findPeerBlobHost("c1", "snapshots/base-1.tar.zst", "node-a", "sbx")
      expect(peerFromA).toMatchObject({ podName: "sbx-blob-cache-node-c", podIp: "10.77.3.10", ready: true, nodeName: "node-c" })
      expect(reg.findPeerBlobHost("c1", "snapshots/delta-2.tar.zst", "node-c", "sbx")).toBeNull()
      expect(reg.findPeerBlobHost("c1", "snapshots/only-b.tar.zst", "node-a", "sbx")).toBeNull()
      // Audit S5: cross-AZ & unschedulable peers are excluded!
      expect(reg.findPeerBlobHost("c1", "snapshots/only-azb.tar.zst", "node-a", "sbx")).toBeNull()
      expect(reg.findPeerBlobHost("c1", "snapshots/only-unsched.tar.zst", "node-a", "sbx")).toBeNull()
      // Audit S5: round-robin distributes across eligible same-AZ peers (node-c, node-d).
      const rr1 = reg.findPeerBlobHost("c1", "snapshots/rr-blob.tar.zst", "node-a", "sbx")
      const rr2 = reg.findPeerBlobHost("c1", "snapshots/rr-blob.tar.zst", "node-a", "sbx")
      expect([rr1?.nodeName, rr2?.nodeName].sort()).toEqual(["node-c", "node-d"])

      // listBlobCacheNodes returns only ready blob-cache pods with nodeName.
      expect(reg.listBlobCacheNodes("c1", "sbx").map((n) => n.nodeName)).toEqual(["node-a", "node-azb", "node-c", "node-d", "node-unsched"])

      // Out-of-process HTTP client (/v1/peer-blob & /v1/blob-cache-nodes) matches in-process results.
      const httpClient = createNitroSchedulerClient(srv.url, srv.token)
      const peerViaHttp = await httpClient.findPeerBlobHost!("c1", "snapshots/base-1.tar.zst", "node-a", "sbx")
      expect(peerViaHttp).toMatchObject({ podName: "sbx-blob-cache-node-c", podIp: "10.77.3.10", ready: true, nodeName: "node-c" })
      expect(await httpClient.findPeerBlobHost!("c1", "snapshots/delta-2.tar.zst", "node-c", "sbx")).toBeNull()
      expect((await httpClient.listBlobCacheNodes!("c1", "sbx")).map((n) => n.nodeName)).toEqual(["node-a", "node-azb", "node-c", "node-d", "node-unsched"])

      // Missing blobKey returns 400 on /v1/peer-blob.
      const badResp = await fetch(`${srv.url}/v1/peer-blob`, {
        method: "POST",
        headers: { Authorization: `Bearer ${srv.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ clusterKey: "c1" }),
      })
      expect(badResp.status).toBe(400)
    } finally {
      srv.stop()
    }
  })

  test("PR #67 & #66 regressions: session-before-start, 409 ownership guard & reserveStandby order, fail-closed restart, 403/401 pooling, companion fallback annotation, Layer disposal, directExec boot check, and ns-system dual keys", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const mkStandby = (name: string, ip: string, nonce: string) => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          resourceVersion: "50",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: { "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(), [AGENT_NONCE_ANN]: nonce },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: ip, containerStatuses: [{ ready: true, state: { running: {} } }] },
      })

      const opts = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const aws = createAwsServices(opts, h.transport)
      const images = createImageBuilder(opts, aws, h.transport)
      const cluster = createCluster(opts, aws, images, h.transport)
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      const seedReg = () =>
        reg.updateSnapshot(
          clusterKey,
          [...h.objects.entries()].filter(([k]) => k.startsWith("nodes/")).map(([, v]) => v),
          [...h.objects.entries()].filter(([k]) => k.startsWith("pods/")).map(([, v]) => v),
        )
      const addStandby = (name: string, ip: string, nonce: string) => {
        const podObj = mkStandby(name, ip, nonce)
        h.objects.set(`pods/sbx/${name}`, podObj)
        h.emitPodWatchEvent("ADDED", podObj)
        reg.upsertPod(clusterKey, podObj)
      }

      // 1. Thread #3: warm-standby agent claim registers :8081 & :8445 sessions strictly BEFORE startStandby!
      h.objects.set("pods/sbx/warm-3-1", mkStandby("warm-3-1", "10.77.2.230", "nonce-3-1"))
      seedReg()
      h.orderEvents.length = 0
      const r3 = await cluster.create(
        {
          name: "sbx-t3",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/t3",
        },
        () => {},
      )
      await r3.bootStream!.consume(() => {})
      const idx8081 = h.orderEvents.indexOf("proxy:put:8081")
      const idx8445 = h.orderEvents.indexOf("proxy:put:8445")
      const idxStart = h.orderEvents.indexOf("agent:startStandby")
      expect(idx8081).toBeGreaterThanOrEqual(0)
      expect(idx8445).toBeGreaterThanOrEqual(0)
      expect(idxStart).toBeGreaterThan(Math.max(idx8081, idx8445))

      // 2. Thread #6: AGENT_CONTROL_PORT (19222) and upstream 403 throw AgentPortForbiddenError without invalidating secrets.
      h.k8sLog.length = 0
      await expect(cluster.openDirectTunnel(r3, AGENT_CONTROL_PORT)).rejects.toThrow(AgentPortForbiddenError)
      expect(h.k8sLog.filter((c) => c.plural === "secrets")).toEqual([])

      h.setOnAgentTunnel(async () => {
        throw new AgentRequestError("forbidden", 403)
      })
      await expect(cluster.openDirectTunnel(r3, 2222)).rejects.toThrow(AgentPortForbiddenError)
      expect(h.k8sLog.filter((c) => c.plural === "secrets")).toEqual([])
      h.setOnAgentTunnel(null)

      // 3. Thread #11: directExec validates expectedBoot and evicts stale podRuntimeMeta on 401 before retrying!
      await cluster.flushPendingPatches()
      const livePodObj = h.objects.get("pods/sbx/warm-3-1")!
      const realBoot = String(livePodObj.metadata.labels["sbxctl.dev/boot"])
      h.agentCalls.length = 0
      const wrongBootRes = await cluster.directExec(`nitro:pod:warm-3-1:wrong-boot-id`, "echo hi")
      // tryAgentExec returned null (0 agent exec calls!), falling back or returning null without touching the agent on a recycled boot.
      expect(h.agentCalls.filter((c) => c.op === "exec")).toEqual([])
      expect(wrongBootRes?.stdout ?? "").not.toStartWith("agent:")

      let execTries = 0
      h.setOnAgentExec(async () => {
        execTries++
        if (execTries === 1) throw new AgentRequestError("unauthorized", 401)
        return { exitCode: 0, stdout: "agent-recovered", stderr: "", topology: "direct" }
      })
      const exec401Res = await cluster.directExec(`nitro:pod:warm-3-1:${realBoot}`, "echo recovered")
      expect(exec401Res).toEqual({ code: 0, stdout: "agent-recovered", stderr: "" })
      expect(execTries).toBe(2)
      h.setOnAgentExec(null)
      await cluster.stop("sbx-t3", { running: r3 })

      // 4. Thread #4A: K8s PATCH 409 conflict where another tenant owns the pod must NOT DELETE that pod!
      addStandby("warm-race-1", "10.77.2.231", "nonce-race-1")
      h.k8sLog.length = 0
      h.orderEvents.length = 0
      h.setOnBeforePatch((name) => {
        const p = h.objects.get(`pods/sbx/${name}`)
        if (p) p.metadata.labels["sbxctl.dev/sandbox"] = "other-tenant"
      })
      h.setFailPatchStatusOnce(409)
      await expect(
        cluster.create(
          {
            name: "sbx-race-loser",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
          },
          () => {},
        ),
      ).rejects.toThrow(/updating claimed standby pod/)
      h.setOnBeforePatch(null)
      // Must abortClaim, verify ownership via GET, and NEVER delete another tenant's pod!
      expect(h.orderEvents).toContain("agent:abortClaim")
      expect(h.k8sLog.filter((c) => c.method === "DELETE" && c.name === "warm-race-1")).toEqual([])
      expect(h.objects.get("pods/sbx/warm-race-1")?.metadata?.labels?.["sbxctl.dev/sandbox"]).toBe("other-tenant")
      // Remove hijacked pod so later standby selection doesn't see it.
      h.objects.delete("pods/sbx/warm-race-1")
      reg.removePod(clusterKey, "warm-race-1")

      // 5. Thread #4B: tryClaimStandby (when custom sidecars bypass agent standby) calls reserveStandby BEFORE K8s PATCH!
      addStandby("warm-4b-1", "10.77.2.232", "nonce-4b-1")
      h.orderEvents.length = 0
      const customSpec: SandboxSpec = {
        ...h.fullEdgeEgressSpec,
        sidecars: [
          ...h.fullEdgeEgressSpec.sidecars,
          { name: "redis", image: { base: "debian:bookworm-slim", steps: [{ id: "r1", order: 1, commands: ["RUN echo r"] }] }, command: ["sleep", "infinity"], secrets: [], memoryMiB: 256, ports: [6379], env: {} },
        ],
      }
      const r4b = await cluster.create(
        {
          name: "sbx-t4b",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: customSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/t4b",
        },
        () => {},
      )
      await r4b.bootStream!.consume(() => {})
      expect(h.orderEvents.indexOf("agent:reserveStandby")).toBeGreaterThanOrEqual(0)
      expect(h.orderEvents.indexOf("agent:reserveStandby")).toBeLessThan(h.orderEvents.indexOf("k8s:patch:warm-4b-1"))
      await cluster.stop("sbx-t4b", { running: r4b })

      // 6. Thread #8: tryClaimStandby without node-proxy on claimedNode falls back to edge companion AND omits SHARED_PROXY_ANN!
      const npName = String(h.shared.nodeProxyPod.metadata.name)
      const savedNodeProxy = h.objects.get(`pods/sbx/${npName}`)!
      h.objects.delete(`pods/sbx/${npName}`)
      h.emitPodWatchEvent("DELETED", savedNodeProxy)
      reg.removePod(clusterKey, npName)
      addStandby("warm-8-1", "10.77.2.233", "nonce-8-1")
      await Bun.sleep(15)
      const cluster8 = createCluster(opts, aws, images, h.transport)
      try {
        const r8 = await cluster8.create(
          {
            name: "sbx-t8",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
          },
          () => {},
        )
        expect(r8.sharedProxy).toBeUndefined()
        expect(r8.companions.length).toBeGreaterThan(0)
        expect(h.objects.get("pods/sbx/warm-8-1")?.metadata?.annotations?.[SHARED_PROXY_ANN]).toBeUndefined()
        await cluster8.stop("sbx-t8", { running: r8 })
        // Companion pods created during fallback must also be deleted by stop()!
        for (const comp of r8.companions) expect(h.objects.has(`pods/sbx/${comp}`)).toBe(false)
      } finally {
        cluster8.dispose()
      }
      // Restore replacement node-proxy (fresh UID to clear PR #63 delete tombstone) for remaining checks.
      const restoredNodeProxy = structuredClone(savedNodeProxy)
      restoredNodeProxy.metadata.uid = "uid-np-restored"
      restoredNodeProxy.metadata.resourceVersion = "999"
      h.objects.set(`pods/sbx/${npName}`, restoredNodeProxy)
      h.emitPodWatchEvent("ADDED", restoredNodeProxy)
      reg.upsertPod(clusterKey, restoredNodeProxy)

      // 7. Thread #5: handleProxyRestart when !snapshotFresh lists live pods via fieldSelector and fails closed on error!
      addStandby("warm-5-live", "10.77.2.234", "nonce-5-live")
      const r5 = await cluster.create(
        {
          name: "sbx-t5",
          image: { spec: IMAGE },
          cpu: 2,
          memoryMiB: 4096,
          timeoutSeconds: 3600,
          command: ["sleep", "infinity"],
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/t5",
        },
        () => {},
      )
      expect(r5.sharedProxy).toBe(true)
      await r5.bootStream!.consume(() => {})
      // Disable fresh informer so handleProxyRestart falls back to direct K8s pod listing.
      setInProcessNitroScheduler(null)
      h.k8sLog.length = 0
      h.proxyCalls.length = 0
      h.setFailListPodsOnce(true)
      await cluster.handleProxyRestart({
        clusterKey,
        nodeName: "node-w2",
        role: "node-proxy",
        podName: npName,
        podUid: "uid-np-restarted-fail",
        podIp: "10.77.9.91",
      })
      // Fail-closed: K8s lookup failed -> 0 bulk calls!
      expect(h.proxyCalls.filter((c) => c.op === "bulk")).toEqual([])

      await cluster.handleProxyRestart({
        clusterKey,
        nodeName: "node-w2",
        role: "node-proxy",
        podName: npName,
        podUid: "uid-np-restarted-ok",
        podIp: "10.77.9.92",
      })
      const nodeListCall = h.k8sLog.find((c) => c.method === "GET" && c.plural === "pods" && decodeURIComponent(c.query).includes("spec.nodeName=node-w2"))
      expect(nodeListCall).toBeDefined()
      const bulksAfter = h.proxyCalls.filter((c) => c.op === "bulk")
      expect(bulksAfter).toHaveLength(1)
      expect(bulksAfter[0]!.body.map((s: any) => s.podName)).toEqual(["warm-5-live"])
      setInProcessNitroScheduler(reg)
      await cluster.stop("sbx-t5", { running: r5 })

      // 8. Thread #9: ManagedRuntime.make(nitroWith(...).layer) disposes cluster listeners on rt.dispose()!
      const rt = ManagedRuntime.make(nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: h.transport }).layer)
      addStandby("warm-9-live", "10.77.2.235", "nonce-9-live")
      const inst9 = await rt.runPromise(
        Effect.gen(function* () {
          const sp = yield* SandboxProvider
          return yield* sp.create(
            {
              name: "sbx-t9",
              image: { spec: IMAGE },
              cpu: 2,
              memoryMiB: 4096,
              timeoutSeconds: 3600,
              command: ["sleep", "infinity"],
              spec: h.fullEdgeEgressSpec,
              getCompactBundle: async () => "H4sIAAAAAAAA/t9",
            },
            { announceBuild: () => {} },
          )
        }),
      )
      await rt.runPromise(inst9.streamBoot!("", () => {}))
      await rt.dispose()
      h.proxyCalls.length = 0
      const npRestart9 = structuredClone(savedNodeProxy)
      npRestart9.metadata.uid = "uid-np-after-rt-dispose"
      h.emitPodWatchEvent("MODIFIED", npRestart9)
      await Bun.sleep(25)
      // Old cluster registered inside ManagedRuntime unsubscribed on rt.dispose()!
      expect(h.proxyCalls.filter((c) => c.op === "bulk" && c.body.some((s: any) => s.podName === "warm-9-live"))).toEqual([])
      await cluster.stop("sbx-t9", { running: { pod: "warm-9-live", boot: inst9.id.split(":")[3]!, companions: [], sharedProxy: true } })

      // 9. Thread #6 (client preservation on unchanged 401 key) & PR #66 (${ns}-system + snapshot-proxy-auth dual keys):
      h.objects.set("secrets/sbx-system/sbx-node-proxy-auth", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: "sbx-node-proxy-auth", namespace: "sbx-system" },
        data: { token: Buffer.from("node-sys-key-1").toString("base64") },
      })
      h.objects.set("secrets/sbx-system/sbx-snapshot-proxy-auth", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: "sbx-snapshot-proxy-auth", namespace: "sbx-system" },
        data: { token: Buffer.from("snap-sys-key-1").toString("base64") },
      })
      h.objects.set("secrets/sbx-system/sbx-agent-master", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: "sbx-agent-master", namespace: "sbx-system" },
        data: { token: Buffer.from("agent-sys-key-1").toString("base64") },
      })
      h.objects.set("services/sbx-system/sbx-snapshot", { apiVersion: "v1", kind: "Service", metadata: { name: "sbx-snapshot", namespace: "sbx-system" }, spec: { clusterIP: "172.20.99.10" } })
      h.objects.set("services/sbx-system/sbx-edge", { apiVersion: "v1", kind: "Service", metadata: { name: "sbx-edge", namespace: "sbx-system" }, spec: { clusterIP: "172.20.99.11" } })
      h.objects.set("services/sbx-system/sbx-egress", { apiVersion: "v1", kind: "Service", metadata: { name: "sbx-egress", namespace: "sbx-system" }, spec: { clusterIP: "172.20.99.12" } })

      const realClientTransport: NitroTransport = {
        ...h.transport,
        sharedProxyClient: undefined,
      }
      const sysCluster = createCluster(opts, createAwsServices(opts, realClientTransport), images, realClientTransport)
      try {
        sysCluster.invalidateSharedProxyInfo()
        const sysInfo = await sysCluster.loadSharedProxyInfo()
        expect(sysInfo).toMatchObject({
          systemNamespace: "sbx-system",
          adminKey: "node-sys-key-1",
          snapshotAdminKey: "snap-sys-key-1",
          agentMasterKey: "agent-sys-key-1",
          snapshotSvcIp: "172.20.99.10",
          edgeSvcIp: "172.20.99.11",
          egressSvcIp: "172.20.99.12",
        })

        // Verify withProxyAuthRetry preserves pooled SharedProxyClient across 401 when key is unchanged,
        // and only swaps it when the secret rotates!
        const spMgr = createSharedProxyManager({
          config: opts,
          ns: "sbx",
          clusterKey,
          isDefaultExec: false,
          aws,
          k8s: {
            get: async (kind: string, name: string, namespace?: string) => h.objects.get(`${kind}s/${namespace ?? "sbx"}/${name}`) ?? null,
            list: async () => ({ items: [] }),
          } as any,
          transport: realClientTransport,
          schedulerClient: () => null,
          getInProcessScheduler: () => null,
          sharedProxyDiskPath: () => join(tmpdir(), `sp-unused-${Date.now()}.json`),
          blobCacheDiskPath: () => join(tmpdir(), `bc-unused-${Date.now()}.json`),
        })
        const seenClients: SharedProxyClient[] = []
        let failOnce = true
        await spMgr.withProxyAuthRetry("node-proxy", async (_info, client) => {
          seenClients.push(client)
          if (failOnce) {
            failOnce = false
            throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct")
          }
          return "ok"
        })
        expect(seenClients).toHaveLength(2)
        expect(seenClients[1]).toBe(seenClients[0]) // Unchanged key preserved existing pooled client!

        // Now rotate key and throw 401 -> client instance must be replaced with the new key's client.
        h.objects.get("secrets/sbx-system/sbx-node-proxy-auth")!.data.token = Buffer.from("node-sys-key-2").toString("base64")
        failOnce = true
        await spMgr.withProxyAuthRetry("node-proxy", async (_info, client) => {
          seenClients.push(client)
          if (failOnce) {
            failOnce = false
            throw new SharedProxyError("unauthorized", 401, "unauthorized", "direct")
          }
          return "ok"
        })
        expect(seenClients).toHaveLength(4)
        expect(seenClients[2]).toBe(seenClients[0])
        expect(seenClients[3]).not.toBe(seenClients[0])
        spMgr.dispose()
      } finally {
        sysCluster.dispose()
      }
      cluster.dispose()
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2: cluster.create emits signed peerUrl in direct-restore.json when a peer holds the blob, and omits peerUrl when targetNode itself holds it", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      // Seed a second peer node `node-peer` with a ready blob-cache pod at 10.77.19.12.
      h.objects.set("nodes//node-peer", {
        kind: "Node",
        metadata: { name: "node-peer", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "16", memory: "64Gi", pods: "110" },
          addresses: [{ type: "InternalIP", address: "10.0.2.20" }],
        },
      })
      h.objects.set("pods/sbx/sbx-blob-cache-node-peer", {
        kind: "Pod",
        metadata: {
          name: "sbx-blob-cache-node-peer",
          namespace: "sbx",
          uid: "uid-bc-node-peer",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName: "node-peer" },
        status: {
          phase: "Running",
          podIP: "10.77.19.12",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })
      // Seed a ready warm standby pod on `node-w2` so `targetNode` is deterministically `node-w2`.
      h.objects.set("pods/sbx/warm-peer-1", {
        kind: "Pod",
        metadata: {
          name: "warm-peer-1",
          namespace: "sbx",
          uid: "uid-warm-peer-1",
          resourceVersion: "90",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: "nonce-peer-1",
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName: "node-w2" },
        status: { phase: "Running", podIP: "10.77.2.220", containerStatuses: [{ ready: true, state: { running: {} } }] },
      })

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
        base: {
          id: "base-1",
          dataKey: "snapshots/base-1.tar.zst",
          compression: "zstd",
          sizeBytes: 8192,
        },
        dockerKey: "snapshots/docker-2.tar.zst",
        dockerCompression: "zstd",
        dockerSizeBytes: 4096,
        createdAt: new Date().toISOString(),
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${snapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          }
          return origFetch(url, init)
        },
      }

      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      // `node-w2` (targetNode) holds ONLY `base-1`; `node-peer` holds `delta-2` and `docker-2`.
      reg.report(clusterKey, { nodeName: "node-w2", blobs: ["snapshots/base-1.tar.zst"] })
      reg.report(clusterKey, { nodeName: "node-peer", blobs: ["snapshots/delta-2.tar.zst", "snapshots/docker-2.tar.zst"] })

      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const inst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-peer-wake",
            image: { snapshot: s3SnapshotId(snapId) },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/peer-bundle",
          },
          { announceBuild: () => {} },
        ),
      )

      const claim = h.agentCalls.find((c) => c.op === "claimStream")!
      expect(claim).toBeDefined()
      const direct = JSON.parse(String(claim.payload.directRestoreJson)) as {
        base: Record<string, any>
        delta: Record<string, any>
        docker: Record<string, any>
        layers: Array<Record<string, any>>
      }

      // `base` is held ONLY by targetNode `node-w2` -> peerUrl MUST be omitted!
      expect(direct.base.peerUrl).toBeUndefined()
      expect(direct.layers.find((l) => l.name === "base")!.peerUrl).toBeUndefined()

      // `delta` and `docker` are held by `node-peer` (10.77.19.12) -> signed GET HMAC peerUrl + PEER binding HMAC MUST be attached!
      const verifyPeerEntry = (entry: Record<string, any>, key: string) => {
        const peerUrl = String(entry.peerUrl)
        const u = new URL(peerUrl)
        expect(u.origin).toBe("http://10.77.19.12:8081")
        expect(u.pathname).toBe(`/blobs/${key}`)
        const exp = u.searchParams.get("exp") ?? ""
        const sig = u.searchParams.get("sig") ?? ""
        const expected = createHmac("sha256", h.shared.blobCacheKey).update(`GET\n${key}\n\n${exp}`, "utf8").digest("hex")
        expect(sig).toBe(expected)
        expect(typeof entry.peerExp).toBe("string")
        const peerHash = createHash("sha256").update(peerUrl, "utf8").digest("hex")
        const expectedBind = createHmac("sha256", h.shared.blobCacheKey).update(`PEER\n${key}\n${peerHash}\n${entry.peerExp}`, "utf8").digest("hex")
        expect(entry.peerSig).toBe(expectedBind)
      }
      expect(typeof direct.delta.peerUrl).toBe("string")
      verifyPeerEntry(direct.delta, "snapshots/delta-2.tar.zst")
      expect(direct.layers.find((l) => l.name === "delta")!.peerUrl).toBe(direct.delta.peerUrl)
      expect(direct.layers.find((l) => l.name === "delta")!.peerSig).toBe(direct.delta.peerSig)

      expect(typeof direct.docker.peerUrl).toBe("string")
      verifyPeerEntry(direct.docker, "snapshots/docker-2.tar.zst")
      expect(direct.layers.find((l) => l.name === "docker")!.peerUrl).toBe(direct.docker.peerUrl)
      expect(direct.layers.find((l) => l.name === "docker")!.peerSig).toBe(direct.docker.peerSig)

      await Effect.runPromise(inst.terminate)
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2: stopAndSnapshot and snapshot immediately report all committed base/delta/docker blob keys to NitroSchedulerRegistry", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const manifestsById = new Map<string, Record<string, any>>()
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          const m = /snapshots\/([^/?]+)\.json/.exec(url)
          if (m && manifestsById.has(m[1]!)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifestsById.get(m[1]!)!), body: null }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      const inst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-sleep-rep",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/sleep-rep",
          },
          { announceBuild: () => {} },
        ),
      )

      const clusterKey = `us-west-2:${h.clusterName}:sbx`

      // Case 1: stopAndSnapshot reads committed delta+base+docker keys from S3 manifest immediately.
      h.setOnAgentExec(async (_target, req) => {
        const snapIdx = req.cmd.indexOf("--snapshot")
        const snapId = req.cmd[snapIdx + 1]!
        manifestsById.set(snapId, {
          version: 2,
          kind: "delta",
          id: snapId,
          image: h.imgUri,
          arch: "arm64",
          compression: "zstd",
          dataKey: `snapshots/${snapId}.tar.zst`,
          sizeBytes: 1024,
          base: { id: "base-0", dataKey: "snapshots/base-0.tar.zst", compression: "zstd", sizeBytes: 4096 },
          dockerKey: `snapshots/${snapId}.docker.tar.zst`,
          dockerCompression: "zstd",
          dockerSizeBytes: 2048,
          createdAt: new Date().toISOString(),
        })
        return { exitCode: 0, stdout: "", stderr: "", topology: "direct" as const }
      })
      const snapRef1 = await Effect.runPromise(inst.stopAndSnapshot!)
      const snapId1 = snapRef1.replace(/^nitro:s3:/, "")
      const reported1 = reg.snapshotState(clusterKey)!.blobs["node-w2"] ?? []
      expect(reported1).toContain("snapshots/base-0.tar.zst")
      expect(reported1).toContain(`snapshots/${snapId1}.tar.zst`)
      expect(reported1).toContain(`snapshots/${snapId1}.docker.tar.zst`)
      expect(reg.findPeerBlobHost(clusterKey, `snapshots/${snapId1}.tar.zst`, "node-other", "sbx")?.podIp).toBe("10.77.9.12")
      expect(reg.findPeerBlobHost(clusterKey, `snapshots/${snapId1}.docker.tar.zst`, "node-other", "sbx")?.podIp).toBe("10.77.9.12")

      // Case 2: snapshot parses localFlushedKeys JSON from commit stdout immediately (0 S3 GET).
      h.setOnAgentExec(async () => ({
        exitCode: 0,
        stdout: `${JSON.stringify({ localFlushedKeys: ["snapshots/wt-1.tar.zst", "snapshots/wt-1.docker.tar.zst"] })}\n`,
        stderr: "",
        topology: "direct" as const,
      }))
      await Effect.runPromise(inst.snapshot!)
      expect(reg.findPeerBlobHost(clusterKey, "snapshots/wt-1.tar.zst", "node-other", "sbx")?.podIp).toBe("10.77.9.12")
      expect(reg.findPeerBlobHost(clusterKey, "snapshots/wt-1.docker.tar.zst", "node-other", "sbx")?.podIp).toBe("10.77.9.12")

      h.setOnAgentExec(null)
      await Effect.runPromise(inst.terminate)
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2 + Audit 1.1 & C15/C16: prewarmSnapshotBlobs signs WARM:pin, runs on both warm & regular reserves (plus post-wait nodes), and legacy cold-pod signs 900s TTL", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      // Add a second warm node `node-w3` whose blob-cache pod is unreachable via direct HTTP (forces k8s.proxyPod fallback).
      h.objects.set("nodes//node-w3", {
        kind: "Node",
        metadata: { name: "node-w3", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "16", memory: "64Gi", pods: "110" },
          addresses: [{ type: "InternalIP", address: "10.0.2.30" }],
        },
      })
      h.objects.set("pods/sbx/sbx-blob-cache-node-w3", {
        kind: "Pod",
        metadata: {
          name: "sbx-blob-cache-node-w3",
          namespace: "sbx",
          uid: "uid-bc-node-w3",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName: "node-w3" },
        status: {
          phase: "Running",
          podIP: "10.77.19.13",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })

      const directWarms: Array<{ url: string; body: Record<string, any> }> = []
      const bakedSnapId = "baked-snap-42"
      const bakedManifest = {
        version: 2,
        kind: "delta",
        id: bakedSnapId,
        image: h.imgUri,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/baked-delta.tar.zst",
        sizeBytes: 3000,
        base: { id: "baked-base", dataKey: "snapshots/baked-base.tar.zst", compression: "zstd", sizeBytes: 9000 },
        dockerKey: "snapshots/baked-docker.tar.zst",
        dockerCompression: "zstd",
        dockerSizeBytes: 5000,
        createdAt: new Date().toISOString(),
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.startsWith("http://10.77.9.12:8081/warm/")) {
            directWarms.push({ url, body: JSON.parse(String(init?.body ?? "{}")) })
            return { status: 202, headers: new Headers(), text: async () => '{"status":"warming"}', body: null }
          }
          if (url.startsWith("http://10.77.19.13:8081/warm/")) {
            throw new Error("ECONNREFUSED")
          }
          if (url.includes(`snapshots/${bakedSnapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(bakedManifest), body: null }
          }
          return origFetch(url, init)
        },
      }

      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName, reserve: 4 })
      const aws = createAwsServices(cfg, transport)
      const images = createImageBuilder(cfg, aws, transport)
      const cluster = createCluster(cfg, aws, images, transport)

      // 1. Direct prewarmSnapshotBlobs across both nodes (direct HTTP on node-w2 + k8s.proxyPod fallback on node-w3).
      const res = await cluster.prewarmSnapshotBlobs(["snapshots/pre-base.tar.zst", "snapshots/pre-docker.tar.zst"], { pin: true })
      expect(res).toEqual({ warmed: 4, failed: 0 })
      expect(directWarms).toHaveLength(2)
      expect(h.fake.proxyPodCalls.filter((c) => c.podName === "sbx-blob-cache-node-w3" && c.port === 8081 && c.method === "POST")).toHaveLength(2)

      // Audit C15: K8s fallback list scopes selector by sbxctl.dev/app=<app>,sbxctl.dev/role=blob-cache.
      const blobListCall = h.k8sLog.find((e) => e.method === "GET" && e.plural === "pods" && e.query.includes("blob-cache"))
      expect(blobListCall?.query).toContain("sbxctl.dev%2Fapp%3Dsbx")

      // Audit 1.1: Cryptographically verify WARM:pin HMAC signature and `{ url, pin: true }` payload on both transports!
      const verifyWarm = (pathAndQuery: string, bodyObj: Record<string, any>, expectedKey: string) => {
        const u = new URL(pathAndQuery, "http://blob-cache:8081")
        expect(u.pathname).toBe(`/warm/${expectedKey}`)
        expect(bodyObj.pin).toBe(true)
        expect(typeof bodyObj.url).toBe("string")
        expect(bodyObj.url).toContain(expectedKey)
        const exp = u.searchParams.get("exp") ?? ""
        const sig = u.searchParams.get("sig") ?? ""
        const originHash = createHash("sha256").update(bodyObj.url, "utf8").digest("hex")
        const expectedSig = createHmac("sha256", h.shared.blobCacheKey)
          .update(`WARM:pin\n${expectedKey}\n${originHash}\n${exp}`, "utf8")
          .digest("hex")
        expect(sig).toBe(expectedSig)
      }
      for (const key of ["snapshots/pre-base.tar.zst", "snapshots/pre-docker.tar.zst"]) {
        const dCall = directWarms.find((c) => c.url.includes(`/warm/${key}`))!
        expect(dCall).toBeDefined()
        verifyWarm(new URL(dCall.url).pathname + new URL(dCall.url).search, dCall.body, key)
        const pCall = h.fake.proxyPodCalls.find((c) => c.podName === "sbx-blob-cache-node-w3" && c.path.startsWith(`/warm/${key}`))!
        expect(pCall).toBeDefined()
        verifyWarm(pCall.path, JSON.parse(pCall.body ?? "{}"), key)
      }

      // Scheduler immediately reflects warmed blobs on both nodes.
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      expect(reg.snapshotState(clusterKey)!.blobs["node-w2"]).toEqual(expect.arrayContaining(["snapshots/pre-base.tar.zst", "snapshots/pre-docker.tar.zst"]))
      expect(reg.snapshotState(clusterKey)!.blobs["node-w3"]).toEqual(expect.arrayContaining(["snapshots/pre-base.tar.zst", "snapshots/pre-docker.tar.zst"]))

      // Node filter restricts warming to the specified node only.
      directWarms.length = 0
      h.fake.proxyPodCalls.length = 0
      const filtered = await cluster.prewarmSnapshotBlobs(["snapshots/only-w2.tar.zst"], { pin: true, nodes: ["node-w2"] })
      expect(filtered).toEqual({ warmed: 1, failed: 0 })
      expect(directWarms).toHaveLength(1)
      expect(h.fake.proxyPodCalls).toHaveLength(0)

      // 2. Populate scheduler cache and verify `sbx reserve --warm` AND regular hold reserve fire pinned pre-warm, plus `wait()` re-warms scheduled nodes!
      reg.updateSnapshot(clusterKey, [...h.objects.values()].filter((o) => o.kind === "Node"), [...h.objects.values()].filter((o) => o.kind === "Pod"))
      h.k8sLog.length = 0
      directWarms.length = 0
      h.fake.proxyPodCalls.length = 0
      const reservations = createReservations(cfg, cluster, images, transport)
      const reserved = await reservations.reserve(
        "batch",
        {
          count: 1,
          seconds: 1800,
          cpu: 2,
          memoryMiB: 4096,
          warm: true,
          image: { prebuilt: s3SnapshotId(bakedSnapId), base: "", steps: [] },
        },
        () => {},
      )
      expect(reserved.warm).toBe(true)
      expect(reserved.slots).toBe(1)
      expect(h.k8sLog.some((e) => e.method === "GET" && e.plural === "pods" && e.query.includes("blob-cache"))).toBe(false)
      const bakedKeys = ["snapshots/baked-base.tar.zst", "snapshots/baked-delta.tar.zst", "snapshots/baked-docker.tar.zst"]
      for (const k of bakedKeys) {
        const hitDirect = directWarms.find((w) => w.url.includes(`/warm/${k}`))
        expect(hitDirect?.body.pin).toBe(true)
        const hitProxy = h.fake.proxyPodCalls.find((c) => c.podName === "sbx-blob-cache-node-w3" && c.path.startsWith(`/warm/${k}`))
        expect(JSON.parse(hitProxy?.body ?? "{}").pin).toBe(true)
      }
      expect(reg.snapshotState(clusterKey)!.blobs["node-w2"]).toEqual(expect.arrayContaining(bakedKeys))
      expect(reg.snapshotState(clusterKey)!.blobs["node-w3"]).toEqual(expect.arrayContaining(bakedKeys))

      // Audit C15: wait() re-warms the scheduled nodes of the reservation (even for non-warm holds!).
      directWarms.length = 0
      h.fake.proxyPodCalls.length = 0
      const holdReserved = await reservations.reserve(
        "batch",
        {
          count: 1,
          seconds: 1800,
          cpu: 2,
          memoryMiB: 4096,
          image: { prebuilt: s3SnapshotId(bakedSnapId), base: "", steps: [] },
        },
        () => {},
      )
      expect(directWarms.length).toBeGreaterThanOrEqual(3)
      directWarms.length = 0
      h.fake.proxyPodCalls.length = 0
      await reservations.wait("batch", holdReserved.id, () => {}, 5_000, false)
      // hold pod scheduled on `node-w2` -> follow-up prewarm targets `node-w2` (`directWarms`), not `node-w3`.
      expect(directWarms.length).toBe(3)
      expect(h.fake.proxyPodCalls).toHaveLength(0)

      // Plain OCI image without a baked snapshot manifest should NOT fire any `/warm` requests.
      directWarms.length = 0
      h.fake.proxyPodCalls.length = 0
      await reservations.reserve(
        "batch",
        {
          count: 1,
          seconds: 1800,
          cpu: 2,
          memoryMiB: 4096,
          warm: true,
          image: IMAGE,
        },
        () => {},
      )
      expect(directWarms).toHaveLength(0)
      expect(h.fake.proxyPodCalls).toHaveLength(0)

      // Audit C16: legacy cold-pod signs direct-restore.json URLs with 900s TTL (instead of 300s).
      const beforeLegacySec = Math.floor(Date.now() / 1000)
      const legacyCreated = await cluster.create(
        {
          name: "sbx-legacy-c16",
          image: { snapshot: s3SnapshotId(bakedSnapId) },
          command: ["sleep", "60"],
          spec: {
            env: {},
            sidecars: [{ name: "custom", image: IMAGE, command: ["sleep", "1"], memoryMiB: 64, ports: [] }],
            egress: [],
          },
          cpu: 8,
          memoryMiB: 4096,
          timeoutSeconds: 600,
        },
        () => {},
      )
      const legacySecret = h.objects.get(`secrets/sbx/${legacyCreated.pod}-snapshot-token`)
      const legacyDirect = JSON.parse(String(legacySecret?.stringData?.["direct-restore.json"] ?? "{}"))
      const expC16 = Number(new URL(String(legacyDirect.base.cacheUrl)).searchParams.get("exp"))
      expect(expC16 - beforeLegacySec).toBeGreaterThanOrEqual(890)
      await cluster.stop(legacyCreated.pod)
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("Track 2 + EKS Auto Mode: prewarmSnapshotBlobs falls back direct -> k8s.proxyPod (503 CNI drop) -> k8s.portForward(podName, 8081), reusing one tunnel per pod and closing it via transport.fetch", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    const pfReceived: Array<{ path: string; body: Record<string, any> }> = []
    const pfServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (req) => {
        const u = new URL(req.url)
        pfReceived.push({ path: `${u.pathname}${u.search}`, body: JSON.parse(await req.text()) })
        return new Response(JSON.stringify({ status: "warming", pinned: "user" }), {
          status: 202,
          headers: { "content-type": "application/json" },
        })
      },
    })
    let pfOpened = 0
    let pfClosed = 0
    let directAttempts = 0
    try {
      // Simulate EKS Auto Mode CNI NetworkPolicy dropping kube-apiserver ENI proxyPod requests (503)
      h.fake.onProxyPod = async (req) => {
        if (req.port === 8081) return { status: 503, body: '{"error":"dial tcp i/o timeout"}' }
        return { status: 200, body: "{}" }
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.startsWith("http://10.77.9.12:8081/warm/")) {
            directAttempts++
            throw new Error("ECONNREFUSED")
          }
          if (url.startsWith(`http://127.0.0.1:${pfServer.port}/`)) {
            const r = await fetch(url, { method: init?.method ?? "POST", headers: init?.headers, body: init?.body })
            return { status: r.status, headers: r.headers, text: () => r.text(), body: r.body }
          }
          return origFetch(url, init)
        },
        portForwardWs: async (buildConn) => {
          const conn = await buildConn()
          expect(conn.url).toContain("/pods/sbx-blob-cache-node-w2/portforward?ports=8081")
          pfOpened++
          return {
            localPort: pfServer.port!,
            close: () => {
              pfClosed++
            },
          }
        },
      }
      const cfg = resolveNitroOptions({ region: "us-west-2", cluster: h.clusterName })
      const aws = createAwsServices(cfg, transport)
      const images = createImageBuilder(cfg, aws, transport)
      const cluster = createCluster(cfg, aws, images, transport)

      const res = await cluster.prewarmSnapshotBlobs(["snapshots/eks-pf-base.tar.zst", "snapshots/eks-pf-docker.tar.zst"], { pin: true })
      expect(res).toEqual({ warmed: 2, failed: 0 })
      expect(directAttempts).toBeGreaterThanOrEqual(1)
      expect(h.fake.proxyPodCalls.filter((c) => c.podName === "sbx-blob-cache-node-w2" && c.port === 8081).length).toBeGreaterThanOrEqual(1)
      expect(pfOpened).toBe(1)
      expect(pfClosed).toBe(1)
      expect(pfReceived).toHaveLength(2)
      for (const key of ["snapshots/eks-pf-base.tar.zst", "snapshots/eks-pf-docker.tar.zst"]) {
        const hit = pfReceived.find((r) => r.path.startsWith(`/warm/${key}`))!
        expect(hit).toBeDefined()
        expect(hit.body.pin).toBe(true)
        const u = new URL(hit.path, "http://127.0.0.1:8081")
        const originHash = createHash("sha256").update(hit.body.url, "utf8").digest("hex")
        const expectedSig = createHmac("sha256", h.shared.blobCacheKey)
          .update(`WARM:pin\n${key}\n${originHash}\n${u.searchParams.get("exp") ?? ""}`, "utf8")
          .digest("hex")
        expect(u.searchParams.get("sig")).toBe(expectedSig)
      }
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      expect(reg.snapshotState(clusterKey)!.blobs["node-w2"]).toEqual(
        expect.arrayContaining(["snapshots/eks-pf-base.tar.zst", "snapshots/eks-pf-docker.tar.zst"]),
      )
    } finally {
      pfServer.stop(true)
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("validateRestoreSnapshot accepts valid S3 manifests (bypassCache) and refuses legacy nitro:disk: PVCs, foreign IDs, and missing/deleted S3 manifests", async () => {
    const h = await makeSharedProxyHarness()
    try {
      const snapId = "sbx-rb-val-1"
      let deletedInS3 = false
      const manifest = {
        version: 2,
        id: snapId,
        kind: "base",
        image: h.imgUri,
        arch: "arm64",
        dataKey: `snapshots/${snapId}.tar.zst`,
        compression: "zstd",
        sizeBytes: 1024,
        createdAt: "2026-12-09T00:00:00Z",
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${snapId}.json`)) {
            if (deletedInS3) return { status: 404, headers: new Headers(), text: async () => "", body: null }
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          }
          if (url.includes("snapshots/missing-snap.json")) {
            return { status: 404, headers: new Headers(), text: async () => "", body: null }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // Valid S3 snapshot passes (populates manifest cache)
      await Effect.runPromise(service.validateRestoreSnapshot!(s3SnapshotId(snapId)))

      // C7 regression: deleting manifest out-of-band in S3 is detected immediately because validateRestoreSnapshot bypasses cache!
      deletedInS3 = true
      const deletedErr = await Effect.runPromiseExit(service.validateRestoreSnapshot!(s3SnapshotId(snapId)))
      expect(Exit.isFailure(deletedErr)).toBe(true)
      if (Exit.isFailure(deletedErr)) {
        expect(Cause.pretty(deletedErr.cause)).toContain("not found in s3://")
      }

      // Foreign snapshot ID refused
      const foreignErr = await Effect.runPromiseExit(service.validateRestoreSnapshot!("im-modal-123"))
      expect(Exit.isFailure(foreignErr)).toBe(true)
      if (Exit.isFailure(foreignErr)) {
        expect(Cause.pretty(foreignErr.cause)).toContain("not a snapshot of the nitro provider")
      }

      // Legacy EBS PVC disk refused with clear message
      const diskErr = await Effect.runPromiseExit(service.validateRestoreSnapshot!(diskSnapshotId("sbx-old-disk")))
      expect(Exit.isFailure(diskErr)).toBe(true)
      if (Exit.isFailure(diskErr)) {
        expect(Cause.pretty(diskErr.cause)).toContain("legacy EBS PVC disk")
      }

      // Missing S3 manifest refused
      const missingErr = await Effect.runPromiseExit(service.validateRestoreSnapshot!(s3SnapshotId("missing-snap")))
      expect(Exit.isFailure(missingErr)).toBe(true)
      if (Exit.isFailure(missingErr)) {
        expect(Cause.pretty(missingErr.cause)).toContain("not found in s3://")
      }
    } finally {
      h.cleanup()
    }
  })

  test("rollbackInPlace: 0 EKS calls on same base, updates snapshot-proxy & node-proxy sessions, signs peer pull-through, streams events, and reports blobs", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const snapId = "sbx-rb-delta-2"
      const manifest = {
        version: 2,
        id: snapId,
        kind: "delta",
        image: h.imgUri,
        arch: "arm64",
        dataKey: "snapshots/rb-delta-2.tar.zst",
        compression: "zstd",
        sizeBytes: 2048,
        base: {
          id: "sbx-rb-base-1",
          dataKey: "snapshots/rb-base-1.tar.zst",
          compression: "zstd",
          sizeBytes: 8192,
        },
        dockerKey: "snapshots/rb-docker-2.tar.zst",
        dockerCompression: "zstd",
        dockerSizeBytes: 1024,
        dockerOwner: snapId,
        dockerDigest: "sha256:dock-rb-2",
        createdAt: "2026-12-09T00:00:00Z",
      }
      // Register peer node holding delta blob so rollback direct-restore.json gets intra-AZ peer URL!
      h.objects.set("nodes//node-peer", {
        kind: "Node",
        metadata: { name: "node-peer", labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          addresses: [{ type: "InternalIP", address: "10.0.2.29" }],
          allocatable: { cpu: "8", memory: "16Gi", pods: "110" },
          conditions: [{ type: "Ready", status: "True" }],
        },
      })
      h.objects.set("pods/sbx/sbx-blob-cache-node-peer", {
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: "sbx-blob-cache-node-peer",
          namespace: "sbx",
          uid: "uid-bc-peer-rb",
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName: "node-peer", containers: [{ name: "blob-cache", image: "bc:1" }] },
        status: {
          phase: "Running",
          podIP: "10.77.29.12",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })
      const clusterKey = `us-west-2:${h.clusterName}:sbx`
      reg.report(clusterKey, { nodeName: "node-w2", blobs: ["snapshots/rb-base-1.tar.zst"] })
      reg.report(clusterKey, { nodeName: "node-peer", blobs: ["snapshots/rb-delta-2.tar.zst"] })

      // Boot running shared-proxy sandbox from initial snapshot sharing `snapshots/rb-base-1.tar.zst`!
      const initSnapId = "sbx-rb-init-1"
      const initManifest = {
        version: 2,
        id: initSnapId,
        kind: "base",
        image: h.imgUri,
        arch: "arm64",
        dataKey: "snapshots/rb-base-1.tar.zst",
        compression: "zstd",
        sizeBytes: 8192,
        createdAt: "2026-12-09T00:00:00Z",
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${snapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          }
          if (url.includes(`snapshots/${initSnapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(initManifest), body: null }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      const inst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-rb-fast",
            image: { snapshot: s3SnapshotId(initSnapId) },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/initial-bundle",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(inst.streamBoot!("", () => {}))

      // C9.3: Admit a live GitHub person before rollback to verify preservation!
      await Effect.runPromise(
        inst.admitEdgePerson!("bob", { token: "ghp_bob_live", login: "bob-login" }),
      )

      // Snapshot counters BEFORE rollbackInPlace to assert 0 EKS calls on same-base rollback!
      const k8sCallsBefore = h.k8sLog.length
      const proxyCallsBefore = h.proxyCalls.length
      const events: string[] = []

      const res = await Effect.runPromise(
        inst.rollbackInPlace!({
          snapshotId: s3SnapshotId(snapId),
          spec: h.fullEdgeEgressSpec,
          getCompactBundle: async () => "H4sIAAAAAAAA/rollback-bundle",
          onEvent: (ev) => events.push(ev),
        }),
      )

      expect(res).toEqual({ restored: true })
      // 0 EKS API calls during same-base in-pod rollback!
      expect(h.k8sLog.slice(k8sCallsBefore)).toEqual([])
      // Events streamed from agent.py rollback FIFO
      expect(events).toEqual(["S:restoring", "E:ts:ip=100.64.0.9", "P:https://pair.example/rb", "S:ready"])

      // Both snapshot-proxy (:8081) and node-proxy (:8445) sessions updated via PUT /admin/sessions/{sid}
      const newProxyCalls = h.proxyCalls.slice(proxyCallsBefore)
      const snapPut = newProxyCalls.find((c) => c.op === "put" && c.target.port === 8081)!
      const nodePut = newProxyCalls.find((c) => c.op === "put" && c.target.port === 8445)!
      expect(snapPut).toBeDefined()
      expect(nodePut).toBeDefined()
      expect(snapPut.body.restoreBase).toMatchObject({ id: "sbx-rb-base-1", dataKey: "snapshots/rb-base-1.tar.zst" })
      expect(snapPut.body.restoreDelta).toMatchObject({ id: snapId, dataKey: "snapshots/rb-delta-2.tar.zst" })
      expect(snapPut.body.restoreDocker).toMatchObject({ key: "snapshots/rb-docker-2.tar.zst", digest: "sha256:dock-rb-2" })
      // C9.3: Dynamically admitted GitHub person (`bob`) preserved alongside static sidecar secrets!
      expect((nodePut.body as any).edge.github.people.bob).toEqual({ token: "ghp_bob_live", login: "bob-login" })

      // Exact wire contract sent to AgentClient.rollbackStream
      const rbCall = h.agentCalls.find((c) => c.op === "rollbackStream")!
      expect(rbCall).toBeDefined()
      expect(rbCall.target.gatewayPodIp).toBe("10.77.9.11")
      expect(rbCall.target.nodeInternalIp).toBe("10.0.2.10")
      expect(rbCall.payload.snapshotId).toBe(s3SnapshotId(snapId))
      expect(rbCall.payload.snapKeyId).toBe(snapId)
      expect(rbCall.payload.bundleB64).toBe("H4sIAAAAAAAA/rollback-bundle")
      expect(rbCall.payload.command).toEqual(["bash", "/run/sbx/boot.sh"])
      expect(rbCall.payload.snapshotToken).toBe(snapPut.body.token)
      expect(rbCall.payload.exitId).toBe(snapPut.body.exitId)
      expect(rbCall.payload.boot).toBe(snapPut.body.boot)
      expect(rbCall.payload.targetBaseId).toBe("sbx-rb-base-1")
      expect(rbCall.payload.dockerDigest).toBe("sha256:dock-rb-2")
      // Direct restore JSON carries Tier-2 NVMe + intra-AZ peer URL for delta!
      const direct = JSON.parse(String(rbCall.payload.directRestoreJson)) as { base: any; delta: any; docker: any }
      expect(direct.base.peerUrl).toBeUndefined()
      expect(String(direct.delta.peerUrl)).toContain("http://10.77.29.12:8081/blobs/snapshots/rb-delta-2.tar.zst")
      expect(typeof direct.delta.peerSig).toBe("string")

      // Restored blobs reported to locality scheduler on node-w2
      expect(reg.snapshotState(clusterKey)!.blobs["node-w2"]).toEqual(
        expect.arrayContaining(["snapshots/rb-base-1.tar.zst", "snapshots/rb-delta-2.tar.zst", "snapshots/rb-docker-2.tar.zst"]),
      )

      // C9.3 + C9.4: Cross-base rollback with edge/egress disabled deletes stale node-proxy session & patches BASE_SNAPSHOT_ANN!
      const proxyCallsCross = h.proxyCalls.length
      const k8sCallsCross = h.k8sLog.length
      const crossRes = await Effect.runPromise(
        inst.rollbackInPlace!({
          snapshotId: s3SnapshotId(initSnapId),
          spec: { env: {}, sidecars: [], egress: [] },
          getCompactBundle: async () => "H4sIAAAAAAAA/no-node",
        }),
      )
      expect(crossRes).toEqual({ restored: true })
      // Wait briefly for async deleteSession & annotation patch
      for (let i = 0; i < 40; i++) {
        if (h.proxyCalls.slice(proxyCallsCross).some((c) => c.op === "delete" && c.target.port === 8445)) break
        await Bun.sleep(5)
      }
      expect(h.proxyCalls.slice(proxyCallsCross).some((c) => c.op === "delete" && c.target.port === 8445)).toBe(true)
      // Same base key (`snapshots/rb-base-1.tar.zst`) -> still 0 k8s calls; now verify different base key patches BASE_SNAPSHOT_ANN!
      expect(h.k8sLog.slice(k8sCallsCross)).toEqual([])
      const crossBaseManifest = {
        ...initManifest,
        id: "sbx-rb-base-2",
        dataKey: "snapshots/rb-base-2.tar.zst",
      }
      manifests_ref: {
        const prevFetch = transport.fetch!
        const def2Fetch: NitroTransport = {
          ...transport,
          fetch: async (url, init) => {
            if (url.includes("snapshots/sbx-rb-base-2.json")) {
              return { status: 200, headers: new Headers(), text: async () => JSON.stringify(crossBaseManifest), body: null }
            }
            return prevFetch(url, init)
          },
        }
        const def2 = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport: def2Fetch })
        const svc2 = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def2.layer)))
        const inst2 = (await Effect.runPromise(svc2.find(inst.id)))!
        const k8sBeforeBaseChange = h.k8sLog.length
        await Effect.runPromise(
          inst2.rollbackInPlace!({
            snapshotId: s3SnapshotId("sbx-rb-base-2"),
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/base2",
          }),
        )
        for (let i = 0; i < 40; i++) {
          if (h.k8sLog.slice(k8sBeforeBaseChange).some((c) => c.method === "PATCH")) break
          await Bun.sleep(5)
        }
        expect(h.k8sLog.slice(k8sBeforeBaseChange).some((c) => c.method === "PATCH")).toBe(true)
        const podObj = h.objects.get(`pods/sbx/${inst2.id.split(":")[2]}`)
        expect(podObj?.metadata?.annotations?.[BASE_SNAPSHOT_ANN]).toBe("snapshots/rb-base-2.tar.zst")
      }
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("rollbackInPlace returns null on image/arch mismatch or unreachable/old agent (C9.1 restores prior proxy session), and fails cleanly on S:failed, EOF, or 409", async () => {
    const h = await makeSharedProxyHarness()
    try {
      const manifests: Record<string, any> = {
        "snap-other-img": {
          version: 2,
          id: "snap-other-img",
          kind: "base",
          image: "123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-different-image",
          arch: "arm64",
          dataKey: "snapshots/snap-other-img.tar.zst",
          compression: "zstd",
          sizeBytes: 512,
          createdAt: "2026-12-09T00:00:00Z",
        },
        "snap-other-arch": {
          version: 2,
          id: "snap-other-arch",
          kind: "base",
          image: h.imgUri,
          arch: "amd64",
          dataKey: "snapshots/snap-other-arch.tar.zst",
          compression: "zstd",
          sizeBytes: 512,
          createdAt: "2026-12-09T00:00:00Z",
        },
        "snap-same": {
          version: 2,
          id: "snap-same",
          kind: "base",
          image: h.imgUri,
          arch: "arm64",
          dataKey: "snapshots/snap-same.tar.zst",
          compression: "zstd",
          sizeBytes: 512,
          createdAt: "2026-12-09T00:00:00Z",
        },
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          for (const [id, m] of Object.entries(manifests)) {
            if (url.includes(`snapshots/${id}.json`)) {
              return { status: 200, headers: new Headers(), text: async () => JSON.stringify(m), body: null }
            }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
      const inst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-rb-fb",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/init",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(inst.streamBoot!("", () => {}))
      const initialSnapPut = h.proxyCalls.filter((c) => c.op === "put" && c.target.port === 8081).at(-1)!

      const rbReq = (snapId: string) => ({
        snapshotId: s3SnapshotId(snapId),
        spec: { env: {}, sidecars: [], egress: [] },
        getCompactBundle: async () => "H4sIAAAAAAAA/rb",
      })

      // 1. Base image mismatch -> returns null without touching agent or proxy
      const rbCallsBefore = h.agentCalls.filter((c) => c.op === "rollbackStream").length
      expect(await Effect.runPromise(inst.rollbackInPlace!(rbReq("snap-other-img")))).toBeNull()
      // 2. Arch mismatch -> returns null
      expect(await Effect.runPromise(inst.rollbackInPlace!(rbReq("snap-other-arch")))).toBeNull()
      expect(h.agentCalls.filter((c) => c.op === "rollbackStream").length).toBe(rbCallsBefore)

      // 3. Agent unreachable -> returns null (clean fallback) & C9.1 restores original snapshot-proxy token!
      const proxyBefore404 = h.proxyCalls.length
      h.rollbackHandlers.push(async () => {
        throw new AgentUnavailableError("gateway unreachable")
      })
      expect(await Effect.runPromise(inst.rollbackInPlace!(rbReq("snap-same")))).toBeNull()
      const restorePut1 = h.proxyCalls.slice(proxyBefore404).filter((c) => c.op === "put" && c.target.port === 8081).at(-1)!
      expect(restorePut1.body.token).toBe(initialSnapPut.body.token)

      // 4. Old agent without /v1/rollback (HTTP 404) -> returns null (clean fallback) & C9.1 restores original token!
      const proxyBeforeOld = h.proxyCalls.length
      h.rollbackHandlers.push(async () => {
        throw new AgentRequestError("not found", 404, "not found")
      })
      expect(await Effect.runPromise(inst.rollbackInPlace!(rbReq("snap-same")))).toBeNull()
      const restorePut2 = h.proxyCalls.slice(proxyBeforeOld).filter((c) => c.op === "put" && c.target.port === 8081).at(-1)!
      expect(restorePut2.body.token).toBe(initialSnapPut.body.token)

      // 5. S:failed:* -> fails with SbxError so engine terminates damaged pod and wakes cleanly
      h.rollbackHandlers.push(async (_t, _p, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine?.("S:restoring")
          onLine?.("S:failed: rollback: disk full")
        })(),
      }))
      const failedExit = await Effect.runPromiseExit(inst.rollbackInPlace!(rbReq("snap-same")))
      expect(Exit.isFailure(failedExit)).toBe(true)
      if (Exit.isFailure(failedExit)) expect(Cause.pretty(failedExit.cause)).toContain("rollback: disk full")

      // 6. Unexpected EOF before S:ready -> fails with SbxError
      h.rollbackHandlers.push(async (_t, _p, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine?.("S:restoring")
        })(),
      }))
      const eofExit = await Effect.runPromiseExit(inst.rollbackInPlace!(rbReq("snap-same")))
      expect(Exit.isFailure(eofExit)).toBe(true)
      if (Exit.isFailure(eofExit)) expect(Cause.pretty(eofExit.cause)).toContain("stream ended before ready")

      // 7. HTTP 409 conflict -> fails with SbxError & restores previous proxy session
      h.rollbackHandlers.push(async () => ({ status: 409, topology: "direct" }))
      const conflictExit = await Effect.runPromiseExit(inst.rollbackInPlace!(rbReq("snap-same")))
      expect(Exit.isFailure(conflictExit)).toBe(true)
      if (Exit.isFailure(conflictExit)) expect(Cause.pretty(conflictExit.cause)).toContain("409")

      // 8. PR #68 Thread #5 (fresh process / empty session maps):
      //    a) HTTP 409 MUST NOT call deleteSession on live proxies when prev*Session is undefined!
      //    b) HTTP 403 MUST NOT invalidate/re-fetch secrets; HTTP 401 refreshes once!
      //    c) !nodePayload (edge/egress disabled) MUST await node-proxy deleteSession even when prevNodeSession is undefined, ignoring 404!
      const freshDef = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const freshService = await Effect.runPromise(
        Effect.gen(function* () {
          return yield* SandboxProvider
        }).pipe(Effect.provide(freshDef.layer)),
      )
      const freshInst = (await Effect.runPromise(freshService.find(inst.id)))!

      const proxyCountBefore409 = h.proxyCalls.length
      h.rollbackHandlers.push(async () => ({ status: 409, topology: "direct" }))
      const freshConflictExit = await Effect.runPromiseExit(freshInst.rollbackInPlace!(rbReq("snap-same")))
      expect(Exit.isFailure(freshConflictExit)).toBe(true)
      expect(h.proxyCalls.slice(proxyCountBefore409).filter((c) => c.op === "delete")).toHaveLength(0)

      const secGetsBefore403 = h.k8sLog.filter((l) => l.method === "GET" && l.plural === "secrets").length
      h.rollbackHandlers.push(async () => {
        throw new AgentRequestError("forbidden", 403, "forbidden")
      })
      expect(await Effect.runPromise(freshInst.rollbackInPlace!(rbReq("snap-same")))).toBeNull()
      const secGetsAfter403 = h.k8sLog.filter((l) => l.method === "GET" && l.plural === "secrets").length
      expect(secGetsAfter403).toBe(secGetsBefore403)

      h.rollbackHandlers.push(async () => {
        throw new AgentRequestError("unauthorized", 401, "unauthorized")
      })
      expect(await Effect.runPromise(freshInst.rollbackInPlace!(rbReq("snap-same")))).toBeNull()
      const secGetsAfter401 = h.k8sLog.filter((l) => l.method === "GET" && l.plural === "secrets").length
      expect(secGetsAfter401).toBeGreaterThan(secGetsAfter403)

      // Fresh-process rollback with !nodePayload awaits node-proxy deleteSession and ignores 404
      const origDeleteSession = (h.transport.sharedProxyClient as any).deleteSession
      let deleteResolved = false
      ;(h.transport.sharedProxyClient as any).deleteSession = async (target: SharedProxyTarget, sessionId: string) => {
        await Bun.sleep(15)
        h.proxyCalls.push({ op: "delete", target, sessionId })
        deleteResolved = true
        throw new SharedProxyError("not found", 404, "not found", "direct")
      }
      try {
        const proxyCountBeforeDel = h.proxyCalls.length
        const okRes = await Effect.runPromise(freshInst.rollbackInPlace!(rbReq("snap-same")))
        expect(okRes).toEqual({ restored: true })
        const freshRbCall = h.agentCalls.filter((c) => c.op === "rollbackStream").at(-1)!
        expect(freshRbCall.target.gatewayPodIp).toBe("10.77.9.11")
        expect(deleteResolved).toBe(true)
        const delCalls = h.proxyCalls.slice(proxyCountBeforeDel).filter((c) => c.op === "delete" && c.target.port === 8445)
        expect(delCalls.length).toBe(1)
      } finally {
        ;(h.transport.sharedProxyClient as any).deleteSession = origDeleteSession
      }

      // Fresh process with scheduler knowing nodeInternalIp (empty proxy cache) still discovers node-proxy gatewayPodIp!
      const schedOnlyNodeIpReg = new NitroSchedulerRegistry()
      const rbClusterKey = `us-west-2:${h.clusterName}:sbx`
      schedOnlyNodeIpReg.updateSnapshot(
        rbClusterKey,
        [h.objects.get("nodes//node-w2")!],
        [h.objects.get(`pods/sbx/${inst.id.split(":")[2]}`)!],
      )
      setInProcessNitroScheduler(schedOnlyNodeIpReg)
      try {
        const nodeIpDef = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
        const nodeIpSvc = await Effect.runPromise(
          Effect.gen(function* () {
            return yield* SandboxProvider
          }).pipe(Effect.provide(nodeIpDef.layer)),
        )
        const nodeIpInst = (await Effect.runPromise(nodeIpSvc.find(inst.id)))!
        const okRes2 = await Effect.runPromise(nodeIpInst.rollbackInPlace!(rbReq("snap-same")))
        expect(okRes2).toEqual({ restored: true })
        const refreshedRb = h.agentCalls.filter((c) => c.op === "rollbackStream").at(-1)!
        expect(refreshedRb.target.gatewayPodIp).toBe("10.77.9.11")
        expect(refreshedRb.target.nodeInternalIp).toBe("10.0.2.10")
      } finally {
        setInProcessNitroScheduler(null)
        schedOnlyNodeIpReg.stop()
      }
    } finally {
      h.cleanup()
    }
  })

  test("PR #68 Thread #6: cluster peer fallback respects explicit null from sched.findPeerBlobHost and filters standalone candidates by AZ/Ready/schedulable", async () => {
    const h = await makeSharedProxyHarness()
    const reg = new NitroSchedulerRegistry()
    try {
      const targetKey = "snapshots/base-peer.tar.zst"
      const mkNode = (name: string, ip: string, zone: string, opts: { ready?: boolean; unschedulable?: boolean } = {}) => ({
        apiVersion: "v1",
        kind: "Node",
        metadata: { name, labels: { "kubernetes.io/arch": "arm64", "topology.kubernetes.io/zone": zone } },
        ...(opts.unschedulable ? { spec: { unschedulable: true } } : {}),
        status: {
          addresses: [{ type: "InternalIP", address: ip }],
          allocatable: { cpu: "8", memory: "16Gi", pods: "110" },
          conditions: [{ type: "Ready", status: opts.ready === false ? "False" : "True" }],
        },
      })
      const mkCachePod = (nodeName: string, ip: string) => ({
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: `sbx-blob-cache-${nodeName}`,
          namespace: "sbx",
          uid: `uid-bc-${nodeName}`,
          labels: { "sbxctl.dev/app": "sbx", "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName, containers: [{ name: "blob-cache", image: "bc:1" }] },
        status: {
          phase: "Running",
          podIP: ip,
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })
      const mkAnnotatedPod = (name: string, nodeName: string) => ({
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          annotations: { [BASE_SNAPSHOT_ANN]: targetKey },
        },
        spec: { nodeName, containers: [{ name: "sandbox", image: h.imgUri }] },
        status: {
          phase: "Running",
          podIP: "10.77.9.9",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      })

      const extraNodes = [
        mkNode("node-w2", "10.0.0.2", "us-west-2a"),
        mkNode("node-azb", "10.0.1.2", "us-west-2b"),
        mkNode("node-unsched", "10.0.2.2", "us-west-2a", { unschedulable: true }),
        mkNode("node-notready", "10.0.3.2", "us-west-2a", { ready: false }),
        mkNode("node-good", "10.0.4.2", "us-west-2a"),
      ]
      for (const n of extraNodes) h.objects.set(`nodes//${n.metadata.name}`, n)
      h.objects.set("pods/sbx/sbx-blob-cache-node-azb", mkCachePod("node-azb", "10.77.11.2"))
      h.objects.set("pods/sbx/sbx-blob-cache-node-unsched", mkCachePod("node-unsched", "10.77.12.2"))
      h.objects.set("pods/sbx/sbx-blob-cache-node-notready", mkCachePod("node-notready", "10.77.13.2"))
      h.objects.set("pods/sbx/sbx-blob-cache-node-good", mkCachePod("node-good", "10.77.14.2"))
      h.objects.set("pods/sbx/peer-holder-azb", mkAnnotatedPod("peer-holder-azb", "node-azb"))
      h.objects.set("pods/sbx/peer-holder-unsched", mkAnnotatedPod("peer-holder-unsched", "node-unsched"))
      h.objects.set("pods/sbx/peer-holder-notready", mkAnnotatedPod("peer-holder-notready", "node-notready"))
      h.objects.set("pods/sbx/peer-holder-good", mkAnnotatedPod("peer-holder-good", "node-good"))

      const origFetch = h.transport.fetch!
      const manifest = {
        version: 2,
        id: "base-peer",
        kind: "base",
        image: h.imgUri,
        arch: "arm64",
        dataKey: targetKey,
        compression: "zstd",
        sizeBytes: 1024,
        createdAt: "2026-12-09T00:00:00Z",
      }
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          if (url.includes("snapshots/base-peer.json")) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(manifest), body: null }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // 1. With scheduler whose findPeerBlobHost explicitly returns null -> NO fallback to clusterFetchPods!
      ;(reg as any).findPeerBlobHost = () => null
      setInProcessNitroScheduler(reg)
      const instNull = await Effect.runPromise(
        service.create(
          {
            name: "sbx-peer-null",
            image: { snapshot: s3SnapshotId("base-peer") },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/init",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(instNull.streamBoot!("", () => {}))
      const nullDirect = JSON.parse(
        String(h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!.payload.directRestoreJson),
      ) as Record<string, any>
      expect(nullDirect.base.peerUrl).toBeUndefined()

      // 2. Without scheduler (standalone fallback): filters out azb, unsched, notready and selects node-good!
      setInProcessNitroScheduler(null)
      const instOk = await Effect.runPromise(
        service.create(
          {
            name: "sbx-peer-ok",
            image: { snapshot: s3SnapshotId("base-peer") },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/init",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(instOk.streamBoot!("", () => {}))
      const okDirect = JSON.parse(
        String(h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!.payload.directRestoreJson),
      ) as Record<string, any>
      expect(okDirect.base.peerUrl).toContain("http://10.77.14.2:8081/")

      // 3. With ONLY ineligible peers left (remove node-good) -> standalone fallback produces NO peerUrl
      h.objects.delete("pods/sbx/peer-holder-good")
      h.objects.delete("pods/sbx/sbx-blob-cache-node-good")
      const instNone = await Effect.runPromise(
        service.create(
          {
            name: "sbx-peer-none",
            image: { snapshot: s3SnapshotId("base-peer") },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: { env: {}, sidecars: [], egress: [] },
            getCompactBundle: async () => "H4sIAAAAAAAA/init",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(instNone.streamBoot!("", () => {}))
      const noneDirect = JSON.parse(
        String(h.agentCalls.filter((c) => c.op === "claimStream").at(-1)!.payload.directRestoreJson),
      ) as Record<string, any>
      expect(noneDirect.base.peerUrl).toBeUndefined()
    } finally {
      setInProcessNitroScheduler(null)
      reg.stop()
      h.cleanup()
    }
  })

  test("preserves shared-proxy cold-agent mode when cluster scales from 0 nodes (no running DaemonSet pods yet)", async () => {
    const h = await makeSharedProxyHarness()
    try {
      setInProcessNitroScheduler(null)
      // Simulate scale-from-zero cluster with shared proxies in sbx-system: save DaemonSet/Node templates, then clear them.
      const savedNode = structuredClone(h.objects.get("nodes//node-w2")!)
      const savedNp = structuredClone(h.objects.get("pods/sbx/sbx-node-proxy-node-w2")!)
      const savedSp = structuredClone(h.objects.get("pods/sbx/sbx-snapshot-proxy-node-w2")!)
      const savedBc = structuredClone(h.objects.get("pods/sbx/sbx-blob-cache-node-w2")!)
      savedNp.metadata.namespace = "sbx-system"
      savedSp.metadata.namespace = "sbx-system"
      savedBc.metadata.namespace = "sbx-system"

      h.objects.delete("nodes//node-w2")
      h.objects.delete("pods/sbx/sbx-node-proxy-node-w2")
      h.objects.delete("pods/sbx/sbx-snapshot-proxy-node-w2")
      h.objects.delete("pods/sbx/sbx-blob-cache-node-w2")

      // Move shared secrets & services into sbx-system and ensure legacy sbx-snapshot ServiceAccount is absent.
      h.objects.set("namespaces//sbx-system", { apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx-system" } })
      for (const secName of ["sbx-node-proxy-auth", "sbx-agent-master", "sbx-blob-cache-auth"]) {
        const obj = h.objects.get(`secrets/sbx/${secName}`)
        if (obj) {
          h.objects.delete(`secrets/sbx/${secName}`)
          obj.metadata.namespace = "sbx-system"
          h.objects.set(`secrets/sbx-system/${secName}`, obj)
        }
      }
      for (const svcName of ["sbx-snapshot", "sbx-edge", "sbx-egress", "sbx-blob-cache"]) {
        const obj = h.objects.get(`services/sbx/${svcName}`)
        if (obj) {
          h.objects.delete(`services/sbx/${svcName}`)
          obj.metadata.namespace = "sbx-system"
          h.objects.set(`services/sbx-system/${svcName}`, obj)
        }
      }

      const postedPodNames: string[] = []
      let postedSharedAnn: string | undefined
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        fetch: async (url, init) => {
          const parsedUrl = new URL(url)
          if (parsedUrl.pathname === "/api/v1/namespaces/sbx-system" && (!init?.method || init.method === "GET")) {
            return Response.json({ apiVersion: "v1", kind: "Namespace", metadata: { name: "sbx-system" } }) as any
          }
          if (init?.method === "POST" && parsedUrl.pathname === "/api/v1/namespaces/sbx/pods") {
            const parsed = JSON.parse(String(init.body ?? "{}")) as Record<string, any>
            const pName = String(parsed.metadata?.name ?? "")
            postedPodNames.push(pName)
            postedSharedAnn = parsed.metadata?.annotations?.[SHARED_PROXY_ANN]
            // Simulate Karpenter bringing node-w2 and its sbx-system DaemonSet pods online once sandbox Pod is created.
            h.objects.set("nodes//node-w2", savedNode)
            h.objects.set("pods/sbx-system/sbx-node-proxy-node-w2", savedNp)
            h.objects.set("pods/sbx-system/sbx-snapshot-proxy-node-w2", savedSp)
            h.objects.set("pods/sbx-system/sbx-blob-cache-node-w2", savedBc)
          }
          return origFetch(url, init)
        },
      }
      h.claimHandlers.push(async (_target, _payload, onLine) => ({
        status: 200,
        topology: "direct",
        done: (async () => {
          onLine("S:booting")
          onLine("S:ready")
        })(),
      }))

      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      const inst = await Effect.runPromise(
        service.create(
          {
            name: "zero-node",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/init",
          },
          { announceBuild: () => {} },
        ),
      )
      await Effect.runPromise(inst.streamBoot!("", () => {}))

      expect(postedPodNames).toEqual(["zero-node"])
      expect(postedSharedAnn).toBe("1")
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8081 && c.target.namespace === "sbx-system")).toBe(true)
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8445 && c.target.namespace === "sbx-system")).toBe(true)
    } finally {
      setInProcessNitroScheduler(null)
      h.cleanup()
    }
  })

  test("AgentClient.claimWithSession & tryClaimStandbyViaAgent: autoStart fresh boot, restore deferred start, 404 fallback, and cross-node tunnel guard", async () => {
    const h = await makeSharedProxyHarness({ deferPatch: true })
    const reg = new NitroSchedulerRegistry()
    setInProcessNitroScheduler(reg)
    try {
      const mkStandby = (name: string, ip: string, nonce: string, nodeName = "node-w2") => ({
        kind: "Pod",
        metadata: {
          name,
          namespace: "sbx",
          uid: `uid-${name}`,
          resourceVersion: "100",
          creationTimestamp: new Date().toISOString(),
          labels: {
            "sbxctl.dev/app": "sbx",
            "sbxctl.dev/role": "standby",
            "sbxctl.dev/image-hash": h.imgHash,
            "sbxctl.dev/arch": "arm64",
            "sbxctl.dev/cpu": "2",
            "sbxctl.dev/mem": "4096",
            "sbxctl.dev/disk-gib": "30",
            "sbxctl.dev/standby-cfg": h.runtimeCfgHash,
          },
          annotations: {
            "sbxctl.dev/expires": new Date(Date.now() + 300_000).toISOString(),
            [AGENT_NONCE_ANN]: nonce,
          },
        },
        spec: { activeDeadlineSeconds: 90000, nodeName },
        status: { phase: "Running", podIP: ip, containerStatuses: [{ ready: true, state: { running: {} } }] },
      })

      const gwRequests: Array<{ path: string; body: any; headers: Record<string, string> }> = []
      type GwMockHandler = (path: string, body: any, headers: Record<string, string>) => Response
      const gwQueue: GwMockHandler[] = []
      const realClient = new AgentClient({
        gatewayHmacKey: h.shared.agentMasterKey,
        tcpProbe: async () => true,
        fetch: async (input, init) => {
          const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url)
          const path = `${url.pathname}${url.search}`
          const hdrs = Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]))
          const parsedBody = init?.body ? JSON.parse(String(init.body)) : null
          gwRequests.push({ path, body: parsedBody, headers: hdrs })
          const handler = gwQueue.shift()
          if (handler) return handler(path, parsedBody, hdrs)
          return new Response(JSON.stringify({ ok: true }), { status: 200 })
        },
      })

      let failSnapPutOnce = false
      const baseProxyClient = h.transport.sharedProxyClient!
      const wrappedProxyClient: SharedProxyClient = {
        ...baseProxyClient,
        putSession: async (target, sessionId, payload) => {
          if (failSnapPutOnce && target.port === 8081) {
            failSnapPutOnce = false
            throw new SharedProxyError("snap fail", 500, "err", "direct")
          }
          return baseProxyClient.putSession(target, sessionId, payload)
        },
      } as SharedProxyClient

      const restoreSnapId = "snap-cs-restore-1"
      const restoreManifest = {
        version: 2,
        kind: "delta",
        id: restoreSnapId,
        image: h.imgUri,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/cs-delta.tar.zst",
        sizeBytes: 1024,
        base: { id: "base-cs-1", dataKey: "snapshots/cs-base.tar.zst", compression: "zstd", sizeBytes: 4096 },
        createdAt: new Date().toISOString(),
      }
      const origFetch = h.transport.fetch!
      const transport: NitroTransport = {
        ...h.transport,
        sharedProxyClient: wrappedProxyClient,
        agentClient: realClient,
        fetch: async (url, init) => {
          if (url.includes(`snapshots/${restoreSnapId}.json`)) {
            return { status: 200, headers: new Headers(), text: async () => JSON.stringify(restoreManifest), body: null }
          }
          return origFetch(url, init)
        },
      }
      const def = nitroWith({ region: "us-west-2", cluster: h.clusterName }, { transport })
      const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))

      // 1a. Fresh boot (autoStart: true): uses claimWithSession, signs matching X-Sbx-Timestamp for both keys,
      //     skips :8445 PUT and skips /v1/start, populates activeNodeSessions (admitEdgePerson + terminate DELETE).
      h.objects.set("pods/sbx/warm-cs-1", mkStandby("warm-cs-1", "10.77.2.230", "nonce-cs-1"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-cs-1")!)
      await Bun.sleep(10)

      gwQueue.push((path, body, hdrs) => {
        const ts = Number(hdrs["x-sbx-timestamp"])
        expect(hdrs["x-sbx-signature"]).toBe(signSbxAdminRequest(h.shared.agentMasterKey, "POST", path, JSON.stringify(body), ts)["X-Sbx-Signature"])
        expect(hdrs["x-sbx-admin-signature"]).toBe(signSbxAdminRequest(h.shared.adminKey, "POST", path, JSON.stringify(body), ts)["X-Sbx-Signature"])
        expect(body.autoStart).toBe(true)
        expect(body.claim.deferStart).toBe(true)
        expect(body.session.podIp).toBe("10.77.2.230")
        return new Response("S:booting\nS:ready\n", {
          status: 200,
          headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" },
        })
      })

      h.proxyCalls.length = 0
      gwRequests.length = 0
      const fresh = await Effect.runPromise(
        service.create(
          {
            name: "sbx-cs-fresh",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/cs1",
          },
          { announceBuild: () => {} },
        ),
      )
      expect((await Effect.runPromise(fresh.streamBoot!("", () => {}))).ok).toBe(true)
      expect(gwRequests.map((r) => r.path)).toEqual(["/pods/10.77.2.230/v1/claim-session?stream=1"])
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8081)).toBe(true)
      expect(h.proxyCalls.some((c) => c.op === "put" && c.target.port === 8445)).toBe(false)

      await Effect.runPromise(fresh.admitEdgePerson!("alice", { token: "ghp_alice", login: "alice" }))
      expect(h.proxyCalls.some((c) => c.op === "patchPerson" && c.target.port === 8445 && c.person === "alice")).toBe(true)

      h.releasePatch()
      h.proxyCalls.length = 0
      await Effect.runPromise(fresh.terminate)
      expect(h.proxyCalls.filter((c) => c.op === "delete").map((c) => c.target.port).sort()).toEqual([8081, 8445])

      // 1b. Fresh boot with :8081 putSession failure still rejects streamBoot & cleans up pod + :8445 session cleanly!
      h.objects.set("pods/sbx/warm-cs-fail8081", mkStandby("warm-cs-fail8081", "10.77.2.231", "nonce-cs-f"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-cs-fail8081")!)
      await Bun.sleep(10)
      failSnapPutOnce = true
      gwQueue.push(() =>
        new Response("S:booting\nS:ready\n", {
          status: 200,
          headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" },
        }),
      )
      gwRequests.length = 0
      h.proxyCalls.length = 0
      const failInst = await Effect.runPromise(
        service.create(
          {
            name: "sbx-cs-fail8081",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/csfail",
          },
          { announceBuild: () => {} },
        ),
      )
      await expect(Effect.runPromise(failInst.streamBoot!("", () => {}))).rejects.toThrow(/snap fail/)
      expect(h.objects.has("pods/sbx/warm-cs-fail8081")).toBe(false)
      expect(h.proxyCalls.some((c) => c.op === "delete" && c.target.port === 8445)).toBe(true)
      expect(gwRequests.some((r) => r.path.endsWith("/abort-claim"))).toBe(false)

      // 2. Restore boot (autoStart: false): registers :8081 AFTER claimWithSession, THEN calls POST /v1/start!
      h.objects.set("pods/sbx/warm-cs-restore", mkStandby("warm-cs-restore", "10.77.2.232", "nonce-cs-r"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-cs-restore")!)
      await Bun.sleep(10)
      h.orderEvents.length = 0
      gwRequests.length = 0
      h.proxyCalls.length = 0
      gwQueue.push((_path, body) => {
        expect(body.autoStart).toBe(false)
        h.orderEvents.push("gw:claim-session")
        return new Response("S:ready\n", {
          status: 200,
          headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "0" },
        })
      })
      gwQueue.push((path) => {
        expect(path).toBe("/pods/10.77.2.232/v1/start")
        h.orderEvents.push("gw:start")
        return new Response("{}", { status: 200 })
      })
      const restored = await Effect.runPromise(
        service.create(
          {
            name: "sbx-cs-restore",
            image: { snapshot: s3SnapshotId(restoreSnapId) },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/csrestore",
          },
          { announceBuild: () => {} },
        ),
      )
      expect((await Effect.runPromise(restored.streamBoot!("", () => {}))).ok).toBe(true)
      expect(h.orderEvents.slice(0, 3)).toEqual(["gw:claim-session", "proxy:put:8081", "gw:start"])
      await Effect.runPromise(restored.terminate)

      // 3. 404 fallback + 5-min claimSessionUnsupported cache + resetTopology
      h.objects.set("pods/sbx/warm-cs-404a", mkStandby("warm-cs-404a", "10.77.2.233", "nonce-cs-4a"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-cs-404a")!)
      await Bun.sleep(10)
      gwRequests.length = 0
      h.proxyCalls.length = 0
      gwQueue.push(() => new Response('{"error":"not found"}', { status: 404 }))
      gwQueue.push(() => new Response("S:ready\n", { status: 200 }))
      gwQueue.push(() => new Response("{}", { status: 200 }))
      const fb1 = await Effect.runPromise(
        service.create(
          {
            name: "sbx-cs-404a",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/cs404a",
          },
          { announceBuild: () => {} },
        ),
      )
      expect((await Effect.runPromise(fb1.streamBoot!("", () => {}))).ok).toBe(true)
      expect(gwRequests.map((r) => r.path)).toEqual([
        "/pods/10.77.2.233/v1/claim-session?stream=1",
        "/pods/10.77.2.233/v1/claim?stream=1",
        "/pods/10.77.2.233/v1/start",
      ])
      expect(h.proxyCalls.filter((c) => c.op === "put").map((c) => c.target.port).sort()).toEqual([8081, 8445])
      await Effect.runPromise(fb1.terminate)

      // Cached 404 skips claim-session until resetTopology
      h.objects.set("pods/sbx/warm-cs-404b", mkStandby("warm-cs-404b", "10.77.2.234", "nonce-cs-4b"))
      h.emitPodWatchEvent("ADDED", h.objects.get("pods/sbx/warm-cs-404b")!)
      await Bun.sleep(10)
      gwRequests.length = 0
      gwQueue.push(() => new Response("S:ready\n", { status: 200 }))
      gwQueue.push(() => new Response("{}", { status: 200 }))
      const fb2 = await Effect.runPromise(
        service.create(
          {
            name: "sbx-cs-404b",
            image: { spec: IMAGE },
            cpu: 2,
            memoryMiB: 4096,
            timeoutSeconds: 3600,
            command: ["sleep", "infinity"],
            spec: h.fullEdgeEgressSpec,
            getCompactBundle: async () => "H4sIAAAAAAAA/cs404b",
          },
          { announceBuild: () => {} },
        ),
      )
      expect((await Effect.runPromise(fb2.streamBoot!("", () => {}))).ok).toBe(true)
      expect(gwRequests.map((r) => r.path)).toEqual(["/pods/10.77.2.234/v1/claim?stream=1", "/pods/10.77.2.234/v1/start"])
      realClient.resetTopology(`us-west-2:${h.clusterName}:sbx`)
      await Effect.runPromise(fb2.terminate)

      // 4. Cross-node Topology B tunnel guard returns 404 without sending request or poisoning cache
      const tunnelFetches: string[] = []
      const tunnelClient = new AgentClient({
        gatewayHmacKey: "gw-key",
        tcpProbe: async () => false,
        portForwardFn: async () => ({ localPort: 45123 }),
        fetch: async (input) => {
          const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url)
          tunnelFetches.push(`${url.pathname}${url.search}`)
          return new Response("S:ready\n", {
            status: 200,
            headers: { "X-Sbx-Session-Registered": "1", "X-Sbx-Agent-Started": "1" },
          })
        },
      })
      // Prime tunnel to `np-wrong`
      await tunnelClient.health({ clusterKey: "c-tun", podIp: "10.0.1.10", podToken: "t", gatewayPodName: "np-wrong" })
      tunnelFetches.length = 0
      const crossRes = await tunnelClient.claimWithSession(
        { clusterKey: "c-tun", podIp: "10.0.2.10", podToken: "t", gatewayPodName: "np-wrong" },
        {
          claim: { diskMode: "ephemeral" },
          sessionId: "s-cross",
          session: { podIp: "10.0.2.10" },
          adminKey: "adm-key",
          expectedGatewayPodName: "np-right",
          autoStart: true,
        },
      )
      expect(crossRes).toEqual({ status: 404, topology: "tunnel" })
      expect(tunnelFetches).toEqual([])
      // Subsequent matching tunnel STILL invokes claim-session (cache was not poisoned)
      const okTunRes = await tunnelClient.claimWithSession(
        { clusterKey: "c-tun", podIp: "10.0.1.10", podToken: "t", gatewayPodName: "np-wrong" },
        {
          claim: { diskMode: "ephemeral" },
          sessionId: "s-match",
          session: { podIp: "10.0.1.10" },
          adminKey: "adm-key",
          expectedGatewayPodName: "np-wrong",
          autoStart: true,
        },
      )
      expect(okTunRes.status).toBe(200)
      expect(tunnelFetches).toEqual(["/pods/10.0.1.10/v1/claim-session?stream=1"])
      tunnelClient.close()
    } finally {
      setInProcessNitroScheduler(null)
      h.cleanup()
    }
  })
})
