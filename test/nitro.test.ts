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
import { generateEphemeralCa } from "../src/providers/nitro/aws.ts"
import { createCluster } from "../src/providers/nitro/cluster.ts"
import { createImageBuilder } from "../src/providers/nitro/images.ts"
import { dockerfileOf, imageHash, nitro, nitroWith, overlayId, parseOverlayId, resolveNitroOptions, s3SnapshotId, type NitroOptions } from "../src/providers/nitro/index.ts"
import { createReservations, HOLD_COMMAND, reserveCommands } from "../src/providers/nitro/reserve.ts"
import {
  BASE_SNAPSHOT_ANN,
  buildLocalityNodeAffinity,
  NitroSchedulerRegistry,
  OVERLAY_ANN,
  parseCpuMilli,
  parseMemoryMiB,
  rankNodes,
  rankStandbyCandidates,
  startNitroSchedulerServer,
} from "../src/providers/nitro/scheduler.ts"
import { defaultNitroTransport, type NitroTransport } from "../src/providers/nitro/types.ts"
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
      spawnSync("python3", ["-c", 'import os,sys; os.setxattr(sys.argv[1],"user.overlay.opaque",b"y"); os.setxattr(sys.argv[2],"user.overlay.whiteout",b"y")', join(disk, "upper", "opaq"), wo])

      const stage = join(dir, "stage")
      runPy(["merge", "--disk", disk, "--dest", stage, "--opaque-xattr", "user.overlay.opaque", "--whiteout-xattr", "user.overlay.whiteout"])
      expect(readFileSync(join(stage, "upper", "etc", "conf"), "utf8")).toBe("v1")
      expect(readlinkSync(join(stage, "upper", "etc", "link"))).toBe("/etc/conf")
      expect(existsSync(join(stage, "upper", "opaq", "stale"))).toBe(false)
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

  const waitReadyFile = async (readyFile: string) => {
    for (const deadline = Date.now() + 10_000; Date.now() < deadline; ) {
      try {
        const text = await Bun.file(readyFile).text()
        if (text.trim()) return Number(text.trim())
      } catch {}
      await Bun.sleep(50)
    }
    throw new Error(`timeout waiting for ${readyFile}`)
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
      const port = await waitReadyFile(readyFile)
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
      expect(restoreRes.status).toBe(0)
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
      proc.kill("SIGTERM")
      await new Promise((r) => proc.once("exit", r))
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
    writeFileSync(cacheCfg, JSON.stringify({ listen: "127.0.0.1", port: 0, cache_dir: cacheDir, max_bytes: 2 * 1024 * 1024, hmac_key_file: cacheKeyFile, ready_file: cacheReady }))

    const cacheProc = spawn("python3", [BLOB_CACHE_PY, cacheCfg], { stdio: ["ignore", "pipe", "pipe"] })
    let cacheOut = ""
    let cacheErr = ""
    cacheProc.stdout.on("data", (d) => (cacheOut += String(d)))
    cacheProc.stderr.on("data", (d) => (cacheErr += String(d)))

    let snapProc: ReturnType<typeof spawn> | null = null
    let snapOut = ""
    let snapErr = ""
    try {
      const cachePort = await waitReadyFile(cacheReady)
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
      const snapPort = await waitReadyFile(snapReady)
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
      cacheProc.kill("SIGTERM")
      await new Promise((r) => cacheProc.once("exit", r))
      if (snapProc) {
        snapProc.kill("SIGTERM")
        await new Promise((r) => snapProc!.once("exit", r))
      }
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
    const proc = spawn("python3", [BLOB_CACHE_PY, cfg], { stdio: ["ignore", "pipe", "pipe"] })
    let errOut = ""
    proc.stderr.on("data", (d) => (errOut += String(d)))

    const signUrl = (op: string, blobKey: string, exp: number, origin = "") => {
      const originHash = origin ? createHash("sha256").update(origin).digest("hex") : ""
      const sig = createHmac("sha256", key).update(`${op}\n${blobKey}\n${originHash}\n${exp}`).digest("hex")
      return { exp, sig }
    }

    try {
      const port = await waitReadyFile(ready)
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
      proc.kill("SIGTERM")
      await new Promise((r) => proc.once("exit", r))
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
    await new Promise((r) => setTimeout(r, 40))
    proc.kill("SIGTERM")
    const code = await new Promise<number | null>((resolveCode) => proc.once("exit", (c) => resolveCode(c)))
    expect(code).toBe(0)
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
          `mapfile -d '' -t standby_cmd < <(jq -j '.[] + "\\u0000"' ${JSON.stringify(join(cRun, "sbx-claim-command.json"))}); printf '%d|%s' "\${#standby_cmd[@]}" "\${standby_cmd[2]}"`,
        ],
        { encoding: "utf8" },
      )
      expect(parsedCmd.status).toBe(0)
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
        await new Promise((r) => setTimeout(r, 80))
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
        await new Promise((r) => setTimeout(r, 80))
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

    const cmNames = fake.names("configmap").filter((n) => n.startsWith("sbx-standby-cfg-"))
    expect(cmNames).toHaveLength(1)
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.metadata.labels["sbxctl.dev/role"]).toBe("standby")
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.spec.priorityClassName).toBeUndefined()
    expect(fake.the("pod", `warm-${warmJson.id}-1`)!.spec.containers[0].command).toEqual([
      "bash",
      "/run/sbx-standby-bin/launch.sh",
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

const { RESERVATION_KEY } = await import("../src/providers/nitro/types.ts")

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

describe("Nitro async image overlays", () => {
  const LAYER_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "layer.py")
  const SNAPSHOT_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "snapshot.py")
  const LAUNCH_SH = resolve(import.meta.dir, "../src/providers/nitro/guest/launch.sh")
  const hasPython = spawnSync("python3", ["--version"]).status === 0
  const runCmd = (cmd: string, args: string[], opts: { input?: string; env?: Record<string, string | undefined> } = {}) =>
    new Promise<{ status: number; stdout: string; stderr: string }>((resolveCmd) => {
      const child = spawn(cmd, args, { env: opts.env, stdio: [opts.input !== undefined ? "pipe" : "ignore", "pipe", "pipe"] })
      let out = ""
      let errOut = ""
      child.stdout!.on("data", (d) => (out += String(d)))
      child.stderr!.on("data", (d) => (errOut += String(d)))
      child.once("exit", (code) => resolveCmd({ status: code ?? 1, stdout: out, stderr: errOut }))
      if (opts.input !== undefined) child.stdin!.end(opts.input)
    })

  test("overlayId/parseOverlayId, CAPABILITIES, snapshotOverlay, and deleteSnapshot handle nitro:overlay: ids", async () => {
    expect(overlayId("ov-123")).toBe("nitro:overlay:ov-123")
    expect(parseOverlayId("nitro:overlay:ov-123")).toBe("ov-123")
    expect(parseOverlayId("nitro:s3:ov-123")).toBeNull()
    expect(parseOverlayId("nitro:overlay:bad/id")).toBeNull()

    const fake = fakeNitro()
    fake.newPodNodeName = "n-1"
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    fake.objects.set("node//n-1", {
      kind: "Node",
      metadata: { name: "n-1", labels: { "kubernetes.io/arch": "arm64" } },
      status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } },
    })
    const schedSrv = startNitroSchedulerServer()
    const prevUrl = process.env.SBX_NITRO_SCHEDULER_URL
    const prevTok = process.env.SBX_NITRO_SCHEDULER_TOKEN
    process.env.SBX_NITRO_SCHEDULER_URL = schedSrv.url
    process.env.SBX_NITRO_SCHEDULER_TOKEN = schedSrv.token
    try {
      const { service } = await makeService(REGION, fake)
      expect(service.capabilities.has("overlays")).toBe(true)

      const inst = await create(service, { name: "sbx-bake" })
      const snapId = await run(inst.snapshotOverlay!({ paths: ["/work", "/var/lib/sbx/baked"] }))
      const rawOvId = parseOverlayId(snapId)
      expect(rawOvId).toBeTruthy()
      const exec = fake.execs.find((e) => e.command.startsWith("--snapshot-overlay "))
      expect(exec?.command).toBe(`--snapshot-overlay ${rawOvId} /work /var/lib/sbx/baked`)

      const bucket = [...fake.s3Buckets.values()][0]!
      const manifest = JSON.parse(bucket.get(`snapshots/${rawOvId}.json`)!)
      expect(manifest).toMatchObject({ version: 2, kind: "overlay", id: rawOvId, dataKey: `snapshots/${rawOvId}.tar.zst` })
      expect(bucket.has(`snapshots/${rawOvId}.tar.zst`)).toBe(true)
      expect(schedSrv.registry.snapshotState("us-west-2:sbx:sbx")?.blobs["n-1"]).toContain(`snapshots/${rawOvId}.tar.zst`)

      await run(inst.terminate)
      await run(service.deleteSnapshot(snapId))
      expect(bucket.has(`snapshots/${rawOvId}.json`)).toBe(false)
      expect(bucket.has(`snapshots/${rawOvId}.tar.zst`)).toBe(false)
    } finally {
      if (prevUrl === undefined) delete process.env.SBX_NITRO_SCHEDULER_URL
      else process.env.SBX_NITRO_SCHEDULER_URL = prevUrl
      if (prevTok === undefined) delete process.env.SBX_NITRO_SCHEDULER_TOKEN
      else process.env.SBX_NITRO_SCHEDULER_TOKEN = prevTok
      schedSrv.stop()
    }
  })

  test("cluster.create wires overlay manifests, annotations, and 3-tier locality on fakeNitro", async () => {
    const fake = fakeNitro()
    const img = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
    const bucket = [...fake.s3Buckets.values()][0]!
    bucket.set(
      "snapshots/ov-app.json",
      JSON.stringify({
        version: 2,
        kind: "overlay",
        id: "ov-app",
        image: img,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/ov-app.tar.zst",
        sizeBytes: 42,
        createdAt: new Date().toISOString(),
      }),
    )
    bucket.set(
      "snapshots/not-ov.json",
      JSON.stringify({
        version: 2,
        kind: "base",
        id: "not-ov",
        image: img,
        arch: "arm64",
        compression: "zstd",
        dataKey: "snapshots/not-ov.tar.zst",
        sizeBytes: 10,
        createdAt: new Date().toISOString(),
      }),
    )

    const nodeObj = (name: string, withImg: boolean) => ({
      kind: "Node",
      metadata: { name, labels: { "kubernetes.io/arch": "arm64" } },
      status: {
        conditions: [{ type: "Ready", status: "True" }],
        allocatable: { cpu: "8", memory: "32Gi", pods: "110" },
        ...(withImg ? { images: [{ names: [img] }] } : {}),
      },
    })
    fake.objects.set("node//n-cold", nodeObj("n-cold", false))
    fake.objects.set("node//n-img", nodeObj("n-img", true))
    fake.objects.set("node//n-ov", nodeObj("n-ov", true))
    fake.objects.set("pod/sbx/prior-ov", {
      kind: "Pod",
      metadata: { name: "prior-ov", namespace: "sbx", annotations: { [OVERLAY_ANN]: "snapshots/ov-app.tar.zst" } },
      spec: { nodeName: "n-ov", containers: [{ name: "sandbox", resources: { requests: { cpu: "1", memory: "1Gi" } } }] },
      status: { phase: "Running" },
    })

    const schedSrv = startNitroSchedulerServer()
    const prevUrl = process.env.SBX_NITRO_SCHEDULER_URL
    const prevTok = process.env.SBX_NITRO_SCHEDULER_TOKEN
    process.env.SBX_NITRO_SCHEDULER_URL = schedSrv.url
    process.env.SBX_NITRO_SCHEDULER_TOKEN = schedSrv.token
    try {
      const { service } = await makeService(REGION, fake)
      await expect(run(service.create(request({ name: "sbx-bad-ov", overlay: "nitro:s3:bad" }), { announceBuild: () => {} }))).rejects.toThrow(
        "is not an overlay of the nitro provider",
      )
      await expect(run(service.create(request({ name: "sbx-missing-ov", overlay: "nitro:overlay:missing" }), { announceBuild: () => {} }))).rejects.toThrow(
        "overlay missing is gone from",
      )
      await expect(run(service.create(request({ name: "sbx-wrong-kind", overlay: "nitro:overlay:not-ov" }), { announceBuild: () => {} }))).rejects.toThrow(
        "is not an overlay (base)",
      )

      // Cold pod picks n-ov (Tier 1: image + overlay) over n-img (Tier 2: image) and n-cold (Tier 3).
      const cold = await create(service, { name: "sbx-cold-ov", overlay: "nitro:overlay:ov-app" })
      const coldPod = fake.the("pod", "sbx-cold-ov")!
      expect(coldPod.spec.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]?.preference?.matchExpressions?.[0]?.values).toEqual(["n-ov"])
      expect(coldPod.metadata.annotations?.[OVERLAY_ANN]).toBe("snapshots/ov-app.tar.zst")
      const cfgMap = fake.the("configmap", "sbx-cold-ov-cfg")!
      expect(JSON.parse(cfgMap.data["overlay.json"])).toEqual({ id: "ov-app", compression: "zstd", sizeBytes: 42 })
      const snapCfg = JSON.parse(fake.the("secret", "sbx-cold-ov-snapshot")!.stringData["config.json"])
      expect(snapCfg.restore_overlay).toEqual({ id: "ov-app", data_key: "snapshots/ov-app.tar.zst", compression: "zstd", size_bytes: 42 })
      expect(schedSrv.registry.snapshotState("us-west-2:sbx:sbx")?.blobs["n-ov"]).toContain("snapshots/ov-app.tar.zst")
      await run(cold.terminate)
    } finally {
      if (prevUrl === undefined) delete process.env.SBX_NITRO_SCHEDULER_URL
      else process.env.SBX_NITRO_SCHEDULER_URL = prevUrl
      if (prevTok === undefined) delete process.env.SBX_NITRO_SCHEDULER_TOKEN
      else process.env.SBX_NITRO_SCHEDULER_TOKEN = prevTok
      schedSrv.stop()
    }
  })

  test("cluster.create via TLS K8s API populates signed direct-overlay.json and claims overlay-local standby pod", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-overlay-k8s-"))
    const ca = generateEphemeralCa("overlay-k8s-ca")
    const req = spawnSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.key"), "-subj", "/CN=127.0.0.1"], { encoding: "utf8" })
    writeFileSync(join(dir, "ca.crt"), ca.caCert)
    writeFileSync(join(dir, "ca.key"), ca.caKey)
    writeFileSync(join(dir, "k.csr"), req.stdout)
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1\n")
    const signed = spawnSync("openssl", ["x509", "-req", "-in", join(dir, "k.csr"), "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", join(dir, "ext.cnf")], { encoding: "utf8" })

    const launchSh = readFileSync(LAUNCH_SH, "utf8")
    const layerPy = readFileSync(LAYER_PY, "utf8")
    const standbyCfgHash = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)
    const imgUri = `123456789012.dkr.ecr.us-west-2.amazonaws.com/sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`
    const imgHash = createHash("sha256").update(imgUri).digest("hex").slice(0, 16)

    const mkStandby = (name: string, nodeName: string) => ({
      kind: "Pod",
      metadata: {
        name,
        namespace: "sbx",
        resourceVersion: "5",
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
      spec: { activeDeadlineSeconds: 90000, nodeName },
      status: { phase: "Running", podIP: "10.0.0.21", startTime: new Date().toISOString(), containerStatuses: [{ state: { running: {} } }] },
    })

    const objects = new Map<string, Record<string, any>>([
      ["services/sbx/sbx-blob-cache", { kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" }, spec: { clusterIP: "172.20.8.8" } }],
      ["secrets/sbx/sbx-blob-cache-auth", { kind: "Secret", metadata: { name: "sbx-blob-cache-auth", namespace: "sbx" }, data: { token: Buffer.from("cache-hmac-secret").toString("base64") } }],
      ["nodes//n-cold", { kind: "Node", metadata: { name: "n-cold", labels: { "kubernetes.io/arch": "arm64" } }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" } } }],
      ["nodes//n-img", { kind: "Node", metadata: { name: "n-img", labels: { "kubernetes.io/arch": "arm64" } }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" }, images: [{ names: [imgUri] }] } }],
      ["nodes//n-ov", { kind: "Node", metadata: { name: "n-ov", labels: { "kubernetes.io/arch": "arm64" } }, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { cpu: "8", memory: "32Gi", pods: "110" }, images: [{ names: [imgUri] }] } }],
      [
        "pods/sbx/prior-ov",
        {
          kind: "Pod",
          metadata: { name: "prior-ov", namespace: "sbx", labels: {}, annotations: { [OVERLAY_ANN]: "snapshots/ov-app.tar.zst" } },
          spec: { nodeName: "n-ov", containers: [{ name: "sandbox", resources: { requests: { cpu: "1", memory: "1Gi" } } }] },
          status: { phase: "Running" },
        },
      ],
    ])
    let rv = 20
    let svcSeq = 10
    const execCalls: Array<{ pod: string; command: ReadonlyArray<string>; stdin?: string }> = []

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: signed.stdout, key: readFileSync(join(dir, "k.key"), "utf8") },
      async fetch(req) {
        const url = new URL(req.url)
        const parts = url.pathname.split("/").filter(Boolean)
        const apiV1 = parts[0] === "api" && parts[1] === "v1"
        const plural = apiV1 ? (parts[2] === "namespaces" ? parts[4] ?? "" : parts[2] ?? "") : ""
        const nsScoped = apiV1 && parts[2] === "namespaces"
        const name = apiV1 ? (nsScoped ? parts[5] : parts[3]) : undefined
        const keyPrefix = plural === "nodes" ? "nodes//" : `${plural}/sbx/`

        if (req.method === "GET" && url.searchParams.get("watch") === "true") {
          const field = url.searchParams.get("fieldSelector") ?? ""
          const targetName = field.startsWith("metadata.name=") ? field.slice("metadata.name=".length) : undefined
          const targetObj = targetName ? objects.get(`${keyPrefix}${targetName}`) : undefined
          return new Response(
            new ReadableStream({
              start(controller) {
                if (targetObj) controller.enqueue(new TextEncoder().encode(`${JSON.stringify({ type: "MODIFIED", object: targetObj })}\n`))
              },
            }),
            { status: 200 },
          )
        }
        if (req.method === "GET" && !name) {
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          const items = [...objects.entries()]
            .filter(([k, o]) => k.startsWith(keyPrefix) && sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv))
            .map(([, o]) => o)
          return Response.json({ kind: "List", metadata: { resourceVersion: String(rv) }, items })
        }
        if (req.method === "GET" && name) {
          const found = objects.get(`${keyPrefix}${name}`)
          return found ? Response.json(found) : Response.json({ status: "Failure", reason: "NotFound" }, 404)
        }
        if (req.method === "POST") {
          const obj = JSON.parse(await req.text()) as Record<string, any>
          const k = `${keyPrefix}${obj.metadata.name}`
          obj.metadata.resourceVersion = String(++rv)
          if (plural === "services") obj.spec.clusterIP = `172.20.9.${++svcSeq}`
          if (plural === "pods") obj.status = { phase: "Running", podIP: "10.0.1.9", containerStatuses: [{ state: { running: {} } }] }
          objects.set(k, obj)
          return Response.json(obj, 201)
        }
        if (req.method === "PATCH") {
          const cur = objects.get(`${keyPrefix}${name}`)
          if (!cur) return Response.json({ status: "Failure", reason: "NotFound" }, 404)
          const parsedPatch = JSON.parse(await req.text()) as Array<{ op: string; path: string; value?: any }> | { metadata?: { annotations?: Record<string, string>; labels?: Record<string, string> } }
          if (Array.isArray(parsedPatch)) {
            for (const op of parsedPatch) {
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
          } else {
            if (parsedPatch.metadata?.annotations) {
              cur.metadata.annotations = { ...(cur.metadata.annotations ?? {}), ...parsedPatch.metadata.annotations }
            }
            if (parsedPatch.metadata?.labels) {
              cur.metadata.labels = { ...(cur.metadata.labels ?? {}), ...parsedPatch.metadata.labels }
            }
          }
          cur.metadata.resourceVersion = String(++rv)
          return Response.json(cur)
        }
        if (req.method === "DELETE") {
          const sel = url.searchParams.get("labelSelector")?.split(",").filter(Boolean).map((s) => s.split("=") as [string, string]) ?? []
          for (const [k, o] of [...objects.entries()]) {
            if (!k.startsWith(keyPrefix)) continue
            if (name ? o.metadata.name === name : sel.every(([lk, lv]) => o.metadata?.labels?.[lk] === lv)) {
              objects.delete(k)
            }
          }
          return Response.json({ kind: "Status", status: "Success" })
        }
        return Response.json({ kind: "List", items: [] })
      },
    })

    const clusterName = `ov-k8s-${Date.now()}`
    const ownPrefix = join(STATE_DIR, "nitro", `us-west-2-${clusterName}`)
    try {
      const fake = fakeNitro()
      fake.ecrImages.add(`sbx-images:sbx-${imageHash(IMAGE, "linux/arm64")}`)
      const transport: NitroTransport = {
        ...fake.transport,
        sleep: async () => {},
        exec: async (cmd, args) => {
          if (cmd === "aws" && args[0] === "configure") {
            return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAOVK8S", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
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
          if (url.startsWith("https://sts.")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () => `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:t</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
              body: null,
            }
          }
          if (url.startsWith("https://eks.")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () =>
                JSON.stringify({
                  cluster: {
                    status: "ACTIVE",
                    version: "1.37",
                    endpoint: `https://127.0.0.1:${server.port}`,
                    certificateAuthority: { data: Buffer.from(ca.caCert).toString("base64") },
                  },
                }),
              body: null,
            }
          }
          if (url.includes("/snapshots/ov-app.json")) {
            return {
              status: 200,
              headers: new Headers(),
              text: async () =>
                JSON.stringify({
                  version: 2,
                  kind: "overlay",
                  id: "ov-app",
                  image: imgUri,
                  arch: "arm64",
                  compression: "zstd",
                  dataKey: "snapshots/ov-app.tar.zst",
                  sizeBytes: 42,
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

      // 1. Cold pod receives signed direct-overlay.json (cacheUrl + s3Url + cacheWarmUrl), overlay.json, and OVERLAY_ANN.
      const cold = await create(service, { name: "sbx-k8s-ov", overlay: "nitro:overlay:ov-app" })
      const coldPod = objects.get("pods/sbx/sbx-k8s-ov")!
      expect(coldPod.spec.affinity?.nodeAffinity?.preferredDuringSchedulingIgnoredDuringExecution?.[0]?.preference?.matchExpressions?.[0]?.values).toEqual(["n-ov"])
      expect(coldPod.metadata.annotations?.[OVERLAY_ANN]).toBe("snapshots/ov-app.tar.zst")
      const tokSec = objects.get("secrets/sbx/sbx-k8s-ov-snapshot-token")!
      const directCold = JSON.parse(tokSec.stringData["direct-overlay.json"])
      expect(directCold.cacheUrl).toContain("http://172.20.8.8:8081/blobs/snapshots/ov-app.tar.zst")
      expect(directCold.s3Url).toContain("/snapshots/ov-app.tar.zst?")
      expect(directCold.cacheWarmUrl).toContain("/warm/snapshots/ov-app.tar.zst")
      await run(cold.terminate)

      // 2. Warm standby claim prefers standby on n-ov over n-img, patches OVERLAY_ANN, and forwards overlayJson + directOverlayJson in --claim stdin.
      objects.set("pods/sbx/warm-img", mkStandby("warm-img", "n-img"))
      objects.set("pods/sbx/warm-ov", mkStandby("warm-ov", "n-ov"))
      const claimed = await create(service, { name: "sbx-warm-ov", overlay: "nitro:overlay:ov-app" })
      expect(claimed.id).toStartWith("nitro:pod:warm-ov:")
      const claimedPod = objects.get("pods/sbx/warm-ov")!
      expect(claimedPod.metadata.annotations?.[OVERLAY_ANN]).toBe("snapshots/ov-app.tar.zst")
      const claimExec = execCalls.find((e) => e.pod === "warm-ov" && e.command.includes("--claim"))!
      const claimBody = JSON.parse(claimExec.stdin!)
      expect(JSON.parse(claimBody.overlayJson)).toEqual({ id: "ov-app", compression: "zstd", sizeBytes: 42 })
      const directClaim = JSON.parse(claimBody.directOverlayJson)
      expect(directClaim.cacheUrl).toContain("http://172.20.8.8:8081/blobs/snapshots/ov-app.tar.zst")
      expect(directClaim.s3Url).toContain("/snapshots/ov-app.tar.zst?")
      await run(claimed.terminate)
    } finally {
      server.stop(true)
      rmSync(ownPrefix, { recursive: true, force: true })
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test.skipIf(!hasPython)("snapshot.py, layer.py stage-overlay & restore-overlay, and launch.sh async overlay path work end-to-end", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-overlay-e2e-"))
    const snapToken = randomBytes(16).toString("hex")
    const podIdTok = "pod-ov-tok"
    const s3Secret = "ov-secret"
    const region = "us-west-2"
    const s3Objects = new Map<string, Buffer>()
    const warmCalls: string[] = []
    let failCacheWith404 = false

    const startSrv = (handler: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void) =>
      new Promise<{ readonly port: number; readonly close: () => Promise<void> }>((resolveSrv) => {
        const server = createServer((req, res) => {
          const chunks: Buffer[] = []
          req.on("data", (c: Buffer) => chunks.push(c))
          req.on("end", () => handler(req, res, Buffer.concat(chunks)))
        })
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address() as { port: number }
          resolveSrv({ port: addr.port, close: () => new Promise<void>((done) => server.close(() => done())) })
        })
      })

    const podIdSrv = await startSrv((req, res) => {
      if (req.url === "/identity") {
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ AccessKeyId: "AKIAOV", SecretAccessKey: s3Secret, Token: "SESSOV", Expiration: "2099-01-01T00:00:00Z" }))
        return
      }
      res.writeHead(404).end()
    })

    const s3Srv = await startSrv((req, res, body) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      const objKey = decodeURIComponent(url.pathname.replace(/^\/ov-bucket\//, "").replace(/^\/+/, ""))
      if (req.method === "HEAD") {
        const obj = s3Objects.get(objKey)
        if (!obj) return void res.writeHead(404).end()
        return void res.writeHead(200, { "content-length": String(obj.length) }).end()
      }
      if (req.method === "GET") {
        const obj = s3Objects.get(objKey)
        if (!obj) return void res.writeHead(404).end("NoSuchKey")
        res.writeHead(200, { "content-length": String(obj.length) })
        return void res.end(obj)
      }
      if (req.method === "PUT") {
        if (req.headers["if-none-match"] === "*" && s3Objects.has(objKey)) {
          return void res.writeHead(412).end("<Error><Code>PreconditionFailed</Code></Error>")
        }
        s3Objects.set(objKey, body)
        return void res.writeHead(200, { etag: '"e1"' }).end()
      }
      res.writeHead(405).end()
    })

    const cacheSrv = await startSrv((req, res, body) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      if (url.pathname === "/health") return void res.writeHead(200).end("ok")
      if (req.method === "POST" && url.pathname.startsWith("/warm/")) {
        warmCalls.push(JSON.parse(body.toString("utf8")).url)
        return void res.writeHead(202).end("accepted")
      }
      if (req.method === "GET" && url.pathname.startsWith("/blobs/")) {
        if (failCacheWith404) return void res.writeHead(404).end("miss")
        const objKey = decodeURIComponent(url.pathname.slice("/blobs/".length))
        const obj = s3Objects.get(objKey)
        if (!obj) return void res.writeHead(404).end("miss")
        res.writeHead(200, { "content-length": String(obj.length) })
        return void res.end(obj)
      }
      res.writeHead(404).end()
    })

    let snapProc: ReturnType<typeof spawn> | undefined
    try {
      // 1. Test stage-overlay (default upper exclusions & explicit --path inclusion + validation).
      const disk = join(dir, "disk")
      const rootDir = join(dir, "root")
      mkdirSync(join(disk, "upper", "work", "repo"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "lib", "sbx", "knowledge"), { recursive: true })
      mkdirSync(join(disk, "upper", "root", ".cache", "pip"), { recursive: true })
      mkdirSync(join(disk, "upper", "tmp"), { recursive: true })
      mkdirSync(join(disk, "upper", "run"), { recursive: true })
      mkdirSync(join(disk, "upper", "etc"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "lib", "docker"), { recursive: true })
      mkdirSync(join(disk, "upper", "var", "log"), { recursive: true })

      writeFileSync(join(disk, "upper", "work", "repo", "app.py"), "print('ov')\n")
      writeFileSync(join(disk, "upper", "var", "lib", "sbx", "baked"), "")
      writeFileSync(join(disk, "upper", "var", "lib", "sbx", "knowledge", "note.md"), "# note\n")
      writeFileSync(join(disk, "upper", "root", ".cache", "pip", "w.whl"), "whl")
      writeFileSync(join(disk, "upper", "tmp", "junk.txt"), "skip")
      writeFileSync(join(disk, "upper", "run", "pid"), "123")
      writeFileSync(join(disk, "upper", "etc", "hosts"), "127.0.0.1 localhost")
      writeFileSync(join(disk, "upper", "var", "lib", "sbx", "sbx.env"), "SECRET=1")
      writeFileSync(join(disk, "upper", "var", "lib", "sbx", "welcomed-t3"), "1")
      writeFileSync(join(disk, "upper", "var", "lib", "docker", "img"), "skip")
      writeFileSync(join(disk, "upper", "var", "log", "boot.log"), "skip")
      // Mirror subset in rootDir for explicit --path staging test.
      mkdirSync(join(rootDir, "work", "repo"), { recursive: true })
      mkdirSync(join(rootDir, "opt", "tools"), { recursive: true })
      writeFileSync(join(rootDir, "work", "repo", "app.py"), "print('ov')\n")
      writeFileSync(join(rootDir, "opt", "tools", "bin"), "tool")

      const stageAll = join(dir, "stage-all")
      const rAll = spawnSync("python3", [LAYER_PY, "stage-overlay", "--disk", disk, "--root", rootDir, "--dest", stageAll], { encoding: "utf8" })
      expect(rAll.status).toBe(0)
      expect(readFileSync(join(stageAll, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(existsSync(join(stageAll, "var", "lib", "sbx", "baked"))).toBe(true)
      expect(readFileSync(join(stageAll, "var", "lib", "sbx", "knowledge", "note.md"), "utf8")).toBe("# note\n")
      expect(readFileSync(join(stageAll, "root", ".cache", "pip", "w.whl"), "utf8")).toBe("whl")
      expect(existsSync(join(stageAll, "tmp", "junk.txt"))).toBe(false)
      expect(existsSync(join(stageAll, "run"))).toBe(false)
      expect(existsSync(join(stageAll, "etc", "hosts"))).toBe(false)
      expect(existsSync(join(stageAll, "var", "lib", "sbx", "sbx.env"))).toBe(false)
      expect(existsSync(join(stageAll, "var", "lib", "sbx", "welcomed-t3"))).toBe(false)
      expect(existsSync(join(stageAll, "var", "lib", "docker"))).toBe(false)

      const stagePaths = join(dir, "stage-paths")
      const rPaths = spawnSync("python3", [LAYER_PY, "stage-overlay", "--disk", disk, "--root", rootDir, "--dest", stagePaths, "--path", "/work"], { encoding: "utf8" })
      expect(rPaths.status).toBe(0)
      expect(readFileSync(join(stagePaths, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(existsSync(join(stagePaths, "opt"))).toBe(false)
      expect(spawnSync("python3", [LAYER_PY, "stage-overlay", "--disk", disk, "--root", rootDir, "--dest", stagePaths, "--path", "/missing"], { encoding: "utf8" }).status).not.toBe(0)
      expect(spawnSync("python3", [LAYER_PY, "stage-overlay", "--disk", disk, "--root", rootDir, "--dest", stagePaths, "--path", "/proc"], { encoding: "utf8" }).status).not.toBe(0)

      // Build valid tar.gz from stageAll for S3/cache/snapshot.py restore tests.
      const ovTarGz = spawnSync("sh", ["-c", "tar -cf - -C \"$1\" . | gzip -c", "_", stageAll])
      expect(ovTarGz.status).toBe(0)
      const seedTarGz = Buffer.from(ovTarGz.stdout)
      s3Objects.set("snapshots/ov-seed.tar.gz", seedTarGz)

      // 2. Start snapshot.py with restore_overlay configured and test /presign/restore, /restore, and /commit?kind=overlay.
      const podTokFile = join(dir, "pod-id-tok")
      const cacheKeyFile = join(dir, "cache-key")
      const cfgFile = join(dir, "snap-cfg.json")
      writeFileSync(podTokFile, podIdTok)
      writeFileSync(cacheKeyFile, "cache-secret")
      writeFileSync(
        cfgFile,
        JSON.stringify({
          listen: "127.0.0.1",
          port: 0,
          bucket: "ov-bucket",
          region,
          pod: "sbx-api",
          boot: "a1b2c3d4",
          image: "img:1",
          arch: "arm64",
          sandbox: "api",
          token: snapToken,
          exit_id: "sbx-api-a1b2c3d4-exit",
          cache_url: `http://127.0.0.1:${cacheSrv.port}`,
          cache_key_file: cacheKeyFile,
          s3_endpoint: `http://127.0.0.1:${s3Srv.port}`,
          restore_overlay: { id: "ov-seed", data_key: "snapshots/ov-seed.tar.gz", compression: "gzip", size_bytes: seedTarGz.length },
        }),
      )
      snapProc = spawn("python3", ["-u", SNAPSHOT_PY, cfgFile], {
        env: {
          ...process.env,
          AWS_CONTAINER_CREDENTIALS_FULL_URI: `http://127.0.0.1:${podIdSrv.port}/identity`,
          AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: podTokFile,
        },
        stdio: ["ignore", "pipe", "pipe"],
      })
      const sidecarBase = await new Promise<string>((resolvePort, rejectPort) => {
        let buf = ""
        const timer = setTimeout(() => rejectPort(new Error(`snapshot.py did not listen: ${buf}`)), 5000)
        snapProc!.stdout!.on("data", (chunk: Buffer) => {
          buf += chunk.toString("utf8")
          const m = /snapshot ready (127\.0\.0\.1) (\d+)/.exec(buf)
          if (m) {
            clearTimeout(timer)
            resolvePort(`http://${m[1]}:${m[2]}`)
          }
        })
      })
      const hdr = { "X-Sbx-Snapshot-Token": snapToken }

      const presignOv = await fetch(`${sidecarBase}/presign/restore?part=overlay`, { headers: hdr })
      expect(presignOv.status).toBe(200)
      const presignBody = (await presignOv.json()) as { part: string; cacheUrl: string; cacheWarmUrl: string; url: string }
      expect(presignBody.part).toBe("overlay")
      expect(presignBody.cacheUrl).toContain("/blobs/snapshots/ov-seed.tar.gz")

      expect((await fetch(`${sidecarBase}/upload?id=sbx-api-ov1&compression=gzip&part=upper`, { method: "PUT", headers: hdr, body: seedTarGz })).status).toBe(200)
      expect((await fetch(`${sidecarBase}/commit?id=sbx-api-ov1&kind=overlay&exit=1`, { method: "POST", headers: hdr })).status).toBe(400)
      expect((await fetch(`${sidecarBase}/commit?id=sbx-api-ov1&kind=overlay&docker=new`, { method: "POST", headers: hdr })).status).toBe(400)
      const commitOv = await fetch(`${sidecarBase}/commit?id=sbx-api-ov1&kind=overlay`, { method: "POST", headers: hdr })
      expect(commitOv.status).toBe(200)
      expect(await commitOv.json()).toMatchObject({ snapshot: "nitro:overlay:sbx-api-ov1", sizeBytes: seedTarGz.length, kind: "overlay" })
      expect(JSON.parse(s3Objects.get("snapshots/sbx-api-ov1.json")!.toString("utf8"))).toMatchObject({ kind: "overlay", id: "sbx-api-ov1" })
      expect(s3Objects.has("exits/sbx-api/a1b2c3d4.json")).toBe(false)

      // 3. Test layer.py restore-overlay across cache hit, cache-miss -> S3 fallback + warm, and proxy fallback without wiping existing root files or dir symlinks.
      const prepTarget = (name: string) => {
        const target = join(dir, name)
        mkdirSync(join(target, "etc"), { recursive: true })
        mkdirSync(join(target, "usr", "bin"), { recursive: true })
        symlinkSync("usr/bin", join(target, "bin"))
        writeFileSync(join(target, "etc", "keep.conf"), "untouched")
        writeFileSync(join(target, "usr", "bin", "sh"), "sh-bin")
        return target
      }
      const ovJsonFile = join(dir, "overlay.json")
      const tokFile = join(dir, "snap-tok")
      const directJsonFile = join(dir, "direct-overlay.json")
      writeFileSync(ovJsonFile, JSON.stringify({ id: "ov-seed", compression: "gzip", sizeBytes: seedTarGz.length }))
      writeFileSync(tokFile, snapToken)
      writeFileSync(
        directJsonFile,
        JSON.stringify({
          compression: "gzip",
          sizeBytes: seedTarGz.length,
          cacheUrl: presignBody.cacheUrl,
          cacheWarmUrl: presignBody.cacheWarmUrl,
          s3Url: `http://127.0.0.1:${s3Srv.port}/ov-bucket/snapshots/ov-seed.tar.gz`,
        }),
      )

      const tCache = prepTarget("root-cache")
      expect((await runCmd("python3", [LAYER_PY, "restore-overlay", "--target", tCache, "--overlay-json", ovJsonFile, "--direct-json", directJsonFile])).status).toBe(0)
      expect(readFileSync(join(tCache, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(readFileSync(join(tCache, "etc", "keep.conf"), "utf8")).toBe("untouched")
      expect(lstatSync(join(tCache, "bin")).isSymbolicLink()).toBe(true)

      failCacheWith404 = true
      const tS3 = prepTarget("root-s3")
      expect((await runCmd("python3", [LAYER_PY, "restore-overlay", "--target", tS3, "--overlay-json", ovJsonFile, "--direct-json", directJsonFile])).status).toBe(0)
      expect(readFileSync(join(tS3, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(readFileSync(join(tS3, "etc", "keep.conf"), "utf8")).toBe("untouched")
      expect(warmCalls.length).toBeGreaterThanOrEqual(1)

      const tProxy = prepTarget("root-proxy")
      expect(
        (
          await runCmd("python3", [
            LAYER_PY,
            "restore-overlay",
            "--target",
            tProxy,
            "--overlay-json",
            ovJsonFile,
            "--url",
            sidecarBase,
            "--token-file",
            tokFile,
            "--proxy-only",
          ])
        ).status,
      ).toBe(0)
      expect(readFileSync(join(tProxy, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(readFileSync(join(tProxy, "etc", "keep.conf"), "utf8")).toBe("untouched")

      // 4. Test launch.sh --restore-overlay (fast cache hit without layer.py AND fallback to layer.py on cache 404).
      failCacheWith404 = false
      const tLaunchFast = prepTarget("root-launch-fast")
      const rFast = await runCmd("bash", [LAUNCH_SH, "--restore-overlay", tLaunchFast, ovJsonFile, sidecarBase, tokFile, "/nonexistent/layer.py", directJsonFile])
      expect(rFast.status).toBe(0)
      expect(rFast.stderr).toContain("phase=restore_part part=overlay mode=cache")
      expect(readFileSync(join(tLaunchFast, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(readFileSync(join(tLaunchFast, "etc", "keep.conf"), "utf8")).toBe("untouched")

      failCacheWith404 = true
      const tLaunchFb = prepTarget("root-launch-fb")
      const badDirect = join(dir, "bad-direct.json")
      writeFileSync(badDirect, JSON.stringify({ compression: "gzip", sizeBytes: seedTarGz.length, cacheUrl: presignBody.cacheUrl }))
      const rFb = await runCmd("bash", [LAUNCH_SH, "--restore-overlay", tLaunchFb, ovJsonFile, sidecarBase, tokFile, LAYER_PY, badDirect])
      expect(rFb.status).toBe(0)
      expect(readFileSync(join(tLaunchFb, "work", "repo", "app.py"), "utf8")).toBe("print('ov')\n")
      expect(readFileSync(join(tLaunchFb, "etc", "keep.conf"), "utf8")).toBe("untouched")

      // 5. Verify launch.sh --claim writes overlay.json & 0400 direct-overlay.json, and _sbx_wait_overlay honors pending/error.
      const claimEnvDir = join(dir, "claim-env")
      const claimRun = join(claimEnvDir, "run")
      const claimNitro = join(claimEnvDir, "nitro")
      const claimSnap = join(claimEnvDir, "snap")
      const claimRoot = join(claimEnvDir, "root")
      mkdirSync(claimRun, { recursive: true })
      mkdirSync(join(claimRoot, "run", "sbx-overlay"), { recursive: true })
      writeFileSync(join(claimRun, "sbx-standby-disk-ready"), "")
      await runCmd("mkfifo", [join(claimRun, "sbx-claim-fifo")])
      const goDrain = spawn("cat", [join(claimRun, "sbx-claim-fifo")])
      const claimRes = await runCmd("bash", [LAUNCH_SH, "--claim"], {
        env: { ...process.env, SBX_RUN_DIR: claimRun, SBX_NITRO_DIR: claimNitro, SBX_SNAPSHOT_DIR: claimSnap },
        input: JSON.stringify({
          diskMode: "ephemeral",
          diskGib: 30,
          snapshotUrl: sidecarBase,
          exitId: "p-b-exit",
          token: snapToken,
          overlayJson: JSON.stringify({ id: "ov-seed", compression: "gzip", sizeBytes: seedTarGz.length }),
          directOverlayJson: JSON.stringify({ cacheUrl: presignBody.cacheUrl, compression: "gzip", sizeBytes: seedTarGz.length }),
          env: { FOO: "bar" },
          command: ["bash"],
        }),
      })
      goDrain.kill("SIGTERM")
      expect(claimRes.status).toBe(0)
      expect(JSON.parse(readFileSync(join(claimNitro, "overlay.json"), "utf8"))).toEqual({
        id: "ov-seed",
        compression: "gzip",
        sizeBytes: seedTarGz.length,
      })
      expect(JSON.parse(readFileSync(join(claimSnap, "direct-overlay.json"), "utf8")).cacheUrl).toBe(presignBody.cacheUrl)
      expect(lstatSync(join(claimSnap, "direct-overlay.json")).mode & 0o777).toBe(0o400)

      writeFileSync(join(claimRun, "sbx-root-ready"), "")
      writeFileSync(join(claimRoot, "run", "sbx-overlay", "pending"), "")
      writeFileSync(join(claimRoot, "run", "sbx-overlay", "error"), "disk full\n")
      const waitFail = await runCmd(
        "bash",
        ["-c", `(sleep 0.1; rm -f "$SBX_ROOT_DIR/run/sbx-overlay/pending") & exec bash "$1" --snapshot s-fail`, "_", LAUNCH_SH],
        {
          env: { ...process.env, SBX_ROOT_DIR: claimRoot, SBX_RUN_DIR: claimRun, SBX_NITRO_DIR: claimNitro, SBX_SNAPSHOT_DIR: claimSnap },
        },
      )
      expect(waitFail.status).not.toBe(0)
      expect(waitFail.stderr).toContain("disk full")
    } finally {
      snapProc?.kill("SIGTERM")
      await Promise.all([podIdSrv.close(), s3Srv.close(), cacheSrv.close()])
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
