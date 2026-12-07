/**
 * The AWS Nitro Sandboxes provider (`src/providers/nitro`) against an account and a cluster in
 * memory (fake-nitro.ts): its options and config.toml, what it keeps in the account, a sandbox's
 * life on the cluster, what `sbx doctor` says of a setup with a piece missing, and the engine on top.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac } from "node:crypto"
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { CoreSettings, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import { layered, profileInput, repoTomlRoot } from "../src/core/toml.ts"
import { image as imagePlugin } from "../src/plugins/image/index.ts"
import { secondsLeft } from "../src/plugins/ssh/fast.ts"
import { dockerfileOf, imageHash, nitro, nitroWith, resolveNitroOptions, s3SnapshotId, type NitroOptions } from "../src/providers/nitro/index.ts"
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
    expect(pod.metadata.annotations["karpenter.sh/do-not-disrupt"]).toBe("true")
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
    const snapToken = fake.the("secret", "sbx-api-snapshot-token")!.stringData.token
    expect(snapToken).toMatch(/^[0-9a-f]{64}$/)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["snapshot-url"]).toBe(`http://${fake.the("service", "sbx-api-snapshot")!.spec.clusterIP}:8080`)
    expect(fake.the("configmap", "sbx-api-cfg")!.data["disk-mode"]).toBe("ephemeral")
    expect(fake.the("configmap", "sbx-api-cfg")!.data["disk-gib"]).toBe("30")
    expect(fake.the("configmap", "sbx-api-cfg")!.data["layer.py"]).toContain("plan_snapshot")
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
    expect([fake.names("service"), fake.names("secret"), fake.names("networkpolicy"), fake.names("configmap"), fake.names("pvc")]).toEqual([[], [], [], [], []])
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

    // Boot 1 (base) -> sleep 1 -> wake 2 -> sleep 2 (delta 1) -> wake 3 -> sleep 3 (delta 2):
    // keepSnapshots = 2 prunes snap1, which is tombstoned while snap2/snap3 still depend on it.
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
    expect(store.get("api")!.snapshotHistory).toEqual([snap1])

    await on(engine.up("api", { open: false }))
    await on(engine.sleep("api"))
    const snap3 = store.get("api")?.snapshotId!
    const snap3Id = snap3.slice("nitro:s3:".length)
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

    await on(engine.rm("api", { force: true }))
    expect(store.get("api")).toBeNull()
    expect([fake.names("pod"), fake.names("pvc")]).toEqual([[], []])
    // Removing snap3 clears refs to snap2 and cascades deletion through tombstoned snap2 -> snap1.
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

    // 3. Incremental delta chain from bake -> periodic rebase at depth > 5 -> shared bake stays intact on rm.
    await go(withBake.up("inc", { open: false }).pipe(Effect.provide(def.layer)))
    const snaps: string[] = []
    for (let i = 1; i <= 6; i++) {
      await go(withBake.sleep("inc").pipe(Effect.provide(def.layer)))
      const sid = bakeStore.get("inc")!.snapshotId!.slice("nitro:s3:".length)
      snaps.push(sid)
      if (i < 6) await go(withBake.up("inc", { open: false }).pipe(Effect.provide(def.layer)))
    }
    const depths = snaps.map((id) => JSON.parse(bucket.get(`snapshots/${id}.json`)!) as { kind: string; depth: number; ancestors: unknown[] })
    expect(depths.map((m) => [m.kind, m.depth])).toEqual([
      ["delta", 1],
      ["delta", 2],
      ["delta", 3],
      ["delta", 4],
      ["delta", 5],
      ["base", 0],
    ])
    expect(depths[5]!.ancestors).toEqual([])
    // Prior tombstoned deltas (1..4) were cascade-cleaned after delta 5 & rebase, and bake still survives rm.
    await go(withBake.rm("inc", { force: true }).pipe(Effect.provide(def.layer)))
    expect(bucket.has(`snapshots/${bakedSnapId}.json`)).toBe(true)
    expect([...bucket.keys()].filter((k) => k.startsWith("refs/"))).toEqual([])
    expect([...bucket.keys()].filter((k) => k.startsWith("tombstones/"))).toEqual([])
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

  test.skipIf(!hasPython)("excludes throwaways, triggers rebase on depth and large/cumulative deltas, and merges layers", () => {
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
      const p0 = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(p0).toMatchObject({ kind: "base", reason: "initial", needs_merge: false, docker_mode: "none", upper_bytes: 125 })

      // 2. Docker present + matching digest -> docker_mode = "inherit" on small delta.
      writeFileSync(join(disk, "docker", "image.db"), "d1")
      const digest = runPy(["docker-digest", join(disk, "docker")])
      expect(digest).toMatch(/^[0-9a-f]{64}$/)
      writeFileSync(meta, JSON.stringify({ layer_count: 1, depth: 0, base_bytes: 1000, cum_delta_bytes: 0, has_docker: true, docker_digest: digest }))
      const pDelta = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDelta).toMatchObject({ kind: "delta", reason: "incremental", needs_merge: false, docker_mode: "inherit" })

      // Docker changed -> docker_mode = "new".
      writeFileSync(join(disk, "docker", "container.json"), "{}")
      const pDockerChanged = JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))
      expect(pDockerChanged).toMatchObject({ kind: "delta", docker_mode: "new" })

      // 3. Rebase triggers: max_depth, large_delta, delta_exceeds_base, cumulative_ratio.
      writeFileSync(meta, JSON.stringify({ layer_count: 6, depth: 5, base_bytes: 10000, cum_delta_bytes: 100, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "max_depth", needs_merge: true,
      })
      writeFileSync(meta, JSON.stringify({ layer_count: 2, depth: 1, base_bytes: 10000, cum_delta_bytes: 100, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "100", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "large_delta", needs_merge: true,
      })
      writeFileSync(meta, JSON.stringify({ layer_count: 2, depth: 1, base_bytes: 110, cum_delta_bytes: 10, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "delta_exceeds_base", needs_merge: true,
      })
      writeFileSync(meta, JSON.stringify({ layer_count: 3, depth: 2, base_bytes: 1000, cum_delta_bytes: 600, has_docker: false }))
      expect(JSON.parse(runPy(["plan", "--disk", disk, "--meta", meta, "--max-depth", "5", "--rebase-delta-bytes", "500", "--min-rebase-bytes", "50"]))).toMatchObject({
        kind: "base", reason: "cumulative_ratio", needs_merge: true,
      })

      // 4. Merge 2 restored layers + current upper: overwrites, symlinks, file<->dir swap, opaque dir, whiteout, throwaways.
      const l0 = join(disk, "layers", "0", "upper")
      const l1 = join(disk, "layers", "1", "upper")
      mkdirSync(join(l0, "etc"), { recursive: true })
      mkdirSync(join(l0, "opaq"), { recursive: true })
      mkdirSync(join(l0, "wasdir"), { recursive: true })
      writeFileSync(join(l0, "etc", "conf"), "v0")
      writeFileSync(join(l0, "etc", "del"), "bye")
      writeFileSync(join(l0, "opaq", "stale"), "old")
      writeFileSync(join(l0, "wasdir", "inner"), "inside")
      writeFileSync(join(l0, "wasfile"), "file-to-dir")

      mkdirSync(join(l1, "etc"), { recursive: true })
      mkdirSync(join(l1, "opaq"), { recursive: true })
      mkdirSync(join(l1, "wasfile"), { recursive: true })
      writeFileSync(join(l1, "etc", "conf"), "v1")
      writeFileSync(join(l1, "opaq", "fresh"), "new")
      writeFileSync(join(l1, "wasfile", "child"), "dir-content")
      symlinkSync("/etc/conf", join(l1, "etc", "link"))

      // Whiteout for /etc/del + file replacing /wasdir in current upper; use user.* xattrs for unprivileged test.
      writeFileSync(join(disk, "upper", "wasdir"), "now-a-file")
      mkdirSync(join(disk, "upper", "etc"), { recursive: true })
      const wo = join(disk, "upper", "etc", "del")
      writeFileSync(wo, "")
      spawnSync("python3", ["-c", 'import os,sys; os.setxattr(sys.argv[1],"user.overlay.opaque",b"y"); os.setxattr(sys.argv[2],"user.overlay.whiteout",b"y")', join(l1, "opaq"), wo])

      const stage = join(dir, "stage")
      runPy(["merge", "--disk", disk, "--layers-count", "2", "--dest", stage, "--opaque-xattr", "user.overlay.opaque", "--whiteout-xattr", "user.overlay.whiteout"])
      expect(readFileSync(join(stage, "upper", "etc", "conf"), "utf8")).toBe("v1")
      expect(readlinkSync(join(stage, "upper", "etc", "link"))).toBe("/etc/conf")
      expect(existsSync(join(stage, "upper", "opaq", "stale"))).toBe(false)
      expect(readFileSync(join(stage, "upper", "opaq", "fresh"), "utf8")).toBe("new")
      expect(readFileSync(join(stage, "upper", "wasdir"), "utf8")).toBe("now-a-file")
      expect(readFileSync(join(stage, "upper", "wasfile", "child"), "utf8")).toBe("dir-content")
      expect(lstatSync(join(stage, "upper", "etc", "del")).isFile()).toBe(true)
      // Whiteout entry replaced old file's content cleanly.
      expect(readFileSync(join(stage, "upper", "etc", "del"), "utf8")).toBe("")
      // Throwaway children excluded, parent dir kept, user cache kept.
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
  const hasPython = Bun.spawnSync(["python3", "--version"]).exitCode === 0

  const startHttp = (handler: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void) =>
    new Promise<{ readonly port: number; readonly close: () => Promise<void> }>((resolve) => {
      const server = createServer((req, res) => {
        const chunks: Buffer[] = []
        req.on("data", (c: Buffer) => chunks.push(c))
        req.on("end", () => handler(req, res, Buffer.concat(chunks)))
      })
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address() as { port: number }
        resolve({ port: addr.port, close: () => new Promise<void>((done) => server.close(() => done())) })
      })
    })

  const verifySigV4 = (req: IncomingMessage, body: Buffer, secretKey: string, region: string) => {
    const auth = req.headers.authorization ?? ""
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]+)$/.exec(auth)
    if (!m) return `bad auth header: ${auth}`
    const [, , dateStamp, sigRegion, signedHeaders, sig] = m
    if (sigRegion !== region) return `region mismatch: ${sigRegion}`
    const url = new URL(req.url ?? "/", "http://127.0.0.1")
    const encode = (s: string, slash = true) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).replace(/%2F/gi, slash ? "%2F" : "/")
    const query = [...url.searchParams.entries()].map(([k, v]) => [encode(k), encode(v)] as const).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1].localeCompare(b[1]))).map(([k, v]) => `${k}=${v}`).join("&")
    const canonicalHeaders = signedHeaders!.split(";").map((h) => `${h}:${String(req.headers[h] ?? "").trim()}\n`).join("")
    const payloadHash = createHash("sha256").update(body).digest("hex")
    const canonical = [req.method, url.pathname, query, canonicalHeaders, signedHeaders, payloadHash].join("\n")
    const amzDate = String(req.headers["x-amz-date"] ?? "")
    const scope = `${dateStamp}/${region}/s3/aws4_request`
    const sts = ["AWS4-HMAC-SHA256", amzDate, scope, createHash("sha256").update(canonical).digest("hex")].join("\n")
    const hmac = (k: string | Buffer, d: string) => createHmac("sha256", k).update(d).digest()
    const expected = createHmac("sha256", hmac(hmac(hmac(hmac(`AWS4${secretKey}`, dateStamp!), region), "s3"), "aws4_request")).update(sts).digest("hex")
    return sig === expected ? null : `signature mismatch`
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
      const sigErr = verifySigV4(req, body, SK, "us-west-2")
      if (sigErr) sigErrors.push(`${req.method} ${req.url}: ${sigErr}`)
      if (req.headers["x-amz-security-token"] !== TOK) sigErrors.push(`missing security token`)
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      const key = decodeURIComponent(url.pathname.replace(/^\/test-bucket\//, ""))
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
    objects.set("snapshots/d1.docker.tar.gz", makeTgz(dockerSrc, "docker"))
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
        restore_layers: [
          { id: "b0", data_key: "snapshots/b0.tar.gz", compression: "gzip", size_bytes: objects.get("snapshots/b0.tar.gz")!.length },
          { id: "d1", data_key: "snapshots/d1.tar.gz", compression: "gzip", size_bytes: objects.get("snapshots/d1.tar.gz")!.length },
        ],
        restore_base_id: "b0",
        restore_base_bytes: objects.get("snapshots/b0.tar.gz")!.length,
        restore_cum_delta_bytes: objects.get("snapshots/d1.tar.gz")!.length,
        restore_docker: {
          key: "snapshots/d1.docker.tar.gz",
          compression: "gzip",
          size_bytes: objects.get("snapshots/d1.docker.tar.gz")!.length,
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
    let pyErr = ""
    proc.stderr.on("data", (d) => (pyErr += String(d)))

    try {
      let port = 0
      for (const deadline = Date.now() + 10_000; Date.now() < deadline; ) {
        try {
          const text = await Bun.file(readyFile).text()
          if (text.trim()) { port = Number(text.trim()); break }
        } catch {}
        await Bun.sleep(50)
      }
      expect(port).toBeGreaterThan(0)
      const base = `http://127.0.0.1:${port}`
      const hdr = { "X-Sbx-Snapshot-Token": snapToken }

      // /health without auth, auth enforcement on other endpoints, id & compression validation
      expect(await (await fetch(`${base}/health`)).text()).toBe("ok\n")
      expect((await fetch(`${base}/restore`)).status).toBe(403)
      expect((await fetch(`${base}/upload?id=sbx-api-1&compression=zstd`, { method: "PUT", headers: { "X-Sbx-Snapshot-Token": "wrong" }, body: "x" })).status).toBe(403)
      expect((await fetch(`${base}/upload?id=other-pod-1&compression=zstd`, { method: "PUT", headers: hdr, body: "x" })).status).toBe(400)
      expect((await fetch(`${base}/upload?id=sbx-api-bad&compression=lz4`, { method: "PUT", headers: hdr, body: "x" })).status).toBe(400)

      // /restore streams layers and docker archive in parallel via layer.py restore
      const snapTokenFile = join(dir, "snap-token")
      const layersJsonFile = join(dir, "layers.json")
      const restoredDisk = join(dir, "restored-disk")
      writeFileSync(snapTokenFile, snapToken)
      writeFileSync(layersJsonFile, JSON.stringify({ layers: [{ index: 0, compression: "gzip" }, { index: 1, compression: "gzip" }], docker: { compression: "gzip" } }))
      const LAYER_PY = join(import.meta.dir, "..", "src", "providers", "nitro", "guest", "layer.py")
      const restoreRes = await new Promise<{ status: number; stderr: string }>((resolve) => {
        const child = spawn("python3", [LAYER_PY, "restore", "--url", base, "--token-file", snapTokenFile, "--disk", restoredDisk, "--layers-json", layersJsonFile], { stdio: ["ignore", "pipe", "pipe"] })
        let errOut = ""
        child.stderr.on("data", (d) => (errOut += String(d)))
        child.once("exit", (code) => resolve({ status: code ?? 1, stderr: errOut }))
      })
      expect(restoreRes).toEqual({ status: 0, stderr: "" })
      expect(readFileSync(join(restoredDisk, "layers", "0", "upper", "from-b0.txt"), "utf8")).toBe("base-hello")
      expect(readFileSync(join(restoredDisk, "layers", "1", "upper", "from-d1.txt"), "utf8")).toBe("delta-world")
      expect(readFileSync(join(restoredDisk, "docker", "state.txt"), "utf8")).toBe("docker-data")
      expect((await fetch(`${base}/restore?index=99`, { headers: hdr })).status).toBe(404)
      expect(podAuthHeader).toBe(POD_ID_TOKEN)

      // Single-PUT small base snapshot (< 1024 bytes) + commit -> v2 base manifest
      const small = Buffer.from("small-tar-zst-payload")
      expect((await fetch(`${base}/upload?id=sbx-api-small&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: small })).status).toBe(200)
      expect(objects.has("snapshots/sbx-api-small.json")).toBe(false)
      expect((await fetch(`${base}/commit?id=sbx-api-small&kind=base&docker=none`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get("snapshots/sbx-api-small.tar.zst")).toEqual(small)
      expect(JSON.parse(objects.get("snapshots/sbx-api-small.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "base", depth: 0, baseId: "sbx-api-small", ancestors: [], cumulativeDeltaBytes: 0,
        id: "sbx-api-small", compression: "zstd", dataKey: "snapshots/sbx-api-small.tar.zst", sizeBytes: small.length, sandbox: "api",
      })
      // Duplicate commit refused with 409
      expect((await fetch(`${base}/commit?id=sbx-api-small`, { method: "POST", headers: hdr })).status).toBe(409)

      // Incremental delta upload inheriting docker writes refs/ for b0, d1 (plus dockerOwner b0).
      expect((await fetch(`${base}/upload?id=sbx-api-delta&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: Buffer.from("delta-payload") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-delta&kind=delta&docker=inherit`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(JSON.parse(objects.get("snapshots/sbx-api-delta.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "delta", depth: 2, parent: "d1", baseId: "b0", dockerOwner: "b0", dockerKey: "snapshots/d1.docker.tar.gz", dockerDigest: "deadbeef",
      })
      expect(objects.has("refs/b0/sbx-api-delta")).toBe(true)
      expect(objects.has("refs/d1/sbx-api-delta")).toBe(true)

      // Incremental delta with changed docker uploads part=docker and claims ownership.
      expect((await fetch(`${base}/upload?id=sbx-api-d2&compression=zstd&part=upper`, { method: "PUT", headers: hdr, body: Buffer.from("d2-u") })).status).toBe(200)
      expect((await fetch(`${base}/upload?id=sbx-api-d2&compression=zstd&part=docker`, { method: "PUT", headers: hdr, body: Buffer.from("d2-docker") })).status).toBe(200)
      expect((await fetch(`${base}/commit?id=sbx-api-d2&kind=delta&docker=new&docker_digest=cafebabe`, { method: "POST", headers: hdr })).status).toBe(200)
      expect(objects.get("snapshots/sbx-api-d2.docker.tar.zst")?.toString("utf8")).toBe("d2-docker")
      expect(JSON.parse(objects.get("snapshots/sbx-api-d2.json")!.toString("utf8"))).toMatchObject({
        version: 2, kind: "delta", dockerOwner: "sbx-api-d2", dockerDigest: "cafebabe", dockerKey: "snapshots/sbx-api-d2.docker.tar.zst",
      })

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
      expect(pyErr).toBe("")
    } finally {
      proc.kill("SIGTERM")
      await new Promise((r) => proc.once("exit", r))
      await idSrv.close()
      await s3Srv.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
