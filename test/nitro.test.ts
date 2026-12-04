/**
 * Tests for the AWS Nitro Sandboxes provider (`src/providers/nitro`) across all three backends
 * (Amazon EKS, Amazon ECS Managed Instances, Direct Amazon EC2), config.toml integration, shared
 * AWS Secrets Manager & SSM Parameter Store KV, image building, and full `makeEngine` lifecycles.
 */
import { afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Clock, Duration, Effect, Exit } from "effect"
import type { CoreSettings, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import { NameInUse, SandboxProvider, SbxError, type CreateRequest, type SandboxProviderShape } from "../src/core/provider.ts"
import { layered, profileInput, repoTomlRoot } from "../src/core/toml.ts"
import { secondsLeft } from "../src/plugins/ssh/fast.ts"
import {
  buildFirecrackerConfig,
  dockerfileOf,
  imageHash,
  nitro,
  nitroWith,
  parseEcsExecOutput,
  parseNitroInstanceId,
  parseNitroSnapshotId,
  type NitroOptions,
} from "../src/providers/nitro/index.ts"
import { fakeNitro, type FakeNitro } from "./fake-nitro.ts"

const { makeEngine } = await import("../src/core/engine.ts")
const state = await import("../src/core/state.ts")

let stderr: Mock<typeof process.stderr.write>
let said: string[] = []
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

const makeService = async (options: NitroOptions, fake: FakeNitro = fakeNitro()) => {
  const def = nitroWith(options, { transport: fake.transport })
  const service = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(def.layer)))
  return { fake, def, service }
}

const create = (service: SandboxProviderShape, over: Partial<CreateRequest> = {}) =>
  run(service.create(request(over), { announceBuild: (m) => void said.push(m) }))

// ---------------------------------------------------------------- options & config.toml

describe("nitro options & config.toml", () => {
  test("validates backend, app, isolation, and backend-specific required fields", () => {
    expect(() => nitro({ backend: "gcp" as any })).toThrow('backend must be "eks", "ecs", or "ec2"')
    expect(() => nitro({ backend: "eks", app: "Bad App", eks: { cluster: "c" } })).toThrow("app must be lowercase letters")
    expect(() => nitro({ backend: "eks", isolation: "weird" as any, eks: { cluster: "c" } })).toThrow('isolation must be "isolated" or "confidential"')
    expect(() => nitro({ backend: "eks" })).toThrow("needs eks.cluster")
    expect(() => nitro({ backend: "ecs", ecs: { cluster: "c", capacityProvider: "cp", subnets: [], executionRoleArn: "r" } })).toThrow("needs ecs.subnets")
    expect(() =>
      nitro({
        backend: "ecs",
        isolation: "confidential",
        ecs: { cluster: "c", capacityProvider: "cp", subnets: ["subnet-1"], executionRoleArn: "arn:aws:iam::123:role/exec" },
      }),
    ).toThrow("confidential isolation requires ecs.attestationPolicy")
    expect(() => nitro({ backend: "ec2" })).toThrow("needs ec2.host")
  })

  test("config.toml selects nitro automatically, maps EKS/ECS/EC2 options, and flags conflicts", () => {
    const sections = (profile: Record<string, unknown>) =>
      layered({ defaults: { ssh: { enabled: true } }, profiles: { p: profile } }, "p")

    const eks = profileInput("p", sections({ nitro: { backend: "eks", cluster: "dev-eks", namespace: "team", isolation: "confidential" } }))
    expect(eks.provider).toMatchObject({ name: "nitro", description: "AWS Nitro EKS (dev-eks/team)" })

    const ecs = profileInput(
      "p",
      sections({
        nitro: {
          backend: "ecs",
          cluster: "dev-ecs",
          capacity_provider: "nitro-managed",
          subnets: ["subnet-a"],
          execution_role_arn: "arn:aws:iam::123456789012:role/exec",
        },
      }),
    )
    expect(ecs.provider).toMatchObject({ name: "nitro", description: "AWS Nitro ECS (dev-ecs)" })

    const ec2 = profileInput("p", sections({ nitro: { backend: "ec2", host: "i-0123abcd", ec2_runtime: "firecracker" } }))
    expect(ec2.provider).toMatchObject({ name: "nitro", description: "AWS Nitro EC2 (i-0123abcd)" })

    const both = { modal: { profile: "acme" }, nitro: { backend: "eks", cluster: "dev-eks" } }
    expect(() => profileInput("p", sections(both))).toThrow("has config for multiple providers (modal, nitro)")
    expect(profileInput("p", sections({ ...both, provider: "nitro" })).provider!.name).toBe("nitro")
  })

  test("shared repo profile keeps machine-only nitro keys from user config", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-repo-"))
    try {
      const repoFile = join(dir, "repo.toml")
      Bun.write(
        repoFile,
        `[profiles.team]
shared = true
[profiles.team.nitro]
backend = "eks"
cluster = "prod-eks"
namespace = "team"
[profiles.team.ssh]
enabled = true
`,
      )
      const userRoot = {
        path: join(dir, "user.toml"),
        defaultProfile: "team",
        names: ["team"],
        toml: {
          profiles: {
            team: {
              nitro: { aws_profile: "my-sso", kubeconfig: "/tmp/my-kube", cluster: "hijacked-cluster" },
            },
          },
        },
        profile: () => { throw new Error("unused") },
      }
      const root = repoTomlRoot({ root: dir, file: repoFile, kind: "toml" }, userRoot as any)
      const desc = root.describe!("team")
      expect(desc.ignored).toEqual(["nitro.cluster"])
      expect(root.profile("team").provider.description).toBe("AWS Nitro EKS (prod-eks/team)")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// ---------------------------------------------------------------- shared AWS services & images

describe("shared AWS services & images", () => {
  test("Secrets Manager put/has/read and pending-deletion restore", async () => {
    const { fake, service } = await makeService({ backend: "eks", eks: { cluster: "dev-eks" } })
    expect(await run(service.hasSecret("github"))).toBe(false)
    await run(service.putSecret("github", { GITHUB_TOKEN: "ghp_123" }))
    expect(await run(service.hasSecret("github"))).toBe(true)
    expect(await run(service.readSecret("github"))).toEqual({ GITHUB_TOKEN: "ghp_123" })

    // Simulate secret marked for deletion in AWS
    fake.secrets.get("sbx/secret/github")!.deleted = true
    expect(await run(service.hasSecret("github"))).toBe(false)
    await run(service.putSecret("github", { GITHUB_TOKEN: "ghp_456" }))
    expect(await run(service.hasSecret("github"))).toBe(true)
    expect(await run(service.readSecret("github"))).toEqual({ GITHUB_TOKEN: "ghp_456" })
  })

  test("SSM Parameter Store KV supports atomic ifAbsent locks, pagination, and Advanced tier >4KB", async () => {
    const { fake, service } = await makeService({ backend: "eks", eks: { cluster: "dev-eks" } })
    fake.ssmPageSize = 1

    expect(await run(service.kv.put("lock/api", "holder-1", { ifAbsent: true }))).toBe(true)
    expect(await run(service.kv.put("lock/api", "holder-2", { ifAbsent: true }))).toBe(false)
    expect(await run(service.kv.get("lock/api"))).toBe("holder-1")

    const large = "x".repeat(5000)
    expect(await run(service.kv.put("sandbox/big", large))).toBe(true)
    expect(fake.ssmParams.get("/sbx/sbx/kv/sandbox/big")?.tier).toBe("Advanced")

    const listed = await run(service.kv.list("sandbox/"))
    expect(listed).toEqual([{ key: "sandbox/big", value: large }])

    await run(service.kv.delete("lock/api"))
    expect(await run(service.kv.get("lock/api"))).toBeNull()
  })

  test("deterministic imageHash & ECR caching builds once across sandboxes", async () => {
    const df = dockerfileOf(IMAGE)
    expect(df).toContain("FROM python:3.12-slim-bookworm")
    expect(df).toContain("RUN apt-get install -y git")
    expect(imageHash(IMAGE, "linux/amd64")).toBe(imageHash(IMAGE, "linux/amd64"))

    const { fake, service } = await makeService({ backend: "eks", eks: { cluster: "dev-eks" } })
    await create(service)
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(said.some((s) => s.includes("building the sandbox image locally and pushing to ECR"))).toBe(true)

    said = []
    await create(service, { name: "sbx-web" })
    expect(fake.dockerBuilds).toHaveLength(1)
    expect(said).toEqual([])
  })
})

// ---------------------------------------------------------------- Amazon EKS backend

describe("EKS Nitro Sandboxes backend", () => {
  test("check verifies EKS cluster and RuntimeClass", async () => {
    const { fake, service } = await makeService({ backend: "eks", eks: { cluster: "dev-eks" } })
    await run(service.check)

    fake.runtimeClasses.delete("isolated-sandbox")
    expect(await refused(service.check)).toContain('no RuntimeClass "isolated-sandbox"')
  })

  test("create deploys Nitro Sandbox Pod, EBS PVC, sibling sidecar with OIDC token, and egress proxy keeping secrets out", async () => {
    const { fake, service } = await makeService({
      backend: "eks",
      isolation: "confidential",
      connectGatewayUrl: "https://gw.eks.example.com",
      eks: { cluster: "dev-eks", namespace: "team", sidecarServiceAccount: "sbx-edge-sa" },
    })
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_secret" }))
    await run(service.putSecret("sbx-edge-ca", { SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" }))

    const inst = await create(service, {
      spec: {
        env: { PLACEHOLDER: "ok" },
        egress: [{ domain: "api.github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" }],
        sidecars: [{
          name: "edge",
          image: IMAGE,
          command: ["python3", "/opt/sbx/edge.py"],
          secrets: ["sbx-edge-ca"],
          identityToken: true,
          memoryMiB: 512,
          ports: [443],
        }],
      },
    })

    const pod = fake.pods.get("team/sbx-sbx-api")!
    expect(pod.manifest.spec.runtimeClassName).toBe("confidential-sandbox")
    expect(pod.manifest.spec.containers[0].command).toEqual(["bash", "/run/sbx-nitro/launch.sh", "bash", "-c", "echo runner"])
    expect(pod.manifest.spec.volumes.some((v: any) => v.persistentVolumeClaim?.claimName === "sbx-sbx-api-disk")).toBe(true)

    // Egress secret stays in sibling Pod's Secret; sandbox ConfigMap only gets public CA + hosts
    const egressSecret = fake.k8sSecrets.get("team/sbx-sbx-api-egress-sec")!
    expect(egressSecret.stringData["config.json"]).toContain("ghp_secret")
    const cfg = fake.configMaps.get("team/sbx-sbx-api-cfg")!
    expect(cfg.data["egress-ca.crt"]).toContain("BEGIN CERTIFICATE")
    expect(cfg.data["egress-ca.crt"]).not.toContain("PRIVATE KEY")
    expect(cfg.data.hosts).toContain("api.github.com # sbx-nitro")
    expect(cfg.data.hosts).toContain("edge # sbx-nitro")

    // Sidecar gets projected ServiceAccount OIDC token + isolated secret
    const sidePod = fake.pods.get("team/sbx-sbx-api-edge")!
    expect(sidePod.manifest.spec.runtimeClassName).toBe("confidential-sandbox")
    expect(sidePod.manifest.spec.serviceAccountName).toBe("sbx-edge-sa")
    expect(sidePod.manifest.spec.volumes[0].projected.sources[0].serviceAccountToken.audience).toBe("sts.amazonaws.com")
    expect(fake.k8sSecrets.get("team/sbx-sbx-api-edge-sec")!.stringData).toEqual({ SBX_CA_KEY: "KEY", SBX_CA_CERT: "CERT" })

    // NameInUse when creating again while running
    const dupExit = await Effect.runPromiseExit(service.create(request(), { announceBuild: () => {} }))
    expect(Exit.isFailure(dupExit) && Cause.squash(dupExit.cause) instanceof NameInUse).toBe(true)

    // exec, sidecarExec, connectToken, identity
    fake.onExec = (cmd) => ({ code: 0, stdout: `ran:${cmd}`, stderr: "" })
    expect((await run(inst.exec("pwd"))).stdout).toBe("ran:pwd")
    expect((await run(inst.sidecarExec("edge", "id"))).stdout).toBe("ran:id")

    const ct = await run(inst.connectToken(2222, JSON.stringify({ user: "alice" })))
    expect(ct.url).toBe("https://gw.eks.example.com")
    expect(secondsLeft(ct.token)).toBeGreaterThan(3500)

    const id = await run(service.identity("edge"))
    expect(id.issuer).toBe("https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123")
    expect(id.subjects).toEqual(["system:serviceaccount:team:sbx-edge-sa"])

    // Snapshot -> terminate -> wake from snapshot -> self-sleep exitSnapshot -> deleteSnapshot
    const snapId = await run(inst.snapshot)
    expect(parseNitroSnapshotId(snapId)?.backend).toBe("eks")
    await run(inst.terminate)
    expect(fake.pods.has("team/sbx-sbx-api")).toBe(false)
    expect(fake.pods.has("team/sbx-sbx-api-edge")).toBe(false)

    const woken = await create(service, { image: { snapshot: snapId } })
    const wokenPvc = fake.pvcs.get("team/sbx-sbx-api-disk")!
    expect(wokenPvc.spec.dataSource).toMatchObject({ kind: "VolumeSnapshot" })

    // Simulate self-sleep (Pod Succeeded)
    fake.pods.get("team/sbx-sbx-api")!.phase = "Succeeded"
    const exit = await run(service.exitSnapshot(woken.id, { waitSeconds: 5 }))
    expect("snapshot" in exit).toBe(true)
    if ("snapshot" in exit) {
      await run(service.deleteSnapshot(exit.snapshot))
    }
    await run(service.deleteSnapshot(snapId))
  })

  test("falls back to direct EC2 EBS snapshot when CSI VolumeSnapshot CRD is missing", async () => {
    const { fake, service } = await makeService({ backend: "eks", eks: { cluster: "dev-eks" } })
    fake.volumeSnapshotSupported = false
    const inst = await create(service)
    const snapId = await run(inst.snapshot)
    expect(parseNitroSnapshotId(snapId)?.kind).toBe("ebs")
    expect(fake.ebsSnapshots.size).toBe(1)

    // Waking restores the EC2 snapshot via create-volume + static CSI PV
    await run(inst.terminate)
    const woken = await create(service, { image: { snapshot: snapId } })
    const wokenPod = parseNitroInstanceId(woken.id)!.target
    const wokenPvc = fake.pvcs.get(`sbx/${wokenPod}-disk`)!
    expect(wokenPvc.spec.dataSource).toBeUndefined()
    expect(typeof wokenPvc.spec.volumeName).toBe("string")
    const pv = fake.pvs.get(wokenPvc.spec.volumeName)!
    expect(pv.spec.csi.driver).toBe("ebs.csi.eks.amazonaws.com")
    expect(pv.spec.csi.volumeHandle).toMatch(/^vol-restored-/)
    expect(pv.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values).toEqual(["us-west-2a"])

    await run(woken.terminate)
    await run(service.deleteSnapshot(snapId))
    expect(fake.ebsSnapshots.size).toBe(0)
  })
})

// ---------------------------------------------------------------- Amazon ECS backend

describe("ECS Managed Instances Nitro Sandboxes backend", () => {
  const ecsOpts: NitroOptions = {
    backend: "ecs",
    connectGatewayUrl: "https://gw.ecs.example.com",
    ecs: {
      cluster: "dev-ecs",
      capacityProvider: "nitro-managed",
      subnets: ["subnet-1"],
      securityGroups: ["sg-1"],
      executionRoleArn: "arn:aws:iam::123456789012:role/ecsExec",
      oidcIssuer: "https://oidc.ecs.example.com",
    },
  }

  test("parseEcsExecOutput strips SSM Session Manager banners and captures exit code", () => {
    const raw = [
      "The Session Manager plugin was started.",
      "Starting session with SessionId: abc-123",
      "hello world",
      "__SBX_EC_1234__:7",
      "Exiting session with sessionId: abc-123.",
    ].join("\n")
    expect(parseEcsExecOutput(raw, "__SBX_EC_1234__:")).toEqual({ code: 7, stdout: "hello world" })
  })

  test("creates MANAGED_INSTANCES tasks with ISOLATED_SANDBOX, S3 presigned snapshots, exec, and self-sleep", async () => {
    const { fake, service } = await makeService({
      ...ecsOpts,
      ecs: { ...ecsOpts.ecs!, taskRoleArn: "arn:aws:iam::123456789012:role/ecsTask" },
    })
    await run(service.check)
    await run(service.putSecret("sbx-api", { API_KEY: "secret-val" }))

    const inst = await create(service, {
      spec: {
        env: { FOO: "bar" },
        egress: [{ domain: "api.example.com", headers: { Authorization: "Bearer $API_KEY" }, secret: "sbx-api" }],
        sidecars: [{ name: "edge", image: IMAGE, command: ["python3", "edge.py"], secrets: ["sbx-api"], memoryMiB: 512, ports: [443] }],
      },
    })

    const parsed = parseNitroInstanceId(inst.id)!
    const task = fake.ecsTasks.get(parsed.target)!
    expect(task.definition.requiresCompatibilities).toEqual(["MANAGED_INSTANCES"])
    expect(task.definition.networkMode).toBe("awsvpc")
    expect(task.definition.taskRoleArn).toBe("arn:aws:iam::123456789012:role/ecsTask")
    expect(task.definition.trustedExecutionConfiguration).toEqual({ isolationMode: "ISOLATED_SANDBOX" })
    // ECS sandbox isolation modes forbid configuredAtLaunch EBS volumes
    expect(task.definition.volumes).toBeUndefined()

    // Egress secrets are not in the sandbox task definition
    const sandboxEnv = JSON.stringify(task.definition.containerDefinitions[0])
    expect(sandboxEnv).not.toContain("secret-val")
    expect(sandboxEnv).toContain("SBX_EXIT_SNAPSHOT_PUT_URL")

    fake.onExec = (_cmd, stdin) => ({ code: 0, stdout: `echo:${stdin ?? "none"}`, stderr: "" })
    const res = await run(inst.exec("cat", { stdin: "hi-ecs" }))
    expect(res).toEqual({ code: 0, stdout: "echo:hi-ecs", stderr: "" })

    const ct = await run(inst.connectToken(2222, "alice"))
    expect(ct.url).toBe("https://gw.ecs.example.com")
    expect(secondsLeft(ct.token)).toBeGreaterThan(3500)

    const snapId = await run(inst.snapshot)
    const snapParsed = parseNitroSnapshotId(snapId)!
    expect(snapParsed.kind).toBe("s3")
    expect(fake.s3Objects.has(snapParsed.handle)).toBe(true)

    await run(inst.terminate)
    expect(fake.ecsTasks.get(parsed.target)!.lastStatus).toBe("STOPPED")

    const woken = await create(service, { image: { snapshot: snapId } })
    const wokenParsed = parseNitroInstanceId(woken.id)!
    const wokenTask = fake.ecsTasks.get(wokenParsed.target)!
    const wokenEnv = wokenTask.definition.containerDefinitions[0].environment as Array<{ name: string; value: string }>
    const getUrl = wokenEnv.find((e) => e.name === "SBX_SNAPSHOT_GET_URL")?.value ?? ""
    expect(getUrl).toContain("X-Amz-Signature=")
    expect(getUrl).toContain(snapParsed.handle.split("/").slice(1).join("/"))

    // Simulate self-sleep exit upload to exit/<boot>.tar.gz
    const snapBucket = wokenTask.tags["sbxctl:snap-bucket"]!
    fake.s3Objects.set(`${snapBucket}/exit/${wokenParsed.boot}.tar.gz`, "exit-tarball")
    wokenTask.lastStatus = "STOPPED"
    const exit = await run(service.exitSnapshot(woken.id, { waitSeconds: 5 }))
    expect("snapshot" in exit).toBe(true)
    expect(fake.s3Objects.has(`${snapBucket}/exit/${wokenParsed.boot}.tar.gz`)).toBe(false)
    if ("snapshot" in exit) {
      expect(fake.s3Objects.has(parseNitroSnapshotId(exit.snapshot)!.handle)).toBe(true)
      await run(service.deleteSnapshot(exit.snapshot))
      expect(fake.s3Objects.has(parseNitroSnapshotId(exit.snapshot)!.handle)).toBe(false)
    }
    await run(service.deleteSnapshot(snapId))
    expect(fake.s3Objects.has(snapParsed.handle)).toBe(false)
  })

  test("confidential ECS passes attestationPolicy and mounts EFS when configured", async () => {
    const { fake, service } = await makeService({
      ...ecsOpts,
      isolation: "confidential",
      ecs: { ...ecsOpts.ecs!, attestationPolicy: "BASE64_POLICY_ENVELOPE", efsFileSystemId: "fs-0123456789abcdef0" },
    })
    const inst = await create(service)
    const task = fake.ecsTasks.get(parseNitroInstanceId(inst.id)!.target)!
    expect(task.definition.trustedExecutionConfiguration).toEqual({
      isolationMode: "CONFIDENTIAL_SANDBOX",
      attestationPolicy: "BASE64_POLICY_ENVELOPE",
    })
    expect(task.definition.volumes).toEqual([
      { name: "sbx-disk", efsVolumeConfiguration: { fileSystemId: "fs-0123456789abcdef0", transitEncryption: "ENABLED" } },
    ])
    expect(task.definition.containerDefinitions[0].mountPoints).toEqual([
      { sourceVolume: "sbx-disk", containerPath: "/sbx-disk", readOnly: false },
    ])
  })
})

// ---------------------------------------------------------------- Direct EC2 backend

describe("Direct EC2 Nitro Sandboxes backend", () => {
  test("check verifies /dev/nitro_enclaves and runtime binaries over SSH and SSM", async () => {
    const { fake, service } = await makeService({ backend: "ec2", ec2: { host: "10.0.0.5", transport: "ssh", runtime: "containerd" } })
    await run(service.check)

    fake.ec2Host.hasNitroDriver = false
    expect(await refused(service.check)).toContain("/dev/nitro_enclaves")

    fake.ec2Host.hasNitroDriver = true
    const { service: ssmSvc } = await makeService({ backend: "ec2", ec2: { host: "i-0123456789abcdef0", runtime: "firecracker" } }, fake)
    await run(ssmSvc.check)
  })

  test("containerd runtime lifecycle: create, egress proxy, sidecars, snapshot, wake, self-sleep, connectToken", async () => {
    const { fake, service } = await makeService({
      backend: "ec2",
      ec2: { host: "nitro-host.internal", transport: "ssh", runtime: "containerd", gatewayPort: 9443 },
    })
    await run(service.putSecret("sbx-github", { GITHUB_TOKEN: "ghp_ec2" }))

    const inst = await create(service, {
      spec: {
        env: { FOO: "1" },
        egress: [{ domain: "github.com", headers: { Authorization: "Bearer $GITHUB_TOKEN" }, secret: "sbx-github" }],
        sidecars: [{ name: "edge", image: IMAGE, command: ["python3", "edge.py"], secrets: ["sbx-github"], memoryMiB: 256, ports: [443] }],
      },
    })

    expect(fake.ec2Host.sandboxes.get("sbx-sbx-api")?.running).toBe(true)
    expect(fake.ec2Host.sandboxes.get("sbx-sbx-api-edge")?.running).toBe(true)
    expect(fake.ec2Host.files.get("/var/lib/sbx-nitro/run/sbx-sbx-api/egress.json")).toContain("ghp_ec2")
    expect(fake.ec2Host.files.get("/var/lib/sbx-nitro/run/sbx-sbx-api/cfg/hosts")).toContain("github.com # sbx-nitro")

    fake.onExec = (cmd) => ({ code: 0, stdout: `ec2:${cmd}`, stderr: "" })
    expect((await run(inst.exec("uname -r"))).stdout).toBe("ec2:uname -r")

    const ct = await run(inst.connectToken(2222, "bob"))
    expect(ct.url).toBe("https://nitro-host.internal:9443")
    expect(fake.ec2Host.connectGatewayRunning).toBe(true)
    expect(secondsLeft(ct.token)).toBeGreaterThan(3500)

    const snapId = await run(inst.snapshot)
    await run(inst.terminate)
    expect(fake.ec2Host.sandboxes.has("sbx-sbx-api")).toBe(false)

    const woken = await create(service, { image: { snapshot: snapId } })
    fake.ec2Host.sandboxes.get("sbx-sbx-api")!.running = false
    const exit = await run(service.exitSnapshot(woken.id, { waitSeconds: 5 }))
    expect("snapshot" in exit).toBe(true)
    if ("snapshot" in exit) await run(service.deleteSnapshot(exit.snapshot))
    await run(service.deleteSnapshot(snapId))
  })

  test("firecracker runtime builds enclave nitro_sandbox config for isolated and confidential modes", async () => {
    const isolatedCfg = buildFirecrackerConfig({
      kernelPath: "/opt/sbx/kernel/vmlinux",
      rootfsPath: "/var/lib/sbx-nitro/disks/sbx.ext4",
      cpu: 2,
      memoryMiB: 4096,
      isolation: "isolated",
      guestIp: "10.77.1.2",
      tapDev: "tap-sbx",
      cid: 42,
      vsockUds: "/tmp/vsock.sock",
    })
    expect(isolatedCfg.enclave).toEqual({ nitro_sandbox: true, direct_mode: true })

    const { fake, service } = await makeService({
      backend: "ec2",
      isolation: "confidential",
      ec2: { host: "i-0abc1234", transport: "ssm", runtime: "firecracker" },
    })
    const inst = await create(service)
    const sb = fake.ec2Host.sandboxes.get("sbx-sbx-api")!
    expect(sb.runtime).toBe("firecracker")
    expect(sb.fcConfig?.enclave).toEqual({ nitro_sandbox: true, direct_mode: false })
    await run(inst.terminate)
  })
})

// ---------------------------------------------------------------- End-to-end engine lifecycle

const realClock = await Effect.runPromise(Effect.clockWith((clock) => Effect.succeed(clock)))

describe("sbxctl engine lifecycle on AWS Nitro Sandboxes", () => {
  const SETTINGS: CoreSettings = {
    cpu: 2,
    memoryMiB: 4096,
    timeoutHours: 24,
    idleMinutes: 30,
    keepSnapshots: 2,
    git: { name: "Test User", email: "test@example.com" },
    welcome: { enabled: false, prompt: "" },
    repos: [],
    repoPanes: {},
    image: [],
    ports: [],
    preview: {},
  }
  const quick: Clock.Clock = {
    ...realClock,
    currentTimeMillisUnsafe: () => realClock.currentTimeMillisUnsafe(),
    currentTimeNanosUnsafe: () => realClock.currentTimeNanosUnsafe(),
    monotonicTimeNanosUnsafe: () => realClock.monotonicTimeNanosUnsafe(),
    sleep: (d) => realClock.sleep(Duration.millis(Duration.toMillis(d) / 1000)),
  }
  const go = <A>(effect: Effect.Effect<A, SbxError>) => Effect.runPromise(effect.pipe(Effect.provideService(Clock.Clock, quick)))

  test("up, sleep, wake, check (self-sleep), plan, doctor, and rm", async () => {
    const fake = fakeNitro()
    fake.onExec = (cmd) => {
      if (cmd.includes("/run/sbx/state")) return { code: 0, stdout: "S:ready\n", stderr: "" }
      if (cmd.includes("echo hello")) return { code: 0, stdout: "hello\n", stderr: "" }
      return { code: 0, stdout: "", stderr: "" }
    }
    const def = nitroWith({ backend: "eks", eks: { cluster: "dev-eks", namespace: "sbx" } }, { transport: fake.transport })
    const store = new state.Store(":memory:")
    const plugins: SandboxPlugin[] = [{ id: "probe", kind: "feature", doctor: () => [{ level: "ok", label: "probe" }] }]

    const engine = await go(
      Effect.gen(function* () {
        return yield* makeEngine({ name: "work", base: "work", dir: "/tmp/sbx-nitro-work", source: "test", shared: false, settings: SETTINGS, provider: def, plugins }, store).pipe(
          Effect.provide(def.layer),
        )
      }),
    )

    const plan = await go(engine.plan("api").pipe(Effect.provide(def.layer)))
    expect(plan.provider).toBe("AWS Nitro EKS (dev-eks/sbx)")
    expect(plan.resources.lifetimeLimit).toBe(false)

    const findings = await go(engine.doctor.pipe(Effect.provide(def.layer)))
    expect(findings.every((f) => f.level === "ok" || f.level === "info")).toBe(true)

    await go(engine.up("api", { open: false }).pipe(Effect.provide(def.layer)))
    expect(store.get("api")?.status).toBe("awake")

    await go(engine.sleep("api").pipe(Effect.provide(def.layer)))
    expect(store.get("api")?.status).toBe("asleep")
    expect(store.get("api")?.snapshotId).toBeTruthy()

    await go(engine.up("api", { open: false }).pipe(Effect.provide(def.layer)))
    expect(store.get("api")?.status).toBe("awake")

    // Simulate self-sleep and verify engine.check records it
    fake.pods.get("sbx/sbx-sbx-api")!.phase = "Succeeded"
    await go(engine.check.pipe(Effect.provide(def.layer)))
    expect(store.get("api")?.status).toBe("asleep")

    await go(engine.rm("api", { force: true }).pipe(Effect.provide(def.layer)))
    expect(store.get("api")).toBeNull()
  })
})
