/**
 * Shared types, validation, structured IDs, and transport/driver contracts for the AWS Nitro
 * Sandboxes provider (`nitro`).
 */
import type { ExitSnapshot, CreateRequest, ProviderInstance } from "../../core/provider.ts"
import { SbxError } from "../../core/provider.ts"
import { run, sleep, type RunResult } from "../../core/host.ts"

export type NitroBackend = "eks" | "ecs" | "ec2"
export type NitroIsolation = "isolated" | "confidential"
export type NitroImageBuilder = "local"

export interface NitroEksOptions {
  /** Amazon EKS cluster name (1.36+ or EKS Auto Mode). */
  readonly cluster: string
  /** Kubernetes namespace for sandbox and sidecar Pods. Default: "sbx". */
  readonly namespace?: string
  /** Override Kubernetes RuntimeClassName. Default: "isolated-sandbox" or "confidential-sandbox". */
  readonly runtimeClass?: string
  /** StorageClass for EBS persistent volumes. Default: "gp3". */
  readonly storageClass?: string
  /** VolumeSnapshotClass for CSI EBS snapshots. Default: "csi-aws-vsc". */
  readonly snapshotClass?: string
  /** ServiceAccount for sidecar Pods that request an OIDC identity token. */
  readonly sidecarServiceAccount?: string
  /** Optional path to a kubeconfig file. */
  readonly kubeconfig?: string
  /** Optional kubeconfig context name. */
  readonly context?: string
}

export interface NitroEcsOptions {
  /** Amazon ECS cluster name or ARN. */
  readonly cluster: string
  /** ECS Managed Instances capacity provider (with `nitroEnclavesEnabled: true`). */
  readonly capacityProvider: string
  /** Private/NAT-routed VPC subnets for `awsvpc` task networking (required for SSM/ECR/S3 egress). */
  readonly subnets: ReadonlyArray<string>
  /** VPC security groups for tasks. */
  readonly securityGroups?: ReadonlyArray<string>
  /** Deprecated: ignored for `MANAGED_INSTANCES` (ECS rejects `assignPublicIp` on that launch type). */
  readonly assignPublicIp?: "ENABLED" | "DISABLED"
  /** IAM execution role ARN (ECR pull, Secrets Manager, logs). */
  readonly executionRoleArn: string
  /** Optional IAM task role ARN for the sandbox task (e.g. SSM permissions for ECS Exec). */
  readonly taskRoleArn?: string
  /** Optional S3 bucket for ECS sandbox snapshots. Default: `${appPrefix}-snapshots-${account}-${region}`. */
  readonly snapshotBucket?: string
  /** Optional Amazon EFS file system ID mounted at `/sbx-disk` (`transitEncryption: "ENABLED"`). */
  readonly efsFileSystemId?: string
  /** Optional IAM task role ARN for sidecar tasks. */
  readonly sidecarTaskRoleArn?: string
  /** OIDC issuer URL if configured for ECS task/sidecar identity federation. */
  readonly oidcIssuer?: string
  /** Base64-encoded attestation policy envelope (required when isolation = "confidential"). */
  readonly attestationPolicy?: string
}

export interface NitroEc2Options {
  /** Parent EC2 instance hostname/IP (for SSH) or instance ID `i-...` (for SSM). */
  readonly host: string
  /** Host transport: "ssh" or "ssm". Defaults to "ssm" if `host` looks like `i-...`, else "ssh". */
  readonly transport?: "ssh" | "ssm"
  /** SSH login user when transport is "ssh". Default: "ec2-user". */
  readonly sshUser?: string
  /** Path to SSH private key when transport is "ssh". */
  readonly sshKey?: string
  /** Nitro Sandbox host runtime: "containerd" (default) or "firecracker". */
  readonly runtime?: "containerd" | "firecracker"
  /** containerd runtime string when `runtime` is "containerd". Default: "io.containerd.nitro-sandbox.v2". */
  readonly containerdRuntime?: string
  /** Guest kernel image path on the EC2 host when `runtime` is "firecracker". Default: "/opt/sbx/kernel/vmlinux". */
  readonly kernelPath?: string
  /** Working directory on the EC2 host for disks, snapshots, and sockets. Default: "/var/lib/sbx-nitro". */
  readonly dataDir?: string
  /** HTTPS port for the host-side connect gateway (`proxy.py connect`). Default: 8443. */
  readonly gatewayPort?: number
  /** OIDC issuer URL if configured for EC2 sidecar identity federation. */
  readonly oidcIssuer?: string
}

export interface NitroOptions {
  readonly backend: NitroBackend
  readonly region?: string
  readonly awsProfile?: string
  /** App prefix for AWS resources (Secrets Manager, SSM parameters, ECR repo, pods/tasks). Default: "sbx". */
  readonly app?: string
  /** Nitro Sandbox isolation mode: "isolated" (default) or "confidential". */
  readonly isolation?: NitroIsolation
  /** Image builder strategy. Currently "local" (extensible for future in-AWS builders). */
  readonly imageBuilder?: NitroImageBuilder
  /** Target platform for local Docker builds. Default: "linux/amd64". */
  readonly platform?: string
  /** ECR repository name for EKS/ECS images (or optional EC2 pull). Default: "${appPrefix}-images". */
  readonly ecrRepo?: string
  /** Persistent disk size in GiB for sandbox storage (`/sbx-disk`). Default: 30. */
  readonly diskGiB?: number
  /** Public/VPC HTTPS URL of the connect token gateway for `[ssh]` network (`connectTokens`). */
  readonly connectGatewayUrl?: string
  readonly eks?: NitroEksOptions
  readonly ecs?: NitroEcsOptions
  readonly ec2?: NitroEc2Options
}

export interface ResolvedNitroConfig {
  readonly backend: NitroBackend
  readonly region: string
  readonly awsProfile?: string
  readonly app: string
  readonly appPrefix: string
  readonly isolation: NitroIsolation
  readonly imageBuilder: NitroImageBuilder
  readonly platform: string
  readonly ecrRepo: string
  readonly diskGiB: number
  readonly connectGatewayUrl?: string
  readonly description: string
  readonly eks?: {
    readonly cluster: string
    readonly namespace: string
    readonly runtimeClass: string
    readonly storageClass: string
    readonly snapshotClass: string
    readonly sidecarServiceAccount?: string
    readonly kubeconfig?: string
    readonly context?: string
  }
  readonly ecs?: {
    readonly cluster: string
    readonly capacityProvider: string
    readonly subnets: ReadonlyArray<string>
    readonly securityGroups: ReadonlyArray<string>
    readonly assignPublicIp: "ENABLED" | "DISABLED"
    readonly executionRoleArn: string
    readonly taskRoleArn?: string
    readonly snapshotBucket?: string
    readonly efsFileSystemId?: string
    readonly sidecarTaskRoleArn?: string
    readonly oidcIssuer?: string
    readonly attestationPolicy?: string
  }
  readonly ec2?: {
    readonly host: string
    readonly transport: "ssh" | "ssm"
    readonly sshUser: string
    readonly sshKey?: string
    readonly runtime: "containerd" | "firecracker"
    readonly containerdRuntime: string
    readonly kernelPath: string
    readonly dataDir: string
    readonly gatewayPort: number
    readonly oidcIssuer?: string
  }
}

export interface NitroTransport {
  readonly exec: (
    command: string,
    args: ReadonlyArray<string>,
    options?: {
      readonly input?: string
      readonly timeoutMs?: number
      readonly env?: Record<string, string>
      readonly onStdout?: (text: string) => void
    },
  ) => Promise<RunResult>
  readonly sleep: (ms: number) => Promise<void>
}

export const defaultNitroTransport: NitroTransport = {
  exec: (command, args, options) => run(command, args, options),
  sleep,
}

export interface NitroIdentity {
  readonly issuer: string
  readonly audience: string
  readonly subjects: ReadonlyArray<string>
  readonly account: string
}

export interface NitroBackendDriver {
  readonly check: () => Promise<void>
  readonly create: (request: CreateRequest, announceBuild: (message: string) => void) => Promise<ProviderInstance>
  readonly find: (id: string) => Promise<ProviderInstance | null>
  readonly deleteSnapshot: (id: string) => Promise<void>
  readonly exitSnapshot: (id: string, waitSeconds: number) => Promise<ExitSnapshot>
  readonly discardExitSnapshot: (id: string) => Promise<void>
  readonly identity: (sidecar: string) => Promise<NitroIdentity>
}

const APP_RE = /^[a-z0-9][a-z0-9-]{0,20}$/

export const resolveNitroOptions = (options: NitroOptions): ResolvedNitroConfig => {
  if (!options || (options.backend !== "eks" && options.backend !== "ecs" && options.backend !== "ec2")) {
    throw new SbxError({ message: `nitro: backend must be "eks", "ecs", or "ec2", not ${JSON.stringify((options as { backend?: unknown } | undefined)?.backend)}` })
  }
  const app = options.app ?? "sbx"
  if (!APP_RE.test(app)) {
    throw new SbxError({ message: `nitro: app must be lowercase letters, digits and dashes (max 21), not ${JSON.stringify(app)}` })
  }
  const isolation = options.isolation ?? "isolated"
  if (isolation !== "isolated" && isolation !== "confidential") {
    throw new SbxError({ message: `nitro: isolation must be "isolated" or "confidential", not ${JSON.stringify(isolation)}` })
  }
  const imageBuilder = options.imageBuilder ?? "local"
  if (imageBuilder !== "local") {
    throw new SbxError({ message: `nitro: imageBuilder must be "local", not ${JSON.stringify(imageBuilder)}` })
  }
  const diskGiB = options.diskGiB ?? 30
  if (!Number.isInteger(diskGiB) || diskGiB < 1) {
    throw new SbxError({ message: `nitro: diskGiB must be a positive integer, not ${JSON.stringify(options.diskGiB)}` })
  }

  const appPrefix = app.startsWith("sbx") ? app : `sbx-${app}`
  const region = options.region || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "us-west-2"
  const platform = options.platform || "linux/amd64"
  const ecrRepo = options.ecrRepo || `${appPrefix}-images`

  if (options.backend === "eks") {
    const eks = options.eks
    if (!eks?.cluster) {
      throw new SbxError({ message: "nitro (eks): needs eks.cluster (the Amazon EKS cluster name)" })
    }
    const namespace = eks.namespace || "sbx"
    const runtimeClass = eks.runtimeClass || (isolation === "confidential" ? "confidential-sandbox" : "isolated-sandbox")
    return {
      backend: "eks",
      region,
      ...(options.awsProfile ? { awsProfile: options.awsProfile } : {}),
      app,
      appPrefix,
      isolation,
      imageBuilder,
      platform,
      ecrRepo,
      diskGiB,
      ...(options.connectGatewayUrl ? { connectGatewayUrl: options.connectGatewayUrl } : {}),
      description: `AWS Nitro EKS (${eks.cluster}/${namespace})`,
      eks: {
        cluster: eks.cluster,
        namespace,
        runtimeClass,
        storageClass: eks.storageClass || "gp3",
        snapshotClass: eks.snapshotClass || "csi-aws-vsc",
        ...(eks.sidecarServiceAccount ? { sidecarServiceAccount: eks.sidecarServiceAccount } : {}),
        ...(eks.kubeconfig ? { kubeconfig: eks.kubeconfig } : {}),
        ...(eks.context ? { context: eks.context } : {}),
      },
    }
  }

  if (options.backend === "ecs") {
    const ecs = options.ecs
    if (!ecs?.cluster) throw new SbxError({ message: "nitro (ecs): needs ecs.cluster" })
    if (!ecs.capacityProvider) throw new SbxError({ message: "nitro (ecs): needs ecs.capacityProvider (an ECS Managed Instances capacity provider with nitroEnclavesEnabled)" })
    if (!ecs.subnets?.length) throw new SbxError({ message: "nitro (ecs): needs ecs.subnets (at least one VPC subnet for awsvpc networking)" })
    if (!ecs.executionRoleArn) throw new SbxError({ message: "nitro (ecs): needs ecs.executionRoleArn (IAM role for ECS task execution)" })
    if (isolation === "confidential" && !ecs.attestationPolicy) {
      throw new SbxError({ message: "nitro (ecs): confidential isolation requires ecs.attestationPolicy (generated with ecs-nitro-sandbox-genpolicy)" })
    }
    const assignPublicIp = ecs.assignPublicIp ?? "DISABLED"
    if (assignPublicIp !== "ENABLED" && assignPublicIp !== "DISABLED") {
      throw new SbxError({ message: `nitro (ecs): assignPublicIp must be "ENABLED" or "DISABLED", not ${JSON.stringify(assignPublicIp)}` })
    }
    return {
      backend: "ecs",
      region,
      ...(options.awsProfile ? { awsProfile: options.awsProfile } : {}),
      app,
      appPrefix,
      isolation,
      imageBuilder,
      platform,
      ecrRepo,
      diskGiB,
      ...(options.connectGatewayUrl ? { connectGatewayUrl: options.connectGatewayUrl } : {}),
      description: `AWS Nitro ECS (${ecs.cluster})`,
      ecs: {
        cluster: ecs.cluster,
        capacityProvider: ecs.capacityProvider,
        subnets: [...ecs.subnets],
        securityGroups: [...(ecs.securityGroups ?? [])],
        assignPublicIp,
        executionRoleArn: ecs.executionRoleArn,
        ...(ecs.taskRoleArn ? { taskRoleArn: ecs.taskRoleArn } : {}),
        ...(ecs.snapshotBucket ? { snapshotBucket: ecs.snapshotBucket } : {}),
        ...(ecs.efsFileSystemId ? { efsFileSystemId: ecs.efsFileSystemId } : {}),
        ...(ecs.sidecarTaskRoleArn ? { sidecarTaskRoleArn: ecs.sidecarTaskRoleArn } : {}),
        ...(ecs.oidcIssuer ? { oidcIssuer: ecs.oidcIssuer } : {}),
        ...(ecs.attestationPolicy ? { attestationPolicy: ecs.attestationPolicy } : {}),
      },
    }
  }

  const ec2 = options.ec2
  if (!ec2?.host) throw new SbxError({ message: "nitro (ec2): needs ec2.host (EC2 hostname/IP for SSH or instance id i-... for SSM)" })
  const transport = ec2.transport ?? (/^i-[0-9a-f]+$/.test(ec2.host) ? "ssm" : "ssh")
  if (transport !== "ssh" && transport !== "ssm") {
    throw new SbxError({ message: `nitro (ec2): transport must be "ssh" or "ssm", not ${JSON.stringify(transport)}` })
  }
  const runtime = ec2.runtime ?? "containerd"
  if (runtime !== "containerd" && runtime !== "firecracker") {
    throw new SbxError({ message: `nitro (ec2): runtime must be "containerd" or "firecracker", not ${JSON.stringify(runtime)}` })
  }
  const gatewayPort = ec2.gatewayPort ?? 8443
  if (!Number.isInteger(gatewayPort) || gatewayPort < 1 || gatewayPort > 65535) {
    throw new SbxError({ message: `nitro (ec2): gatewayPort must be a valid TCP port, not ${JSON.stringify(ec2.gatewayPort)}` })
  }
  return {
    backend: "ec2",
    region,
    ...(options.awsProfile ? { awsProfile: options.awsProfile } : {}),
    app,
    appPrefix,
    isolation,
    imageBuilder,
    platform,
    ecrRepo,
    diskGiB,
    ...(options.connectGatewayUrl ? { connectGatewayUrl: options.connectGatewayUrl } : {}),
    description: `AWS Nitro EC2 (${ec2.host})`,
    ec2: {
      host: ec2.host,
      transport,
      sshUser: ec2.sshUser || "ec2-user",
      ...(ec2.sshKey ? { sshKey: ec2.sshKey } : {}),
      runtime,
      containerdRuntime: ec2.containerdRuntime || "io.containerd.nitro-sandbox.v2",
      kernelPath: ec2.kernelPath || "/opt/sbx/kernel/vmlinux",
      dataDir: (ec2.dataDir || "/var/lib/sbx-nitro").replace(/\/+$/, ""),
      gatewayPort,
      ...(ec2.oidcIssuer ? { oidcIssuer: ec2.oidcIssuer } : {}),
    },
  }
}

// ---------------------------------------------------------------- structured IDs

export interface ParsedNitroInstanceId {
  readonly backend: NitroBackend
  readonly target: string
  readonly boot: string
}

export interface ParsedNitroSnapshotId {
  readonly backend: NitroBackend
  readonly kind: string
  readonly handle: string
  readonly image: string
}

const enc = (value: string) => Buffer.from(value, "utf8").toString("base64url")
const dec = (value: string) => Buffer.from(value, "base64url").toString("utf8")

export const formatNitroInstanceId = (backend: NitroBackend, target: string, boot: string): string =>
  `nitro:${backend}:inst:${enc(target)}:${boot}`

export const parseNitroInstanceId = (id: string): ParsedNitroInstanceId | null => {
  const parts = id.split(":")
  if (parts.length !== 5 || parts[0] !== "nitro" || parts[2] !== "inst") return null
  const backend = parts[1]
  if (backend !== "eks" && backend !== "ecs" && backend !== "ec2") return null
  if (!parts[3] || !parts[4]) return null
  try {
    return { backend, target: dec(parts[3]), boot: parts[4] }
  } catch {
    return null
  }
}

export const formatNitroSnapshotId = (backend: NitroBackend, kind: string, handle: string, image: string): string =>
  `nitro:${backend}:snap:${kind}:${enc(handle)}:${enc(image)}`

export const parseNitroSnapshotId = (id: string): ParsedNitroSnapshotId | null => {
  const parts = id.split(":")
  if (parts.length !== 6 || parts[0] !== "nitro" || parts[2] !== "snap") return null
  const backend = parts[1]
  if (backend !== "eks" && backend !== "ecs" && backend !== "ec2") return null
  if (!parts[3] || !parts[4] || !parts[5]) return null
  try {
    return { backend, kind: parts[3], handle: dec(parts[4]), image: dec(parts[5]) }
  } catch {
    return null
  }
}

export const shortMessage = (cause: unknown) =>
  (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)
