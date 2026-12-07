/**
 * The `nitro` provider's options, the names it expects its setup to have used, and the ids it
 * gives instances and disks.
 */
import { spawn } from "node:child_process"
import { closeSync, mkdirSync, openSync, readFileSync, rmSync } from "node:fs"
import { join } from "node:path"
import { run, sleep, STATE_DIR, type RunResult } from "../../core/host.ts"
import { SbxError } from "../../core/provider.ts"

/**
 * Where the sandboxes run. Only `region` has no default: everything else is the name the
 * recommended setup (infra/nitro) gives it, so a profile on that setup says nothing more. A
 * cluster set up another way names what differs.
 */
export interface NitroOptions {
  /** The AWS region of the cluster. Without it, AWS_REGION or AWS_DEFAULT_REGION. */
  readonly region?: string
  /** A profile of the local AWS CLI: the one credential. Without it, the CLI's default chain. */
  readonly awsProfile?: string
  /** Groups a profile's sandboxes and secrets. It is the namespace's name. Default "sbx". */
  readonly app?: string
  /** The EKS cluster (Auto Mode, Kubernetes 1.36 or later). Default "sbx". */
  readonly cluster?: string
  /** Default: `app`. */
  readonly namespace?: string
  /** Default "isolated-sandbox". */
  readonly runtimeClass?: string
  /** How a running sandbox's writable disk is backed. "ephemeral" (default): fast local emptyDir + loopback ext4. "ebs": Generic Ephemeral EBS volume. */
  readonly disk?: "ephemeral" | "ebs"
  /** The StorageClass of a sandbox's EBS disk (when `disk` is "ebs" or waking legacy PVCs). Default: `app`, with "sbx-" before it if it has none. */
  readonly storageClass?: string
  /** The ServiceAccount a sidecar takes its identity from. Default "<prefix>-sidecar". */
  readonly sidecarServiceAccount?: string
  /** The ServiceAccount the snapshot sidecar takes its identity from. Default "<prefix>-snapshot". */
  readonly snapshotServiceAccount?: string
  /** The S3 bucket where snapshots are kept. Default "<prefix>-snapshots-<account>-<region>". */
  readonly snapshotBucket?: string
  /** The ECR repository images are pushed to. Default "<prefix>-images". */
  readonly ecrRepo?: string
  /** The size of a new sandbox's disk. Default 30. */
  readonly diskGiB?: number
  /** What images are built for, and so which nodes run them. Default "linux/arm64": the nodes of
   * the recommended setup, and what an Apple Silicon machine builds without emulation. */
  readonly platform?: string
  /** A kubeconfig to use as it is. Without it, the provider keeps one of its own for the cluster,
   * signed in with the AWS credential. */
  readonly kubeconfig?: string
  readonly kubeContext?: string
  /**
   * `sbx reserve`: how many sandboxes' worth of room on the cluster the profile's people may
   * hold ahead of time, in all. 0, the default: none, and there is no `sbx reserve`.
   */
  readonly reserve?: number
}

export interface NitroConfig {
  readonly region: string
  readonly awsProfile?: string
  readonly app: string
  /** What AWS-side names start with: `app`, with "sbx-" before it if it has none. */
  readonly prefix: string
  readonly cluster: string
  readonly namespace: string
  readonly runtimeClass: string
  readonly disk: "ephemeral" | "ebs"
  readonly storageClass: string
  readonly sidecarServiceAccount: string
  readonly snapshotServiceAccount: string
  readonly snapshotBucket?: string
  readonly ecrRepo: string
  readonly diskGiB: number
  readonly platform: string
  readonly kubeconfig?: string
  readonly kubeContext?: string
  /** The most room `sbx reserve` may hold for the profile, in sandboxes. 0: it is off. */
  readonly reserve: number
  /** The PriorityClass of what holds that room: lower than a sandbox's, so a sandbox takes its place. */
  readonly reservePriorityClass: string
  readonly description: string
}

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,40}$/

export const resolveNitroOptions = (options: NitroOptions = {}): NitroConfig => {
  const refuse = (message: string): never => {
    throw new SbxError({ message: `nitro: ${message}` })
  }
  const region = options.region || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION
  if (!region) return refuse("needs region (the AWS region its cluster is in)")
  const app = options.app || "sbx"
  if (!/^[a-z0-9][a-z0-9-]{0,20}$/.test(app)) refuse(`app must be lowercase letters, digits and dashes (max 21), not ${JSON.stringify(app)}`)
  const prefix = app.startsWith("sbx") ? app : `sbx-${app}`
  const named = (key: string, value: string | undefined, fallback: string) => {
    const name = value || fallback
    if (!NAME_RE.test(name)) refuse(`${key} must be a Kubernetes name (lowercase letters, digits and dashes), not ${JSON.stringify(name)}`)
    return name
  }
  const disk = options.disk ?? "ephemeral"
  if (disk !== "ephemeral" && disk !== "ebs") refuse(`disk is "ephemeral" or "ebs", not ${JSON.stringify(options.disk)}`)
  const diskGiB = options.diskGiB ?? 30
  if (!Number.isInteger(diskGiB) || diskGiB < 1) refuse(`diskGiB must be a positive integer, not ${JSON.stringify(options.diskGiB)}`)
  const platform = options.platform || "linux/arm64"
  if (!/^linux\/(amd64|arm64)$/.test(platform)) refuse(`platform is "linux/amd64" or "linux/arm64", not ${JSON.stringify(platform)}`)
  const cluster = options.cluster || "sbx"
  const namespace = named("namespace", options.namespace, app)
  const reserve = options.reserve ?? 0
  if (!Number.isInteger(reserve) || reserve < 0) refuse(`reserve is how many sandboxes' worth of room may be held ahead of time, 0 or more, not ${JSON.stringify(options.reserve)}`)
  const snapshotBucket = options.snapshotBucket || undefined
  if (snapshotBucket !== undefined && !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(snapshotBucket)) {
    refuse(`snapshotBucket must be a valid S3 bucket name, not ${JSON.stringify(options.snapshotBucket)}`)
  }
  return {
    region,
    ...(options.awsProfile ? { awsProfile: options.awsProfile } : {}),
    app,
    prefix,
    cluster,
    namespace,
    runtimeClass: named("runtimeClass", options.runtimeClass, "isolated-sandbox"),
    disk,
    storageClass: named("storageClass", options.storageClass, prefix),
    sidecarServiceAccount: named("sidecarServiceAccount", options.sidecarServiceAccount, `${prefix}-sidecar`),
    snapshotServiceAccount: named("snapshotServiceAccount", options.snapshotServiceAccount, `${prefix}-snapshot`),
    ...(snapshotBucket ? { snapshotBucket } : {}),
    ecrRepo: options.ecrRepo || `${prefix}-images`,
    diskGiB,
    platform,
    ...(options.kubeconfig ? { kubeconfig: options.kubeconfig } : {}),
    ...(options.kubeContext ? { kubeContext: options.kubeContext } : {}),
    reserve,
    reservePriorityClass: `${prefix}-reserve`,
    description: `AWS Nitro ${cluster}/${namespace} (${region})`,
  }
}

// ---------------------------------------------------------------- local commands

/** Everything the provider does goes through local commands (`aws`, `kubectl`, `docker`): tests replace this. */
export interface NitroTransport {
  readonly exec: (
    command: string,
    args: ReadonlyArray<string>,
    options?: { readonly input?: string; readonly timeoutMs?: number; readonly onStdout?: (text: string) => void },
  ) => Promise<RunResult>
  readonly sleep: (ms: number) => Promise<void>
  /**
   * Start a `kubectl port-forward` that picks its own local port, and give that port. It keeps
   * running for as long as this process does, and never keeps it from ending.
   */
  readonly forward: (command: string, args: ReadonlyArray<string>) => Promise<number>
}

let forwards = 0
const forward = async (command: string, args: ReadonlyArray<string>): Promise<number> => {
  const dir = join(STATE_DIR, "nitro")
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  // Its output goes to a file, not a pipe: a pipe would hold this process open, and closing one
  // would end kubectl at its next line.
  const log = join(dir, `forward-${process.pid}-${++forwards}.log`)
  const fd = openSync(log, "w", 0o600)
  // It ends when this process does, however that is: ssh ends its ProxyCommand with a signal,
  // which leaves no moment to stop a child. So a shell next to it watches for this process.
  const watched = '"$@" & child=$!; trap "kill $child 2>/dev/null" TERM INT HUP; while kill -0 $PPID 2>/dev/null && kill -0 $child 2>/dev/null; do sleep 1; done; kill $child 2>/dev/null'
  const child = spawn("sh", ["-c", watched, "sh", command, ...args], { stdio: ["ignore", fd, fd] })
  closeSync(fd)
  child.unref()
  const stop = () => void child.kill()
  const state = { ended: "" }
  child.once("error", (e) => (state.ended ||= String(e)))
  child.once("exit", (code) => (state.ended ||= `exit ${code}`))
  try {
    for (const deadline = Date.now() + 20_000; Date.now() < deadline; await sleep(50)) {
      const said = readFileSync(log, "utf8")
      const port = /Forwarding from 127\.0\.0\.1:(\d+)/.exec(said)?.[1]
      if (port) return Number(port)
      if (state.ended) throw new SbxError({ message: `${command} port-forward: ${said.trim().split("\n").pop() || state.ended}` })
    }
    stop()
    throw new SbxError({ message: `${command} port-forward did not start in 20 seconds` })
  } finally {
    rmSync(log, { force: true })
  }
}

export const defaultNitroTransport: NitroTransport = { exec: (command, args, options) => run(command, args, options), sleep, forward }

// ---------------------------------------------------------------- ids

/** An instance is a pod, for one boot of it: a sandbox woken again has the same pod name. */
export const instanceId = (pod: string, boot: string) => `nitro:pod:${pod}:${boot}`
export const parseInstanceId = (id: string): { readonly pod: string; readonly boot: string } | null => {
  const [provider, kind, pod, boot, ...rest] = id.split(":")
  return provider === "nitro" && kind === "pod" && pod && boot && !rest.length ? { pod, boot } : null
}

/** A sandbox's snapshot is an immutable S3 archive (`nitro:s3:<id>`), or from an earlier version its kept PVC (`nitro:disk:<pvc>`). */
export const SNAPSHOT_ID_RE = /^[a-z0-9][a-z0-9-]{0,80}$/
export const diskOf = (pod: string) => `${pod}-disk`
export const s3SnapshotId = (id: string) => `nitro:s3:${id}`
export const diskSnapshotId = (disk: string) => `nitro:disk:${disk}`
export const snapshotId = s3SnapshotId
export type ParsedSnapshotId = { readonly kind: "s3"; readonly id: string } | { readonly kind: "disk"; readonly disk: string }
export const parseSnapshotId = (id: string): ParsedSnapshotId | null => {
  const [provider, kind, value, ...rest] = id.split(":")
  if (provider !== "nitro" || !value || rest.length) return null
  if (kind === "s3") return SNAPSHOT_ID_RE.test(value) ? { kind: "s3", id: value } : null
  if (kind === "disk") return { kind: "disk", disk: value }
  return null
}

/** A prebuilt image for `sbx image build` (`nitro:image:<arch>:<ecrUri>`) or `sbx image bake` (`nitro:s3:<id>`). */
export const prebuiltImageId = (arch: string, uri: string) => `nitro:image:${arch}:${uri}`
export type ParsedPrebuiltId = { readonly kind: "image"; readonly arch: string; readonly uri: string } | { readonly kind: "s3"; readonly id: string }
export const parsePrebuiltId = (raw: string): ParsedPrebuiltId | null => {
  const match = /^nitro:image:(amd64|arm64):(.+)$/.exec(raw)
  if (match) return { kind: "image", arch: match[1]!, uri: match[2]! }
  const snap = parseSnapshotId(raw)
  return snap?.kind === "s3" ? snap : null
}

export interface SnapshotLayer {
  readonly id: string
  readonly dataKey: string
  readonly compression: "zstd" | "gzip"
  readonly sizeBytes: number
}

export interface SnapshotManifest {
  readonly version: 1 | 2
  readonly id: string
  readonly image: string
  readonly arch: string
  readonly compression: "zstd" | "gzip"
  readonly dataKey: string
  readonly sizeBytes: number
  readonly kind?: "base" | "delta"
  readonly parent?: string
  readonly baseId?: string
  readonly depth?: number
  readonly ancestors?: ReadonlyArray<SnapshotLayer>
  readonly baseSizeBytes?: number
  readonly cumulativeDeltaBytes?: number
  readonly dockerKey?: string
  readonly dockerCompression?: "zstd" | "gzip"
  readonly dockerSizeBytes?: number
  readonly dockerOwner?: string
  readonly dockerDigest?: string
  readonly sandbox?: string
  readonly createdAt: string
}

export interface ExitRecord {
  readonly snapshot: string
  readonly createdAt: string
}

export const shortMessage = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)).split("\n")[0]!.slice(0, 400)
