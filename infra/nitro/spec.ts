/**
 * Pure validation and Kubernetes manifest builders for `infra/nitro/alchemy.run.ts`.
 * Kept free of `@alchemy.run/*` imports so unit tests can import and verify it directly.
 */

export type NodeStorageMode = "auto" | "instance-store" | "gp3"

export interface NodePoolRequirement {
  readonly key: string
  readonly operator: "In" | "Gt"
  readonly values: string[]
}

export interface NodePoolDefinition {
  readonly manifestId: string
  readonly name: string
  readonly spec: {
    readonly weight?: number
    readonly replicas?: number
    readonly limits?: { readonly nodes: number }
    readonly template: {
      readonly metadata: { readonly labels: Readonly<Record<string, string>> }
      readonly spec: {
        readonly nodeClassRef: { readonly group: "eks.amazonaws.com"; readonly kind: "NodeClass"; readonly name: string }
        readonly requirements: NodePoolRequirement[]
      }
    }
    readonly disruption?: { readonly consolidationPolicy: "WhenEmpty"; readonly consolidateAfter: string }
  }
}

export interface StorageConfig {
  readonly nodeStorage: NodeStorageMode
  readonly cacheMaxGb: number
  readonly useGp3Fallback: boolean
  readonly preferNvme: boolean
  readonly effectiveWarmInstanceTypes: string[]
}

const INSTANCE_TYPE_RE = /^[a-z][a-z0-9-]*\.[a-z0-9-]+$/

/** Validate an IPv4 `/24`..`/32` canonical CIDR allowed to reach cluster-internal daemons directly. */
export function validateControlCidr(raw: string): void {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(raw)
  if (!m) {
    throw new Error(`SBX_CONTROL_CIDR must be an IPv4 CIDR with /24../32 prefix, not ${JSON.stringify(raw)}`)
  }
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])]
  const prefix = Number(m[5])
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    throw new Error(`SBX_CONTROL_CIDR has out-of-range IPv4 octet: ${JSON.stringify(raw)}`)
  }
  if (!Number.isInteger(prefix) || prefix < 24 || prefix > 32) {
    throw new Error(
      `SBX_CONTROL_CIDR prefix must be between /24 and /32 (to prevent opening node-proxy/snapshot-proxy/blob-cache to untrusted pods or the Internet), got /${prefix} in ${JSON.stringify(raw)}`,
    )
  }
  const [o0, o1, o2, o3] = octets as [number, number, number, number]
  if (o0 === 0 || o0 >= 224) {
    throw new Error(`SBX_CONTROL_CIDR cannot use unspecified, multicast, or reserved network range: ${JSON.stringify(raw)}`)
  }
  const ip = ((o0 << 24) | (o1 << 16) | (o2 << 8) | o3) >>> 0
  const mask = prefix === 32 ? 0xffffffff : (0xffffffff << (32 - prefix)) >>> 0
  if ((ip & mask) >>> 0 !== ip) {
    throw new Error(`SBX_CONTROL_CIDR must use canonical network address (${raw}): host bits are non-zero`)
  }
}

/** Parse comma-separated EC2 instance types, deduplicating while preserving order. */
export function parseNodeInstanceTypes(raw: string, envName: string): string[] {
  const trimmed = raw.trim()
  if (!trimmed) return []
  const parts = trimmed.split(",").map((s) => s.trim()).filter(Boolean)
  if (parts.length === 0) {
    throw new Error(`${envName} must list one or more EC2 instance types (e.g. "m8gd.16xlarge"), not ${JSON.stringify(raw)}`)
  }
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of parts) {
    if (!INSTANCE_TYPE_RE.test(part)) {
      throw new Error(`${envName} has invalid EC2 instance type ${JSON.stringify(part)} (expected e.g. "m8gd.16xlarge")`)
    }
    if (!seen.has(part)) {
      seen.add(part)
      out.push(part)
    }
  }
  return out
}

/** Resolve storage mode, NVMe/gp3 fallback behavior, and cache sizing limits. */
export function resolveStorageConfig(opts: {
  readonly nodeStorage: string
  readonly nodeDiskGb: number
  readonly rawCacheMaxGb: string
  readonly nodeInstanceTypes: readonly string[]
  readonly warmNodeInstanceTypes: readonly string[]
}): StorageConfig {
  const { nodeStorage, nodeDiskGb, nodeInstanceTypes, warmNodeInstanceTypes } = opts
  if (nodeStorage !== "auto" && nodeStorage !== "gp3" && nodeStorage !== "instance-store") {
    throw new Error(`SBX_NODE_STORAGE must be "auto", "instance-store", or "gp3", not ${JSON.stringify(nodeStorage)}`)
  }
  const trimmedCache = opts.rawCacheMaxGb.trim()
  const defaultCacheMaxGb = nodeStorage === "instance-store" ? 200 : Math.min(80, Math.max(20, Math.floor(nodeDiskGb / 3)))
  const cacheMaxGb = trimmedCache === "" ? defaultCacheMaxGb : Number(trimmedCache)
  // Cap gp3/auto cache at 50% of nodeDiskGb while keeping instance-store uncapped by nodeDiskGb
  // since NVMe size comes from the instance type.
  const maxAllowedCacheGb = nodeStorage === "instance-store" ? Number.MAX_SAFE_INTEGER : Math.max(1, Math.floor(nodeDiskGb * 0.5))
  if (!Number.isInteger(cacheMaxGb) || cacheMaxGb < 0 || (cacheMaxGb > 0 && cacheMaxGb > maxAllowedCacheGb)) {
    throw new Error(
      nodeStorage === "instance-store"
        ? `SBX_CACHE_MAX_GB must be a non-negative integer, not ${JSON.stringify(trimmedCache)}`
        : `SBX_CACHE_MAX_GB must be 0 or an integer between 1 and ${maxAllowedCacheGb}, not ${JSON.stringify(trimmedCache)}`,
    )
  }
  const useGp3Fallback = nodeStorage === "auto" && nodeInstanceTypes.length === 0
  const preferNvme = nodeInstanceTypes.length > 0 ? nodeStorage === "instance-store" : nodeStorage !== "gp3"
  const effectiveWarmInstanceTypes = warmNodeInstanceTypes.length > 0 ? [...warmNodeInstanceTypes] : [...nodeInstanceTypes]
  return { nodeStorage, cacheMaxGb, useGp3Fallback, preferNvme, effectiveWarmInstanceTypes }
}

export function buildNodePoolRequirements(opts: {
  readonly zone: string
  readonly cpus?: string
  readonly nvme?: boolean
  readonly instanceTypes?: readonly string[]
}): NodePoolRequirement[] {
  const pinned = opts.instanceTypes && opts.instanceTypes.length > 0 ? [...opts.instanceTypes] : undefined
  return [
    // Launched able to run Nitro Sandboxes. A node that comes for a waiting sandbox is anyway;
    // one that is made ahead of time is only when the pool says so.
    { key: "eks.amazonaws.com/nitro-sandbox", operator: "In", values: ["true"] },
    { key: "kubernetes.io/arch", operator: "In", values: ["arm64"] },
    { key: "kubernetes.io/os", operator: "In", values: ["linux"] },
    { key: "karpenter.sh/capacity-type", operator: "In", values: ["on-demand"] },
    ...(pinned
      ? [{ key: "node.kubernetes.io/instance-type", operator: "In" as const, values: pinned }]
      : [
          { key: "eks.amazonaws.com/instance-category", operator: "In" as const, values: opts.cpus ? ["m"] : ["c", "m", "r"] },
          { key: "eks.amazonaws.com/instance-generation", operator: "Gt" as const, values: ["6"] },
        ]),
    { key: "topology.kubernetes.io/zone", operator: "In", values: [opts.zone] },
    ...(opts.nvme ? [{ key: "eks.amazonaws.com/instance-local-nvme", operator: "Gt" as const, values: ["0"] }] : []),
    ...(!pinned && opts.cpus ? [{ key: "eks.amazonaws.com/instance-cpu", operator: "In" as const, values: [opts.cpus] }] : []),
  ]
}

export function buildNodePools(opts: {
  readonly prefix: string
  readonly nodeClassName: string
  readonly zone: string
  readonly labels: Readonly<Record<string, string>>
  readonly warmNodes: number
  readonly warmCpu: string
  readonly storage: StorageConfig
  readonly nodeInstanceTypes: readonly string[]
}): NodePoolDefinition[] {
  const { prefix, nodeClassName, zone, labels, warmNodes, warmCpu, storage, nodeInstanceTypes } = opts
  const templateFor = (reqOpts: { readonly cpus?: string; readonly nvme?: boolean; readonly instanceTypes?: readonly string[] }) => ({
    metadata: { labels },
    spec: {
      nodeClassRef: { group: "eks.amazonaws.com" as const, kind: "NodeClass" as const, name: nodeClassName },
      requirements: buildNodePoolRequirements({ zone, ...reqOpts }),
    },
  })

  const pools: NodePoolDefinition[] = [
    {
      manifestId: "Nodes",
      name: prefix,
      spec: {
        ...(storage.useGp3Fallback ? { weight: 50 } : {}),
        template: templateFor({
          nvme: storage.preferNvme,
          ...(nodeInstanceTypes.length > 0 ? { instanceTypes: nodeInstanceTypes } : {}),
        }),
        disruption: { consolidationPolicy: "WhenEmpty", consolidateAfter: "10m" },
      },
    },
  ]
  if (storage.useGp3Fallback) {
    pools.push({
      manifestId: "NodesGp3",
      name: `${prefix}-gp3`,
      spec: {
        weight: 10,
        template: templateFor({ nvme: false }),
        disruption: { consolidationPolicy: "WhenEmpty", consolidateAfter: "10m" },
      },
    })
  }
  if (warmNodes > 0) {
    pools.push({
      manifestId: "WarmNodes",
      name: `${prefix}-warm`,
      spec: {
        replicas: warmNodes,
        limits: { nodes: warmNodes + 1 },
        template: templateFor({
          cpus: warmCpu,
          nvme: storage.nodeStorage === "instance-store",
          ...(storage.effectiveWarmInstanceTypes.length > 0 ? { instanceTypes: storage.effectiveWarmInstanceTypes } : {}),
        }),
      },
    })
  }
  return pools
}

export const SNAPSHOT_PROXY_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-trixie"
export const NODE_DAEMON_BIN = "/usr/local/bin/sbx-node-daemon"

export type DaemonRole = "blob-cache" | "node-proxy" | "snapshot-proxy"

/** Resolve the container image for Rust `sbx-node-daemon` DaemonSets (`SBX_DAEMON_IMAGE` or `<ecr>:sbx-node-daemon`). */
export function resolveDaemonImage(rawDaemonImage: string, defaultRepoUri: string): string {
  const explicit = rawDaemonImage.trim()
  if (explicit) return explicit
  const repo = defaultRepoUri.trim().replace(/\/+$/, "")
  if (!repo) throw new Error("SBX_DAEMON_IMAGE or ECR repository URI is required")
  return `${repo}:sbx-node-daemon`
}

/** Return the container command for a `${app}-system` DaemonSet role. */
export function buildDaemonCommand(role: DaemonRole): string[] {
  switch (role) {
    case "blob-cache":
      return [NODE_DAEMON_BIN, "blob-cache", "/etc/sbx-cache-cfg/config.json"]
    case "node-proxy":
      return [NODE_DAEMON_BIN, "node-proxy", "/etc/sbx-node-proxy-cfg/config.json"]
    case "snapshot-proxy":
      return ["python3", "/etc/sbx-snapshot-cfg/snapshot-daemon.py", "/etc/sbx-snapshot-cfg/config.json"]
  }
}

/** Minimal `resourceNames`-scoped RBAC in `${app}-system`; never grants `egress-ca` or `pods/exec`. */
export function buildSystemControlRoleRules(prefix: string, cacheMaxGb: number) {
  return [
    { apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "watch"] },
    { apiGroups: [""], resources: ["pods/portforward"], verbs: ["get", "create"] },
    { apiGroups: [""], resources: ["services"], verbs: ["get", "list"] },
    {
      apiGroups: [""],
      resources: ["secrets"],
      resourceNames: [
        `${prefix}-node-proxy-auth`,
        `${prefix}-snapshot-proxy-auth`,
        `${prefix}-agent-master`,
        ...(cacheMaxGb > 0 ? [`${prefix}-blob-cache-auth`] : []),
      ],
      verbs: ["get"],
    },
  ]
}
