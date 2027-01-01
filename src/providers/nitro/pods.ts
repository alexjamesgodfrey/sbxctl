/**
 * Kubernetes Pod, Service, Secret, NetworkPolicy, and runtime ConfigMap builders for the
 * AWS Nitro provider (shared-DaemonSet standby + cold-agent pods, hold slots, and sidecars).
 */
import { createHash, randomBytes } from "node:crypto"
import type { SidecarSpec } from "../../core/plugin.ts"
import { derivePodAgentToken } from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import { generateEphemeralCa } from "./aws.ts"
import agentPy from "./guest/agent.py" with { type: "text" }
import egressAllowlistPy from "./guest/egress-allowlist.py" with { type: "text" }
import launchDiskSh from "./guest/launch-disk.sh" with { type: "text" }
import launchRestoreSh from "./guest/launch-restore.sh" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import { SBX_NFS_ABI } from "./nfs-image.ts"
import { BASE_SNAPSHOT_ANN, buildLocalityNodeAffinity, buildRequiredNodeAffinity } from "./scheduling.ts"
import { AGENT_NONCE_ANN, RESERVATION_KEY, SHARED_PROXY_ANN, type NitroConfig } from "./types.ts"
import { k8sName, type KubeObject } from "./util.ts"

const EGRESS_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-trixie"

const ipv4ToInt = (ip: string): number | null => {
  const parts = ip.split(".")
  if (parts.length !== 4) return null
  let out = 0
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null
    const n = Number(p)
    if (n > 255) return null
    out = ((out << 8) | n) >>> 0
  }
  return out
}

const ipv4Range = (cidr: string): readonly [number, number] | null => {
  const [ipStr, prefixStr] = cidr.split("/")
  if (!ipStr || !prefixStr || !/^\d+$/.test(prefixStr)) return null
  const prefix = Number(prefixStr)
  const ip = ipv4ToInt(ipStr)
  if (ip === null || prefix < 0 || prefix > 32) return null
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const start = (ip & mask) >>> 0
  const end = (start | (~mask >>> 0)) >>> 0
  return [start, end]
}

const RESERVED_V4_RANGES = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map((c) => ipv4Range(c)!)

const isPublicAllowCidr = (entry: string): boolean => {
  if (!entry.includes("/")) return false
  const [ipStr, prefixStr] = entry.split("/")
  if (!ipStr || !prefixStr || !/^\d+$/.test(prefixStr)) return false
  if (entry.includes(".")) {
    const r = ipv4Range(entry)
    if (!r) return false
    const [start, end] = r
    return !RESERVED_V4_RANGES.some(([rs, re]) => start <= re && end >= rs)
  }
  const prefix = Number(prefixStr)
  if (!ipStr.includes(":") || prefix <= 0 || prefix > 128) return false
  const low = ipStr.toLowerCase()
  if (low === "::" || low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe8") || low.startsWith("fe9") || low.startsWith("fea") || low.startsWith("feb") || low.startsWith("ff") || low.startsWith("::ffff:")) {
    return false
  }
  return true
}

export { k8sName } from "./util.ts"

export const SANDBOX = "sbxctl.dev/sandbox"
export const ROLE = "sbxctl.dev/role"
export const STAGING_FOR = "sbxctl.dev/staging-for"
export const BOOT = "sbxctl.dev/boot"
export const STANDBY_IMAGE = "sbxctl.dev/image-hash"
export const STANDBY_ARCH = "sbxctl.dev/arch"
export const STANDBY_CPU = "sbxctl.dev/cpu"
export const STANDBY_MEM = "sbxctl.dev/mem"
export const STANDBY_DISK = "sbxctl.dev/disk-gib"
export const STANDBY_CFG = "sbxctl.dev/standby-cfg"
export const STANDBY_EXPIRES = "sbxctl.dev/expires"
export const NFS_ABI = "sbxctl.dev/nfs-abi"
export const IMAGE = "sbxctl.dev/image"
export const ARCH = "sbxctl.dev/arch"
export const BOOTED = "sbxctl.dev/booted"
export const GONE_AT_ONCE = 1

export const POD_ANNOTATIONS = {
  "karpenter.sh/do-not-disrupt": "true",
  "sandbox.amazonaws.com/ingress-bandwidth": "2G",
  "sandbox.amazonaws.com/egress-bandwidth": "2G",
  "sandbox.amazonaws.com/ingress-packets-per-second": "200000",
  "sandbox.amazonaws.com/egress-packets-per-second": "200000",
  "sandbox.amazonaws.com/overlay-disk-bandwidth": "2G",
  "sandbox.amazonaws.com/overlay-disk-iops": "6000",
} as const

export const RUNTIME_CFG_HASH = createHash("sha256").update(`${launchSh}\0${launchDiskSh}\0${launchRestoreSh}\0${agentPy}`).digest("hex").slice(0, 12)
export const LEGACY_STANDBY_CFG_HASH = createHash("sha256").update(launchSh).digest("hex").slice(0, 12)

const warmInitContainers = (initImages?: ReadonlyArray<string>) =>
  (initImages ?? []).map((img, idx) => ({
    name: `warm-${idx + 1}`,
    image: img,
    command: ["true"],
    resources: { requests: { cpu: "50m", memory: "64Mi" }, limits: { cpu: "50m", memory: "64Mi" } },
  }))

/** Reservation hold pod manifest (low priority when unkeyed so any real sandbox preempts it). */
export const holdPodSpec = (opts: {
  readonly name: string
  readonly app: string
  readonly namespace: string
  readonly runtimeClass: string
  readonly reservePriorityClass: string
  readonly reservationId: string
  readonly profileLabel: string
  readonly ownerLabel: string
  readonly seconds: number
  readonly expires: string
  readonly cpu: number
  readonly memoryMiB: number
  readonly asked: { readonly cpu: string; readonly memory: string }
  readonly command: ReadonlyArray<string>
  readonly image: string
  readonly arch: string
  readonly key?: string
  readonly initImages?: ReadonlyArray<string>
  readonly requiredNodeAffinity?: KubeObject
}): KubeObject => {
  const initContainers = warmInitContainers(opts.initImages)
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: opts.name,
      namespace: opts.namespace,
      labels: {
        "sbxctl.dev/app": opts.app,
        [ROLE]: "reservation",
        "sbxctl.dev/reservation": opts.reservationId,
        ...(opts.key ? { [RESERVATION_KEY]: opts.key } : {}),
        "sbxctl.dev/profile": opts.profileLabel,
        "sbxctl.dev/owner": opts.ownerLabel,
        [STANDBY_ARCH]: opts.arch,
        [STANDBY_CPU]: String(opts.cpu),
        [STANDBY_MEM]: String(opts.memoryMiB),
      },
      annotations: { "karpenter.sh/do-not-disrupt": "true", [STANDBY_EXPIRES]: opts.expires },
    },
    spec: {
      runtimeClassName: opts.runtimeClass,
      nodeSelector: { "kubernetes.io/arch": opts.arch },
      ...(opts.requiredNodeAffinity ? { affinity: opts.requiredNodeAffinity } : {}),
      ...(opts.key ? {} : { priorityClassName: opts.reservePriorityClass }),
      restartPolicy: "Never",
      automountServiceAccountToken: false,
      enableServiceLinks: false,
      terminationGracePeriodSeconds: 1,
      activeDeadlineSeconds: opts.seconds,
      ...(initContainers.length ? { initContainers } : {}),
      containers: [{ name: "hold", image: opts.image, command: [...opts.command], resources: { requests: opts.asked, limits: opts.asked } }],
    },
  }
}

export interface PodBuilderDeps {
  readonly config: NitroConfig
  readonly ns: string
  readonly aws: AwsServices
  readonly apply: (what: string, objects: ReadonlyArray<KubeObject>) => Promise<string>
}

export const createPodBuilders = ({ config, ns, aws, apply }: PodBuilderDeps) => {
  const runtimeConfigMapName = `${config.prefix}-runtime-${RUNTIME_CFG_HASH}`

  // EKS Nitro Sandboxes sizes local scratch from `ephemeral-storage` (+2 GiB headroom for layer/FS metadata).
  const ephemeralDiskResources = (base: { readonly cpu: string; readonly memory: string }) => ({
    ...base,
    "ephemeral-storage": `${config.diskGiB + 2}Gi`,
  })

  const meta = (name: string, pod: string, role: string, more: Record<string, string> = {}) => ({
    name,
    namespace: ns,
    labels: { "sbxctl.dev/app": config.app, [SANDBOX]: pod, [ROLE]: role, ...more },
  })

  const podSpec = (arch: string, lifetimeSeconds: number, more: KubeObject): KubeObject => ({
    runtimeClassName: config.runtimeClass,
    restartPolicy: "Never",
    automountServiceAccountToken: false,
    enableServiceLinks: false,
    nodeSelector: { "kubernetes.io/arch": arch },
    ...(lifetimeSeconds > 0 ? { activeDeadlineSeconds: lifetimeSeconds } : {}),
    ...more,
  })

  const preferNodeAffinity = (nodeName?: string): KubeObject =>
    nodeName ? { affinity: buildLocalityNodeAffinity([{ nodeName, weight: 100 }]) } : {}

  const withPreferNode = (obj: KubeObject, nodeName?: string): KubeObject =>
    obj.kind === "Pod" && nodeName ? { ...obj, spec: { ...obj.spec, ...preferNodeAffinity(nodeName) } } : obj

  const fence = (pod: string, allowEgressProxy = false): KubeObject => ({
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: meta(pod, pod, "fence"),
    spec: {
      podSelector: { matchLabels: { [SANDBOX]: pod }, matchExpressions: [{ key: ROLE, operator: "In", values: ["sidecar", "egress", "snapshot"] }] },
      policyTypes: ["Ingress"],
      ingress: [
        {
          from: [
            { podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "sandbox" } } },
            ...(allowEgressProxy ? [{ podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "egress" } } }] : []),
          ],
        },
      ],
    },
  })

  const sidecarObjects = async (pod: string, side: SidecarSpec, image: string, arch: string, lifetimeSeconds: number): Promise<{ readonly objects: KubeObject[]; readonly caCert?: string }> => {
    const name = `${pod}-${k8sName(side.name)}`
    const values: Record<string, string> = { ...(side.env ?? {}) }
    for (const map of await Promise.all((side.secrets ?? []).map((s) => aws.readSecret(s)))) Object.assign(values, map)
    let caCert: string | undefined
    if (side.ca) {
      const ca = generateEphemeralCa(`${name} sidecar`)
      values.SBX_EGRESS_CA_CERT = ca.caCert
      values.SBX_EGRESS_CA_KEY = ca.caKey
      caCert = ca.caCert
    }
    const ports = side.ports?.length ? side.ports : [443]
    const identityVol = side.identityToken
      ? { volumes: [{ name: "identity", projected: { sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 3600, path: "token" } }] } }] }
      : {}
    const objects: KubeObject[] = [
      { apiVersion: "v1", kind: "Secret", metadata: meta(name, pod, "sidecar"), type: "Opaque", stringData: values },
      {
        apiVersion: "v1",
        kind: "Service",
        metadata: meta(name, pod, "sidecar"),
        spec: { selector: { ...meta(name, pod, "sidecar").labels, "sbxctl.dev/pod": name }, ports: ports.map((p) => ({ name: `p-${p}`, port: p, targetPort: p })) },
      },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, pod, "sidecar", { "sbxctl.dev/pod": name }), annotations: POD_ANNOTATIONS },
        spec: podSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          // Custom identityToken sidecars run in ns (isolated from `${ns}-system`'s node-proxy SA); cluster.ts verifies this SA exists in ns.
          ...(side.identityToken ? { serviceAccountName: config.sidecarServiceAccount } : {}),
          containers: [
            {
              name: "sidecar",
              image,
              command: [...side.command],
              envFrom: [{ secretRef: { name } }],
              ...(side.identityToken
                ? {
                    env: [{ name: "SBX_IDENTITY_TOKEN_FILE", value: "/var/run/sbx-identity/token" }],
                    volumeMounts: [{ name: "identity", mountPath: "/var/run/sbx-identity", readOnly: true }],
                  }
                : {}),
              ports: ports.map((containerPort) => ({ containerPort })),
              resources: { requests: { cpu: "250m", memory: `${side.memoryMiB}Mi` }, limits: { memory: `${side.memoryMiB}Mi` } },
            },
          ],
          ...identityVol,
        }),
      },
    ]
    return { objects, ...(caCert ? { caCert } : {}) }
  }

  const egressAllowlistObjects = (opts: {
    readonly pod: string
    readonly arch: string
    readonly lifetimeSeconds: number
    readonly allow: ReadonlyArray<string>
    readonly routes: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
    readonly sidecars: ReadonlyArray<SidecarSpec>
  }): { readonly objects: KubeObject[]; readonly caCert?: string } => {
    const name = `${opts.pod}-egress`
    const hasHeaderRoutes = Object.keys(opts.routes).length > 0
    const ca = hasHeaderRoutes ? generateEphemeralCa(`${opts.pod} egress`) : null
    const sidecarRoutes: Record<string, string> = {}
    for (const side of opts.sidecars) {
      const targetPort = side.ports?.[0] ?? 443
      for (const domain of side.domains ?? []) {
        sidecarRoutes[domain.toLowerCase()] = `${opts.pod}-${k8sName(side.name)}.${ns}.svc.cluster.local:${targetPort}`
      }
    }
    const servicePorts = [
      ...(hasHeaderRoutes ? [{ name: "https", port: 443, targetPort: 443 }] : []),
      { name: "proxy", port: 3128, targetPort: 3128 },
    ]
    const cfg: Record<string, unknown> = {
      listen: "0.0.0.0",
      port: 443,
      ...(ca ? { ca_cert: ca.caCert, ca_key: ca.caKey } : {}),
      routes: opts.routes,
      allow_only: true,
      proxy_port: 3128,
      allow: [...opts.allow],
      ...(Object.keys(sidecarRoutes).length ? { sidecar_routes: sidecarRoutes } : {}),
    }
    const objects: KubeObject[] = [
      {
        apiVersion: "v1",
        kind: "Secret",
        metadata: meta(name, opts.pod, "egress"),
        type: "Opaque",
        stringData: { "config.json": JSON.stringify(cfg), "egress.py": egressAllowlistPy },
      },
      {
        apiVersion: "v1",
        kind: "Service",
        metadata: meta(name, opts.pod, "egress"),
        spec: { selector: { ...meta(name, opts.pod, "egress").labels, "sbxctl.dev/pod": name }, ports: servicePorts },
      },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, opts.pod, "egress", { "sbxctl.dev/pod": name }), annotations: POD_ANNOTATIONS },
        spec: podSpec(opts.arch, opts.lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          containers: [
            {
              name: "egress",
              image: EGRESS_IMAGE,
              command: ["python3", "/etc/sbx-egress/egress.py", "/etc/sbx-egress/config.json"],
              volumeMounts: [{ name: "config", mountPath: "/etc/sbx-egress", readOnly: true }],
              ports: servicePorts.map((p) => ({ containerPort: p.targetPort })),
              resources: { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "256Mi" } },
            },
          ],
          volumes: [{ name: "config", secret: { secretName: name, defaultMode: 0o440 } }],
        }),
      },
    ]
    return { objects, ...(ca ? { caCert: ca.caCert } : {}) }
  }

  const egressOnlyPolicy = (pod: string, allow: ReadonlyArray<string>, opts?: { readonly blobCacheNamespace?: string }): KubeObject => ({
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: meta(`${pod}-egress-only`, pod, "egress-only"),
    spec: {
      podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "sandbox" } },
      policyTypes: ["Egress"],
      egress: [
        { to: [{ podSelector: { matchLabels: { [SANDBOX]: pod } } }] },
        ...(opts?.blobCacheNamespace
          ? [
              {
                to: [
                  {
                    namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": opts.blobCacheNamespace } },
                    podSelector: { matchLabels: { [ROLE]: "blob-cache" } },
                  },
                ],
                ports: [{ protocol: "TCP", port: 8081 }],
              },
            ]
          : []),
        {
          to: [
            { ipBlock: { cidr: "172.20.0.10/32" } },
            { ipBlock: { cidr: "169.254.20.10/32" } },
            { ipBlock: { cidr: "169.254.169.253/32" } },
            { ipBlock: { cidr: "10.0.0.0/8" } },
            { ipBlock: { cidr: "172.16.0.0/12" } },
            { ipBlock: { cidr: "192.168.0.0/16" } },
          ],
          ports: [{ protocol: "UDP", port: 53 }, { protocol: "TCP", port: 53 }],
        },
        ...allow.filter(isPublicAllowCidr).map((cidr) => ({ to: [{ ipBlock: { cidr } }] })),
      ],
    },
  })

  let runtimeCmEnsured = false
  let runtimeCmInFlight: Promise<string> | null = null
  const ensureRuntimeConfigMap = async (opts?: { readonly force?: boolean }): Promise<string> => {
    if (!opts?.force && runtimeCmEnsured) return runtimeConfigMapName
    if (runtimeCmInFlight) return runtimeCmInFlight
    const work = (async () => {
      await apply("creating runtime ConfigMap", [
        {
          apiVersion: "v1",
          kind: "ConfigMap",
          metadata: { name: runtimeConfigMapName, namespace: ns, labels: { "sbxctl.dev/app": config.app, [ROLE]: "runtime-cfg" } },
          data: {
            "launch.sh": launchSh,
            "launch-disk.sh": launchDiskSh,
            "launch-restore.sh": launchRestoreSh,
            "agent.py": agentPy,
          },
        },
      ])
      runtimeCmEnsured = true
      return runtimeConfigMapName
    })().finally(() => {
      if (runtimeCmInFlight === work) runtimeCmInFlight = null
    })
    runtimeCmInFlight = work
    return work
  }

  const formatSnapshotWarmUrl = (ip?: string | null): string | undefined => {
    const s = ip?.trim()
    if (!s) return undefined
    const host = s.includes(":") && !s.startsWith("[") ? `[${s}]` : s
    return `http://${host}:8080`
  }

  const sandboxContainer = (opts: {
    readonly image: string
    readonly command: ReadonlyArray<string>
    readonly podTokenHash?: string
    readonly snapshotWarmUrl?: string
    readonly resources: Record<string, string>
    readonly diskVolName: string
    readonly diskMountPath: string
  }) => ({
    name: "sandbox",
    image: opts.image,
    command: [...opts.command],
    env: [
      { name: "SBX_RUNTIME_DIR", value: "/run/sbx-runtime" },
      ...(opts.podTokenHash ? [{ name: "SBX_AGENT_TOKEN_HASH", value: opts.podTokenHash }] : []),
      ...(opts.snapshotWarmUrl ? [{ name: "SBX_SNAPSHOT_WARM_URL", value: opts.snapshotWarmUrl }] : []),
    ],
    securityContext: { privileged: true },
    resources: { requests: opts.resources, limits: opts.resources },
    volumeMounts: [
      { name: opts.diskVolName, mountPath: opts.diskMountPath },
      { name: "runtime", mountPath: "/run/sbx-runtime", readOnly: true },
    ],
  })

  const runtimeVolume = { name: "runtime", configMap: { name: runtimeConfigMapName, defaultMode: 0o755 } }

  const standbyPodSpec = (opts: {
    readonly reservationId: string
    readonly slotIndex: number
    readonly profileLabel: string
    readonly ownerLabel: string
    readonly ttlSeconds: number
    readonly expires: string
    readonly cpu: number
    readonly memoryMiB: number
    readonly image: string
    readonly arch: string
    readonly reservationKey?: string
    readonly initImages?: ReadonlyArray<string>
    readonly agentMasterKey?: string | null
    readonly snapshotSvcIp?: string | null
    readonly requiredNodes?: ReadonlyArray<string>
  }): KubeObject => {
    const podName = `warm-${opts.reservationId}-${opts.slotIndex}`
    const imgHash = createHash("sha256").update(opts.image).digest("hex").slice(0, 16)
    const resources = ephemeralDiskResources({ cpu: String(opts.cpu), memory: `${opts.memoryMiB}Mi` })
    const initContainers = warmInitContainers(opts.initImages)
    const masterKey = opts.agentMasterKey ?? null
    const agentNonce = masterKey ? randomBytes(16).toString("hex") : undefined
    const podTokenHash = masterKey && agentNonce ? derivePodAgentToken(masterKey, ns, podName, agentNonce).podTokenHash : undefined
    const snapshotWarmUrl = formatSnapshotWarmUrl(opts.snapshotSvcIp)
    return {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: podName,
        namespace: ns,
        labels: {
          "sbxctl.dev/app": config.app,
          [ROLE]: "standby",
          "sbxctl.dev/reservation": opts.reservationId,
          ...(opts.reservationKey ? { [RESERVATION_KEY]: opts.reservationKey } : {}),
          "sbxctl.dev/profile": opts.profileLabel,
          "sbxctl.dev/owner": opts.ownerLabel,
          [STANDBY_IMAGE]: imgHash,
          [STANDBY_ARCH]: opts.arch,
          [STANDBY_CPU]: String(opts.cpu),
          [STANDBY_MEM]: String(opts.memoryMiB),
          [STANDBY_DISK]: String(config.diskGiB),
          [STANDBY_CFG]: RUNTIME_CFG_HASH,
        },
        annotations: {
          ...POD_ANNOTATIONS,
          [STANDBY_EXPIRES]: opts.expires,
          [NFS_ABI]: SBX_NFS_ABI,
          ...(agentNonce ? { [AGENT_NONCE_ANN]: agentNonce } : {}),
        },
      },
      spec: podSpec(opts.arch, Math.max(opts.ttlSeconds, 24 * 3600 + opts.ttlSeconds + 600), {
        terminationGracePeriodSeconds: 300,
        ...(opts.requiredNodes?.length ? { affinity: buildRequiredNodeAffinity(opts.requiredNodes) } : {}),
        ...(initContainers.length ? { initContainers } : {}),
        containers: [
          sandboxContainer({
            image: opts.image,
            command: ["bash", "/run/sbx-runtime/launch.sh", "--standby", String(opts.ttlSeconds), String(config.diskGiB)],
            ...(podTokenHash ? { podTokenHash } : {}),
            ...(snapshotWarmUrl ? { snapshotWarmUrl } : {}),
            resources,
            diskVolName: "disk",
            diskMountPath: "/sbx-disk-backing",
          }),
        ],
        volumes: [{ name: "disk", emptyDir: { sizeLimit: `${config.diskGiB}Gi` } }, runtimeVolume],
      }),
    }
  }

  const coldAgentPodSpec = (opts: {
    readonly podName: string
    readonly boot: string
    readonly image: string
    readonly arch: string
    readonly cpu: number
    readonly memoryMiB: number
    readonly lifetimeSeconds: number
    readonly diskMode: "ephemeral" | "ebs"
    readonly legacyDisk?: string
    readonly reserveKey?: string
    readonly baseSnapshotKey?: string
    readonly agentNonce: string
    readonly podTokenHash: string
    readonly snapshotSvcIp?: string | null
    readonly hasCustomSidecars: boolean
    readonly egressOnly?: boolean
    readonly claimedHoldNode?: string
    readonly localityAffinity?: KubeObject | null
    readonly role?: "sandbox" | "staging"
    readonly sandboxLabel?: string | null
    readonly stagingFor?: string
    readonly expires?: string
    readonly ephemeral?: boolean
  }): KubeObject => {
    const role = opts.role ?? "sandbox"
    const sandboxLabel = opts.sandboxLabel === null ? null : (opts.sandboxLabel ?? opts.podName)
    const snapshotWarmUrl = formatSnapshotWarmUrl(opts.snapshotSvcIp)
    const baseResources = { cpu: String(opts.cpu), memory: `${opts.memoryMiB}Mi` }
    const podResources = opts.diskMode === "ephemeral" ? ephemeralDiskResources(baseResources) : baseResources
    const diskVolName = opts.legacyDisk ? "disk" : opts.diskMode === "ebs" ? `disk-${opts.boot}` : "disk"
    const diskVolume = opts.legacyDisk
      ? { name: diskVolName, persistentVolumeClaim: { claimName: opts.legacyDisk } }
      : opts.diskMode === "ebs"
        ? {
            name: diskVolName,
            ephemeral: {
              volumeClaimTemplate: {
                metadata: {
                  labels: {
                    "sbxctl.dev/app": config.app,
                    ...(sandboxLabel !== null ? { [SANDBOX]: sandboxLabel } : {}),
                    "sbxctl.dev/disk-of": opts.podName,
                  },
                  annotations: { [NFS_ABI]: SBX_NFS_ABI },
                },
                spec: { accessModes: ["ReadWriteOncePod"], storageClassName: config.storageClass, resources: { requests: { storage: `${config.diskGiB}Gi` } } },
              },
            },
          }
        : { name: diskVolName, emptyDir: { sizeLimit: `${config.diskGiB}Gi` } }
    const labels: Record<string, string> = {
      "sbxctl.dev/app": config.app,
      ...(sandboxLabel !== null ? { [SANDBOX]: sandboxLabel } : {}),
      [ROLE]: role,
      [BOOT]: opts.boot,
      ...(opts.stagingFor ? { [STAGING_FOR]: opts.stagingFor } : {}),
      ...(opts.reserveKey ? { [RESERVATION_KEY]: opts.reserveKey } : {}),
      ...(opts.egressOnly ? { "sbxctl.dev/egress": "only" } : {}),
      ...(opts.ephemeral ? { "sbxctl.dev/ephemeral": "true" } : {}),
    }
    return {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: opts.podName,
        namespace: ns,
        labels,
        annotations: {
          ...POD_ANNOTATIONS,
          ...(opts.expires ? { [STANDBY_EXPIRES]: opts.expires } : {}),
          ...(opts.baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: opts.baseSnapshotKey } : {}),
          [NFS_ABI]: SBX_NFS_ABI,
          [AGENT_NONCE_ANN]: opts.agentNonce,
          [SHARED_PROXY_ANN]: opts.hasCustomSidecars ? "companions" : "1",
        },
      },
      spec: podSpec(opts.arch, opts.lifetimeSeconds, {
        terminationGracePeriodSeconds: 300,
        ...(opts.claimedHoldNode ? preferNodeAffinity(opts.claimedHoldNode) : opts.localityAffinity ? { affinity: opts.localityAffinity } : {}),
        containers: [
          sandboxContainer({
            image: opts.image,
            command: ["bash", "/run/sbx-runtime/launch.sh", "--cold-agent", String(config.diskGiB)],
            podTokenHash: opts.podTokenHash,
            ...(snapshotWarmUrl ? { snapshotWarmUrl } : {}),
            resources: podResources,
            diskVolName,
            diskMountPath: opts.diskMode === "ebs" ? "/sbx-disk" : "/sbx-disk-backing",
          }),
        ],
        volumes: [diskVolume, runtimeVolume],
      }),
    }
  }

  return {
    runtimeConfigMapName,
    ephemeralDiskResources,
    meta,
    podSpec,
    preferNodeAffinity,
    withPreferNode,
    fence,
    sidecarObjects,
    egressAllowlistObjects,
    egressOnlyPolicy,
    ensureRuntimeConfigMap,
    standbyPodSpec,
    coldAgentPodSpec,
  }
}
