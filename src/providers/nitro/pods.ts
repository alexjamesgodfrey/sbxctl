/**
 * Kubernetes Pod, Service, Secret, NetworkPolicy, and runtime ConfigMap builders for the
 * AWS Nitro provider (shared-DaemonSet standby + cold-agent pods, hold slots, and sidecars).
 */
import { createHash, randomBytes } from "node:crypto"
import type { SidecarSpec } from "../../core/plugin.ts"
import { derivePodAgentToken } from "./agent-client.ts"
import type { AwsServices } from "./aws.ts"
import agentPy from "./guest/agent.py" with { type: "text" }
import launchDiskSh from "./guest/launch-disk.sh" with { type: "text" }
import launchRestoreSh from "./guest/launch-restore.sh" with { type: "text" }
import launchSnapshotSh from "./guest/launch-snapshot.sh" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import layerPy from "./guest/layer.py" with { type: "text" }
import { BASE_SNAPSHOT_ANN, buildLocalityNodeAffinity, buildRequiredNodeAffinity } from "./scheduling.ts"
import { AGENT_NONCE_ANN, RESERVATION_KEY, SHARED_PROXY_ANN, type NitroConfig } from "./types.ts"
import { k8sName, type KubeObject } from "./util.ts"

export { k8sName } from "./util.ts"

export const SANDBOX = "sbxctl.dev/sandbox"
export const ROLE = "sbxctl.dev/role"
export const BOOT = "sbxctl.dev/boot"
export const STANDBY_IMAGE = "sbxctl.dev/image-hash"
export const STANDBY_ARCH = "sbxctl.dev/arch"
export const STANDBY_CPU = "sbxctl.dev/cpu"
export const STANDBY_MEM = "sbxctl.dev/mem"
export const STANDBY_DISK = "sbxctl.dev/disk-gib"
export const STANDBY_CFG = "sbxctl.dev/standby-cfg"
export const STANDBY_EXPIRES = "sbxctl.dev/expires"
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

export const RUNTIME_CFG_HASH = createHash("sha256").update(`${launchSh}\0${launchDiskSh}\0${launchSnapshotSh}\0${launchRestoreSh}\0${layerPy}\0${agentPy}`).digest("hex").slice(0, 12)
export const LEGACY_STANDBY_CFG_HASH = createHash("sha256").update(`${launchSh}\0${layerPy}`).digest("hex").slice(0, 12)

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

  const fence = (pod: string): KubeObject => ({
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: meta(pod, pod, "fence"),
    spec: {
      podSelector: { matchLabels: { [SANDBOX]: pod }, matchExpressions: [{ key: ROLE, operator: "In", values: ["sidecar", "egress", "snapshot"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "sandbox" } } }] }],
    },
  })

  const sidecarObjects = async (pod: string, side: SidecarSpec, image: string, arch: string, lifetimeSeconds: number): Promise<KubeObject[]> => {
    const name = `${pod}-${k8sName(side.name)}`
    const values: Record<string, string> = { ...(side.env ?? {}) }
    for (const map of await Promise.all((side.secrets ?? []).map((s) => aws.readSecret(s)))) Object.assign(values, map)
    const ports = side.ports?.length ? side.ports : [443]
    const identityVol = side.identityToken
      ? { volumes: [{ name: "identity", projected: { sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 3600, path: "token" } }] } }] }
      : {}
    return [
      { apiVersion: "v1", kind: "Secret", metadata: meta(name, pod, "sidecar"), type: "Opaque", stringData: values },
      {
        apiVersion: "v1",
        kind: "Service",
        metadata: meta(name, pod, "sidecar"),
        spec: { selector: { "sbxctl.dev/pod": name }, ports: ports.map((p) => ({ name: `p-${p}`, port: p, targetPort: p })) },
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
  }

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
            "launch-snapshot.sh": launchSnapshotSh,
            "launch-restore.sh": launchRestoreSh,
            "layer.py": layerPy,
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

  const sandboxContainer = (opts: {
    readonly image: string
    readonly command: ReadonlyArray<string>
    readonly podTokenHash?: string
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
    readonly requiredNodes?: ReadonlyArray<string>
  }): KubeObject => {
    const podName = `warm-${opts.reservationId}-${opts.slotIndex}`
    const imgHash = createHash("sha256").update(opts.image).digest("hex").slice(0, 16)
    const resources = ephemeralDiskResources({ cpu: String(opts.cpu), memory: `${opts.memoryMiB}Mi` })
    const initContainers = warmInitContainers(opts.initImages)
    const masterKey = opts.agentMasterKey ?? null
    const agentNonce = masterKey ? randomBytes(16).toString("hex") : undefined
    const podTokenHash = masterKey && agentNonce ? derivePodAgentToken(masterKey, ns, podName, agentNonce).podTokenHash : undefined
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
    readonly hasCustomSidecars: boolean
    readonly claimedHoldNode?: string
    readonly localityAffinity?: KubeObject | null
  }): KubeObject => {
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
                metadata: { labels: { "sbxctl.dev/app": config.app, [SANDBOX]: opts.podName, "sbxctl.dev/disk-of": opts.podName } },
                spec: { accessModes: ["ReadWriteOncePod"], storageClassName: config.storageClass, resources: { requests: { storage: `${config.diskGiB}Gi` } } },
              },
            },
          }
        : { name: diskVolName, emptyDir: { sizeLimit: `${config.diskGiB}Gi` } }
    return {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        ...meta(opts.podName, opts.podName, "sandbox", { [BOOT]: opts.boot, ...(opts.reserveKey ? { [RESERVATION_KEY]: opts.reserveKey } : {}) }),
        annotations: {
          ...POD_ANNOTATIONS,
          ...(opts.baseSnapshotKey ? { [BASE_SNAPSHOT_ANN]: opts.baseSnapshotKey } : {}),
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
    ensureRuntimeConfigMap,
    standbyPodSpec,
    coldAgentPodSpec,
  }
}
