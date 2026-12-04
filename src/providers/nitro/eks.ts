/**
 * Amazon EKS backend for AWS Nitro Sandboxes.
 *
 * Runs each sandbox in a Kubernetes Pod with `runtimeClassName: isolated-sandbox` (or
 * `confidential-sandbox` when `isolation: "confidential"`). Each sidecar and the optional egress
 * header-injection proxy run in sibling Pods behind ClusterIP Services so secrets and identity
 * tokens never enter the sandbox microVM. Persistent storage (`/sbx-disk`) uses an EBS PVC
 * snapshotted via Kubernetes CSI `VolumeSnapshot` (or direct `ec2:CreateSnapshot` fallback).
 */
import { randomBytes } from "node:crypto"
import { Effect } from "effect"
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import { NameInUse, SbxError, type CreateRequest, type ExitSnapshot, type ProviderInstance } from "../../core/provider.ts"
import { generateEphemeralCa, type AwsServices } from "./aws.ts"
import launchSh from "./guest/launch.sh" with { type: "text" }
import proxyPy from "./guest/proxy.py" with { type: "text" }
import type { ImageBuilder } from "./images.ts"
import {
  formatNitroInstanceId,
  formatNitroSnapshotId,
  parseNitroInstanceId,
  parseNitroSnapshotId,
  shortMessage,
  type NitroBackendDriver,
  type NitroTransport,
  type ResolvedNitroConfig,
} from "./types.ts"

const rand = (bytes = 4) => randomBytes(bytes).toString("hex")

export const createEksBackend = (
  config: ResolvedNitroConfig,
  aws: AwsServices,
  images: ImageBuilder,
  transport: NitroTransport,
): NitroBackendDriver => {
  const eks = config.eks!
  const k8sName = (raw: string) => raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63)

  const kubeFlags = (withNamespace = true) => [
    ...(eks.kubeconfig ? ["--kubeconfig", eks.kubeconfig] : []),
    ...(eks.context ? ["--context", eks.context] : []),
    ...(withNamespace ? ["-n", eks.namespace] : []),
  ]

  const kubectl = async (args: ReadonlyArray<string>, options: { namespace?: boolean; input?: string; timeoutMs?: number } = {}) => {
    const res = await transport.exec("kubectl", [...kubeFlags(options.namespace ?? true), ...args], {
      ...(options.input !== undefined ? { input: options.input } : {}),
      timeoutMs: options.timeoutMs ?? 60_000,
    })
    if (res.code === -1 && res.stderr.includes("ENOENT")) {
      throw new SbxError({ message: "kubectl is not installed (or not on PATH)" })
    }
    return res
  }

  const kubectlJson = async <A = Record<string, any>>(args: ReadonlyArray<string>, options: { namespace?: boolean; input?: string } = {}): Promise<A> => {
    const res = await kubectl([...args, "-o", "json"], options)
    if (res.code !== 0) {
      throw new SbxError({ message: `kubectl ${args[0] ?? "cmd"} failed: ${res.stderr.trim().split("\n").pop() || `exit ${res.code}`}` })
    }
    return JSON.parse(res.stdout) as A
  }

  const applyManifest = async (manifest: Record<string, unknown>, namespace = true) => {
    const res = await kubectl(["apply", "-f", "-"], { namespace, input: JSON.stringify(manifest) })
    if (res.code !== 0) {
      throw new SbxError({ message: `kubectl apply failed: ${res.stderr.trim().split("\n").pop() || `exit ${res.code}`}` })
    }
  }

  const deleteResource = async (kind: string, name: string, ignoreNotFound = true) => {
    await kubectl(["delete", kind, name, ...(ignoreNotFound ? ["--ignore-not-found=true"] : []), "--wait=false"]).catch(() => undefined)
  }

  const getPod = async (podName: string): Promise<Record<string, any> | null> => {
    const res = await kubectl(["get", "pod", podName, "-o", "json"])
    if (res.code !== 0) {
      if (/NotFound|not found/i.test(res.stderr)) return null
      throw new SbxError({ message: `kubectl get pod ${podName} failed: ${res.stderr.trim().split("\n").pop() || `exit ${res.code}`}` })
    }
    return JSON.parse(res.stdout) as Record<string, any>
  }

  const ensureNamespace = async () => {
    const res = await kubectl(["get", "namespace", eks.namespace, "-o", "name"], { namespace: false })
    if (res.code === 0) return
    await applyManifest({ apiVersion: "v1", kind: "Namespace", metadata: { name: eks.namespace, labels: { "sbxctl.dev/app": config.app } } }, false)
  }

  let csiDriverPromise: Promise<string> | undefined
  const detectEbsCsiDriver = () =>
    (csiDriverPromise ??= kubectl(["get", "csidriver", "ebs.csi.eks.amazonaws.com", "-o", "name"], { namespace: false })
      .then((r) => (r.code === 0 ? "ebs.csi.eks.amazonaws.com" : "ebs.csi.aws.com"))
      .catch(() => "ebs.csi.aws.com"))

  let storageClassPromise: Promise<string> | undefined
  const ensureStorageClass = () =>
    (storageClassPromise ??= (async () => {
      const csiDriver = await detectEbsCsiDriver()
      const sc = await kubectl(["get", "storageclass", eks.storageClass, "-o", "name"], { namespace: false })
      if (sc.code !== 0) {
        await applyManifest(
          {
            apiVersion: "storage.k8s.io/v1",
            kind: "StorageClass",
            metadata: { name: eks.storageClass, labels: { "sbxctl.dev/app": config.app } },
            provisioner: csiDriver,
            volumeBindingMode: "WaitForFirstConsumer",
            reclaimPolicy: "Delete",
            allowVolumeExpansion: true,
            parameters: { type: "gp3", encrypted: "true" },
          },
          false,
        )
      }
      return csiDriver
    })().catch((cause) => {
      storageClassPromise = undefined
      throw cause
    }))

  const pickAvailabilityZone = async (): Promise<string> => {
    const nodesRes = await kubectl(["get", "nodes", "-o", "json"], { namespace: false })
    if (nodesRes.code === 0) {
      try {
        const nodes = JSON.parse(nodesRes.stdout) as { items?: Array<{ metadata?: { labels?: Record<string, string> } }> }
        for (const n of nodes.items ?? []) {
          const zone = n.metadata?.labels?.["topology.kubernetes.io/zone"]
          if (zone) return zone
        }
      } catch {
        // Fall through to cluster subnet lookup when nodes aren't up yet.
      }
    }
    const cluster = await aws.awsJson<{ cluster?: { resourcesVpcConfig?: { subnetIds?: string[] } } }>([
      "eks", "describe-cluster", "--name", eks.cluster,
    ])
    const subnetId = cluster.cluster?.resourcesVpcConfig?.subnetIds?.[0]
    if (subnetId) {
      const sub = await aws.awsJson<{ Subnets?: Array<{ AvailabilityZone?: string }> }>([
        "ec2", "describe-subnets", "--subnet-ids", subnetId,
      ])
      const az = sub.Subnets?.[0]?.AvailabilityZone
      if (az) return az
    }
    return `${config.region}a`
  }

  const restoreEbsSnapshotVolume = async (
    snapId: string,
    sandboxName: string,
    pvName: string,
    pvcName: string,
    csiDriver: string,
  ): Promise<string> => {
    const az = await pickAvailabilityZone()
    const created = await aws.awsJson<{ VolumeId: string }>([
      "ec2", "create-volume",
      "--availability-zone", az,
      "--snapshot-id", snapId,
      "--volume-type", "gp3",
      "--size", String(config.diskGiB),
      "--tag-specifications",
      `ResourceType=volume,Tags=[{Key=sbxctl:app,Value=${config.app}},{Key=sbxctl:sandbox,Value=${sandboxName}},{Key=eks:eks-cluster-name,Value=${eks.cluster}},{Key=ebs.csi.eks.amazonaws.com/cluster,Value=true},{Key=kubernetes.io/cluster/${eks.cluster},Value=owned}]`,
    ])
    const volId = created.VolumeId
    const deadline = Date.now() + 120_000
    while (Date.now() < deadline) {
      const desc = await aws.awsJson<{ Volumes?: Array<{ State?: string }> }>([
        "ec2", "describe-volumes", "--volume-ids", volId,
      ])
      const st = desc.Volumes?.[0]?.State
      if (st === "available") break
      if (st === "error" || st === "deleting" || st === "deleted") {
        throw new SbxError({ message: `restored EBS volume ${volId} entered state ${st}` })
      }
      await transport.sleep(1000)
    }
    await applyManifest(
      {
        apiVersion: "v1",
        kind: "PersistentVolume",
        metadata: {
          name: pvName,
          labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/sandbox": sandboxName },
        },
        spec: {
          capacity: { storage: `${config.diskGiB}Gi` },
          accessModes: ["ReadWriteOnce"],
          persistentVolumeReclaimPolicy: "Delete",
          storageClassName: eks.storageClass,
          volumeMode: "Filesystem",
          csi: { driver: csiDriver, volumeHandle: volId, fsType: "ext4" },
          nodeAffinity: {
            required: {
              nodeSelectorTerms: [
                {
                  matchExpressions: [
                    { key: "topology.kubernetes.io/zone", operator: "In", values: [az] },
                  ],
                },
              ],
            },
          },
          claimRef: { namespace: eks.namespace, name: pvcName },
        },
      },
      false,
    )
    return pvName
  }

  const execInPod = async (
    podName: string,
    container: string,
    command: string,
    opts?: { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void },
  ): Promise<ExecResult> => {
    const res = await transport.exec(
      "kubectl",
      [...kubeFlags(true), "exec", "-i", podName, "-c", container, "--", "bash", "-c", command],
      {
        ...(opts?.stdin !== undefined ? { input: opts.stdin } : {}),
        ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
        timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000,
      },
    )
    return res
  }

  const waitPodRunning = async (podName: string, label: string, timeoutMs = 300_000): Promise<Record<string, any>> => {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const pod = await getPod(podName)
      if (!pod) throw new SbxError({ message: `pod ${podName} disappeared while starting` })
      const phase = pod.status?.phase as string | undefined
      if (phase === "Running") {
        const ready = (pod.status?.containerStatuses as Array<{ ready?: boolean }> | undefined)?.every((s) => s.ready !== false) ?? true
        if (ready && pod.status?.podIP) return pod
        if (!ready) {
          // Check if Pod has at least started container
          const started = (pod.status?.containerStatuses as Array<{ state?: { running?: unknown } }> | undefined)?.some((s) => Boolean(s.state?.running))
          if (started && pod.status?.podIP) return pod
        }
      }
      if (phase === "Failed" || phase === "Succeeded") {
        const msg = (pod.status?.message as string | undefined) ?? `pod entered phase ${phase}`
        throw new SbxError({ message: `${label} (${podName}) exited early: ${msg}` })
      }
      await transport.sleep(1000)
    }
    throw new SbxError({ message: `timed out waiting for ${label} (${podName}) to reach Running` })
  }

  const cleanupBootResources = async (podName: string, sidecars: ReadonlyArray<string>, hasEgress: boolean, deletePvc = true) => {
    const ops: Array<Promise<unknown>> = [
      deleteResource("pod", podName),
      deleteResource("configmap", `${podName}-cfg`),
      ...(deletePvc ? [deleteResource("pvc", `${podName}-disk`)] : []),
    ]
    for (const side of sidecars) {
      ops.push(
        deleteResource("pod", `${podName}-${side}`),
        deleteResource("service", `${podName}-${side}`),
        deleteResource("secret", `${podName}-${side}-sec`),
      )
    }
    if (hasEgress) {
      ops.push(
        deleteResource("pod", `${podName}-egress`),
        deleteResource("service", `${podName}-egress`),
        deleteResource("secret", `${podName}-egress-sec`),
      )
    }
    await Promise.allSettled(ops)
  }

  const snapshotPvc = async (podName: string, pvcName: string, imageUri: string): Promise<string> => {
    const snapName = k8sName(`${podName}-${rand(3)}`)
    const vsManifest = {
      apiVersion: "snapshot.storage.k8s.io/v1",
      kind: "VolumeSnapshot",
      metadata: { name: snapName, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/pod": podName } },
      spec: {
        volumeSnapshotClassName: eks.snapshotClass,
        source: { persistentVolumeClaimName: pvcName },
      },
    }
    const res = await kubectl(["apply", "-f", "-"], { input: JSON.stringify(vsManifest) })
    if (res.code === 0) {
      const deadline = Date.now() + 300_000
      while (Date.now() < deadline) {
        const vs = await kubectlJson<{ status?: { readyToUse?: boolean; error?: { message?: string } } }>(["get", "volumesnapshot", snapName])
        if (vs.status?.readyToUse) return formatNitroSnapshotId("eks", "vs", snapName, imageUri)
        if (vs.status?.error?.message) throw new SbxError({ message: `VolumeSnapshot ${snapName} failed: ${vs.status.error.message}` })
        await transport.sleep(1500)
      }
      throw new SbxError({ message: `timed out waiting for VolumeSnapshot ${snapName}` })
    }

    // Fallback when CSI VolumeSnapshot CRD isn't installed: snapshot the underlying EBS volume directly.
    const pvc = await kubectlJson<{ spec?: { volumeName?: string } }>(["get", "pvc", pvcName])
    const pvName = pvc.spec?.volumeName
    if (!pvName) throw new SbxError({ message: `cannot snapshot PVC ${pvcName}: no bound PV and VolumeSnapshot CRD unavailable (${res.stderr.trim()})` })
    const pv = await kubectlJson<{ spec?: { csi?: { volumeHandle?: string }; awsElasticBlockStore?: { volumeID?: string } } }>(["get", "pv", pvName], { namespace: false })
    const volId = pv.spec?.csi?.volumeHandle ?? pv.spec?.awsElasticBlockStore?.volumeID
    if (!volId) throw new SbxError({ message: `PV ${pvName} has no EBS volumeHandle` })
    const snap = await aws.awsJson<{ SnapshotId: string }>([
      "ec2", "create-snapshot", "--volume-id", volId, "--description", `sbxctl ${podName}`,
      "--tag-specifications", `ResourceType=snapshot,Tags=[{Key=sbxctl:app,Value=${config.app}},{Key=sbxctl:pod,Value=${podName}}]`,
    ])
    const deadline = Date.now() + 300_000
    while (Date.now() < deadline) {
      const desc = await aws.awsJson<{ Snapshots?: Array<{ State?: string; StateMessage?: string }> }>(["ec2", "describe-snapshots", "--snapshot-ids", snap.SnapshotId])
      const st = desc.Snapshots?.[0]
      if (st?.State === "completed") return formatNitroSnapshotId("eks", "ebs", snap.SnapshotId, imageUri)
      if (st?.State === "error") throw new SbxError({ message: `EBS snapshot ${snap.SnapshotId} failed: ${st.StateMessage ?? "unknown error"}` })
      await transport.sleep(1500)
    }
    throw new SbxError({ message: `timed out waiting for EBS snapshot ${snap.SnapshotId}` })
  }

  const wrap = (podName: string, boot: string, imageUri: string, sidecars: ReadonlyArray<string>, hasEgress: boolean): ProviderInstance => ({
    id: formatNitroInstanceId("eks", podName, boot),
    exec: (command, opts) =>
      Effect.tryPromise({
        try: () => execInPod(podName, "sandbox", command, opts),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks exec: ${shortMessage(cause)}`, cause })),
      }),
    alive: Effect.tryPromise({
      try: async () => {
        const pod = await getPod(podName)
        return Boolean(pod && pod.status?.phase === "Running" && pod.metadata?.labels?.["sbxctl.dev/boot"] === boot)
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks alive: ${shortMessage(cause)}`, cause })),
    }),
    snapshot: Effect.tryPromise({
      try: async () => {
        await execInPod(podName, "sandbox", "sync", { timeoutSeconds: 60 }).catch(() => undefined)
        return snapshotPvc(podName, `${podName}-disk`, imageUri)
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks snapshot: ${shortMessage(cause)}`, cause })),
    }),
    terminate: Effect.tryPromise({
      try: () => cleanupBootResources(podName, sidecars, hasEgress, true),
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks terminate: ${shortMessage(cause)}`, cause })),
    }),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the nitro (eks) provider has no public tunnels" })),
    connectToken: (port, metadata) =>
      Effect.tryPromise({
        try: async () => {
          const pod = await getPod(podName)
          const podIp = pod?.status?.podIP as string | undefined
          if (!podIp) throw new SbxError({ message: `pod ${podName} has no podIP yet` })
          let baseUrl = config.connectGatewayUrl
          if (!baseUrl) {
            const svcRes = await kubectl(["get", "service", `${config.appPrefix}-connect-gw`, "-o", "json"])
            if (svcRes.code === 0) {
              const svc = JSON.parse(svcRes.stdout) as { status?: { loadBalancer?: { ingress?: Array<{ hostname?: string; ip?: string }> } }; spec?: { ports?: Array<{ port?: number }> } }
              const ing = svc.status?.loadBalancer?.ingress?.[0]
              const host = ing?.hostname ?? ing?.ip
              const svcPort = svc.spec?.ports?.[0]?.port ?? 443
              if (host) baseUrl = `https://${host}${svcPort === 443 ? "" : `:${svcPort}`}`
            }
          }
          if (!baseUrl) {
            throw new SbxError({
              message: `nitro (eks): connectTokens needs connectGatewayUrl (or a LoadBalancer Service named ${config.appPrefix}-connect-gw in namespace ${eks.namespace})`,
            })
          }
          const token = await aws.signConnectToken(podIp, port, metadata)
          return { url: baseUrl.replace(/\/+$/, ""), token }
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks connectToken: ${shortMessage(cause)}`, cause })),
      }),
    sidecarExec: (sidecar, command, opts) =>
      Effect.tryPromise({
        try: () => execInPod(`${podName}-${k8sName(sidecar)}`, sidecar, command, opts),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `eks sidecarExec (${sidecar}): ${shortMessage(cause)}`, cause })),
      }),
  })

  const startSidecar = async (podName: string, side: SidecarSpec, imageUri: string): Promise<{ name: string; ip: string }> => {
    const sName = k8sName(side.name)
    const sidePod = `${podName}-${sName}`
    const secretName = `${podName}-${sName}-sec`
    const svcName = sidePod

    const secretEntries: Record<string, string> = { ...(side.env ?? {}) }
    for (const secName of side.secrets ?? []) {
      Object.assign(secretEntries, await aws.readSecret(secName))
    }

    await applyManifest({
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: secretName, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName } },
      type: "Opaque",
      stringData: secretEntries,
    })

    const ports = side.ports?.length ? side.ports : [443]
    await applyManifest({
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: svcName, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName } },
      spec: {
        selector: { "sbxctl.dev/pod": sidePod },
        ports: ports.map((p) => ({ name: `p-${p}`, port: p, targetPort: p })),
      },
    })

    const saName = eks.sidecarServiceAccount ?? `${config.appPrefix}-sidecar`
    const volumeMounts = side.identityToken ? [{ name: "oidc-token", mountPath: "/var/run/sbx-identity", readOnly: true }] : []
    const volumes = side.identityToken
      ? [
          {
            name: "oidc-token",
            projected: {
              sources: [
                {
                  serviceAccountToken: {
                    audience: "sts.amazonaws.com",
                    expirationSeconds: 3600,
                    path: "token",
                  },
                },
              ],
            },
          },
        ]
      : []

    await applyManifest({
      apiVersion: "v1",
      kind: "Pod",
      metadata: {
        name: sidePod,
        namespace: eks.namespace,
        labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName, "sbxctl.dev/pod": sidePod, "sbxctl.dev/role": "sidecar" },
      },
      spec: {
        runtimeClassName: eks.runtimeClass,
        restartPolicy: "Never",
        ...(side.identityToken ? { serviceAccountName: saName } : {}),
        containers: [
          {
            name: side.name,
            image: imageUri,
            command: [...side.command],
            envFrom: [{ secretRef: { name: secretName } }],
            ...(side.identityToken ? { env: [{ name: "SBX_IDENTITY_TOKEN_FILE", value: "/var/run/sbx-identity/token" }] } : {}),
            ports: ports.map((p) => ({ containerPort: p })),
            resources: {
              requests: { cpu: "250m", memory: `${side.memoryMiB}Mi` },
              limits: { cpu: "1", memory: `${side.memoryMiB}Mi` },
            },
            ...(volumeMounts.length ? { volumeMounts } : {}),
          },
        ],
        ...(volumes.length ? { volumes } : {}),
      },
    })

    await waitPodRunning(sidePod, `sidecar ${side.name}`)
    const svc = await kubectlJson<{ spec?: { clusterIP?: string } }>(["get", "service", svcName])
    const ip = svc.spec?.clusterIP
    if (!ip || ip === "None") throw new SbxError({ message: `sidecar service ${svcName} has no ClusterIP` })
    return { name: side.name, ip }
  }

  return {
    check: async () => {
      await aws.accountId()
      const cluster = await aws.awsJson<{ cluster?: { status?: string } }>(["eks", "describe-cluster", "--name", eks.cluster])
      if (cluster.cluster?.status !== "ACTIVE") {
        throw new SbxError({ message: `EKS cluster ${eks.cluster} is ${cluster.cluster?.status ?? "unknown"}, not ACTIVE` })
      }
      const rc = await kubectl(["get", "runtimeclass", eks.runtimeClass, "-o", "name"], { namespace: false })
      if (rc.code !== 0) {
        throw new SbxError({
          message: `EKS cluster ${eks.cluster} has no RuntimeClass "${eks.runtimeClass}" (Nitro Sandboxes requires EKS 1.36+ / EKS Auto Mode or Nitro Sandbox node runtime): ${rc.stderr.trim()}`,
        })
      }
      await ensureNamespace()
    },

    create: async (request: CreateRequest, announceBuild: (message: string) => void): Promise<ProviderInstance> => {
      const { spec } = request
      if (spec.ports?.length || spec.inboundCidrs?.length) {
        throw new SbxError({ message: "the nitro (eks) provider has no public tunnels" })
      }
      await ensureNamespace()
      const podName = k8sName(`${config.appPrefix}-${request.name}`)
      const existing = await getPod(podName)
      if (existing) {
        const phase = existing.status?.phase as string | undefined
        if (phase === "Running" || phase === "Pending" || existing.metadata?.deletionTimestamp) {
          throw new NameInUse({ name: request.name })
        }
        await deleteResource("pod", podName, true)
      }

      let imageUri: string
      let snapSource: { kind: string; handle: string } | undefined
      if ("snapshot" in request.image) {
        const parsed = parseNitroSnapshotId(request.image.snapshot)
        if (!parsed || parsed.backend !== "eks") {
          throw new SbxError({
            message: `${request.image.snapshot} is not an AWS Nitro (eks) snapshot: wake this sandbox with its original provider`,
          })
        }
        imageUri = parsed.image
        snapSource = { kind: parsed.kind, handle: parsed.handle }
      } else {
        imageUri = await images.ensure(request.image.spec, announceBuild)
      }

      const sidecarImages = await Promise.all(spec.sidecars.map((s) => images.ensure(s.image, announceBuild)))
      const boot = rand(4)
      const sidecarNames = spec.sidecars.map((s) => k8sName(s.name))
      const hasEgress = spec.egress.length > 0

      try {
        // 1. Ensure StorageClass exists and provision EBS PVC (fresh or restored from snapshot)
        const csiDriver = await ensureStorageClass()
        const pvcName = `${podName}-disk`
        const pvcSpec: Record<string, unknown> = {
          accessModes: ["ReadWriteOnce"],
          storageClassName: eks.storageClass,
          resources: { requests: { storage: `${config.diskGiB}Gi` } },
        }
        if (snapSource?.kind === "vs") {
          pvcSpec.dataSource = { apiGroup: "snapshot.storage.k8s.io", kind: "VolumeSnapshot", name: snapSource.handle }
        } else if (snapSource?.kind === "ebs") {
          const pvName = k8sName(`${pvcName}-pv-${boot}`)
          await restoreEbsSnapshotVolume(snapSource.handle, request.name, pvName, pvcName, csiDriver)
          pvcSpec.volumeName = pvName
        }
        await applyManifest({
          apiVersion: "v1",
          kind: "PersistentVolumeClaim",
          metadata: {
            name: pvcName,
            namespace: eks.namespace,
            labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/sandbox": request.name },
            ...(snapSource?.kind === "ebs" ? { annotations: { "sbxctl.dev/ebs-snapshot": snapSource.handle } } : {}),
          },
          spec: pvcSpec,
        })

        // 2. Start sibling sidecar Pods (with isolated secrets and optional OIDC ServiceAccount token)
        const sidecarResults = await Promise.all(
          spec.sidecars.map((side, i) => startSidecar(podName, side, sidecarImages[i]!)),
        )

        // 3. Start sibling egress proxy Pod if egress header injection rules are present
        const hostLines: string[] = sidecarResults.map((s) => `${s.ip} ${s.name} # sbx-nitro`)
        let egressCaCert = ""
        if (hasEgress) {
          const routes = await aws.resolveEgressRoutes(spec.egress)
          const ca = generateEphemeralCa(`sbx-${request.name} egress`)
          egressCaCert = ca.caCert
          const egressPod = `${podName}-egress`
          const egressSecret = `${podName}-egress-sec`
          const egressCfg = JSON.stringify({ listen: "0.0.0.0", port: 443, ca_cert: ca.caCert, ca_key: ca.caKey, routes })
          await applyManifest({
            apiVersion: "v1",
            kind: "Secret",
            metadata: { name: egressSecret, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName } },
            type: "Opaque",
            stringData: { "config.json": egressCfg, "proxy.py": proxyPy },
          })
          await applyManifest({
            apiVersion: "v1",
            kind: "Service",
            metadata: { name: egressPod, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName } },
            spec: { selector: { "sbxctl.dev/pod": egressPod }, ports: [{ name: "https", port: 443, targetPort: 443 }] },
          })
          await applyManifest({
            apiVersion: "v1",
            kind: "Pod",
            metadata: {
              name: egressPod,
              namespace: eks.namespace,
              labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName, "sbxctl.dev/pod": egressPod, "sbxctl.dev/role": "egress" },
            },
            spec: {
              runtimeClassName: eks.runtimeClass,
              restartPolicy: "Never",
              containers: [
                {
                  name: "egress",
                  image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                  command: ["python3", "/etc/sbx-egress/proxy.py", "egress", "/etc/sbx-egress/config.json"],
                  volumeMounts: [{ name: "cfg", mountPath: "/etc/sbx-egress", readOnly: true }],
                  resources: { requests: { cpu: "250m", memory: "256Mi" }, limits: { cpu: "1", memory: "512Mi" } },
                },
              ],
              volumes: [{ name: "cfg", secret: { secretName: egressSecret } }],
            },
          })
          await waitPodRunning(egressPod, "egress proxy")
          const egressSvc = await kubectlJson<{ spec?: { clusterIP?: string } }>(["get", "service", egressPod])
          const egressIp = egressSvc.spec?.clusterIP
          if (!egressIp || egressIp === "None") throw new SbxError({ message: `egress service ${egressPod} has no ClusterIP` })
          hostLines.push(`${egressIp} ${Object.keys(routes).join(" ")} # sbx-nitro`)
        }

        // 4. Write public-only ConfigMap + launch sandbox Pod
        await applyManifest({
          apiVersion: "v1",
          kind: "ConfigMap",
          metadata: { name: `${podName}-cfg`, namespace: eks.namespace, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/parent": podName } },
          data: {
            "launch.sh": launchSh,
            hosts: hostLines.length ? `${hostLines.join("\n")}\n` : "",
            "egress-ca.crt": egressCaCert,
          },
        })

        const cpuStr = String(request.cpu)
        const memStr = `${request.memoryMiB}Mi`
        await applyManifest({
          apiVersion: "v1",
          kind: "Pod",
          metadata: {
            name: podName,
            namespace: eks.namespace,
            labels: {
              "sbxctl.dev/app": config.app,
              "sbxctl.dev/sandbox": request.name,
              "sbxctl.dev/boot": boot,
              "sbxctl.dev/pvc": pvcName,
              "sbxctl.dev/sidecars": sidecarNames.join("."),
              "sbxctl.dev/egress": hasEgress ? "1" : "0",
            },
            annotations: { "sbxctl.dev/image": imageUri },
          },
          spec: {
            runtimeClassName: eks.runtimeClass,
            restartPolicy: "Never",
            containers: [
              {
                name: "sandbox",
                image: imageUri,
                command: ["bash", "/run/sbx-nitro/launch.sh", ...request.command],
                env: Object.entries(spec.env).map(([name, value]) => ({ name, value })),
                resources: { requests: { cpu: cpuStr, memory: memStr }, limits: { cpu: cpuStr, memory: memStr } },
                volumeMounts: [
                  { name: "disk", mountPath: "/sbx-disk" },
                  { name: "cfg", mountPath: "/run/sbx-nitro", readOnly: true },
                ],
              },
            ],
            volumes: [
              { name: "disk", persistentVolumeClaim: { claimName: pvcName } },
              { name: "cfg", configMap: { name: `${podName}-cfg`, defaultMode: 0o755 } },
            ],
          },
        })

        await waitPodRunning(podName, `sandbox ${request.name}`)
        return wrap(podName, boot, imageUri, sidecarNames, hasEgress)
      } catch (cause) {
        await cleanupBootResources(podName, sidecarNames, hasEgress, true)
        throw cause
      }
    },

    find: async (id: string) => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "eks") return null
      const pod = await getPod(parsed.target)
      if (!pod || pod.status?.phase !== "Running" || pod.metadata?.labels?.["sbxctl.dev/boot"] !== parsed.boot) return null
      const imageUri = (pod.metadata?.annotations?.["sbxctl.dev/image"] as string | undefined) ?? ""
      const sidecars = ((pod.metadata?.labels?.["sbxctl.dev/sidecars"] as string | undefined) ?? "").split(".").filter(Boolean)
      const hasEgress = pod.metadata?.labels?.["sbxctl.dev/egress"] === "1"
      return wrap(parsed.target, parsed.boot, imageUri, sidecars, hasEgress)
    },

    deleteSnapshot: async (id: string) => {
      const parsed = parseNitroSnapshotId(id)
      if (!parsed || parsed.backend !== "eks") {
        throw new SbxError({ message: `${id} is not an AWS Nitro (eks) snapshot` })
      }
      if (parsed.kind === "vs") {
        await deleteResource("volumesnapshot", parsed.handle, true)
      } else if (parsed.kind === "ebs") {
        await aws.awsJson(["ec2", "delete-snapshot", "--snapshot-id", parsed.handle]).catch((cause) => {
          if (!/InvalidSnapshot\.NotFound/i.test(shortMessage(cause))) throw cause
        })
      }
    },

    exitSnapshot: async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "eks") return { none: "it is not an AWS Nitro (eks) instance" }
      const podName = parsed.target
      const deadline = Date.now() + waitSeconds * 1000
      for (;;) {
        const pod = await getPod(podName)
        if (!pod) return { none: "the sandbox Pod is gone" }
        if (pod.metadata?.labels?.["sbxctl.dev/boot"] !== parsed.boot) {
          throw new SbxError({ message: `${podName} was woken again since` })
        }
        const phase = pod.status?.phase as string | undefined
        if (phase === "Succeeded" || phase === "Failed") {
          const imageUri = (pod.metadata?.annotations?.["sbxctl.dev/image"] as string | undefined) ?? ""
          const pvcName = (pod.metadata?.labels?.["sbxctl.dev/pvc"] as string | undefined) ?? `${podName}-disk`
          const sidecars = ((pod.metadata?.labels?.["sbxctl.dev/sidecars"] as string | undefined) ?? "").split(".").filter(Boolean)
          const hasEgress = pod.metadata?.labels?.["sbxctl.dev/egress"] === "1"
          const snapshot = await snapshotPvc(podName, pvcName, imageUri)
          await cleanupBootResources(podName, sidecars, hasEgress, true)
          return { snapshot }
        }
        if (Date.now() >= deadline) throw new SbxError({ message: `${podName} is still ${phase ?? "running"}` })
        await transport.sleep(Math.min(3000, Math.max(200, deadline - Date.now())))
      }
    },

    discardExitSnapshot: async () => {},

    identity: async (sidecar: string) => {
      const cluster = await aws.awsJson<{ cluster?: { identity?: { oidc?: { issuer?: string } } } }>(["eks", "describe-cluster", "--name", eks.cluster])
      const issuer = cluster.cluster?.identity?.oidc?.issuer
      if (!issuer) {
        throw new SbxError({ message: `EKS cluster ${eks.cluster} has no OIDC issuer configured` })
      }
      const saName = eks.sidecarServiceAccount ?? `${config.appPrefix}-sidecar`
      return {
        issuer,
        audience: "sts.amazonaws.com",
        subjects: [`system:serviceaccount:${eks.namespace}:${saName}`],
        account: `EKS cluster ${eks.cluster} (${eks.namespace}/${saName}, sidecar ${sidecar})`,
      }
    },
  }
}
