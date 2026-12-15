/**
 * `sbx doctor` diagnostics for AWS Nitro cluster prerequisites, shared DaemonSet node proxies,
 * IAM/Pod Identity, S3 snapshot bucket, and optional node blob-cache / locality RBAC.
 */
import type { Finding } from "../../core/plugin.ts"
import type { AwsServices } from "./aws.ts"
import { KubeStatusError, type K8sClient } from "./k8s.ts"
import { nitroPrefix, shortMessage, type NitroConfig, type NitroTransport } from "./types.ts"
import { lastLine, type KubeObject } from "./util.ts"

export interface DoctorDeps {
  readonly config: NitroConfig
  readonly ns: string
  readonly systemNs: string
  readonly theirs: boolean
  readonly k8s: K8sClient | null
  readonly aws: AwsServices
  readonly transport: NitroTransport
  readonly writeKubeconfig: () => Promise<void>
  readonly get: (kind: string, name: string, namespace?: string) => Promise<KubeObject | null>
  readonly list?: (kind: string, opts?: { readonly namespace?: string }) => Promise<{ readonly items: ReadonlyArray<KubeObject> }>
  readonly kubectl: (
    args: ReadonlyArray<string>,
    options?: { input?: string; timeoutMs?: number; namespaced?: boolean; onStdout?: (text: string) => void },
  ) => Promise<{ code: number; stdout: string; stderr: string }>
}

export const createDoctor = (deps: DoctorDeps) => async (): Promise<Finding[]> => {
  const { config, ns, systemNs, theirs, k8s, aws, transport, writeKubeconfig, get, kubectl } = deps
  const setup = (key: string) =>
    `it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] ${key}`

  const described = await aws.describeCluster(config.cluster).then((c) => c, (cause: unknown) => shortMessage(cause))
  if (typeof described === "string") {
    return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `${described}. ${setup("cluster")}` }]
  }
  const [major = 0, minor = 0] = (described.version ?? "").split(".").map(Number)
  if (described.status !== "ACTIVE") {
    return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it is ${described.status ?? "in an unknown state"}, not ACTIVE` }]
  }
  if (major === 1 && minor < 36) {
    return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it runs Kubernetes ${described.version}: Nitro Sandboxes need 1.36 or later` }]
  }
  const findings: Finding[] = [{ level: "ok", label: `EKS cluster ${config.cluster} (Kubernetes ${described.version})` }]

  if (!theirs) await writeKubeconfig()

  const listKind = async (kind: string, namespace?: string): Promise<ReadonlyArray<KubeObject> | null> => {
    if (deps.list) return (await deps.list(kind, namespace ? { namespace } : undefined).catch(() => null))?.items ?? null
    if (k8s) return (await k8s.list(kind, namespace ? { namespace } : undefined).catch(() => null))?.items ?? null
    const listed = await kubectl(namespace ? ["get", kind, "-n", namespace, "-o", "json"] : ["get", kind, "-o", "json"], { namespaced: Boolean(namespace) })
    return listed.code === 0 ? ((JSON.parse(listed.stdout) as { items?: ReadonlyArray<KubeObject> }).items ?? []) : null
  }

  const probeGetObj = async (
    kind: string,
    name: string,
    opts: { readonly namespace?: string; readonly namespaced?: boolean } = {},
  ): Promise<{ readonly obj: KubeObject | null } | { readonly forbidden: boolean; readonly error: string }> => {
    if (k8s) {
      try {
        return { obj: await k8s.get(kind, name, opts.namespace) }
      } catch (cause) {
        return {
          forbidden: cause instanceof KubeStatusError && cause.status === 403,
          error: lastLine(shortMessage(cause)),
        }
      }
    }
    const args = opts.namespace ? ["get", kind, "-n", opts.namespace, name, "-o", "json"] : ["get", kind, name, "-o", "json"]
    const res = await kubectl(args, { namespaced: opts.namespaced ?? Boolean(opts.namespace) })
    if (res.code === 0) return { obj: res.stdout.trim() ? (JSON.parse(res.stdout) as KubeObject) : null }
    if (/NotFound|not found/i.test(res.stderr)) return { obj: null }
    return { forbidden: /Forbidden|forbidden/i.test(res.stderr), error: lastLine(res.stderr) }
  }

  const probeGet = async (kind: string, name: string, opts: { readonly namespace?: string; readonly namespaced?: boolean } = {}) => {
    const r = await probeGetObj(kind, name, opts)
    return "obj" in r ? { found: Boolean(r.obj) } : { forbidden: r.forbidden, error: r.error }
  }

  const checkNamespace = async (): Promise<Finding> => {
    const r = await probeGet("namespace", ns, { namespaced: false })
    if ("found" in r) return r.found ? { level: "ok", label: `namespace ${ns}` } : { level: "fix", label: `namespace ${ns}`, fix: setup("namespace") }
    return { level: "fix", label: `namespace ${ns}`, fix: `${r.error}. Does this AWS identity have an access entry on the cluster (SBX_USERS in infra/nitro)?` }
  }

  const piece = async (label: string, key: string, [kind, name]: readonly [string, string], namespaced: boolean, fallbackNs?: string): Promise<Finding> => {
    const hit = await probeGet(kind, name, { namespaced })
    if ("found" in hit && hit.found) return { level: "ok", label }
    if (fallbackNs) {
      const fb = await probeGet(kind, name, { namespace: fallbackNs, namespaced: false })
      if ("found" in fb && fb.found) return { level: "ok", label }
      if ("forbidden" in fb && fb.forbidden) {
        return { level: "info", label: `${label}: cannot verify in ${fallbackNs} (403 Forbidden; expected under SystemControlRole)` }
      }
    }
    return { level: "fix", label, fix: setup(key) }
  }

  const enforced = async (): Promise<Finding> => {
    const infoMsg = "network policies: could not confirm the cluster enforces them. Where it doesn't, any pod in the cluster can reach a sandbox's sidecars (infra/nitro turns them on)"
    const cni = await get("configmap", "amazon-vpc-cni", "kube-system").catch(() => null)
    return String(cni?.data?.["enable-network-policy-controller"] ?? "").trim() === "true"
      ? { level: "ok", label: "network policies are enforced" }
      : { level: "info", label: infoMsg }
  }

  const arch = config.platform.split("/")[1]!
  const nodes = async (): Promise<Finding> => {
    const items = await listKind("nodepools.karpenter.sh")
    if (!items) return { level: "info", label: `nodes for ${config.platform}: could not look at the cluster's node pools` }
    const pools = items.filter((pool) => {
      const template = pool.spec?.template?.spec ?? {}
      if (template.taints?.length) return false
      const wanted = ((template.requirements ?? []) as ReadonlyArray<KubeObject>).find((r) => r.key === "kubernetes.io/arch")
      return !wanted || (wanted.operator === "In" && (wanted.values as string[]).includes(arch))
    })
    const always = pools.filter((pool) => pool.spec?.replicas > 0).map((pool) => pool.metadata.name)
    return pools.length
      ? { level: "ok", label: `nodes for ${config.platform}: ${pools.map((p) => p.metadata.name).join(", ")}${always.length ? ` (always on: ${always.join(", ")})` : " (none always on: the first sandbox waits for one)"}` }
      : { level: "fix", label: `nodes for ${config.platform}`, fix: `no node pool of this cluster starts ${arch} nodes, so a sandbox would wait for one until it gives up. infra/nitro makes one; or build for what the cluster has: [nitro] platform` }
  }

  const nsPrefix = nitroPrefix(ns)
  const sharedPrefixDiffers = nsPrefix !== config.prefix

  const sysNsObj = await get("namespace", systemNs).catch(() => null)
  const sysNsOpt = sysNsObj?.metadata?.name === systemNs ? systemNs : undefined
  const bucketName = await aws.snapshotBucket()
  const clusterNodesP = listKind("node")

  type SharedProbe = {
    readonly daemonPrefix: string
    readonly daemonApp: string
    readonly svcNames: ReadonlyArray<string>
    readonly secNames: ReadonlyArray<string>
    readonly caName: string
    readonly svcHits: ReadonlyArray<KubeObject | null>
    readonly secHits: ReadonlyArray<KubeObject | null>
    readonly caHit: KubeObject | null
    readonly foundAny: boolean
  }
  const probeSharedPrefix = async (pfx: string, pfxApp: string): Promise<SharedProbe> => {
    const svcNames = ["snapshot", "edge", "egress", "agent-gateway"].map((s) => `${pfx}-${s}`)
    const secNames = ["node-proxy-auth", "snapshot-proxy-auth", "agent-master"].map((s) => `${pfx}-${s}`)
    const caName = `${pfx}-egress-ca-pub`
    const [svcHits, secHits, caHit] = await Promise.all([
      Promise.all(svcNames.map((n) => get("service", n, sysNsOpt).catch(() => null))),
      Promise.all(secNames.map((n) => get("secret", n, sysNsOpt).catch(() => null))),
      (sysNsOpt ? get("configmap", caName, sysNsOpt).catch(() => null) : Promise.resolve(null)).then((cm) => cm ?? get("configmap", caName).catch(() => null)),
    ])
    const labeledApp =
      [...svcHits, ...secHits]
        .map((obj) => (obj?.metadata?.labels as Record<string, unknown> | undefined)?.["sbxctl.dev/app"])
        .find((v): v is string => typeof v === "string" && v.length > 0) ?? pfxApp
    const foundAny = svcHits.some(Boolean) || secHits.some(Boolean) || Boolean(caHit)
    return { daemonPrefix: pfx, daemonApp: labeledApp, svcNames, secNames, caName, svcHits, secHits, caHit, foundAny }
  }
  const sharedProbeP: Promise<SharedProbe> = (async () => {
    const primary = await probeSharedPrefix(config.prefix, config.app)
    if (primary.foundAny || !sharedPrefixDiffers) return primary
    const fallback = await probeSharedPrefix(nsPrefix, ns)
    return fallback.foundAny ? fallback : primary
  })()

  const reserving = async (): Promise<Finding[]> => {
    if (!config.reserve) return []
    const label = `priority class ${config.reservePriorityClass}, for sbx reserve`
    const fixMsg = `this cluster's setup does not have it, so \`sbx reserve\` cannot hold room: infra/nitro in sbxctl's repository makes it. Or turn reserving off: [nitro] reserve = 0`
    const r = await probeGet("priorityclass", config.reservePriorityClass, { namespaced: false })
    if ("found" in r && r.found) return [{ level: "ok", label }]
    if ("found" in r && sharedPrefixDiffers) {
      const fbClass = `${nsPrefix}-reserve`
      const fb = await probeGet("priorityclass", fbClass, { namespaced: false })
      if ("found" in fb && fb.found) return [{ level: "ok", label: `priority class ${fbClass}, for sbx reserve` }]
    }
    if ("found" in r) return [{ level: "fix", label, fix: fixMsg }]
    return [{ level: "info", label: `${label}: could not look (${r.error.slice(0, 120)})` }]
  }

  const blobCache = async (): Promise<Finding> => {
    const hitFor = async (pfx: string) =>
      (sysNsOpt ? await get("service", `${pfx}-blob-cache`, sysNsOpt).catch(() => null) : null) ??
      (await get("service", `${pfx}-blob-cache`).catch(() => null))
    if (await hitFor(config.prefix)) {
      return { level: "ok", label: `node blob cache ${config.prefix}-blob-cache` }
    }
    if (sharedPrefixDiffers && (await hitFor(nsPrefix))) {
      return { level: "ok", label: `node blob cache ${nsPrefix}-blob-cache` }
    }
    const probe = sharedPrefixDiffers ? await sharedProbeP : null
    const missingName = `${probe?.daemonPrefix ?? config.prefix}-blob-cache`
    return { level: "info", label: `node blob cache ${missingName}: not installed (optional; snapshots still use S3 directly; infra/nitro adds it)` }
  }

  const snapshotPodHasAwsCreds = (pod: KubeObject): boolean | null => {
    const containers = pod.spec?.containers
    if (!Array.isArray(containers) || containers.length === 0) return null
    const credEnvNames = new Set(["AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ACCESS_KEY_ID"])
    for (const c of containers as ReadonlyArray<KubeObject>) {
      if (Array.isArray(c?.env) && (c.env as ReadonlyArray<KubeObject>).some((e) => typeof e?.name === "string" && credEnvNames.has(e.name))) {
        return true
      }
    }
    const volumes = pod.spec?.volumes
    if (Array.isArray(volumes) && (volumes as ReadonlyArray<KubeObject>).some((v) => v?.name === "eks-pod-identity-token")) {
      return true
    }
    return false
  }

  const sharedProxiesFinding = async (): Promise<Finding[]> => {
    const isPodReady = (p: KubeObject): boolean => {
      if (p.status?.phase !== "Running") return false
      const conds = (p.status?.conditions ?? []) as ReadonlyArray<KubeObject>
      if (conds.some((c) => c.type === "Ready" && c.status === "True")) return true
      const cs = (p.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
      return cs.length > 0 && cs.every((c) => Boolean(c.ready))
    }
    const [probe, proxyPods, clusterNodes] = await Promise.all([
      sharedProbeP,
      listKind("pod", sysNsOpt ?? ns),
      clusterNodesP,
    ])
    const { daemonPrefix, daemonApp, svcNames, secNames, caName, svcHits, secHits, caHit } = probe
    const missing = [
      ...svcNames.filter((_, i) => !svcHits[i]),
      ...secNames.filter((_, i) => !secHits[i]),
      ...(caHit ? [] : [caName]),
    ]
    const allowNsFallbackApp = !sharedPrefixDiffers && config.app !== ns
    const matchesDaemonApp = (obj: KubeObject) => {
      const objApp = obj.metadata?.labels?.["sbxctl.dev/app"]
      return objApp === daemonApp || (allowNsFallbackApp && objApp === ns)
    }
    const sandboxNodes = clusterNodes?.filter(
      (n) => matchesDaemonApp(n) && n.metadata?.labels?.["eks.amazonaws.com/nitro-sandbox"] === "true",
    )
    const scaleToZero = sandboxNodes !== undefined && sandboxNodes.length === 0
    let scaledToZeroProxy = false
    const uninjectedSnapshotPods: string[] = []
    if (proxyPods !== null) {
      for (const role of ["node-proxy", "snapshot-proxy"] as const) {
        const byDaemonApp = proxyPods.filter(
          (p) => p.metadata?.labels?.["sbxctl.dev/app"] === daemonApp && p.metadata?.labels?.["sbxctl.dev/role"] === role,
        )
        const rolePods =
          byDaemonApp.length > 0 || !allowNsFallbackApp
            ? byDaemonApp
            : proxyPods.filter((p) => p.metadata?.labels?.["sbxctl.dev/app"] === ns && p.metadata?.labels?.["sbxctl.dev/role"] === role)
        const ready = rolePods.some(isPodReady)
        if (!ready) {
          if (scaleToZero && rolePods.length === 0) scaledToZeroProxy = true
          else missing.push(`${daemonPrefix}-${role} pod`)
        }
        if (role === "snapshot-proxy") {
          for (const p of rolePods) {
            if (!p.metadata?.deletionTimestamp && p.status?.phase === "Running" && snapshotPodHasAwsCreds(p) === false) {
              const podName = p.metadata?.name
              if (typeof podName === "string" && podName) uninjectedSnapshotPods.push(podName)
            }
          }
        }
      }
    }
    const suffix = scaledToZeroProxy ? "; 0 sandbox nodes up — DaemonSets start when a node launches" : ""
    const out: Finding[] = [
      missing.length === 0
        ? { level: "ok", label: `shared node proxies (${svcNames.join(", ")}${suffix})` }
        : {
            level: "fix",
            label: `shared node proxies (${missing.join(", ")})`,
            fix: `this cluster does not have the required shared node proxy resources/pods ready (${missing.join(", ")}): deploy/update infra/nitro in sbxctl's repository`,
          },
    ]
    if (uninjectedSnapshotPods.length > 0) {
      out.push({
        level: "fix",
        label: `snapshot-proxy pod credentials (${uninjectedSnapshotPods.join(", ")})`,
        fix: `pod ${uninjectedSnapshotPods.join(", ")} in ${sysNsOpt ?? ns} started without EKS Pod Identity credentials injected (likely booted before SnapshotPodIdentity existed); delete the pod so the DaemonSet recreates it with credentials`,
      })
    }
    return out
  }

  const nodeLocality = async (): Promise<Finding> => {
    const items = await clusterNodesP
    return items
      ? { level: "ok", label: `locality-aware scheduling: ${items.length} cluster node${items.length === 1 ? "" : "s"} visible` }
      : { level: "info", label: "locality-aware scheduling: cannot list cluster nodes (re-apply infra/nitro for nodes get/list; sandboxes still schedule normally)" }
  }

  const snapshotIdentity = async (): Promise<Finding[]> => {
    const snapSaName =
      sharedPrefixDiffers && config.snapshotServiceAccount === `${config.prefix}-snapshot`
        ? `${(await sharedProbeP).daemonPrefix}-snapshot`
        : config.snapshotServiceAccount
    let saNs = ns
    let sa: KubeObject | null = null
    let sysSaForbidden = false
    if (sysNsOpt) {
      const sysRes = await probeGetObj("serviceaccount", snapSaName, { namespace: sysNsOpt, namespaced: false })
      if ("obj" in sysRes && sysRes.obj) {
        sa = sysRes.obj
        saNs = sysNsOpt
      } else if ("forbidden" in sysRes && sysRes.forbidden) {
        sysSaForbidden = true
        saNs = sysNsOpt
      }
    }
    let legacySa: KubeObject | null = null
    if (!sa) {
      const legacyRes = await probeGetObj("serviceaccount", snapSaName)
      legacySa = "obj" in legacyRes ? legacyRes.obj : null
      if (legacySa && !sysSaForbidden) {
        sa = legacySa
        saNs = ns
      }
    }
    if (!sa && !sysSaForbidden) {
      return [{ level: "fix", label: `service account ${snapSaName}`, fix: setup("snapshot_service_account") }]
    }
    let irsa = sa?.metadata?.annotations?.["eks.amazonaws.com/role-arn"] as string | undefined
    let podId = await aws.hasPodIdentity(config.cluster, saNs, snapSaName)
    if (sysSaForbidden && podId !== "ok" && legacySa) {
      const legacyIrsa = legacySa.metadata?.annotations?.["eks.amazonaws.com/role-arn"] as string | undefined
      const legacyPodId = await aws.hasPodIdentity(config.cluster, ns, snapSaName)
      if (legacyPodId === "ok" || legacyIrsa) {
        sa = legacySa
        saNs = ns
        sysSaForbidden = false
        irsa = legacyIrsa
        podId = legacyPodId
      }
    }
    const out: Finding[] = [
      sa
        ? { level: "ok", label: `service account ${snapSaName}` }
        : { level: "info", label: `service account ${snapSaName}: cannot verify in ${sysNsOpt} (403 Forbidden; expected under SystemControlRole)` },
    ]
    if (podId === "ok") out.push({ level: "ok", label: `pod identity for ${snapSaName}` })
    else if (irsa) out.push({ level: "ok", label: `IAM role for ${snapSaName} (${irsa})` })
    else if (podId === "missing") {
      out.push({ level: "fix", label: `pod identity for ${snapSaName}`, fix: `no EKS Pod Identity association binds ${saNs}/${snapSaName} to an S3 IAM role (infra/nitro in sbxctl's repository makes it)` })
    } else {
      out.push({ level: "info", label: `pod identity for ${snapSaName}: could not confirm (${podId.unknown})` })
    }
    return out
  }

  const sidecarIdentity = async (): Promise<Finding> => {
    const sidecarSaName =
      sharedPrefixDiffers && config.sidecarServiceAccount === `${config.prefix}-sidecar`
        ? `${(await sharedProbeP).daemonPrefix}-sidecar`
        : config.sidecarServiceAccount
    return piece(`service account ${sidecarSaName}`, "sidecar_service_account", ["serviceaccount", sidecarSaName], true, sysNsOpt)
  }

  const [nsFinding, reserveFindings, snapIdFindings, ...restFindings] = await Promise.all([
    checkNamespace(),
    reserving(),
    snapshotIdentity(),
    piece(`runtime class ${config.runtimeClass}`, "runtime_class", ["runtimeclass", config.runtimeClass], false),
    config.disk === "ebs"
      ? piece(`storage class ${config.storageClass}`, "storage_class", ["storageclass", config.storageClass], false)
      : Promise.resolve<Finding>({ level: "ok", label: `running disk: ephemeral (local node storage, ${config.diskGiB} GiB)` }),
    sidecarIdentity(),
    nodes(),
    aws.describeEcrRepo(config.ecrRepo).then(
      (): Finding => ({ level: "ok", label: `ECR repository ${config.ecrRepo}` }),
      (): Finding => ({ level: "fix", label: `ECR repository ${config.ecrRepo}`, fix: setup("ecr_repo") }),
    ),
    enforced(),
    transport.exec("docker", ["info", "--format", "{{.ServerVersion}}"], { timeoutMs: 20_000 }).then((r): Finding =>
      r.code === 0 ? { level: "ok", label: "Docker, to build sandbox images on this machine" } : { level: "fix", label: "Docker", fix: "start Docker: a sandbox image is built on this machine the first time it is used" },
    ),
    aws.hasBucket(bucketName).then((ok): Finding =>
      ok ? { level: "ok", label: `S3 snapshot bucket ${bucketName}` } : { level: "fix", label: `S3 snapshot bucket ${bucketName}`, fix: setup("snapshot_bucket") },
    ),
    blobCache(),
    sharedProxiesFinding(),
    nodeLocality(),
  ])
  if (nsFinding.level !== "ok") return [...findings, nsFinding]
  findings.push(nsFinding, ...reserveFindings, ...restFindings.flat(), ...snapIdFindings)
  return findings
}
