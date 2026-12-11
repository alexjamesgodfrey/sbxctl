/**
 * `sbx doctor` diagnostics for AWS Nitro cluster prerequisites, shared DaemonSet node proxies,
 * IAM/Pod Identity, S3 snapshot bucket, and optional node blob-cache / locality RBAC.
 */
import type { Finding } from "../../core/plugin.ts"
import type { AwsServices } from "./aws.ts"
import type { K8sClient } from "./k8s.ts"
import { shortMessage, type NitroConfig, type NitroTransport } from "./types.ts"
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

  const listKind = async (kind: string): Promise<ReadonlyArray<KubeObject> | null> => {
    if (deps.list) return (await deps.list(kind).catch(() => null))?.items ?? null
    if (k8s) return (await k8s.list(kind).catch(() => null))?.items ?? null
    const listed = await kubectl(["get", kind, "-o", "json"], { namespaced: false })
    return listed.code === 0 ? ((JSON.parse(listed.stdout) as { items?: ReadonlyArray<KubeObject> }).items ?? []) : null
  }

  const probeGet = async (kind: string, name: string, opts: { readonly namespace?: string; readonly namespaced?: boolean } = {}) => {
    if (k8s) {
      try {
        return { found: Boolean(await k8s.get(kind, name, opts.namespace)) }
      } catch (cause) {
        return { error: lastLine(shortMessage(cause)) }
      }
    }
    const args = opts.namespace ? ["get", kind, "-n", opts.namespace, name, "-o", "json"] : ["get", kind, name, "-o", "json"]
    const res = await kubectl(args, { namespaced: opts.namespaced ?? Boolean(opts.namespace) })
    if (res.code === 0) return { found: Boolean(res.stdout.trim() && JSON.parse(res.stdout)) }
    return /NotFound|not found/i.test(res.stderr) ? { found: false } : { error: lastLine(res.stderr) }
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

  const reserving = async (): Promise<Finding[]> => {
    if (!config.reserve) return []
    const label = `priority class ${config.reservePriorityClass}, for sbx reserve`
    const fixMsg = `this cluster's setup does not have it, so \`sbx reserve\` cannot hold room: infra/nitro in sbxctl's repository makes it. Or turn reserving off: [nitro] reserve = 0`
    const r = await probeGet("priorityclass", config.reservePriorityClass, { namespaced: false })
    if ("found" in r) return [r.found ? { level: "ok", label } : { level: "fix", label, fix: fixMsg }]
    return [{ level: "info", label: `${label}: could not look (${r.error.slice(0, 120)})` }]
  }

  const sysNsObj = await get("namespace", systemNs).catch(() => null)
  const sysNsOpt = sysNsObj?.metadata?.name === systemNs ? systemNs : undefined
  const bucketName = await aws.snapshotBucket()

  const blobCache = async (): Promise<Finding> => {
    const hit =
      (await get("service", `${config.prefix}-blob-cache`).catch(() => null)) ??
      (sysNsOpt ? await get("service", `${config.prefix}-blob-cache`, sysNsOpt).catch(() => null) : null)
    return hit
      ? { level: "ok", label: `node blob cache ${config.prefix}-blob-cache` }
      : { level: "info", label: `node blob cache ${config.prefix}-blob-cache: not installed (optional; snapshots still use S3 directly; infra/nitro adds it)` }
  }

  const sharedProxiesFinding = async (): Promise<Finding> => {
    const names = ["snapshot", "edge", "egress"].map((s) => `${config.prefix}-${s}`)
    const hits = await Promise.all(names.map((n) => get("service", n, sysNsOpt).catch(() => null)))
    const missing = names.filter((_, i) => !hits[i])
    return missing.length === 0
      ? { level: "ok", label: `shared node proxies (${names.join(", ")})` }
      : { level: "fix", label: `shared node proxies (${missing.join(", ")})`, fix: `this cluster does not have the required shared node proxy Services (${missing.join(", ")}): deploy/update infra/nitro in sbxctl's repository` }
  }

  const nodeLocality = async (): Promise<Finding> => {
    const items = await listKind("node")
    return items
      ? { level: "ok", label: `locality-aware scheduling: ${items.length} cluster node${items.length === 1 ? "" : "s"} visible` }
      : { level: "info", label: "locality-aware scheduling: cannot list cluster nodes (re-apply infra/nitro for nodes get/list; sandboxes still schedule normally)" }
  }

  const snapshotIdentity = async (): Promise<Finding[]> => {
    let saNs = ns
    let sa = await get("serviceaccount", config.snapshotServiceAccount)
    if (!sa && sysNsOpt) {
      sa = await get("serviceaccount", config.snapshotServiceAccount, sysNsOpt).catch(() => null)
      if (sa) saNs = sysNsOpt
    }
    if (!sa) return [{ level: "fix", label: `service account ${config.snapshotServiceAccount}`, fix: setup("snapshot_service_account") }]
    const out: Finding[] = [{ level: "ok", label: `service account ${config.snapshotServiceAccount}` }]
    const irsa = sa.metadata?.annotations?.["eks.amazonaws.com/role-arn"] as string | undefined
    const podId = await aws.hasPodIdentity(config.cluster, saNs, config.snapshotServiceAccount)
    if (podId === "ok") out.push({ level: "ok", label: `pod identity for ${config.snapshotServiceAccount}` })
    else if (irsa) out.push({ level: "ok", label: `IAM role for ${config.snapshotServiceAccount} (${irsa})` })
    else if (podId === "missing") {
      out.push({ level: "fix", label: `pod identity for ${config.snapshotServiceAccount}`, fix: `no EKS Pod Identity association binds ${saNs}/${config.snapshotServiceAccount} to an S3 IAM role (infra/nitro in sbxctl's repository makes it)` })
    } else {
      out.push({ level: "info", label: `pod identity for ${config.snapshotServiceAccount}: could not confirm (${podId.unknown})` })
    }
    return out
  }

  const [nsFinding, reserveFindings, snapIdFindings, ...restFindings] = await Promise.all([
    checkNamespace(),
    reserving(),
    snapshotIdentity(),
    piece(`runtime class ${config.runtimeClass}`, "runtime_class", ["runtimeclass", config.runtimeClass], false),
    config.disk === "ebs"
      ? piece(`storage class ${config.storageClass}`, "storage_class", ["storageclass", config.storageClass], false)
      : Promise.resolve<Finding>({ level: "ok", label: `running disk: ephemeral (local node storage, ${config.diskGiB} GiB)` }),
    piece(`service account ${config.sidecarServiceAccount}`, "sidecar_service_account", ["serviceaccount", config.sidecarServiceAccount], true, sysNsOpt),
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
  findings.push(nsFinding, ...reserveFindings, ...restFindings, ...snapIdFindings)
  return findings
}
