/**
 * An AWS account and an EKS cluster in memory, for testing `src/providers/nitro`: the `aws`,
 * `kubectl` and `docker` commands the provider runs are answered here. It starts as the
 * recommended setup leaves an account: cluster `sbx`, namespace `sbx`, the classes, the sidecars'
 * service account, the priority class for held room and the image repository. A test takes a
 * piece away to see what is said.
 */
import { readFileSync } from "node:fs"
import type { RunResult } from "../src/core/host.ts"
import type { AgentClient, SharedProxyClient } from "../src/providers/nitro/agent-client.ts"
import { generateEphemeralCa } from "../src/providers/nitro/aws.ts"
import type { NitroTransport } from "../src/providers/nitro/index.ts"

type KubeObject = Record<string, any>

export interface FakeNitro {
  readonly account: string
  readonly secrets: Map<string, { value: string; arn: string; deleted: boolean }>
  readonly ecrRepos: Set<string>
  readonly ecrImages: Set<string>
  readonly s3Buckets: Map<string, Map<string, string>>
  readonly podIdentities: Set<string>
  readonly clusters: Map<string, { status: string; version: string; oidcIssuer: string }>
  /** Every object in the cluster, by `kind/namespace/name` (no namespace for cluster-wide kinds). */
  readonly objects: Map<string, KubeObject>
  readonly dockerBuilds: Array<{ tag: string; dockerfile: string }>
  readonly forwards: Array<ReadonlyArray<string>>
  readonly calls: Array<{ cmd: string; args: ReadonlyArray<string>; input?: string }>
  /** Commands run in pods, in order. */
  /** `inSandbox`: run in the sandbox's own filesystem, not the pod's. */
  readonly execs: Array<{ pod: string; container: string; command: string; inSandbox: boolean; stdin?: string }>
  dockerRunning: boolean
  /** What a new pod's phase is: "Pending" keeps it from ever running. */
  newPodPhase: "Running" | "Pending"
  /** Default spec.nodeName for a Running Pod if spec.nodeName is unset. */
  newPodNodeName?: string
  /** Make `kubectl delete pod` fail with this. */
  deleteFails?: string
  /** Simulate clusters without `nodes` RBAC by failing `get nodes`. */
  denyNodes?: boolean
  onExec?: (command: string, stdin?: string) => RunResult | undefined
  /** Recorded K8s `pods/proxy` calls when using `handleProxyPodRequest`. */
  readonly proxyPodCalls: Array<{ podName: string; port: number; method: string; path: string; headers: Record<string, string>; body?: string }>
  onProxyPod?: (req: {
    podName: string
    port: number
    method: string
    path: string
    headers: Record<string, string>
    body?: string
  }) => { status: number; headers?: Record<string, string>; body: string } | Promise<{ status: number; headers?: Record<string, string>; body: string }>
  /** Seed shared `snapshot-proxy`, `node-proxy`, and `blob-cache` DaemonSet pods, Services, Secrets, and Egress CA into the fake cluster. */
  readonly enableSharedProxies: (opts?: {
    readonly prefix?: string
    readonly namespace?: string
    readonly nodeName?: string
    readonly nodeInternalIp?: string
    readonly adminKey?: string
    readonly agentMasterKey?: string
    readonly blobCacheKey?: string
    readonly blobCachePodIp?: string
  }) => {
    readonly adminKey: string
    readonly agentMasterKey: string
    readonly blobCacheKey: string
    readonly egressCaCert: string
    readonly egressCaHash: string
    readonly snapshotSvcIp: string
    readonly edgeSvcIp: string
    readonly egressSvcIp: string
    readonly nodeProxyPod: KubeObject
    readonly snapshotProxyPod: KubeObject
    readonly blobCachePod: KubeObject
  }
  /** Build a derived `NitroTransport` injecting deterministic `SharedProxyClient` / `AgentClient` doubles. */
  readonly transportWith: (overrides: {
    readonly sharedProxyClient?: SharedProxyClient
    readonly agentClient?: AgentClient
    readonly fetch?: NitroTransport["fetch"]
    readonly execWs?: NitroTransport["execWs"]
    readonly portForwardWs?: NitroTransport["portForwardWs"]
  }) => NitroTransport
  /** Handle a K8s `pods/{podName}:{port}/proxy/...` HTTP request if the URL matches, recording it in `proxyPodCalls`. */
  readonly handleProxyPodRequest: (req: Request) => Promise<Response | null>
  readonly transport: NitroTransport
  /** An object of the cluster, or undefined: `pod("sbx-api")`, `the("pvc", "sbx-api-disk")`. */
  readonly the: (kind: string, name: string, namespace?: string) => KubeObject | undefined
  readonly names: (kind: string, namespace?: string) => string[]
}

const ok = (stdout = "", stderr = ""): RunResult => ({ code: 0, stdout, stderr })
const err = (stderr: string, code = 1): RunResult => ({ code, stdout: "", stderr })
const flag = (args: ReadonlyArray<string>, name: string): string | undefined => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined)

const KINDS: Record<string, string> = {
  pod: "pod", pods: "pod", node: "node", nodes: "node", pvc: "pvc", persistentvolumeclaim: "pvc", service: "service", secret: "secret", configmap: "configmap",
  networkpolicy: "networkpolicy", namespace: "namespace", "nodepools.karpenter.sh": "nodepool", nodepool: "nodepool", runtimeclass: "runtimeclass", storageclass: "storageclass", serviceaccount: "serviceaccount",
  priorityclass: "priorityclass",
}
const CLUSTER_WIDE = new Set(["node", "namespace", "runtimeclass", "storageclass", "nodepool", "priorityclass"])

export const fakeNitro = (): FakeNitro => {
  const account = "123456789012"
  const secrets: FakeNitro["secrets"] = new Map()
  const objects: FakeNitro["objects"] = new Map()
  let seq = 0

  const key = (kind: string, name: string, namespace: string) => `${kind}/${CLUSTER_WIDE.has(kind) ? "" : namespace}/${name}`
  const put = (object: KubeObject, namespace = "sbx") => {
    const kind = KINDS[String(object.kind).toLowerCase()] ?? String(object.kind).toLowerCase()
    objects.set(key(kind, object.metadata.name, object.metadata.namespace ?? namespace), object)
    return kind
  }
  put({ kind: "Namespace", metadata: { name: "sbx" } })
  put({ kind: "RuntimeClass", metadata: { name: "isolated-sandbox" } })
  put({ kind: "StorageClass", metadata: { name: "sbx" }, provisioner: "ebs.csi.eks.amazonaws.com" })
  put({ kind: "ServiceAccount", metadata: { name: "sbx-sidecar", namespace: "sbx" } })
  put({ kind: "ServiceAccount", metadata: { name: "sbx-snapshot", namespace: "sbx" } })
  put({ kind: "Service", metadata: { name: "sbx-blob-cache", namespace: "sbx" }, spec: { internalTrafficPolicy: "Local", clusterIP: "10.96.1.99", ports: [{ name: "http", port: 8081, targetPort: 8081 }] } })
  put({ kind: "PriorityClass", metadata: { name: "sbx-reserve" }, value: -10, preemptionPolicy: "Never" })
  put({ kind: "ConfigMap", metadata: { name: "amazon-vpc-cni", namespace: "kube-system" }, data: { "enable-network-policy-controller": "true" } })
  const pool = (name: string, arch: string, more: KubeObject = {}) =>
    put({ kind: "NodePool", metadata: { name }, spec: { ...more, template: { spec: { requirements: [{ key: "kubernetes.io/arch", operator: "In", values: [arch] }] } } } })
  pool("general-purpose", "amd64")
  put({ kind: "NodePool", metadata: { name: "system" }, spec: { template: { spec: { taints: [{ key: "CriticalAddonsOnly", effect: "NoSchedule" }], requirements: [{ key: "kubernetes.io/arch", operator: "In", values: ["amd64", "arm64"] }] } } } })
  pool("sbx", "arm64")
  pool("sbx-warm", "arm64", { replicas: 1 })

  const state: FakeNitro = {
    account,
    secrets,
    ecrRepos: new Set(["sbx-images"]),
    ecrImages: new Set(),
    s3Buckets: new Map([[`sbx-snapshots-${account}-us-west-2`, new Map()]]),
    podIdentities: new Set(["sbx/sbx/sbx-snapshot"]),
    clusters: new Map([["sbx", { status: "ACTIVE", version: "1.37", oidcIssuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123" }]]),
    objects,
    dockerBuilds: [],
    forwards: [],
    calls: [],
    execs: [],
    dockerRunning: true,
    newPodPhase: "Running",
    proxyPodCalls: [],
    the: (kind, name, namespace = "sbx") => objects.get(key(KINDS[kind] ?? kind, name, namespace)),
    names: (kind, namespace = "sbx") => [...objects.keys()].filter((k) => k.startsWith(`${KINDS[kind] ?? kind}/${CLUSTER_WIDE.has(kind) ? "" : namespace}/`)).map((k) => k.split("/")[2]!).sort(),
    enableSharedProxies: (opts = {}) => {
      const prefix = opts.prefix ?? "sbx"
      const namespace = opts.namespace ?? "sbx"
      const nodeName = opts.nodeName ?? "node-1"
      const nodeInternalIp = opts.nodeInternalIp ?? "10.0.1.10"
      const adminKey = opts.adminKey ?? "test-node-proxy-admin-key-32bytes"
      const agentMasterKey = opts.agentMasterKey ?? "test-agent-master-key-32bytes-ok"
      const blobCacheKey = opts.blobCacheKey ?? "test-blob-cache-hmac-key-32bytes"
      const blobCachePodIp = opts.blobCachePodIp ?? "10.77.9.12"
      const ca = generateEphemeralCa(`${prefix}-egress-ca`)
      const snapshotSvcIp = "172.20.2.10"
      const edgeSvcIp = "172.20.2.11"
      const egressSvcIp = "172.20.2.12"
      put({
        kind: "Node",
        metadata: { name: nodeName, labels: { "kubernetes.io/arch": "arm64" } },
        status: {
          conditions: [{ type: "Ready", status: "True" }],
          allocatable: { cpu: "16", memory: "64Gi", pods: "110" },
          addresses: [{ type: "InternalIP", address: nodeInternalIp }],
        },
      })
      put({ kind: "Secret", metadata: { name: `${prefix}-node-proxy-auth`, namespace }, data: { token: Buffer.from(adminKey).toString("base64") } }, namespace)
      put({ kind: "Secret", metadata: { name: `${prefix}-agent-master`, namespace }, data: { token: Buffer.from(agentMasterKey).toString("base64") } }, namespace)
      put({ kind: "Secret", metadata: { name: `${prefix}-blob-cache-auth`, namespace }, data: { token: Buffer.from(blobCacheKey).toString("base64") } }, namespace)
      put({ kind: "ConfigMap", metadata: { name: `${prefix}-egress-ca-pub`, namespace }, data: { "ca.crt": ca.caCert, "ca.hash": ca.caHash } }, namespace)
      put({ kind: "Service", metadata: { name: `${prefix}-blob-cache`, namespace }, spec: { internalTrafficPolicy: "Local", clusterIP: "10.96.1.99", ports: [{ name: "http", port: 8081, targetPort: 8081 }] } }, namespace)
      put({ kind: "Service", metadata: { name: `${prefix}-snapshot`, namespace }, spec: { internalTrafficPolicy: "Local", clusterIP: snapshotSvcIp, ports: [{ name: "http", port: 8080, targetPort: 8080 }] } }, namespace)
      put({ kind: "Service", metadata: { name: `${prefix}-edge`, namespace }, spec: { internalTrafficPolicy: "Local", clusterIP: edgeSvcIp, ports: [{ name: "https", port: 443, targetPort: 8443 }] } }, namespace)
      put({ kind: "Service", metadata: { name: `${prefix}-egress`, namespace }, spec: { internalTrafficPolicy: "Local", clusterIP: egressSvcIp, ports: [{ name: "https", port: 443, targetPort: 8444 }] } }, namespace)
      const nodeProxyPod: KubeObject = {
        kind: "Pod",
        metadata: {
          name: `${prefix}-node-proxy-${nodeName}`,
          namespace,
          uid: `uid-np-${nodeName}`,
          labels: { "sbxctl.dev/app": prefix, "sbxctl.dev/role": "node-proxy" },
        },
        spec: { nodeName },
        status: {
          phase: "Running",
          podIP: "10.77.9.11",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      }
      const snapshotProxyPod: KubeObject = {
        kind: "Pod",
        metadata: {
          name: `${prefix}-snapshot-proxy-${nodeName}`,
          namespace,
          uid: `uid-sp-${nodeName}`,
          labels: { "sbxctl.dev/app": prefix, "sbxctl.dev/role": "snapshot-proxy" },
        },
        spec: { nodeName },
        status: {
          phase: "Running",
          podIP: "10.77.9.10",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      }
      const blobCachePod: KubeObject = {
        kind: "Pod",
        metadata: {
          name: `${prefix}-blob-cache-${nodeName}`,
          namespace,
          uid: `uid-bc-${nodeName}`,
          labels: { "sbxctl.dev/app": prefix, "sbxctl.dev/role": "blob-cache" },
        },
        spec: { nodeName },
        status: {
          phase: "Running",
          podIP: blobCachePodIp,
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [{ ready: true, restartCount: 0, state: { running: {} } }],
        },
      }
      put(nodeProxyPod, namespace)
      put(snapshotProxyPod, namespace)
      put(blobCachePod, namespace)
      return {
        adminKey,
        agentMasterKey,
        blobCacheKey,
        egressCaCert: ca.caCert,
        egressCaHash: ca.caHash,
        snapshotSvcIp,
        edgeSvcIp,
        egressSvcIp,
        nodeProxyPod,
        snapshotProxyPod,
        blobCachePod,
      }
    },
    transportWith: (overrides) => ({
      ...state.transport,
      ...overrides,
    }),
    handleProxyPodRequest: async (req) => {
      const url = new URL(req.url)
      const match = /^\/api\/v1\/namespaces\/[^/]+\/pods\/([^/:]+):(\d+)\/proxy(\/.*)?$/.exec(url.pathname)
      if (!match) return null
      const podName = decodeURIComponent(match[1]!)
      const port = Number(match[2]!)
      const path = `${match[3] || "/"}${url.search}`
      const headers: Record<string, string> = {}
      req.headers.forEach((v, k) => {
        headers[k.toLowerCase()] = v
      })
      const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.text()
      const record = { podName, port, method: req.method, path, headers, ...(body !== undefined ? { body } : {}) }
      state.proxyPodCalls.push(record)
      if (state.onProxyPod) {
        const res = await state.onProxyPod(record)
        return new Response(res.body, { status: res.status, headers: res.headers })
      }
      return Response.json({ ok: true })
    },
    transport: {
      sleep: async () => {},
      forward: async (_command, args) => {
        state.forwards.push(args)
        return 40000 + state.forwards.length
      },
      exec: async (cmd, args, options) => {
        state.calls.push({ cmd, args, ...(options?.input !== undefined ? { input: options.input } : {}) })
        if (cmd === "aws") return aws(args, options?.input)
        if (cmd === "kubectl") return kubectl(args, options?.input, options?.onStdout)
        if (cmd === "docker") return docker(args, options?.input)
        return err(`unknown command: ${cmd}`)
      },
    },
  }

  const docker = (args: ReadonlyArray<string>, input?: string): RunResult => {
    if (args[0] === "info") return state.dockerRunning ? ok("27.0.0\n") : err("Cannot connect to the Docker daemon")
    if (args[0] === "build") {
      state.dockerBuilds.push({ tag: flag(args, "-t") ?? "", dockerfile: input ?? "" })
      return ok()
    }
    if (args[0] === "login") return ok("Login Succeeded\n")
    if (args[0] === "push") {
      state.ecrImages.add((args[1] ?? "").split("/").slice(1).join("/"))
      return ok()
    }
    return err(`unsupported docker ${args[0]}`)
  }

  const aws = (args: ReadonlyArray<string>, input?: string): RunResult => {
    const [svc, op] = args
    const region = flag(args, "--region") ?? "us-west-2"
    const body = () => {
      const val = flag(args, "--cli-input-json")
      return JSON.parse(val?.startsWith("file://") ? readFileSync(val.slice(7), "utf8") : (val ?? input ?? "{}")) as Record<string, any>
    }
    if (svc === "sts" && op === "get-caller-identity") return ok(JSON.stringify({ Account: account, Arn: `arn:aws:iam::${account}:user/tester` }))

    if (svc === "eks") {
      const clusterName = flag(args, "--name") ?? flag(args, "--cluster-name") ?? ""
      const cluster = state.clusters.get(clusterName)
      if (!cluster) return err("An error occurred (ResourceNotFoundException) when calling the DescribeCluster operation: No cluster found")
      if (op === "get-token") return ok(JSON.stringify({ status: { token: "k8s-aws-v1.fake" } }))
      if (op === "describe-cluster") {
        return ok(JSON.stringify({ cluster: { status: cluster.status, version: cluster.version, endpoint: "https://FAKE.gr7.us-west-2.eks.amazonaws.com", certificateAuthority: { data: "RkFLRQ==" }, identity: { oidc: { issuer: cluster.oidcIssuer } } } }))
      }
      if (op === "list-pod-identity-associations") {
        const ns = flag(args, "--namespace") ?? ""
        const sa = flag(args, "--service-account") ?? ""
        const has = state.podIdentities.has(`${clusterName}/${ns}/${sa}`)
        return ok(JSON.stringify({ associations: has ? [{ clusterName, namespace: ns, serviceAccount: sa, associationId: "a-fake123", associationArn: `arn:aws:eks:${region}:${account}:podidentityassociation/${clusterName}/a-fake123` }] : [] }))
      }
    }

    if (svc === "s3api") {
      const b = flag(args, "--bucket") ?? ""
      if (op === "head-bucket") {
        return state.s3Buckets.has(b) ? ok() : err("An error occurred (404) when calling the HeadBucket operation: Not Found")
      }
      if (op === "put-object") {
        const objectsInBucket = state.s3Buckets.get(b)
        if (!objectsInBucket) return err("An error occurred (NoSuchBucket) when calling the PutObject operation")
        objectsInBucket.set(flag(args, "--key") ?? "", input ?? "")
        return ok(JSON.stringify({ ETag: '"fake"' }))
      }
      if (op === "head-object") {
        const objectsInBucket = state.s3Buckets.get(b)
        if (!objectsInBucket) return err("An error occurred (NoSuchBucket) when calling the HeadObject operation")
        const val = objectsInBucket.get(flag(args, "--key") ?? "")
        return val !== undefined ? ok(JSON.stringify({ ContentLength: Buffer.byteLength(val) })) : err("An error occurred (404) when calling the HeadObject operation: Not Found")
      }
      if (op === "list-objects-v2") {
        const objectsInBucket = state.s3Buckets.get(b)
        if (!objectsInBucket) return err("An error occurred (NoSuchBucket) when calling the ListObjectsV2 operation")
        const prefix = flag(args, "--prefix") ?? ""
        const maxKeys = Number(flag(args, "--max-keys") ?? "1000")
        const keys = [...objectsInBucket.keys()].filter((k) => k.startsWith(prefix)).sort().slice(0, maxKeys)
        return ok(JSON.stringify({ Contents: keys.map((Key) => ({ Key })) }))
      }
      if (op === "delete-object") {
        const objectsInBucket = state.s3Buckets.get(b)
        if (!objectsInBucket) return err("An error occurred (NoSuchBucket) when calling the DeleteObject operation")
        objectsInBucket.delete(flag(args, "--key") ?? "")
        return ok()
      }
    }

    if (svc === "s3" && op === "cp") {
      const match = /^s3:\/\/([^/]+)\/(.+)$/.exec(args[2] ?? "")
      if (!match) return err(`bad s3 uri: ${args[2]}`)
      const content = state.s3Buckets.get(match[1]!)?.get(match[2]!)
      if (content === undefined) return err("fatal error: An error occurred (404) when calling the HeadObject operation: Key does not exist")
      return ok(content)
    }

    if (svc === "ecr") {
      const repo = flag(args, "--repository-name") ?? flag(args, "--repository-names") ?? ""
      if (op === "get-login-password") return ok("fake-ecr-password\n")
      if (!state.ecrRepos.has(repo)) return err("An error occurred (RepositoryNotFoundException)")
      if (op === "describe-repositories") return ok(JSON.stringify({ repositories: [{ repositoryName: repo }] }))
      if (op === "describe-images") {
        const tag = (flag(args, "--image-ids") ?? "").replace(/^imageTag=/, "")
        return state.ecrImages.has(`${repo}:${tag}`) ? ok(JSON.stringify({ imageDetails: [{ imageTags: [tag] }] })) : err("An error occurred (ImageNotFoundException)")
      }
    }

    if (svc === "secretsmanager") {
      const id = flag(args, "--secret-id") ?? ""
      const found = secrets.get(id)
      if (op === "describe-secret") return found ? ok(JSON.stringify({ ARN: found.arn, ...(found.deleted ? { DeletedDate: "2026-12-04T00:00:00Z" } : {}) })) : err("ResourceNotFoundException")
      if (op === "get-secret-value") return found && !found.deleted ? ok(JSON.stringify({ ARN: found.arn, SecretString: found.value })) : err("ResourceNotFoundException")
      if (op === "restore-secret") {
        if (!found) return err("ResourceNotFoundException")
        found.deleted = false
        return ok(JSON.stringify({ ARN: found.arn }))
      }
      if (op === "create-secret") {
        const payload = body() as { Name: string; SecretString: string }
        if (secrets.has(payload.Name)) return err("ResourceExistsException")
        const arn = `arn:aws:secretsmanager:${region}:${account}:secret:${payload.Name}-AbCdEf`
        secrets.set(payload.Name, { value: payload.SecretString, arn, deleted: false })
        return ok(JSON.stringify({ ARN: arn }))
      }
      if (op === "put-secret-value") {
        const payload = body() as { SecretId: string; SecretString: string }
        const target = secrets.get(payload.SecretId)
        if (!target) return err("ResourceNotFoundException")
        if (target.deleted) return err("InvalidRequestException: marked for deletion")
        target.value = payload.SecretString
        return ok(JSON.stringify({ ARN: target.arn }))
      }
    }

    return err(`unsupported aws call: ${args.join(" ")}`)
  }

  const kubectl = (raw: ReadonlyArray<string>, input?: string, onStdout?: (text: string) => void): RunResult => {
    const args: string[] = []
    let ns = "default"
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === "--kubeconfig" || raw[i] === "--context") i++
      else if (raw[i] === "-n") ns = raw[++i]!
      else args.push(raw[i]!)
    }
    const [op] = args
    // `-l a=b,c=d`: every one of them.
    const selector = flag(args, "-l")?.split(",").map((pair) => pair.split("=") as [string, string])
    const matching = (kind: string) =>
      [...objects.entries()].filter(([k, o]) => k.startsWith(`${kind}/${CLUSTER_WIDE.has(kind) ? "" : ns}/`) && (!selector || selector.every(([label, value]) => o.metadata?.labels?.[label] === value)))
    const notFound = (kind: string, name: string) => err(`Error from server (NotFound): ${kind} "${name}" not found`)

    if (op === "apply") {
      const given = JSON.parse(input ?? "{}") as KubeObject
      for (const object of (given.kind === "List" ? given.items : [given]) as KubeObject[]) {
        if (object.kind === "PersistentVolumeClaim" && !state.the("storageclass", object.spec.storageClassName)) return err(`storageclass "${object.spec.storageClassName}" not found`)
        if (object.kind === "Pod") {
          for (const vol of (object.spec?.volumes ?? []) as KubeObject[]) {
            const sc = vol?.ephemeral?.volumeClaimTemplate?.spec?.storageClassName
            if (sc && !state.the("storageclass", sc)) return err(`storageclass "${sc}" not found`)
          }
        }
        if (object.kind === "Pod" && object.spec.priorityClassName && !state.the("priorityclass", object.spec.priorityClassName)) {
          return err(`Error from server (Forbidden): pods "${object.metadata.name}" is forbidden: no PriorityClass with name ${object.spec.priorityClassName} was found`)
        }
        if (object.kind === "Pod") {
          object.status = { phase: state.newPodPhase, podIP: `10.77.0.${++seq}`, containerStatuses: [{ state: state.newPodPhase === "Running" ? { running: {} } : {} }] }
          object.metadata.resourceVersion ??= String(++seq)
          if (state.newPodPhase === "Running") {
            object.spec = { ...object.spec, nodeName: object.spec?.nodeName ?? state.newPodNodeName ?? "node-1" }
          }
        }
        if (object.kind === "Pod") object.metadata.creationTimestamp ??= new Date().toISOString()
        if (object.kind === "Service") object.spec.clusterIP = `172.20.0.${++seq}`
        put(object, ns)
      }
      return ok("applied\n")
    }

    if (op === "get") {
      const kind = KINDS[args[1]!.toLowerCase()] ?? args[1]!.toLowerCase()
      if (kind === "node" && state.denyNodes) return err(`Error from server (Forbidden): nodes is forbidden: User "tester" cannot list resource "nodes" at the cluster scope`)
      const output = flag(args, "-o") ?? ""
      if (selector || !args[2] || args[2].startsWith("-")) return ok(JSON.stringify({ kind: "List", items: matching(kind).map(([, o]) => o) }))
      const name = args[2]!
      const found = objects.get(key(kind, name, ns))
      if (!found) return notFound(kind, name)
      if (output === "name") return ok(`${kind}/${name}\n`)
      if (output.startsWith("jsonpath=")) return ok(String(found.data?.[output.slice("jsonpath={.data.".length, -1)] ?? ""))
      return ok(JSON.stringify(found))
    }

    if (op === "delete") {
      const kinds = args[1]!.split(",").map((k) => KINDS[k.toLowerCase()] ?? k.toLowerCase())
      if (kinds.includes("pod") && state.deleteFails) return err(state.deleteFails)
      // The names given: what stands between the kind and the first option.
      const named = args.slice(2, args.findIndex((arg, i) => i >= 2 && arg.startsWith("-")) < 0 ? undefined : args.findIndex((arg, i) => i >= 2 && arg.startsWith("-")))
      for (const kind of kinds) {
        if (selector) for (const [k] of matching(kind)) objects.delete(k)
        else for (const name of named) if (!objects.delete(key(kind, name, ns)) && !args.includes("--ignore-not-found")) return notFound(kind, name)
      }
      return ok("deleted\n")
    }

    if (op === "annotate") {
      const found = objects.get(key(KINDS[args[1]!] ?? args[1]!, args[2]!, ns))
      if (!found) return notFound(args[1]!, args[2]!)
      const [name, value] = args[3]!.split("=")
      found.metadata.annotations = { ...found.metadata.annotations, [name!]: value }
      return ok("annotated\n")
    }

    if (op === "exec") {
      const pod = args[args.indexOf("-i") + 1]!
      const snapIdx = args.indexOf("--snapshot")
      const snapId = snapIdx >= 0 ? args[snapIdx + 1] ?? "" : ""
      const command = snapIdx >= 0 ? `--snapshot ${snapId}` : (args.at(-1) ?? "")
      const inSandbox = args.includes("--in")
      if (objects.get(key("pod", pod, ns))?.status?.phase !== "Running") return err(`pod "${pod}" is not running`)
      state.execs.push({ pod, container: flag(args, "-c") ?? "", command, inSandbox, ...(input !== undefined ? { stdin: input } : {}) })
      const done = state.onExec?.(command, input) ?? ok()
      if (snapIdx >= 0 && done.code === 0) {
        const snapSecret = objects.get(key("secret", `${pod}-snapshot`, ns))
        const cfg = snapSecret?.stringData?.["config.json"] ? (JSON.parse(snapSecret.stringData["config.json"]) as Record<string, any>) : null
        if (cfg) {
          const bucketMap = state.s3Buckets.get(String(cfg.bucket))
          if (bucketMap) {
            const dataKey = `snapshots/${snapId}.tar.zst`
            const base = cfg.restore_base as { id: string; data_key: string; compression: string; size_bytes: number } | undefined
            const isDelta = Boolean(base)
            const sizeBytes = isDelta ? 7 : 17
            const manifest = {
              version: 2,
              kind: isDelta ? "delta" : "base",
              id: snapId,
              image: cfg.image,
              arch: cfg.arch,
              compression: "zstd",
              dataKey,
              sizeBytes,
              ...(isDelta && base
                ? { base: { id: base.id, dataKey: base.data_key, compression: base.compression, sizeBytes: base.size_bytes } }
                : {}),
              sandbox: cfg.sandbox,
              createdAt: new Date().toISOString(),
            }
            if (isDelta && base) bucketMap.set(`refs/${base.id}/${snapId}`, "")
            bucketMap.set(dataKey, isDelta ? "delta-7" : "fake-zstd-archive")
            bucketMap.set(`snapshots/${snapId}.json`, JSON.stringify(manifest))
          }
        }
      }
      if (done.stdout) onStdout?.(done.stdout)
      return done
    }
    return err(`unsupported kubectl: ${args.join(" ")}`)
  }

  return state
}
