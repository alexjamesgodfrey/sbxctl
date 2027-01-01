/**
 * An AWS account and an EKS cluster in memory, for testing `src/providers/nitro`: direct K8s
 * HTTPS/Watch, `AgentClient`/`SharedProxyClient`, `kubectl`, `aws`, and `docker` are answered here.
 */
import { readFileSync } from "node:fs"
import type { RunResult } from "../src/core/host.ts"
import type { NitroTransport } from "../src/providers/nitro/index.ts"
import {
  CLUSTER_WIDE,
  handleK8sRest,
  KINDS,
  makeStubProxyAndAgentClients,
  matchesSelector,
  seedSharedProxiesOnFakeK8s,
  type K8sRestStore,
  type KubeObject,
} from "./helpers/nitro-cluster.ts"

export interface FakeNitro {
  readonly account: string
  readonly secrets: Map<string, { value: string; arn: string; deleted: boolean }>
  readonly ecrRepos: Set<string>
  readonly ecrImages: Set<string>
  readonly s3Buckets: Map<string, Map<string, string>>
  readonly podIdentities: Set<string>
  readonly clusters: Map<string, { status: string; version: string; oidcIssuer: string }>
  readonly objects: Map<string, KubeObject>
  readonly dockerBuilds: Array<{ tag: string; dockerfile: string }>
  readonly forwards: Array<ReadonlyArray<string>>
  readonly calls: Array<{ cmd: string; args: ReadonlyArray<string>; input?: string }>
  readonly execs: Array<{ pod: string; container: string; command: string; inSandbox: boolean; stdin?: string }>
  readonly sessions: Map<string, { readonly target: any; readonly payload: Record<string, any> }>
  readonly claims: Array<{ readonly podIp: string; readonly claim: Record<string, any> }>
  dockerRunning: boolean
  newPodPhase: "Running" | "Pending"
  newPodNodeName?: string
  deleteFails?: string
  denyNodes?: boolean
  onExec?: (command: string, stdin?: string) => RunResult | undefined
  onClaim?: (claim: Record<string, unknown>, onLine: (line: string) => void) => void
  readonly enableSharedProxies: (opts?: {
    readonly prefix?: string; readonly namespace?: string; readonly nodeName?: string; readonly nodeInternalIp?: string
    readonly adminKey?: string; readonly agentMasterKey?: string; readonly blobCacheKey?: string; readonly blobCachePodIp?: string
  }) => {
    readonly adminKey: string; readonly agentMasterKey: string; readonly blobCacheKey: string
    readonly egressCaCert: string; readonly egressCaHash: string
    readonly snapshotSvcIp: string; readonly edgeSvcIp: string; readonly egressSvcIp: string
    readonly nodeProxyPod: KubeObject; readonly snapshotProxyPod: KubeObject; readonly blobCachePod: KubeObject
  }
  readonly transport: NitroTransport
  readonly kubectlTransport: NitroTransport
  readonly the: (kind: string, name: string, namespace?: string) => KubeObject | undefined
  readonly names: (kind: string, namespace?: string) => string[]
}

const ok = (stdout = "", stderr = ""): RunResult => ({ code: 0, stdout, stderr })
const err = (stderr: string, code = 1): RunResult => ({ code, stdout: "", stderr })
const flag = (args: ReadonlyArray<string>, name: string): string | undefined => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined)
const failJson = (status: number, body: Record<string, unknown>) =>
  ({ status, headers: new Headers(), text: async () => JSON.stringify(body), body: null })

export const fakeNitro = (): FakeNitro => {
  const account = "123456789012"
  const secrets: FakeNitro["secrets"] = new Map()
  const objects: FakeNitro["objects"] = new Map()
  let seq = 0

  const normKind = (pluralOrKind: string) => KINDS[pluralOrKind.toLowerCase()] ?? pluralOrKind.toLowerCase()
  const key = (kind: string, name: string, namespace: string) => `${kind}/${CLUSTER_WIDE.has(kind) ? "" : namespace}/${name}`
  const put = (object: KubeObject, namespace = "sbx") => {
    const kind = normKind(String(object.kind))
    const resolvedNs = CLUSTER_WIDE.has(kind) ? "" : (object.metadata.namespace ?? namespace)
    if (resolvedNs && !object.metadata.namespace) object.metadata.namespace = resolvedNs
    objects.set(key(kind, object.metadata.name, resolvedNs), object)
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

  const stubs = makeStubProxyAndAgentClients(undefined, {
    disableTunnel: true,
    onClaim: (_target, claim, onLine) => {
      if (!state.onClaim || !onLine) return
      state.onClaim(claim, onLine)
      return { done: Promise.resolve() }
    },
    onExec: (target, req, execOpts) => {
      const podObj = [...objects.values()].find((p) => p.kind === "Pod" && p.status?.podIP === target.podIp)
      const podName = String(podObj?.metadata?.name ?? target.podIp)
      const cmdVec = [...req.cmd]
      const rawCommand = cmdVec.length >= 3 && cmdVec[0] === "bash" && cmdVec[1] === "-c" ? cmdVec.slice(2).join(" ") : cmdVec.join(" ")
      const stdinStr = req.stdinB64 ? Buffer.from(req.stdinB64, "base64").toString("utf8") : undefined
      return runInPodCommand(podName, "sandbox", rawCommand, Boolean(req.inSandbox), stdinStr, execOpts?.onStdout)
    },
  })

  const recordSnapshotResult = (podName: string, command: string) => {
    const snapMatch = /(?:^|\s)--snapshot\s+(\S+)/.exec(command)
    if (!snapMatch) return
    const snapId = snapMatch[1]!
    const matchingSnapPut = [...stubs.proxyCalls].reverse().find((c) => c.op === "put" && c.target.port === 8081 && c.sessionId?.startsWith(`${podName}-`))
    const payload = (matchingSnapPut?.body ?? {}) as Record<string, unknown>
    const bucketName = String(payload.bucket ?? `sbx-snapshots-${account}-us-west-2`)
    const bucketMap = state.s3Buckets.get(bucketName)
    if (!bucketMap) return
    const podObj = state.the("pod", podName)
    const bootLabel = String(podObj?.metadata?.labels?.["sbxctl.dev/boot"] ?? "")
    const dataKey = `snapshots/${snapId}.tar.zst`
    const base = (payload.restoreBase ?? payload.restore_base) as { id: string; dataKey?: string; data_key?: string; compression: string; sizeBytes?: number; size_bytes?: number } | undefined
    const isDelta = Boolean(base), sizeBytes = isDelta ? 7 : 17
    const manifest = {
      version: 2, kind: isDelta ? "delta" : "base", id: snapId,
      image: payload.image ?? podObj?.spec?.containers?.[0]?.image ?? "",
      arch: payload.arch ?? podObj?.spec?.nodeSelector?.["kubernetes.io/arch"] ?? "arm64",
      compression: "zstd", dataKey, sizeBytes,
      ...(isDelta && base ? { base: { id: base.id, dataKey: base.dataKey ?? base.data_key ?? `snapshots/${base.id}.tar.zst`, compression: base.compression ?? "zstd", sizeBytes: base.sizeBytes ?? base.size_bytes ?? 17 } } : {}),
      sandbox: payload.sandboxKey ?? payload.sandbox ?? podObj?.metadata?.labels?.["sbxctl.dev/sandbox"] ?? podName,
      boot: bootLabel,
      ...(typeof payload.nfsAbi === "string" ? { nfsAbi: payload.nfsAbi } : {}),
      createdAt: new Date().toISOString(),
    }
    if (isDelta && base) bucketMap.set(`refs/${base.id}/${snapId}`, "")
    bucketMap.set(dataKey, isDelta ? "delta-7" : "fake-zstd-archive")
    bucketMap.set(`snapshots/${snapId}.json`, JSON.stringify(manifest))
  }

  const runInPodCommand = (pod: string, container: string, rawCommand: string, inSandbox: boolean, stdin?: string | Uint8Array, onStdout?: (t: string) => void): RunResult => {
    const snapMatch = /(?:^|\s)--snapshot\s+(\S+)/.exec(rawCommand)
    const command = snapMatch ? `--snapshot ${snapMatch[1]!}` : rawCommand
    if (objects.get(key("pod", pod, "sbx"))?.status?.phase !== "Running") return err(`pod "${pod}" is not running`)
    const stdinStr = typeof stdin === "string" ? stdin : stdin !== undefined ? Buffer.from(stdin).toString("utf8") : undefined
    state.execs.push({ pod, container, command, inSandbox, ...(stdinStr !== undefined ? { stdin: stdinStr } : {}) })
    const done = state.onExec?.(command, stdinStr) ?? ok()
    if (snapMatch && done.code === 0) recordSnapshotResult(pod, command)
    if (done.stdout) onStdout?.(done.stdout)
    return done
  }

  const baseExec = async (cmd: string, args: ReadonlyArray<string>, options?: { input?: string | Uint8Array; onStdout?: (t: string) => void }): Promise<RunResult> => {
    const inputStr = typeof options?.input === "string" ? options.input : options?.input !== undefined ? Buffer.from(options.input).toString("utf8") : undefined
    state.calls.push({ cmd, args, ...(inputStr !== undefined ? { input: inputStr } : {}) })
    if (cmd === "aws") return aws(args, inputStr)
    if (cmd === "kubectl") return kubectl(args, inputStr, options?.onStdout)
    if (cmd === "docker") return docker(args, inputStr)
    return err(`unknown command: ${cmd}`)
  }

  const baseForward = async (_command: string, args: ReadonlyArray<string>) => (state.forwards.push(args), 40000 + state.forwards.length)
  const validatePodOrPvc = (kind: string, object: KubeObject): string | null => {
    if (kind === "pvc" && !state.the("storageclass", object.spec?.storageClassName)) return `storageclass "${object.spec?.storageClassName}" not found`
    if (kind === "pod") {
      for (const vol of (object.spec?.volumes ?? []) as KubeObject[]) {
        const sc = vol?.ephemeral?.volumeClaimTemplate?.spec?.storageClassName
        if (sc && !state.the("storageclass", sc)) return `storageclass "${sc}" not found`
      }
      if (object.spec?.priorityClassName && !state.the("priorityclass", object.spec.priorityClassName)) return `no PriorityClass with name ${object.spec.priorityClassName} was found`
    }
    return null
  }

  const k8sStore: K8sRestStore = {
    defaultNamespace: "sbx",
    nodesForbidden: () => Boolean(state.denyNodes),
    listNodes: () => [...objects.entries()].filter(([k]) => k.startsWith("node//")).map(([, v]) => v),
    getObj: (p, n, name) => objects.get(key(normKind(p), name, n)),
    listObjs: (p, n) => { const k = normKind(p); const pfx = CLUSTER_WIDE.has(k) ? `${k}//` : `${k}/${n}/`; return [...objects.entries()].filter(([okKey]) => okKey.startsWith(pfx)).map(([, v]) => v) },
    putObj: (p, n, name, obj) => { const k = normKind(p); obj.kind ??= k; objects.set(key(k, name, n), obj) },
    delObj: (p, n, name) => { const okKey = key(normKind(p), name, n); const cur = objects.get(okKey); objects.delete(okKey); return cur },
    delMatching: (p, n, pred) => {
      const k = normKind(p), pfx = CLUSTER_WIDE.has(k) ? `${k}//` : `${k}/${n}/`, out: KubeObject[] = []
      for (const [okKey, o] of [...objects.entries()]) if (okKey.startsWith(pfx) && pred(o)) { objects.delete(okKey); out.push(o) }
      return out
    },
    nextRv: () => String(++seq), currentRv: () => String(seq + 10), nextIpSeq: () => ++seq,
    newPodPhase: () => state.newPodPhase,
    newPodNodeName: (obj) => obj.spec?.nodeName ?? state.newPodNodeName ?? "node-1",
    makePodStatus: (phase, seqNum) => ({
      phase, podIP: `10.77.0.${seqNum}`,
      containerStatuses: [{ name: "sandbox", ready: phase === "Running", state: phase === "Running" ? { running: {} } : {} }],
    }),
    makeServiceIp: (seqNum) => `172.20.0.${seqNum}`,
    beforePost: (kind, obj) => {
      const msg = validatePodOrPvc(kind, obj)
      if (!msg) return null
      const isPrio = msg.includes("PriorityClass")
      return Response.json({ status: "Failure", message: msg, code: isPrio ? 403 : 422 }, { status: isPrio ? 403 : 422 })
    },
    beforeDelete: (kind) => (kind === "pod" && state.deleteFails ? Response.json({ status: "Failure", reason: "Forbidden", message: state.deleteFails, code: 403 }, { status: 403 }) : null),
    handleWatch: (_kind, p, n, url) => {
      const k = normKind(p), pfx = CLUSTER_WIDE.has(k) ? `${k}//` : `${k}/${n}/`
      const ls = url.searchParams.get("labelSelector"), fs = url.searchParams.get("fieldSelector")
      const matching = [...objects.entries()].filter(([okKey, o]) => okKey.startsWith(pfx) && matchesSelector(o, ls, fs)).map(([, o]) => JSON.stringify({ type: "ADDED", object: o }) + "\n").join("")
      const enc = new TextEncoder()
      return new Response(new ReadableStream<Uint8Array>({ start(c) { if (matching) c.enqueue(enc.encode(matching)); c.close() } }), { status: 200 })
    },
  }

  const k8sFetch: NitroTransport["fetch"] = async (urlRaw, init) => {
    const url = new URL(urlRaw)
    if (!url.hostname.endsWith(".eks.amazonaws.com") && url.hostname !== "127.0.0.1") return failJson(404, {})
    return handleK8sRest(k8sStore, (init?.method ?? "GET").toUpperCase(), url, () => String(init?.body ?? "{}"), (h) => new Headers(init?.headers).get(h))
  }

  const state: FakeNitro = {
    account, secrets, ecrRepos: new Set(["sbx-images"]), ecrImages: new Set(),
    s3Buckets: new Map([[`sbx-snapshots-${account}-us-west-2`, new Map()]]),
    podIdentities: new Set(["sbx/sbx/sbx-snapshot", "sbx/sbx-system/sbx-snapshot"]),
    clusters: new Map([["sbx", { status: "ACTIVE", version: "1.37", oidcIssuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123" }]]),
    objects, dockerBuilds: [], forwards: [], calls: [], execs: [], sessions: stubs.sessions, claims: stubs.claims,
    dockerRunning: true, newPodPhase: "Running",
    the: (kind, name, namespace = "sbx") => objects.get(key(normKind(kind), name, namespace)),
    names: (kind, namespace = "sbx") => [...objects.keys()].filter((k) => k.startsWith(`${normKind(kind)}/${CLUSTER_WIDE.has(kind) ? "" : namespace}/`)).map((k) => k.split("/")[2]!).sort(),
    enableSharedProxies: (opts = {}) => {
      const namespace = opts.namespace ?? "sbx-system", nodeName = opts.nodeName ?? "node-1"
      const tmp = {
        nodes: { get: (n: string) => objects.get(`node//${n}`), set: (n: string, v: KubeObject) => put(v, namespace) },
        pods: { set: (_n: string, v: KubeObject) => put(v, namespace) },
        others: { set: (_k: string, v: KubeObject) => put(v, namespace) },
      } as any
      put({ kind: "Namespace", metadata: { name: namespace } })
      const res = seedSharedProxiesOnFakeK8s(tmp, {
        ...opts, namespace, nodeNames: [nodeName], nodeProxyIpBase: "10.77.9.", snapshotProxyIpBase: "10.77.9.",
        blobCachePodIp: opts.blobCachePodIp ?? "10.77.9.12", blobCacheSvcIp: "10.96.1.99",
      })
      // Keep historical fake-nitro pod IPs (node-proxy 10.77.9.11, snapshot-proxy 10.77.9.10)
      if (res.nodeProxyPod) res.nodeProxyPod.status.podIP = "10.77.9.11"
      if (res.snapshotProxyPod) res.snapshotProxyPod.status.podIP = "10.77.9.10"
      return { ...res, nodeProxyPod: res.nodeProxyPod!, snapshotProxyPod: res.snapshotProxyPod!, blobCachePod: res.blobCachePod! }
    },
    transport: {
      sleep: async () => {}, forward: baseForward, exec: baseExec, fetch: k8sFetch,
      execWs: async (wsUrl, options) => {
        const parts = new URL(wsUrl).pathname.split("/").filter(Boolean)
        const commandVec = new URL(wsUrl).searchParams.getAll("command")
        const snapIdx = commandVec.indexOf("--snapshot")
        const rawCmd = snapIdx >= 0 ? `--snapshot ${commandVec[snapIdx + 1] ?? ""}` : (commandVec.at(-1) ?? "")
        const res = runInPodCommand(parts[5] ?? "", new URL(wsUrl).searchParams.get("container") ?? "sandbox", rawCmd, commandVec.includes("--in"), options?.stdin, options?.onStdout)
        return { code: res.code, stdout: res.stdout, stderr: res.stderr }
      },
      sharedProxyClient: stubs.sharedProxyClient,
      agentClient: stubs.agentClient,
    },
    kubectlTransport: { sleep: async () => {}, forward: baseForward, exec: baseExec },
  }

  state.enableSharedProxies()

  const docker = (args: ReadonlyArray<string>, input?: string): RunResult => {
    if (args[0] === "info") return state.dockerRunning ? ok("27.0.0\n") : err("Cannot connect to the Docker daemon")
    if (args[0] === "build") { state.dockerBuilds.push({ tag: flag(args, "-t") ?? "", dockerfile: input ?? "" }); return ok() }
    if (args[0] === "login") return ok("Login Succeeded\n")
    if (args[0] === "push") { state.ecrImages.add((args[1] ?? "").split("/").slice(1).join("/")); return ok() }
    return err(`unsupported docker ${args[0]}`)
  }

  const aws = (args: ReadonlyArray<string>, input?: string): RunResult => {
    const [svc, op] = args
    const region = flag(args, "--region") ?? "us-west-2"
    const body = () => { const v = flag(args, "--cli-input-json"); return JSON.parse(v?.startsWith("file://") ? readFileSync(v.slice(7), "utf8") : (v ?? input ?? "{}")) as Record<string, any> }
    if (svc === "configure" && op === "export-credentials") return err("Unknown options: export-credentials")
    if (svc === "sts" && op === "get-caller-identity") return ok(JSON.stringify({ Account: account, Arn: `arn:aws:iam::${account}:user/tester` }))
    if (svc === "eks") {
      const clusterName = flag(args, "--name") ?? flag(args, "--cluster-name") ?? ""
      const cluster = state.clusters.get(clusterName)
      if (!cluster) return err("An error occurred (ResourceNotFoundException) when calling the DescribeCluster operation: No cluster found")
      if (op === "get-token") return ok(JSON.stringify({ status: { token: "k8s-aws-v1.fake" } }))
      if (op === "describe-cluster") return ok(JSON.stringify({ cluster: { status: cluster.status, version: cluster.version, endpoint: "https://FAKE.gr7.us-west-2.eks.amazonaws.com", certificateAuthority: { data: "RkFLRQ==" }, identity: { oidc: { issuer: cluster.oidcIssuer } } } }))
      if (op === "list-pod-identity-associations") {
        const ns = flag(args, "--namespace") ?? "", sa = flag(args, "--service-account") ?? ""
        return ok(JSON.stringify({ associations: state.podIdentities.has(`${clusterName}/${ns}/${sa}`) ? [{ clusterName, namespace: ns, serviceAccount: sa, associationId: "a-fake123", associationArn: `arn:aws:eks:${region}:${account}:podidentityassociation/${clusterName}/a-fake123` }] : [] }))
      }
    }
    if (svc === "s3api") {
      const b = flag(args, "--bucket") ?? "", objectsInBucket = state.s3Buckets.get(b)
      if (op === "head-bucket") return objectsInBucket ? ok() : err("An error occurred (404) when calling the HeadBucket operation: Not Found")
      if (!objectsInBucket) return err(`An error occurred (NoSuchBucket) when calling the ${op} operation`)
      const k = flag(args, "--key") ?? ""
      if (op === "put-object") { objectsInBucket.set(k, input ?? ""); return ok(JSON.stringify({ ETag: '"fake"' })) }
      if (op === "head-object") { const v = objectsInBucket.get(k); return v !== undefined ? ok(JSON.stringify({ ContentLength: Buffer.byteLength(v) })) : err("An error occurred (404) when calling the HeadObject operation: Not Found") }
      if (op === "list-objects-v2") {
        const prefix = flag(args, "--prefix") ?? "", maxKeys = Number(flag(args, "--max-keys") ?? "1000")
        return ok(JSON.stringify({ Contents: [...objectsInBucket.keys()].filter((item) => item.startsWith(prefix)).sort().slice(0, maxKeys).map((Key) => ({ Key })) }))
      }
      if (op === "delete-object") { objectsInBucket.delete(k); return ok() }
    }
    if (svc === "s3" && op === "cp") {
      const m = /^s3:\/\/([^/]+)\/(.+)$/.exec(args[2] ?? "")
      if (!m) return err(`bad s3 uri: ${args[2]}`)
      const content = state.s3Buckets.get(m[1]!)?.get(m[2]!)
      return content === undefined ? err("fatal error: An error occurred (404) when calling the HeadObject operation: Key does not exist") : ok(content)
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
      const id = flag(args, "--secret-id") ?? "", found = secrets.get(id)
      if (op === "describe-secret") return found ? ok(JSON.stringify({ ARN: found.arn, ...(found.deleted ? { DeletedDate: "2026-12-04T00:00:00Z" } : {}) })) : err("ResourceNotFoundException")
      if (op === "get-secret-value") return found && !found.deleted ? ok(JSON.stringify({ ARN: found.arn, SecretString: found.value })) : err("ResourceNotFoundException")
      if (op === "delete-secret") { const t = secrets.get((body() as { SecretId: string }).SecretId); if (!t) return err("ResourceNotFoundException"); if (t.deleted) return err("InvalidRequestException: already scheduled for deletion"); t.deleted = true; return ok(JSON.stringify({ ARN: t.arn })) }
      if (op === "restore-secret") { if (!found) return err("ResourceNotFoundException"); found.deleted = false; return ok(JSON.stringify({ ARN: found.arn })) }
      if (op === "create-secret") { const p = body() as { Name: string; SecretString: string }; if (secrets.has(p.Name)) return err("ResourceExistsException"); const arn = `arn:aws:secretsmanager:${region}:${account}:secret:${p.Name}-AbCdEf`; secrets.set(p.Name, { value: p.SecretString, arn, deleted: false }); return ok(JSON.stringify({ ARN: arn })) }
      if (op === "put-secret-value") { const p = body() as { SecretId: string; SecretString: string }; const t = secrets.get(p.SecretId); if (!t) return err("ResourceNotFoundException"); if (t.deleted) return err("InvalidRequestException: marked for deletion"); t.value = p.SecretString; return ok(JSON.stringify({ ARN: t.arn })) }
    }
    return err(`unsupported aws call: ${args.join(" ")}`)
  }

  const kubectl = (raw: ReadonlyArray<string>, input?: string, onStdout?: (text: string) => void): RunResult => {
    const args: string[] = []; let ns = "default"
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === "--kubeconfig" || raw[i] === "--context") i++
      else if (raw[i] === "-n") ns = raw[++i]!
      else args.push(raw[i]!)
    }
    const [op] = args, selector = flag(args, "-l")?.split(",").map((pair) => pair.split("=") as [string, string])
    const matching = (kind: string) => [...objects.entries()].filter(([k, o]) => k.startsWith(`${kind}/${CLUSTER_WIDE.has(kind) ? "" : ns}/`) && (!selector || selector.every(([l, v]) => o.metadata?.labels?.[l] === v)))
    const notFound = (kind: string, name: string) => err(`Error from server (NotFound): ${kind} "${name}" not found`)

    if (op === "apply") {
      const given = JSON.parse(input ?? "{}") as KubeObject
      for (const object of (given.kind === "List" ? given.items : [given]) as KubeObject[]) {
        const msg = validatePodOrPvc(normKind(object.kind), object)
        if (msg) return msg.includes("PriorityClass") ? err(`Error from server (Forbidden): pods "${object.metadata.name}" is forbidden: ${msg}`) : err(msg)
        if (object.kind === "Pod") {
          object.status = { phase: state.newPodPhase, podIP: `10.77.0.${++seq}`, containerStatuses: [{ state: state.newPodPhase === "Running" ? { running: {} } : {} }] }
          object.metadata.resourceVersion ??= String(++seq)
          object.metadata.creationTimestamp ??= new Date().toISOString()
          if (state.newPodPhase === "Running") object.spec = { ...object.spec, nodeName: object.spec?.nodeName ?? state.newPodNodeName ?? "node-1" }
        }
        if (object.kind === "Service") object.spec.clusterIP = `172.20.0.${++seq}`
        put(object, ns)
      }
      return ok("applied\n")
    }
    if (op === "get") {
      const kind = normKind(args[1]!)
      if (kind === "node" && state.denyNodes) return err(`Error from server (Forbidden): nodes is forbidden: User "tester" cannot list resource "nodes" at the cluster scope`)
      const output = flag(args, "-o") ?? ""
      if (selector || !args[2] || args[2].startsWith("-")) return ok(JSON.stringify({ kind: "List", items: matching(kind).map(([, o]) => o) }))
      const found = objects.get(key(kind, args[2]!, ns))
      if (!found) return notFound(kind, args[2]!)
      if (output === "name") return ok(`${kind}/${args[2]!}\n`)
      if (output.startsWith("jsonpath=")) return ok(String(found.data?.[output.slice("jsonpath={.data.".length, -1)] ?? ""))
      return ok(JSON.stringify(found))
    }
    if (op === "delete") {
      const kinds = args[1]!.split(",").map(normKind)
      if (kinds.includes("pod") && state.deleteFails) return err(state.deleteFails)
      const optIdx = args.findIndex((arg, i) => i >= 2 && arg.startsWith("-"))
      const named = args.slice(2, optIdx < 0 ? undefined : optIdx)
      for (const kind of kinds) {
        if (selector) for (const [k] of matching(kind)) objects.delete(k)
        else for (const name of named) if (!objects.delete(key(kind, name, ns)) && !args.includes("--ignore-not-found")) return notFound(kind, name)
      }
      return ok("deleted\n")
    }
    if (op === "annotate") {
      const found = objects.get(key(normKind(args[1]!), args[2]!, ns))
      if (!found) return notFound(args[1]!, args[2]!)
      const [name, value] = args[3]!.split("=")
      found.metadata.annotations = { ...found.metadata.annotations, [name!]: value }
      return ok("annotated\n")
    }
    if (op === "exec") {
      const pod = args[args.indexOf("-i") + 1]!, snapIdx = args.indexOf("--snapshot")
      const command = snapIdx >= 0 ? `--snapshot ${args[snapIdx + 1] ?? ""}` : (args.at(-1) ?? "")
      return runInPodCommand(pod, flag(args, "-c") ?? "", command, args.includes("--in"), input, onStdout)
    }
    return err(`unsupported kubectl: ${args.join(" ")}`)
  }

  return state
}
