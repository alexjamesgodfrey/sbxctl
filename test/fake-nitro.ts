/**
 * An AWS account and an EKS cluster in memory, for testing `src/providers/nitro`: the `aws`,
 * `kubectl` and `docker` commands the provider runs are answered here. It starts as the
 * recommended setup leaves an account: cluster `sbx`, namespace `sbx`, the classes, the sidecars'
 * service account and the image repository. A test takes a piece away to see what is said.
 */
import { readFileSync } from "node:fs"
import type { RunResult } from "../src/core/host.ts"
import type { NitroTransport } from "../src/providers/nitro/index.ts"

type KubeObject = Record<string, any>

export interface FakeNitro {
  readonly account: string
  readonly secrets: Map<string, { value: string; arn: string; deleted: boolean }>
  readonly ssmParams: Map<string, { value: string; tier: string }>
  readonly ecrRepos: Set<string>
  readonly ecrImages: Set<string>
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
  /** Make `kubectl delete pod` fail with this. */
  deleteFails?: string
  ssmPageSize: number
  onExec?: (command: string, stdin?: string) => RunResult | undefined
  readonly transport: NitroTransport
  /** An object of the cluster, or undefined: `pod("sbx-api")`, `the("pvc", "sbx-api-disk")`. */
  readonly the: (kind: string, name: string, namespace?: string) => KubeObject | undefined
  readonly names: (kind: string, namespace?: string) => string[]
}

const ok = (stdout = "", stderr = ""): RunResult => ({ code: 0, stdout, stderr })
const err = (stderr: string, code = 1): RunResult => ({ code, stdout: "", stderr })
const flag = (args: ReadonlyArray<string>, name: string): string | undefined => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined)

const KINDS: Record<string, string> = {
  pod: "pod", pods: "pod", pvc: "pvc", persistentvolumeclaim: "pvc", service: "service", secret: "secret", configmap: "configmap",
  networkpolicy: "networkpolicy", namespace: "namespace", "nodepools.karpenter.sh": "nodepool", nodepool: "nodepool", runtimeclass: "runtimeclass", storageclass: "storageclass", serviceaccount: "serviceaccount",
}
const CLUSTER_WIDE = new Set(["namespace", "runtimeclass", "storageclass", "nodepool"])

export const fakeNitro = (): FakeNitro => {
  const account = "123456789012"
  const secrets: FakeNitro["secrets"] = new Map()
  const ssmParams: FakeNitro["ssmParams"] = new Map()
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
    ssmParams,
    ecrRepos: new Set(["sbx-images"]),
    ecrImages: new Set(),
    clusters: new Map([["sbx", { status: "ACTIVE", version: "1.37", oidcIssuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123" }]]),
    objects,
    dockerBuilds: [],
    forwards: [],
    calls: [],
    execs: [],
    dockerRunning: true,
    newPodPhase: "Running",
    ssmPageSize: 50,
    the: (kind, name, namespace = "sbx") => objects.get(key(KINDS[kind] ?? kind, name, namespace)),
    names: (kind, namespace = "sbx") => [...objects.keys()].filter((k) => k.startsWith(`${KINDS[kind] ?? kind}/${CLUSTER_WIDE.has(kind) ? "" : namespace}/`)).map((k) => k.split("/")[2]!).sort(),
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
      const cluster = state.clusters.get(flag(args, "--name") ?? flag(args, "--cluster-name") ?? "")
      if (!cluster) return err("An error occurred (ResourceNotFoundException) when calling the DescribeCluster operation: No cluster found")
      if (op === "get-token") return ok(JSON.stringify({ status: { token: "k8s-aws-v1.fake" } }))
      if (op === "describe-cluster") {
        return ok(JSON.stringify({ cluster: { status: cluster.status, version: cluster.version, endpoint: "https://FAKE.gr7.us-west-2.eks.amazonaws.com", certificateAuthority: { data: "RkFLRQ==" }, identity: { oidc: { issuer: cluster.oidcIssuer } } } }))
      }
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

    if (svc === "ssm") {
      const name = flag(args, "--name") ?? ""
      if (op === "get-parameter") return ssmParams.has(name) ? ok(JSON.stringify({ Parameter: { Name: name, Value: ssmParams.get(name)!.value } })) : err("An error occurred (ParameterNotFound)")
      if (op === "put-parameter") {
        if (!args.includes("--overwrite") && ssmParams.has(name)) return err("An error occurred (ParameterAlreadyExists)")
        ssmParams.set(name, { value: flag(args, "--value") ?? "", tier: flag(args, "--tier") ?? "Standard" })
        return ok("{}")
      }
      if (op === "delete-parameter") return ssmParams.delete(name) ? ok("{}") : err("ParameterNotFound")
      if (op === "get-parameters-by-path") {
        const path = flag(args, "--path") ?? ""
        const from = Number(flag(args, "--next-token") ?? "0")
        const all = [...ssmParams.entries()].filter(([k]) => k.startsWith(path)).sort(([a], [b]) => a.localeCompare(b))
        const more = from + state.ssmPageSize < all.length
        return ok(JSON.stringify({ Parameters: all.slice(from, from + state.ssmPageSize).map(([Name, v]) => ({ Name, Value: v.value })), ...(more ? { NextToken: String(from + state.ssmPageSize) } : {}) }))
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
    const selector = flag(args, "-l")?.split("=")
    const matching = (kind: string) =>
      [...objects.entries()].filter(([k, o]) => k.startsWith(`${kind}/${CLUSTER_WIDE.has(kind) ? "" : ns}/`) && (!selector || o.metadata?.labels?.[selector[0]!] === selector[1]))
    const notFound = (kind: string, name: string) => err(`Error from server (NotFound): ${kind} "${name}" not found`)

    if (op === "apply") {
      const given = JSON.parse(input ?? "{}") as KubeObject
      for (const object of (given.kind === "List" ? given.items : [given]) as KubeObject[]) {
        if (object.kind === "PersistentVolumeClaim" && !state.the("storageclass", object.spec.storageClassName)) return err(`storageclass "${object.spec.storageClassName}" not found`)
        if (object.kind === "Pod") object.status = { phase: state.newPodPhase, podIP: `10.77.0.${++seq}`, containerStatuses: [{ state: state.newPodPhase === "Running" ? { running: {} } : {} }] }
        if (object.kind === "Pod") object.metadata.creationTimestamp ??= new Date().toISOString()
        if (object.kind === "Service") object.spec.clusterIP = `172.20.0.${++seq}`
        put(object, ns)
      }
      return ok("applied\n")
    }

    if (op === "get") {
      const kind = KINDS[args[1]!.toLowerCase()] ?? args[1]!.toLowerCase()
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
      for (const kind of kinds) {
        if (selector) for (const [k] of matching(kind)) objects.delete(k)
        else if (!objects.delete(key(kind, args[2]!, ns)) && !args.includes("--ignore-not-found")) return notFound(kind, args[2]!)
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
      const command = args.at(-1) ?? ""
      const inSandbox = args.includes("--in")
      if (objects.get(key("pod", pod, ns))?.status?.phase !== "Running") return err(`pod "${pod}" is not running`)
      state.execs.push({ pod, container: flag(args, "-c") ?? "", command, inSandbox, ...(input !== undefined ? { stdin: input } : {}) })
      const done = state.onExec?.(command, input) ?? ok()
      if (done.stdout) onStdout?.(done.stdout)
      return done
    }
    return err(`unsupported kubectl: ${args.join(" ")}`)
  }

  return state
}
