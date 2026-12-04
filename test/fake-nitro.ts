/**
 * In-memory fake AWS / Kubernetes / Docker / EC2 Nitro host transport for testing `src/providers/nitro`.
 * Simulates Secrets Manager, SSM Parameter Store + RunCommand, ECR, EKS, ECS Managed Instances,
 * EC2 EBS snapshots, kubectl (Pods, PVCs, PVs, VolumeSnapshots, Services, Secrets, ConfigMaps,
 * RuntimeClasses), local Docker builds, and EC2 SSH hosts with `/dev/nitro_enclaves`.
 */
import { readFileSync } from "node:fs"
import type { RunResult } from "../src/core/host.ts"
import type { NitroTransport } from "../src/providers/nitro/types.ts"

export interface FakePod {
  name: string
  namespace: string
  manifest: Record<string, any>
  phase: "Pending" | "Running" | "Succeeded" | "Failed"
  podIP: string
  files: Map<string, string>
  execLog: Array<{ container: string; command: string; stdin?: string }>
}

export interface FakeEcsTask {
  taskArn: string
  cluster: string
  taskDefinitionArn: string
  lastStatus: "PROVISIONING" | "RUNNING" | "STOPPED"
  stoppedReason?: string
  privateIp: string
  volumeId?: string
  tags: Record<string, string>
  definition: Record<string, any>
  volumeConfig?: Record<string, any>
  execLog: Array<{ container: string; command: string }>
}

export interface FakeEc2Sandbox {
  name: string
  runtime: "containerd" | "firecracker"
  running: boolean
  imageRef: string
  diskPath: string
  fcConfig?: Record<string, any>
  envFile?: string
  files: Map<string, string>
  execLog: Array<{ command: string; stdin?: string }>
}

export interface FakeNitro {
  readonly account: string
  readonly arn: string
  readonly secrets: Map<string, { value: string; arn: string; deleted: boolean; tags: unknown }>
  readonly ssmParams: Map<string, { value: string; tier: string }>
  readonly ecrRepos: Set<string>
  readonly ecrImages: Set<string>
  readonly eksClusters: Map<string, { status: string; oidcIssuer: string }>
  readonly runtimeClasses: Set<string>
  readonly namespaces: Set<string>
  readonly csiDrivers: Set<string>
  readonly storageClasses: Map<string, Record<string, any>>
  readonly pods: Map<string, FakePod>
  readonly pvcs: Map<string, Record<string, any>>
  readonly pvs: Map<string, Record<string, any>>
  readonly volumeSnapshots: Map<string, Record<string, any>>
  readonly services: Map<string, Record<string, any>>
  readonly k8sSecrets: Map<string, Record<string, any>>
  readonly configMaps: Map<string, Record<string, any>>
  readonly ecsClusters: Map<string, { status: string; capacityProviders: string[] }>
  readonly taskDefinitions: Map<string, Record<string, any>>
  readonly ecsTasks: Map<string, FakeEcsTask>
  readonly ebsVolumes: Map<string, { volumeId: string; snapshotId?: string; sizeGiB: number; deleted: boolean }>
  readonly ebsSnapshots: Map<string, { snapshotId: string; volumeId: string; state: string }>
  readonly s3Buckets: Set<string>
  readonly s3Objects: Map<string, string>
  readonly ec2Host: {
    hasNitroDriver: boolean
    hasContainerd: boolean
    hasFirecracker: boolean
    hasKernel: boolean
    images: Set<string>
    disks: Set<string>
    snapshots: Set<string>
    files: Map<string, string>
    sandboxes: Map<string, FakeEc2Sandbox>
    connectGatewayRunning: boolean
  }
  readonly calls: Array<{ cmd: string; args: ReadonlyArray<string>; input?: string }>
  readonly dockerBuilds: Array<{ tag: string; dockerfile: string }>
  volumeSnapshotSupported: boolean
  ssmPageSize: number
  onExec?: (command: string, stdin?: string) => RunResult | undefined
  readonly transport: NitroTransport
}

const ok = (stdout = "", stderr = ""): RunResult => ({ code: 0, stdout, stderr })
const err = (stderr: string, code = 1, stdout = ""): RunResult => ({ code, stdout, stderr })

const flagVal = (args: ReadonlyArray<string>, name: string): string | undefined => {
  const idx = args.indexOf(name)
  return idx >= 0 ? args[idx + 1] : undefined
}

const flagVals = (args: ReadonlyArray<string>, name: string): string[] => {
  const idx = args.indexOf(name)
  if (idx < 0) return []
  const out: string[] = []
  for (let i = idx + 1; i < args.length; i++) {
    if (args[i]!.startsWith("--")) break
    out.push(args[i]!)
  }
  return out
}

export const fakeNitro = (opts: { account?: string } = {}): FakeNitro => {
  const account = opts.account ?? "123456789012"
  const arn = `arn:aws:iam::${account}:user/tester`
  const secrets = new Map<string, { value: string; arn: string; deleted: boolean; tags: unknown }>()
  const ssmParams = new Map<string, { value: string; tier: string }>()
  const ecrRepos = new Set<string>()
  const ecrImages = new Set<string>()
  const eksClusters = new Map<string, { status: string; oidcIssuer: string }>([
    ["dev-eks", { status: "ACTIVE", oidcIssuer: "https://oidc.eks.us-west-2.amazonaws.com/id/FAKECLUSTER123" }],
  ])
  const runtimeClasses = new Set<string>(["isolated-sandbox", "confidential-sandbox"])
  const namespaces = new Set<string>(["default", "sbx"])
  const csiDrivers = new Set<string>(["ebs.csi.eks.amazonaws.com"])
  const storageClasses = new Map<string, Record<string, any>>()
  const pods = new Map<string, FakePod>()
  const pvcs = new Map<string, Record<string, any>>()
  const pvs = new Map<string, Record<string, any>>()
  const volumeSnapshots = new Map<string, Record<string, any>>()
  const services = new Map<string, Record<string, any>>()
  const k8sSecrets = new Map<string, Record<string, any>>()
  const configMaps = new Map<string, Record<string, any>>()
  const ecsClusters = new Map<string, { status: string; capacityProviders: string[] }>([
    ["dev-ecs", { status: "ACTIVE", capacityProviders: ["nitro-managed"] }],
  ])
  const taskDefinitions = new Map<string, Record<string, any>>()
  const ecsTasks = new Map<string, FakeEcsTask>()
  const ebsVolumes = new Map<string, { volumeId: string; snapshotId?: string; sizeGiB: number; deleted: boolean }>()
  const ebsSnapshots = new Map<string, { snapshotId: string; volumeId: string; state: string }>()
  const s3Buckets = new Set<string>()
  const s3Objects = new Map<string, string>()
  const ec2Host: FakeNitro["ec2Host"] = {
    hasNitroDriver: true,
    hasContainerd: true,
    hasFirecracker: true,
    hasKernel: true,
    images: new Set(),
    disks: new Set(),
    snapshots: new Set(),
    files: new Map(),
    sandboxes: new Map(),
    connectGatewayRunning: false,
  }
  const calls: FakeNitro["calls"] = []
  const dockerBuilds: FakeNitro["dockerBuilds"] = []
  let seq = 0

  const state: FakeNitro = {
    account,
    arn,
    secrets,
    ssmParams,
    ecrRepos,
    ecrImages,
    eksClusters,
    runtimeClasses,
    namespaces,
    csiDrivers,
    storageClasses,
    pods,
    pvcs,
    pvs,
    volumeSnapshots,
    services,
    k8sSecrets,
    configMaps,
    ecsClusters,
    taskDefinitions,
    ecsTasks,
    ebsVolumes,
    ebsSnapshots,
    s3Buckets,
    s3Objects,
    ec2Host,
    calls,
    dockerBuilds,
    volumeSnapshotSupported: true,
    ssmPageSize: 50,
    transport: {
      sleep: async () => {},
      exec: async (cmd, args, options) => {
        calls.push({ cmd, args, ...(options?.input !== undefined ? { input: options.input } : {}) })
        if (cmd === "aws") return handleAws(args, options?.input)
        if (cmd === "kubectl") return handleKubectl(args, options?.input, options?.onStdout)
        if (cmd === "docker") return handleDocker(args, options?.input)
        if (cmd === "ssh") return handleSsh(args, options?.input, options?.onStdout)
        if (cmd === "sh" && args[0] === "-c") {
          return ok(Buffer.from("fake-rootfs-tar").toString("base64"))
        }
        return err(`unknown command: ${cmd}`)
      },
    },
  }

  const handleDocker = (args: ReadonlyArray<string>, input?: string): RunResult => {
    const sub = args[0]
    if (sub === "build") {
      const tag = flagVal(args, "-t") ?? "unknown"
      dockerBuilds.push({ tag, dockerfile: input ?? "" })
      return ok(`Built ${tag}\n`)
    }
    if (sub === "login") return ok("Login Succeeded\n")
    if (sub === "push") {
      const uri = args[1] ?? ""
      const tag = uri.split(":").pop() ?? ""
      const repo = uri.split("/").slice(1).join("/").split(":")[0] ?? ""
      if (repo && tag) ecrImages.add(`${repo}:${tag}`)
      return ok(`Pushed ${uri}\n`)
    }
    if (sub === "save") return ok("FAKE_OCI_TAR_STREAM")
    return err(`unsupported docker subcommand: ${sub}`)
  }

  const handleAws = (args: ReadonlyArray<string>, input?: string): RunResult => {
    const svc = args[0]
    const op = args[1]
    const region = flagVal(args, "--region") ?? "us-west-2"
    const cliInputJson = () => {
      const val = flagVal(args, "--cli-input-json")
      if (val?.startsWith("file://")) return readFileSync(val.slice("file://".length), "utf8")
      return val ?? input ?? "{}"
    }

    if (svc === "sts" && op === "get-caller-identity") {
      return ok(JSON.stringify({ Account: account, Arn: arn, UserId: "AIDAFAKE" }))
    }

    if (svc === "configure" && op === "export-credentials") {
      return ok(JSON.stringify({ Version: 1, AccessKeyId: "AKIAFAKE", SecretAccessKey: "fakeSecretKey1234567890", SessionToken: "fakeToken" }))
    }

    if (svc === "s3api") {
      const bucket = flagVal(args, "--bucket") ?? ""
      const key = flagVal(args, "--key") ?? ""
      if (op === "head-bucket") {
        return s3Buckets.has(bucket) ? ok("{}") : err("An error occurred (404) when calling the HeadBucket operation: Not Found", 254)
      }
      if (op === "create-bucket") {
        s3Buckets.add(bucket)
        return ok(JSON.stringify({ Location: `/${bucket}` }))
      }
      if (op === "put-public-access-block") {
        return ok("{}")
      }
      if (op === "head-object") {
        return s3Objects.has(`${bucket}/${key}`) ? ok("{}") : err("An error occurred (404) when calling the HeadObject operation: Not Found", 254)
      }
      if (op === "copy-object") {
        const src = decodeURIComponent(flagVal(args, "--copy-source") ?? "")
        const val = s3Objects.get(src)
        if (val === undefined) return err("NoSuchKey", 254)
        s3Objects.set(`${bucket}/${key}`, val)
        return ok("{}")
      }
      if (op === "delete-object") {
        s3Objects.delete(`${bucket}/${key}`)
        return ok("{}")
      }
    }

    if (svc === "secretsmanager") {
      if (op === "describe-secret") {
        const id = flagVal(args, "--secret-id") ?? ""
        const found = secrets.get(id)
        if (!found) return err("An error occurred (ResourceNotFoundException) when calling the DescribeSecret operation")
        return ok(JSON.stringify({ ARN: found.arn, ...(found.deleted ? { DeletedDate: "2026-12-04T00:00:00Z" } : {}) }))
      }
      if (op === "create-secret") {
        const payload = JSON.parse(cliInputJson()) as { Name: string; SecretString: string; Tags?: unknown }
        if (secrets.has(payload.Name)) return err("ResourceExistsException")
        const sArn = `arn:aws:secretsmanager:${region}:${account}:secret:${payload.Name}-AbCdEf`
        secrets.set(payload.Name, { value: payload.SecretString, arn: sArn, deleted: false, tags: payload.Tags })
        return ok(JSON.stringify({ ARN: sArn, Name: payload.Name }))
      }
      if (op === "put-secret-value") {
        const payload = JSON.parse(cliInputJson()) as { SecretId: string; SecretString: string }
        const found = secrets.get(payload.SecretId)
        if (!found) return err("ResourceNotFoundException")
        if (found.deleted) return err("InvalidRequestException: marked for deletion")
        found.value = payload.SecretString
        return ok(JSON.stringify({ ARN: found.arn }))
      }
      if (op === "restore-secret") {
        const id = flagVal(args, "--secret-id") ?? ""
        const found = secrets.get(id)
        if (!found) return err("ResourceNotFoundException")
        found.deleted = false
        return ok(JSON.stringify({ ARN: found.arn }))
      }
      if (op === "get-secret-value") {
        const id = flagVal(args, "--secret-id") ?? ""
        const found = secrets.get(id)
        if (!found || found.deleted) return err("ResourceNotFoundException")
        return ok(JSON.stringify({ ARN: found.arn, SecretString: found.value }))
      }
      if (op === "delete-secret") {
        const id = flagVal(args, "--secret-id") ?? ""
        if (!secrets.delete(id)) return err("ResourceNotFoundException")
        return ok(JSON.stringify({ Name: id }))
      }
    }

    if (svc === "ssm") {
      if (op === "get-parameter") {
        const name = flagVal(args, "--name") ?? ""
        const found = ssmParams.get(name)
        if (!found) return err("An error occurred (ParameterNotFound) when calling the GetParameter operation")
        return ok(JSON.stringify({ Parameter: { Name: name, Value: found.value } }))
      }
      if (op === "put-parameter") {
        const name = flagVal(args, "--name") ?? ""
        const value = flagVal(args, "--value") ?? ""
        const tier = flagVal(args, "--tier") ?? "Standard"
        const overwrite = args.includes("--overwrite")
        if (!overwrite && ssmParams.has(name)) {
          return err("An error occurred (ParameterAlreadyExists) when calling the PutParameter operation")
        }
        ssmParams.set(name, { value, tier })
        return ok(JSON.stringify({ Version: 1, Tier: tier }))
      }
      if (op === "get-parameters-by-path") {
        const path = flagVal(args, "--path") ?? ""
        const next = Number(flagVal(args, "--next-token") ?? "0")
        const all = [...ssmParams.entries()]
          .filter(([k]) => k.startsWith(path))
          .sort(([a], [b]) => a.localeCompare(b))
        const slice = all.slice(next, next + state.ssmPageSize)
        const more = next + state.ssmPageSize < all.length ? String(next + state.ssmPageSize) : undefined
        return ok(JSON.stringify({
          Parameters: slice.map(([Name, v]) => ({ Name, Value: v.value })),
          ...(more ? { NextToken: more } : {}),
        }))
      }
      if (op === "delete-parameter") {
        const name = flagVal(args, "--name") ?? ""
        if (!ssmParams.delete(name)) return err("ParameterNotFound")
        return ok("{}")
      }
      if (op === "send-command") {
        const params = JSON.parse(flagVal(args, "--parameters") ?? "{}") as { commands?: string[] }
        const cmdText = params.commands?.join("\n") ?? ""
        const res = runEc2HostScript(cmdText)
        const cmdId = `ssm-cmd-${++seq}`
        ssmParams.set(`__ssm_cmd/${cmdId}`, {
          value: JSON.stringify({ Status: res.code === 0 ? "Success" : "Failed", ResponseCode: res.code, StandardOutputContent: res.stdout, StandardErrorContent: res.stderr }),
          tier: "Standard",
        })
        return ok(JSON.stringify({ Command: { CommandId: cmdId } }))
      }
      if (op === "get-command-invocation") {
        const cmdId = flagVal(args, "--command-id") ?? ""
        const entry = ssmParams.get(`__ssm_cmd/${cmdId}`)
        if (!entry) return err("InvocationDoesNotExist")
        return ok(entry.value)
      }
    }

    if (svc === "ecr") {
      if (op === "describe-repositories") {
        const name = flagVal(args, "--repository-names") ?? ""
        if (!ecrRepos.has(name)) return err("RepositoryNotFoundException")
        return ok(JSON.stringify({ repositories: [{ repositoryName: name }] }))
      }
      if (op === "create-repository") {
        const name = flagVal(args, "--repository-name") ?? ""
        ecrRepos.add(name)
        return ok(JSON.stringify({ repository: { repositoryName: name } }))
      }
      if (op === "describe-images") {
        const repo = flagVal(args, "--repository-name") ?? ""
        const tag = (flagVal(args, "--image-ids") ?? "").replace(/^imageTag=/, "")
        if (!ecrImages.has(`${repo}:${tag}`)) return err("ImageNotFoundException")
        return ok(JSON.stringify({ imageDetails: [{ imageTags: [tag] }] }))
      }
      if (op === "get-login-password") return ok("fake-ecr-password\n")
    }

    if (svc === "eks" && op === "describe-cluster") {
      const name = flagVal(args, "--name") ?? ""
      const cluster = eksClusters.get(name)
      if (!cluster) return err("ResourceNotFoundException")
      return ok(JSON.stringify({
        cluster: {
          name,
          status: cluster.status,
          identity: { oidc: { issuer: cluster.oidcIssuer } },
          resourcesVpcConfig: { subnetIds: ["subnet-eks-a"] },
        },
      }))
    }

    if (svc === "ecs") {
      if (op === "describe-clusters") {
        const name = flagVal(args, "--clusters") ?? ""
        const cluster = ecsClusters.get(name)
        if (!cluster) return ok(JSON.stringify({ clusters: [] }))
        return ok(JSON.stringify({ clusters: [{ clusterName: name, status: cluster.status, capacityProviders: cluster.capacityProviders }] }))
      }
      if (op === "register-task-definition") {
        const def = JSON.parse(cliInputJson()) as { family: string }
        const tdArn = `arn:aws:ecs:${region}:${account}:task-definition/${def.family}:${++seq}`
        taskDefinitions.set(tdArn, def)
        return ok(JSON.stringify({ taskDefinition: { taskDefinitionArn: tdArn } }))
      }
      if (op === "run-task") {
        const req = JSON.parse(cliInputJson()) as Record<string, any>
        const def = taskDefinitions.get(req.taskDefinition) ?? {}
        const taskId = `task-${++seq}`
        const taskArn = `arn:aws:ecs:${region}:${account}:task/${req.cluster}/${taskId}`
        const tags: Record<string, string> = {}
        for (const t of req.tags ?? []) tags[t.key] = t.value
        let volId: string | undefined
        const managed = req.volumeConfigurations?.[0]?.managedEBSVolume
        if (managed) {
          volId = `vol-${++seq}`
          ebsVolumes.set(volId, { volumeId: volId, snapshotId: managed.snapshotId, sizeGiB: managed.sizeInGiB, deleted: false })
        }
        const task: FakeEcsTask = {
          taskArn,
          cluster: req.cluster,
          taskDefinitionArn: req.taskDefinition,
          lastStatus: "RUNNING",
          privateIp: `10.88.1.${10 + seq}`,
          ...(volId ? { volumeId: volId } : {}),
          tags,
          definition: def,
          ...(req.volumeConfigurations?.[0] ? { volumeConfig: req.volumeConfigurations[0] } : {}),
          execLog: [],
        }
        ecsTasks.set(taskArn, task)
        return ok(JSON.stringify({ tasks: [toAwsTask(task)] }))
      }
      if (op === "list-tasks") {
        const cluster = flagVal(args, "--cluster") ?? ""
        const desired = flagVal(args, "--desired-status") ?? "RUNNING"
        const arns = [...ecsTasks.values()]
          .filter((t) => t.cluster === cluster && (desired === "RUNNING" ? t.lastStatus === "RUNNING" : t.lastStatus === "STOPPED"))
          .map((t) => t.taskArn)
        return ok(JSON.stringify({ taskArns: arns }))
      }
      if (op === "describe-tasks") {
        const cluster = flagVal(args, "--cluster") ?? ""
        const wanted = flagVals(args, "--tasks")
        const found = wanted
          .map((id) => ecsTasks.get(id) ?? [...ecsTasks.values()].find((t) => t.cluster === cluster && t.taskArn.endsWith(`/${id}`)))
          .filter((t): t is FakeEcsTask => Boolean(t))
        return ok(JSON.stringify({ tasks: found.map(toAwsTask) }))
      }
      if (op === "stop-task") {
        const id = flagVal(args, "--task") ?? ""
        const task = ecsTasks.get(id)
        if (task) {
          task.lastStatus = "STOPPED"
          task.stoppedReason = flagVal(args, "--reason") ?? "Stopped"
        }
        return ok(JSON.stringify({ task: task ? toAwsTask(task) : {} }))
      }
      if (op === "execute-command") {
        const id = flagVal(args, "--task") ?? ""
        const container = flagVal(args, "--container") ?? "sandbox"
        const command = flagVal(args, "--command") ?? ""
        const task = ecsTasks.get(id)
        if (!task || task.lastStatus !== "RUNNING") return err("TargetNotConnectedException")
        task.execLog.push({ container, command })
        const markerMatch = /\\n(__SBX_EC_[0-9a-f]+__:)/.exec(command)
        const marker = markerMatch?.[1] ?? "__SBX_EC_00000000__:"
        let res = ok("")
        // Command is `sh -c '(printf '%s' '...' | base64 -d | bash -c '...'); printf ...'`
        // where single quotes inside sh -c are escaped as '\''.
        const unwrapped = command.replace(/^sh -c '/, "").replace(/'$/, "").replaceAll("'\\''", "'")
        const b64InMatch = /printf '%s' '([^']*)' \| base64 -d \| bash -c '([^']*)'/.exec(unwrapped)
        const plainMatch = /bash -c '([^']*)'/.exec(unwrapped)
        const innerCmd = b64InMatch?.[2] ?? plainMatch?.[1] ?? unwrapped
        const stdin = b64InMatch ? Buffer.from(b64InMatch[1]!, "base64").toString("utf8") : undefined
        if (innerCmd.includes("/tmp/.sbx-snap-up.tar.gz") && stdin) {
          try {
            const url = new URL(stdin.trim())
            const bucket = url.hostname.split(".s3.")[0]!
            const key = decodeURIComponent(url.pathname.replace(/^\/+/, ""))
            s3Objects.set(`${bucket}/${key}`, "fake-tarball")
            res = ok("")
          } catch {
            res = err("invalid snapshot upload URL", 1)
          }
        } else if (state.onExec) {
          res = state.onExec(innerCmd, stdin) ?? ok("")
        }
        const out = `The Session Manager plugin was started.\nStarting session with SessionId: sess-${++seq}\n${res.stdout}\n${marker}${res.code}\nExiting session with sessionId: sess-${seq}.\n`
        return ok(out, res.stderr)
      }
    }

    if (svc === "ec2") {
      if (op === "create-snapshot") {
        const volumeId = flagVal(args, "--volume-id") ?? ""
        const snapshotId = `snap-${++seq}`
        ebsSnapshots.set(snapshotId, { snapshotId, volumeId, state: "completed" })
        return ok(JSON.stringify({ SnapshotId: snapshotId, State: "pending" }))
      }
      if (op === "describe-snapshots") {
        const snapId = flagVal(args, "--snapshot-ids") ?? ""
        const snap = ebsSnapshots.get(snapId)
        if (!snap) return err("InvalidSnapshot.NotFound")
        return ok(JSON.stringify({ Snapshots: [{ SnapshotId: snap.snapshotId, State: snap.state }] }))
      }
      if (op === "delete-snapshot") {
        const snapId = flagVal(args, "--snapshot-ids") ?? flagVal(args, "--snapshot-id") ?? ""
        if (!ebsSnapshots.delete(snapId)) return err("InvalidSnapshot.NotFound")
        return ok("{}")
      }
      if (op === "delete-volume") {
        const volId = flagVal(args, "--volume-id") ?? ""
        const vol = ebsVolumes.get(volId)
        if (!vol || vol.deleted) return err("InvalidVolume.NotFound")
        vol.deleted = true
        return ok("{}")
      }
      if (op === "create-volume") {
        const snapshotId = flagVal(args, "--snapshot-id")
        const sizeGiB = Number(flagVal(args, "--size") ?? "30")
        const volumeId = `vol-restored-${++seq}`
        ebsVolumes.set(volumeId, { volumeId, ...(snapshotId ? { snapshotId } : {}), sizeGiB, deleted: false })
        return ok(JSON.stringify({ VolumeId: volumeId, State: "creating" }))
      }
      if (op === "describe-volumes") {
        const volId = flagVal(args, "--volume-ids") ?? ""
        const vol = ebsVolumes.get(volId)
        if (!vol) return err("InvalidVolume.NotFound")
        return ok(JSON.stringify({ Volumes: [{ VolumeId: vol.volumeId, State: vol.deleted ? "deleted" : "available" }] }))
      }
      if (op === "describe-subnets") {
        const subId = flagVal(args, "--subnet-ids") ?? "subnet-eks-a"
        return ok(JSON.stringify({ Subnets: [{ SubnetId: subId, AvailabilityZone: `${region}a` }] }))
      }
    }

    return err(`unsupported aws call: ${args.join(" ")}`)
  }

  const toAwsTask = (task: FakeEcsTask) => ({
    taskArn: task.taskArn,
    taskDefinitionArn: task.taskDefinitionArn,
    lastStatus: task.lastStatus,
    ...(task.stoppedReason ? { stoppedReason: task.stoppedReason } : {}),
    containers: (task.definition.containerDefinitions ?? []).map((c: { name: string; image: string }) => ({ name: c.name, image: c.image })),
    attachments: [
      { type: "ElasticNetworkInterface", details: [{ name: "privateIPv4Address", value: task.privateIp }] },
      ...(task.volumeId ? [{ type: "AmazonECSManagedEBSVolume", details: [{ name: "volumeId", value: task.volumeId }] }] : []),
    ],
    tags: Object.entries(task.tags).map(([key, value]) => ({ key, value })),
  })

  const handleKubectl = (args: ReadonlyArray<string>, input?: string, onStdout?: (t: string) => void): RunResult => {
    const clean: string[] = []
    let ns = "default"
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!
      if (a === "-n" || a === "--kubeconfig" || a === "--context") {
        if (a === "-n") ns = args[i + 1]!
        i++
        continue
      }
      clean.push(a)
    }
    const op = clean[0]
    if (op === "get") {
      const kind = clean[1]!.toLowerCase()
      const name = clean[2]!
      if (kind === "runtimeclass") {
        return runtimeClasses.has(name) ? ok(`runtimeclass.node.k8s.io/${name}`) : err(`Error from server (NotFound): runtimeclasses.node.k8s.io "${name}" not found`)
      }
      if (kind === "csidriver" || kind === "csidrivers") {
        return csiDrivers.has(name) ? ok(`csidriver.storage.k8s.io/${name}`) : err(`Error from server (NotFound): csidrivers.storage.k8s.io "${name}" not found`)
      }
      if (kind === "storageclass" || kind === "storageclasses") {
        const sc = storageClasses.get(name)
        return sc ? ok(`storageclass.storage.k8s.io/${name}`) : err(`Error from server (NotFound): storageclasses.storage.k8s.io "${name}" not found`)
      }
      if (kind === "nodes" || kind === "node") {
        return ok(JSON.stringify({ apiVersion: "v1", kind: "List", items: [] }))
      }
      if (kind === "namespace") {
        return namespaces.has(name) ? ok(`namespace/${name}`) : err(`Error from server (NotFound): namespaces "${name}" not found`)
      }
      if (kind === "pod") {
        const pod = pods.get(`${ns}/${name}`)
        if (!pod) return err(`Error from server (NotFound): pods "${name}" not found`)
        return ok(JSON.stringify({
          ...pod.manifest,
          status: {
            phase: pod.phase,
            podIP: pod.podIP,
            containerStatuses: [{ ready: pod.phase === "Running", state: pod.phase === "Running" ? { running: {} } : {} }],
          },
        }))
      }
      if (kind === "service") {
        const svc = services.get(`${ns}/${name}`)
        if (!svc) return err(`Error from server (NotFound): services "${name}" not found`)
        return ok(JSON.stringify(svc))
      }
      if (kind === "pvc") {
        const pvc = pvcs.get(`${ns}/${name}`)
        if (!pvc) return err(`Error from server (NotFound): persistentvolumeclaims "${name}" not found`)
        return ok(JSON.stringify(pvc))
      }
      if (kind === "pv") {
        const pv = pvs.get(name)
        if (!pv) return err(`Error from server (NotFound): persistentvolumes "${name}" not found`)
        return ok(JSON.stringify(pv))
      }
      if (kind === "volumesnapshot") {
        const vs = volumeSnapshots.get(`${ns}/${name}`)
        if (!vs) return err(`Error from server (NotFound): volumesnapshots "${name}" not found`)
        return ok(JSON.stringify(vs))
      }
    }

    if (op === "apply") {
      const m = JSON.parse(input ?? "{}") as Record<string, any>
      const kind = String(m.kind).toLowerCase()
      const mNs = m.metadata?.namespace ?? ns
      const name = String(m.metadata?.name)
      if (kind === "namespace") {
        namespaces.add(name)
        return ok(`namespace/${name} created`)
      }
      if (kind === "storageclass") {
        storageClasses.set(name, m)
        return ok(`storageclass.storage.k8s.io/${name} created`)
      }
      if (kind === "persistentvolume") {
        pvs.set(name, m)
        return ok(`persistentvolume/${name} created`)
      }
      if (kind === "persistentvolumeclaim") {
        if (m.spec?.volumeName && pvs.has(m.spec.volumeName)) {
          pvcs.set(`${mNs}/${name}`, m)
        } else {
          const pvName = `pv-${++seq}`
          const volId = `vol-k8s-${seq}`
          pvs.set(pvName, { apiVersion: "v1", kind: "PersistentVolume", metadata: { name: pvName }, spec: { csi: { volumeHandle: volId } } })
          pvcs.set(`${mNs}/${name}`, { ...m, spec: { ...m.spec, volumeName: pvName } })
        }
        return ok(`persistentvolumeclaim/${name} created`)
      }
      if (kind === "secret") {
        k8sSecrets.set(`${mNs}/${name}`, m)
        return ok(`secret/${name} created`)
      }
      if (kind === "configmap") {
        configMaps.set(`${mNs}/${name}`, m)
        return ok(`configmap/${name} created`)
      }
      if (kind === "service") {
        const ip = `10.96.${Math.floor(seq / 250) + 1}.${(++seq % 250) + 1}`
        services.set(`${mNs}/${name}`, { ...m, spec: { ...m.spec, clusterIP: ip } })
        return ok(`service/${name} created`)
      }
      if (kind === "pod") {
        const ip = `10.244.${Math.floor(seq / 250) + 1}.${(++seq % 250) + 1}`
        pods.set(`${mNs}/${name}`, { name, namespace: mNs, manifest: m, phase: "Running", podIP: ip, files: new Map(), execLog: [] })
        return ok(`pod/${name} created`)
      }
      if (kind === "volumesnapshot") {
        if (!state.volumeSnapshotSupported) return err(`no matches for kind "VolumeSnapshot" in version "snapshot.storage.k8s.io/v1"`)
        volumeSnapshots.set(`${mNs}/${name}`, { ...m, status: { readyToUse: true } })
        return ok(`volumesnapshot/${name} created`)
      }
    }

    if (op === "delete") {
      const kind = clean[1]!.toLowerCase()
      const name = clean[2]!
      if (kind === "pod") pods.delete(`${ns}/${name}`)
      if (kind === "pvc") pvcs.delete(`${ns}/${name}`)
      if (kind === "service") services.delete(`${ns}/${name}`)
      if (kind === "secret") k8sSecrets.delete(`${ns}/${name}`)
      if (kind === "configmap") configMaps.delete(`${ns}/${name}`)
      if (kind === "volumesnapshot") volumeSnapshots.delete(`${ns}/${name}`)
      return ok(`${kind} "${name}" deleted`)
    }

    if (op === "exec") {
      const podName = clean.find((x) => !x.startsWith("-") && x !== "exec") ?? ""
      const containerIdx = clean.indexOf("-c")
      const container = containerIdx >= 0 ? clean[containerIdx + 1]! : "sandbox"
      const dashIdx = clean.indexOf("--")
      const cmdParts = dashIdx >= 0 ? clean.slice(dashIdx + 1) : []
      const command = cmdParts[0] === "bash" && cmdParts[1] === "-c" ? cmdParts[2]! : cmdParts.join(" ")
      const pod = pods.get(`${ns}/${podName}`)
      if (!pod || pod.phase !== "Running") return err(`pod "${podName}" not running`)
      pod.execLog.push({ container, command, ...(input !== undefined ? { stdin: input } : {}) })
      const res = state.onExec ? (state.onExec(command, input) ?? ok("")) : ok("")
      if (res.stdout && onStdout) onStdout(res.stdout)
      return res
    }

    return err(`unsupported kubectl: ${args.join(" ")}`)
  }

  const handleSsh = (args: ReadonlyArray<string>, input?: string, onStdout?: (t: string) => void): RunResult => {
    const command = args.at(-1) ?? ""
    const res = runEc2HostScript(command, input)
    if (res.stdout && onStdout) onStdout(res.stdout)
    return res
  }

  const runEc2HostScript = (script: string, input?: string): RunResult => {
    // Health check probe
    if (script.includes("/dev/nitro_enclaves")) {
      const usesCtr = script.includes("containerd-shim-nitro-sandbox-v2")
      const ready = ec2Host.hasNitroDriver && (usesCtr ? ec2Host.hasContainerd : ec2Host.hasFirecracker && ec2Host.hasKernel)
      return ok(ready ? "ok\n" : "missing\n")
    }
    // Check cached containerd image
    const ctrImgCheck = /ctr -n sbx images ls -q \| grep -Fx '([^']+)'/.exec(script)
    if (ctrImgCheck) {
      const ref = ctrImgCheck[1]!
      return ok(ec2Host.images.has(ref) ? `${ref}\n` : "")
    }
    if (script.includes("ctr -n sbx images import -")) {
      const tagMatch = [...dockerBuilds].pop()?.tag
      if (tagMatch) ec2Host.images.add(tagMatch)
      return ok("imported\n")
    }
    // Firecracker image check & build
    const fcImgCheck = /test -f '([^']+\/images\/[^']+\.ext4)' && echo ok/.exec(script)
    if (fcImgCheck) {
      return ok(ec2Host.images.has(fcImgCheck[1]!) ? "ok\n" : "")
    }
    if (script.includes("mkfs.ext4") && script.includes("mv \"$tmp\"")) {
      const target = /mv "\$tmp" '([^']+)'/.exec(script)?.[1]
      if (target) ec2Host.images.add(target)
      return ok("")
    }
    // Exec inside containerd sandbox
    const ctrExec = /ctr -n sbx task exec --exec-id '[^']+' '([^']+)' bash -c '([\s\S]*)'$/.exec(script)
    if (ctrExec) {
      const inst = ctrExec[1]!
      const cmd = ctrExec[2]!.replaceAll("'\\''", "'")
      const sb = ec2Host.sandboxes.get(inst)
      if (!sb || !sb.running) return err(`container ${inst} not running`)
      sb.execLog.push({ command: cmd, ...(input !== undefined ? { stdin: input } : {}) })
      return state.onExec ? (state.onExec(cmd, input) ?? ok("")) : ok("")
    }
    // Exec inside firecracker guest
    if (script.includes("guest_id") && script.includes("root@")) {
      const ipMatch = /root@'([^']+)'/.exec(script)?.[1]
      const sb = [...ec2Host.sandboxes.values()].find((s) => s.runtime === "firecracker" && s.running)
      if (!sb) return err(`no running firecracker sandbox at ${ipMatch}`)
      const cmdMatch = /bash -c '([\s\S]*)'/.exec(script)?.[1]?.replaceAll("'\\''", "'") ?? script
      sb.execLog.push({ command: cmdMatch, ...(input !== undefined ? { stdin: input } : {}) })
      return state.onExec ? (state.onExec(cmdMatch, input) ?? ok("")) : ok("")
    }
    // Cleanup (must run BEFORE create-time disk/run matching when a script is standalone cleanup)
    if (
      script.includes("ctr -n sbx task kill") ||
      (script.includes("rm -rf") && !script.includes("ctr -n sbx run") && !script.includes("firecracker")) ||
      (script.startsWith("rm -f "))
    ) {
      for (const m of script.matchAll(/rm -f '([^']+\/snapshots\/[^']+)'/g)) ec2Host.snapshots.delete(m[1]!)
      for (const m of script.matchAll(/rm -f '([^']+\/disks\/[^']+)'/g)) ec2Host.disks.delete(m[1]!)
      for (const m of script.matchAll(/ctr -n sbx task rm -f '([^']+)'/g)) ec2Host.sandboxes.delete(m[1]!)
      for (const m of script.matchAll(/rm -rf '([^']+\/run\/([^']+))'/g)) ec2Host.sandboxes.delete(m[2]!)
      return ok("")
    }
    // Stage files (b64 writes)
    if (script.includes("base64 -d >")) {
      for (const m of script.matchAll(/printf '%s' '([^']*)' \| base64 -d > '([^']+)'/g)) {
        ec2Host.files.set(m[2]!, Buffer.from(m[1]!, "base64").toString("utf8"))
      }
    }
    // Check disk existence (must run BEFORE cleanup or disk creation, but not on snapshot-restore `cp`)
    if (script.startsWith("test -f ") && script.includes("/disks/") && script.includes("echo ok")) {
      const disk = /test -f '([^']+)'/.exec(script)?.[1]
      return ok(disk && ec2Host.disks.has(disk) ? "ok\n" : "")
    }
    if (script.includes("cat ") && script.includes("/meta.json") && !script.includes("ctr -n sbx run")) {
      const path = /cat '([^']+)'/.exec(script)?.[1]
      return ok(path ? (ec2Host.files.get(path) ?? "") : "")
    }
    // Task alive check (containerd)
    const ctrLs = !script.includes("ctr -n sbx run") ? /ctr -n sbx task ls \| awk '\$1 == '([^']+)'/.exec(script) : null
    if (ctrLs) {
      const sb = ec2Host.sandboxes.get(ctrLs[1]!)
      return ok(sb?.running ? "RUNNING\n" : "")
    }
    // Task alive check (firecracker)
    const fcAlive = /cat '([^']+\/fc\.pid)'/.exec(script)
    if (fcAlive && script.includes("echo running || echo stopped")) {
      const name = fcAlive[1]!.split("/").slice(-2)[0]!
      const sb = ec2Host.sandboxes.get(name)
      return ok(sb?.running ? "running\n" : "stopped\n")
    }
    // Disk creation / snapshot restore / snapshot creation
    if (script.includes("truncate -s") && script.includes("mkfs.ext4")) {
      const disk = /truncate -s \d+G '([^']+)'/.exec(script)?.[1]
      if (disk) ec2Host.disks.add(disk)
      return ok("")
    }
    if (script.includes("cp --reflink=auto")) {
      const parts = [...script.matchAll(/cp --reflink=auto '([^']+)' '([^']+)'/g)]
      for (const [, src, dst] of parts) {
        if (src!.includes("/snapshots/") && !ec2Host.snapshots.has(src!)) return err(`missing snapshot ${src}`)
        if (dst!.includes("/snapshots/")) ec2Host.snapshots.add(dst!)
        if (dst!.includes("/disks/")) ec2Host.disks.add(dst!)
      }
      return ok("")
    }
    // Start sidecar or sandbox via containerd
    if (script.includes("ctr -n sbx run -d")) {
      const m = /sudo ctr -n sbx run -d .*?(?:--label [^\s]+ )*'(docker\.io\/[^']+)' '([^']+)'/.exec(script)
      const envMatch = /--env-file '([^']+)'/.exec(script)?.[1]
      if (m) {
        const [, imageRef, name] = m
        ec2Host.sandboxes.set(name!, {
          name: name!,
          runtime: "containerd",
          running: true,
          imageRef: imageRef!,
          diskPath: `${name}.ext4`,
          ...(envMatch ? { envFile: ec2Host.files.get(envMatch) } : {}),
          files: new Map(),
          execLog: [],
        })
        return ok("")
      }
    }
    // Start firecracker
    if (script.includes("firecracker --no-api --config-file")) {
      const cfgPath = /--config-file '([^']+)'/.exec(script)?.[1]
      const name = cfgPath?.split("/").slice(-2)[0] ?? `fc-${++seq}`
      const rawCfg = cfgPath ? ec2Host.files.get(cfgPath) : undefined
      const fcConfig = rawCfg ? (JSON.parse(rawCfg) as Record<string, any>) : undefined
      ec2Host.sandboxes.set(name, {
        name,
        runtime: "firecracker",
        running: true,
        imageRef: fcConfig?.drives?.[0]?.path_on_host ?? "",
        diskPath: fcConfig?.drives?.[0]?.path_on_host ?? "",
        fcConfig,
        files: new Map(),
        execLog: [],
      })
      return ok("")
    }
    // Connect gateway startup
    if (script.includes("proxy.py") && script.includes("connect")) {
      ec2Host.connectGatewayRunning = true
      return ok("")
    }
    return ok("")
  }

  return state
}
