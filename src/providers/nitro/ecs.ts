/**
 * Amazon ECS (Managed Instances) backend for AWS Nitro Sandboxes.
 *
 * Launches each sandbox as an ECS task with `requiresCompatibilities: ["MANAGED_INSTANCES"]`,
 * `networkMode: "awsvpc"`, and `trustedExecutionConfiguration.isolationMode` set to
 * `ISOLATED_SANDBOX` or `CONFIDENTIAL_SANDBOX`. Persistent storage (`/sbx-disk`) uses a
 * `configuredAtLaunch` managed EBS volume with `deleteOnTermination: false` so self-sleep and
 * broker-initiated sleep both preserve the volume long enough to create an EBS snapshot.
 */
import { randomBytes } from "node:crypto"
import { Effect } from "effect"
import { sq } from "../../core/host.ts"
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

interface EcsTask {
  readonly taskArn: string
  readonly taskDefinitionArn?: string
  readonly lastStatus?: string
  readonly stoppedReason?: string
  readonly containers?: ReadonlyArray<{ readonly name?: string; readonly image?: string }>
  readonly attachments?: ReadonlyArray<{
    readonly type?: string
    readonly details?: ReadonlyArray<{ readonly name?: string; readonly value?: string }>
  }>
  readonly tags?: ReadonlyArray<{ readonly key?: string; readonly value?: string }>
}

const taskShortId = (taskArn: string) => taskArn.split("/").pop() || taskArn

const taskPrivateIp = (task: EcsTask): string | undefined => {
  for (const att of task.attachments ?? []) {
    if (att.type === "ElasticNetworkInterface") {
      const found = att.details?.find((d) => d.name === "privateIPv4Address")?.value
      if (found) return found
    }
  }
  return undefined
}

const taskEbsVolumeId = (task: EcsTask): string | undefined => {
  for (const att of task.attachments ?? []) {
    if (att.type === "ebs" || att.type === "AmazonECSManagedEBSVolume") {
      const found = att.details?.find((d) => d.name === "volumeId")?.value
      if (found) return found
    }
  }
  return undefined
}

const tagValue = (task: EcsTask, key: string) => task.tags?.find((t) => t.key === key)?.value

/** Strip AWS Session Manager plugin banner lines and extract the exit code marker. */
export const parseEcsExecOutput = (stdout: string, marker: string): { readonly code: number; readonly stdout: string } => {
  const lines = stdout.replace(/\r\n/g, "\n").split("\n")
  const kept: string[] = []
  let exitCode: number | null = null
  for (const line of lines) {
    if (
      line.startsWith("The Session Manager plugin was started") ||
      line.startsWith("Starting session with SessionId:") ||
      line.startsWith("Exiting session with sessionId:")
    ) {
      continue
    }
    const markerIdx = line.indexOf(marker)
    if (markerIdx >= 0) {
      const before = line.slice(0, markerIdx)
      if (before) kept.push(before)
      const parsed = Number(line.slice(markerIdx + marker.length).trim())
      if (Number.isInteger(parsed)) exitCode = parsed
      break
    }
    kept.push(line)
  }
  const clean = kept.join("\n").replace(/^\n+/, "")
  return { code: exitCode ?? 0, stdout: clean }
}

export const createEcsBackend = (
  config: ResolvedNitroConfig,
  aws: AwsServices,
  images: ImageBuilder,
  transport: NitroTransport,
): NitroBackendDriver => {
  const ecs = config.ecs!
  const isolationMode = config.isolation === "confidential" ? "CONFIDENTIAL_SANDBOX" : "ISOLATED_SANDBOX"

  const describeTask = async (taskArnOrId: string): Promise<EcsTask | null> => {
    const out = await aws.awsJson<{ tasks?: EcsTask[] }>([
      "ecs", "describe-tasks", "--cluster", ecs.cluster, "--tasks", taskArnOrId, "--include", "TAGS",
    ])
    return out.tasks?.[0] ?? null
  }

  const listTasksByStatus = async (status: "RUNNING" | "STOPPED"): Promise<EcsTask[]> => {
    const listed = await aws.awsJson<{ taskArns?: string[] }>([
      "ecs", "list-tasks", "--cluster", ecs.cluster, "--desired-status", status,
    ])
    const arns = listed.taskArns ?? []
    if (!arns.length) return []
    const desc = await aws.awsJson<{ tasks?: EcsTask[] }>([
      "ecs", "describe-tasks", "--cluster", ecs.cluster, "--tasks", ...arns.slice(0, 100), "--include", "TAGS",
    ])
    return desc.tasks ?? []
  }

  const waitTaskRunning = async (taskArn: string, label: string, timeoutMs = 300_000): Promise<EcsTask> => {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const task = await describeTask(taskArn)
      if (!task) throw new SbxError({ message: `${label} (${taskShortId(taskArn)}) disappeared` })
      if (task.lastStatus === "RUNNING" && taskPrivateIp(task)) return task
      if (task.lastStatus === "STOPPED") {
        throw new SbxError({ message: `${label} (${taskShortId(taskArn)}) stopped: ${task.stoppedReason ?? "unknown reason"}` })
      }
      await transport.sleep(1500)
    }
    throw new SbxError({ message: `timed out waiting for ${label} (${taskShortId(taskArn)}) to reach RUNNING` })
  }

  const execInTask = async (
    taskArn: string,
    container: string,
    command: string,
    opts?: { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void },
  ): Promise<ExecResult> => {
    const marker = `__SBX_EC_${rand(4)}__:`
    const nonce = rand(4)
    let innerCmd = command
    if (opts?.stdin !== undefined) {
      const stdinB64 = Buffer.from(opts.stdin, "utf8").toString("base64")
      if (stdinB64.length <= 2048) {
        innerCmd = `printf '%s' ${sq(stdinB64)} | base64 -d | bash -c ${sq(command)}`
      } else {
        // Chunk larger payloads (e.g. guest bundle scripts) via small execute-command writes.
        const tmpFile = `/tmp/.sbx-in-${nonce}`
        const chunkSize = 4096
        for (let offset = 0; offset < stdinB64.length; offset += chunkSize) {
          const chunk = stdinB64.slice(offset, offset + chunkSize)
          const op = offset === 0 ? ">" : ">>"
          const stageRes = await execInTask(taskArn, container, `printf '%s' ${sq(chunk)} ${op} ${tmpFile}`, { timeoutSeconds: 30 })
          if (stageRes.code !== 0) {
            return { code: stageRes.code, stdout: "", stderr: `failed to stage stdin: ${stageRes.stderr}` }
          }
        }
        innerCmd = `base64 -d ${tmpFile} | bash -c ${sq(command)}; _rc=$?; rm -f ${tmpFile}; exit $_rc`
      }
    } else {
      innerCmd = `bash -c ${sq(command)}`
    }

    const wrapped = `sh -c ${sq(`(${innerCmd}); printf '\\n${marker}%d\\n' $?`)}`
    const args = [
      "ecs", "execute-command",
      "--cluster", ecs.cluster,
      "--task", taskArn,
      "--container", container,
      "--interactive",
      "--command", wrapped,
      "--region", config.region,
      ...(config.awsProfile ? ["--profile", config.awsProfile] : []),
    ]
    const res = await transport.exec("aws", args, {
      timeoutMs: (opts?.timeoutSeconds ?? 120) * 1000,
      ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
    })
    if (res.code !== 0) {
      return { code: res.code, stdout: res.stdout, stderr: res.stderr }
    }
    const parsed = parseEcsExecOutput(res.stdout, marker)
    return { code: parsed.code, stdout: parsed.stdout, stderr: res.stderr }
  }

  const snapshotVolume = async (volId: string, label: string, imageUri: string): Promise<string> => {
    const snap = await aws.awsJson<{ SnapshotId: string }>([
      "ec2", "create-snapshot", "--volume-id", volId, "--description", `sbxctl ${label}`,
      "--tag-specifications", `ResourceType=snapshot,Tags=[{Key=sbxctl:app,Value=${config.app}},{Key=sbxctl:sandbox,Value=${label}}]`,
    ])
    const deadline = Date.now() + 300_000
    while (Date.now() < deadline) {
      const desc = await aws.awsJson<{ Snapshots?: Array<{ State?: string; StateMessage?: string }> }>([
        "ec2", "describe-snapshots", "--snapshot-ids", snap.SnapshotId,
      ])
      const st = desc.Snapshots?.[0]
      if (st?.State === "completed") return formatNitroSnapshotId("ecs", "ebs", snap.SnapshotId, imageUri)
      if (st?.State === "error") throw new SbxError({ message: `EBS snapshot ${snap.SnapshotId} failed: ${st.StateMessage ?? "unknown"}` })
      await transport.sleep(1500)
    }
    throw new SbxError({ message: `timed out waiting for EBS snapshot ${snap.SnapshotId}` })
  }

  const deleteVolumeQuietly = async (volId: string | undefined) => {
    if (!volId) return
    for (let i = 0; i < 10; i++) {
      try {
        await aws.awsJson(["ec2", "delete-volume", "--volume-id", volId])
        return
      } catch (cause) {
        const msg = shortMessage(cause)
        if (/InvalidVolume\.NotFound/i.test(msg)) return
        if (/VolumeInUse/i.test(msg)) {
          await transport.sleep(1500)
          continue
        }
        return
      }
    }
  }

  const stopTasks = async (arns: ReadonlyArray<string>) => {
    await Promise.allSettled(
      arns.filter(Boolean).map((arn) => aws.awsJson(["ecs", "stop-task", "--cluster", ecs.cluster, "--task", arn, "--reason", "sbxctl stop"])),
    )
  }

  const wrap = (
    task: EcsTask,
    boot: string,
    imageUri: string,
    sidecarTasks: Readonly<Record<string, string>>,
    companionArns: ReadonlyArray<string>,
    ephemeralSecrets: ReadonlyArray<string>,
  ): ProviderInstance => ({
    id: formatNitroInstanceId("ecs", task.taskArn, boot),
    exec: (command, opts) =>
      Effect.tryPromise({
        try: () => execInTask(task.taskArn, "sandbox", command, opts),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs exec: ${shortMessage(cause)}`, cause })),
      }),
    alive: Effect.tryPromise({
      try: async () => {
        const cur = await describeTask(task.taskArn)
        return Boolean(cur && cur.lastStatus === "RUNNING")
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs alive: ${shortMessage(cause)}`, cause })),
    }),
    snapshot: Effect.tryPromise({
      try: async () => {
        await execInTask(task.taskArn, "sandbox", "sync", { timeoutSeconds: 60 }).catch(() => undefined)
        const cur = await describeTask(task.taskArn)
        const volId = cur ? taskEbsVolumeId(cur) : undefined
        if (!volId) throw new SbxError({ message: `ECS task ${taskShortId(task.taskArn)} has no attached EBS volume` })
        return snapshotVolume(volId, tagValue(task, "sbxctl:name") ?? taskShortId(task.taskArn), imageUri)
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs snapshot: ${shortMessage(cause)}`, cause })),
    }),
    terminate: Effect.tryPromise({
      try: async () => {
        const cur = await describeTask(task.taskArn)
        const volId = cur ? taskEbsVolumeId(cur) : undefined
        await stopTasks([task.taskArn, ...companionArns])
        await Promise.allSettled(ephemeralSecrets.map((id) => aws.deleteSecretNow(id)))
        await deleteVolumeQuietly(volId)
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs terminate: ${shortMessage(cause)}`, cause })),
    }),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the nitro (ecs) provider has no public tunnels" })),
    connectToken: (port, metadata) =>
      Effect.tryPromise({
        try: async () => {
          if (!config.connectGatewayUrl) {
            throw new SbxError({
              message: "nitro (ecs): connectTokens needs connectGatewayUrl (the HTTPS URL of your VPC-routed proxy.py connect gateway)",
            })
          }
          const cur = await describeTask(task.taskArn)
          const ip = cur ? taskPrivateIp(cur) : undefined
          if (!ip) throw new SbxError({ message: `ECS task ${taskShortId(task.taskArn)} has no private IPv4 address` })
          const token = await aws.signConnectToken(ip, port, metadata)
          return { url: config.connectGatewayUrl.replace(/\/+$/, ""), token }
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs connectToken: ${shortMessage(cause)}`, cause })),
      }),
    sidecarExec: (sidecar, command, opts) =>
      Effect.tryPromise({
        try: async () => {
          const arn = sidecarTasks[sidecar]
          if (!arn) throw new SbxError({ message: `ECS task ${taskShortId(task.taskArn)} has no ${sidecar} sidecar` })
          return execInTask(arn, sidecar, command, opts)
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ecs sidecarExec (${sidecar}): ${shortMessage(cause)}`, cause })),
      }),
  })

  const awsvpcNet = () => ({
    awsvpcConfiguration: {
      subnets: [...ecs.subnets],
      ...(ecs.securityGroups.length ? { securityGroups: [...ecs.securityGroups] } : {}),
      assignPublicIp: ecs.assignPublicIp,
    },
  })

  const startSidecarTask = async (
    sandboxName: string,
    boot: string,
    side: SidecarSpec,
    imageUri: string,
  ): Promise<{ readonly name: string; readonly taskArn: string; readonly ip: string }> => {
    const secretRefs: Array<{ name: string; valueFrom: string }> = []
    for (const secName of side.secrets ?? []) {
      const arn = await aws.secretArn(secName)
      const values = await aws.readSecret(secName)
      for (const key of Object.keys(values)) {
        secretRefs.push({ name: key, valueFrom: `${arn}:${key}::` })
      }
    }

    const family = `${config.appPrefix}-${sandboxName}-${side.name}`
    const reg = await aws.awsJson<{ taskDefinition: { taskDefinitionArn: string } }>(
      ["ecs", "register-task-definition"],
      {
        cliInputJson: JSON.stringify({
          family,
          requiresCompatibilities: ["MANAGED_INSTANCES"],
          networkMode: "awsvpc",
          cpu: "256",
          memory: String(Math.max(512, side.memoryMiB)),
          executionRoleArn: ecs.executionRoleArn,
          ...(ecs.sidecarTaskRoleArn ? { taskRoleArn: ecs.sidecarTaskRoleArn } : {}),
          trustedExecutionConfiguration: {
            isolationMode,
            ...(ecs.attestationPolicy ? { attestationPolicy: ecs.attestationPolicy } : {}),
          },
          containerDefinitions: [
            {
              name: side.name,
              image: imageUri,
              essential: true,
              command: [...side.command],
              environment: Object.entries(side.env ?? {}).map(([name, value]) => ({ name, value })),
              ...(secretRefs.length ? { secrets: secretRefs } : {}),
              portMappings: (side.ports?.length ? side.ports : [443]).map((containerPort) => ({ containerPort, protocol: "tcp" })),
            },
          ],
        }),
      },
    )

    const runOut = await aws.awsJson<{ tasks?: EcsTask[]; failures?: Array<{ reason?: string }> }>(
      ["ecs", "run-task"],
      {
        cliInputJson: JSON.stringify({
          cluster: ecs.cluster,
          taskDefinition: reg.taskDefinition.taskDefinitionArn,
          count: 1,
          capacityProviderStrategy: [{ capacityProvider: ecs.capacityProvider, weight: 1 }],
          networkConfiguration: awsvpcNet(),
          enableExecuteCommand: true,
          tags: [
            { key: "sbxctl:app", value: config.app },
            { key: "sbxctl:parent", value: sandboxName },
            { key: "sbxctl:boot", value: boot },
            { key: "sbxctl:role", value: "sidecar" },
            { key: "sbxctl:sidecar", value: side.name },
          ],
        }),
      },
    )
    const created = runOut.tasks?.[0]
    if (!created) throw new SbxError({ message: `ecs run-task for sidecar ${side.name} failed: ${runOut.failures?.[0]?.reason ?? "unknown"}` })
    const running = await waitTaskRunning(created.taskArn, `sidecar ${side.name}`)
    const ip = taskPrivateIp(running)
    if (!ip) throw new SbxError({ message: `sidecar ${side.name} task has no private IP` })
    return { name: side.name, taskArn: running.taskArn, ip }
  }

  return {
    check: async () => {
      await aws.accountId()
      const desc = await aws.awsJson<{ clusters?: Array<{ status?: string; capacityProviders?: string[] }> }>([
        "ecs", "describe-clusters", "--clusters", ecs.cluster,
      ])
      const cluster = desc.clusters?.[0]
      if (!cluster || cluster.status !== "ACTIVE") {
        throw new SbxError({ message: `ECS cluster ${ecs.cluster} is ${cluster?.status ?? "missing"}, not ACTIVE` })
      }
      if (cluster.capacityProviders?.length && !cluster.capacityProviders.includes(ecs.capacityProvider)) {
        throw new SbxError({
          message: `ECS cluster ${ecs.cluster} does not list Managed Instances capacity provider "${ecs.capacityProvider}"`,
        })
      }
    },

    create: async (request: CreateRequest, announceBuild: (message: string) => void): Promise<ProviderInstance> => {
      const { spec } = request
      if (spec.ports?.length || spec.inboundCidrs?.length) {
        throw new SbxError({ message: "the nitro (ecs) provider has no public tunnels" })
      }

      const runningTasks = await listTasksByStatus("RUNNING")
      if (runningTasks.some((t) => tagValue(t, "sbxctl:name") === request.name && tagValue(t, "sbxctl:role") === "sandbox")) {
        throw new NameInUse({ name: request.name })
      }

      let imageUri: string
      let ebsSnapId: string | undefined
      if ("snapshot" in request.image) {
        const parsed = parseNitroSnapshotId(request.image.snapshot)
        if (!parsed || parsed.backend !== "ecs") {
          throw new SbxError({
            message: `${request.image.snapshot} is not an AWS Nitro (ecs) snapshot: wake this sandbox with its original provider`,
          })
        }
        imageUri = parsed.image
        ebsSnapId = parsed.handle
      } else {
        imageUri = await images.ensure(request.image.spec, announceBuild)
      }

      const sidecarImages = await Promise.all(spec.sidecars.map((s) => images.ensure(s.image, announceBuild)))
      const boot = rand(4)
      const companionArns: string[] = []
      const ephemeralSecrets: string[] = []

      try {
        const sidecarResults = await Promise.all(
          spec.sidecars.map((side, i) => startSidecarTask(request.name, boot, side, sidecarImages[i]!)),
        )
        const sidecarTaskMap: Record<string, string> = {}
        const extraHosts: Array<{ hostname: string; ipAddress: string }> = []
        for (const s of sidecarResults) {
          companionArns.push(s.taskArn)
          sidecarTaskMap[s.name] = s.taskArn
          extraHosts.push({ hostname: s.name, ipAddress: s.ip })
        }

        let egressCaCert = ""
        if (spec.egress.length > 0) {
          const routes = await aws.resolveEgressRoutes(spec.egress)
          const ca = generateEphemeralCa(`sbx-${request.name} egress`)
          egressCaCert = ca.caCert
          const secName = `${config.appPrefix}/ephemeral/${request.name}-${boot}-egress`
          const secArn = await aws.putEphemeralSecret(
            secName,
            JSON.stringify({ listen: "0.0.0.0", port: 443, ca_cert: ca.caCert, ca_key: ca.caKey, routes }),
          )
          ephemeralSecrets.push(secName)

          const egressDef = await aws.awsJson<{ taskDefinition: { taskDefinitionArn: string } }>(
            ["ecs", "register-task-definition"],
            {
              cliInputJson: JSON.stringify({
                family: `${config.appPrefix}-${request.name}-egress`,
                requiresCompatibilities: ["MANAGED_INSTANCES"],
                networkMode: "awsvpc",
                cpu: "256",
                memory: "512",
                executionRoleArn: ecs.executionRoleArn,
                trustedExecutionConfiguration: {
                  isolationMode,
                  ...(ecs.attestationPolicy ? { attestationPolicy: ecs.attestationPolicy } : {}),
                },
                containerDefinitions: [
                  {
                    name: "egress",
                    image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                    essential: true,
                    secrets: [{ name: "SBX_EGRESS_CFG", valueFrom: secArn }],
                    environment: [{ name: "SBX_PROXY_PY_B64", value: Buffer.from(proxyPy, "utf8").toString("base64") }],
                    command: [
                      "sh", "-c",
                      "printf '%s' \"$SBX_PROXY_PY_B64\" | base64 -d > /tmp/proxy.py && printf '%s' \"$SBX_EGRESS_CFG\" > /tmp/egress.json && unset SBX_EGRESS_CFG && exec python3 /tmp/proxy.py egress /tmp/egress.json",
                    ],
                    portMappings: [{ containerPort: 443, protocol: "tcp" }],
                  },
                ],
              }),
            },
          )
          const egressRun = await aws.awsJson<{ tasks?: EcsTask[]; failures?: Array<{ reason?: string }> }>(
            ["ecs", "run-task"],
            {
              cliInputJson: JSON.stringify({
                cluster: ecs.cluster,
                taskDefinition: egressDef.taskDefinition.taskDefinitionArn,
                count: 1,
                capacityProviderStrategy: [{ capacityProvider: ecs.capacityProvider, weight: 1 }],
                networkConfiguration: awsvpcNet(),
                tags: [
                  { key: "sbxctl:app", value: config.app },
                  { key: "sbxctl:parent", value: request.name },
                  { key: "sbxctl:boot", value: boot },
                  { key: "sbxctl:role", value: "egress" },
                ],
              }),
            },
          )
          const egressTask = egressRun.tasks?.[0]
          if (!egressTask) throw new SbxError({ message: `egress task failed: ${egressRun.failures?.[0]?.reason ?? "unknown"}` })
          companionArns.push(egressTask.taskArn)
          const egressRunning = await waitTaskRunning(egressTask.taskArn, "egress proxy")
          const egressIp = taskPrivateIp(egressRunning)
          if (!egressIp) throw new SbxError({ message: "egress proxy task has no private IP" })
          for (const domain of Object.keys(routes)) {
            extraHosts.push({ hostname: domain, ipAddress: egressIp })
          }
        }

        const cpuUnits = String(Math.max(256, Math.round(request.cpu * 1024)))
        const launchB64 = Buffer.from(launchSh, "utf8").toString("base64")
        const caB64 = egressCaCert ? Buffer.from(egressCaCert, "utf8").toString("base64") : ""
        const bootstrapCmd = [
          "mkdir -p /run/sbx-nitro",
          `printf '%s' ${sq(launchB64)} | base64 -d > /run/sbx-nitro/launch.sh`,
          "chmod 755 /run/sbx-nitro/launch.sh",
          ...(caB64 ? [`printf '%s' ${sq(caB64)} | base64 -d > /run/sbx-nitro/egress-ca.crt`] : []),
          `exec bash /run/sbx-nitro/launch.sh ${request.command.map(sq).join(" ")}`,
        ].join(" && ")

        const taskDef = await aws.awsJson<{ taskDefinition: { taskDefinitionArn: string } }>(
          ["ecs", "register-task-definition"],
          {
            cliInputJson: JSON.stringify({
              family: `${config.appPrefix}-${request.name}`,
              requiresCompatibilities: ["MANAGED_INSTANCES"],
              networkMode: "awsvpc",
              cpu: cpuUnits,
              memory: String(request.memoryMiB),
              executionRoleArn: ecs.executionRoleArn,
              trustedExecutionConfiguration: {
                isolationMode,
                ...(ecs.attestationPolicy ? { attestationPolicy: ecs.attestationPolicy } : {}),
              },
              volumes: [{ name: "sbx-disk", configuredAtLaunch: true }],
              containerDefinitions: [
                {
                  name: "sandbox",
                  image: imageUri,
                  essential: true,
                  command: ["bash", "-c", bootstrapCmd],
                  environment: Object.entries(spec.env).map(([name, value]) => ({ name, value })),
                  ...(extraHosts.length ? { extraHosts } : {}),
                  mountPoints: [{ sourceVolume: "sbx-disk", containerPath: "/sbx-disk", readOnly: false }],
                },
              ],
            }),
          },
        )

        const runOut = await aws.awsJson<{ tasks?: EcsTask[]; failures?: Array<{ reason?: string }> }>(
          ["ecs", "run-task"],
          {
            cliInputJson: JSON.stringify({
              cluster: ecs.cluster,
              taskDefinition: taskDef.taskDefinition.taskDefinitionArn,
              count: 1,
              capacityProviderStrategy: [{ capacityProvider: ecs.capacityProvider, weight: 1 }],
              networkConfiguration: awsvpcNet(),
              enableExecuteCommand: true,
              volumeConfigurations: [
                {
                  name: "sbx-disk",
                  managedEBSVolume: {
                    roleArn: ecs.executionRoleArn,
                    volumeType: ecs.volumeType,
                    sizeInGiB: config.diskGiB,
                    filesystemType: "ext4",
                    ...(ebsSnapId ? { snapshotId: ebsSnapId } : {}),
                    // Keep EBS volume on exit so self-sleep can snapshot it before deletion.
                    terminationPolicy: { deleteOnTermination: false },
                  },
                },
              ],
              tags: [
                { key: "sbxctl:app", value: config.app },
                { key: "sbxctl:name", value: request.name },
                { key: "sbxctl:boot", value: boot },
                { key: "sbxctl:role", value: "sandbox" },
                { key: "sbxctl:image", value: imageUri },
              ],
            }),
          },
        )
        const task = runOut.tasks?.[0]
        if (!task) throw new SbxError({ message: `ecs run-task failed: ${runOut.failures?.[0]?.reason ?? "unknown reason"}` })
        const running = await waitTaskRunning(task.taskArn, `sandbox ${request.name}`)
        return wrap(running, boot, imageUri, sidecarTaskMap, companionArns, ephemeralSecrets)
      } catch (cause) {
        await stopTasks(companionArns)
        await Promise.allSettled(ephemeralSecrets.map((id) => aws.deleteSecretNow(id)))
        throw cause
      }
    },

    find: async (id: string) => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "ecs") return null
      const task = await describeTask(parsed.target)
      if (!task || task.lastStatus !== "RUNNING") return null
      const name = tagValue(task, "sbxctl:name") ?? ""
      const boot = tagValue(task, "sbxctl:boot") ?? parsed.boot
      const imageUri = tagValue(task, "sbxctl:image") ?? task.containers?.find((c) => c.name === "sandbox")?.image ?? ""
      const allRunning = await listTasksByStatus("RUNNING")
      const companions = allRunning.filter((t) => tagValue(t, "sbxctl:parent") === name && tagValue(t, "sbxctl:boot") === boot)
      const sidecarMap: Record<string, string> = {}
      for (const c of companions) {
        if (tagValue(c, "sbxctl:role") === "sidecar") {
          const sName = tagValue(c, "sbxctl:sidecar")
          if (sName) sidecarMap[sName] = c.taskArn
        }
      }
      return wrap(task, boot, imageUri, sidecarMap, companions.map((c) => c.taskArn), [])
    },

    deleteSnapshot: async (id: string) => {
      const parsed = parseNitroSnapshotId(id)
      if (!parsed || parsed.backend !== "ecs") {
        throw new SbxError({ message: `${id} is not an AWS Nitro (ecs) snapshot` })
      }
      await aws.awsJson(["ec2", "delete-snapshot", "--snapshot-id", parsed.handle]).catch((cause) => {
        if (!/InvalidSnapshot\.NotFound/i.test(shortMessage(cause))) throw cause
      })
    },

    exitSnapshot: async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "ecs") return { none: "it is not an AWS Nitro (ecs) instance" }
      const deadline = Date.now() + waitSeconds * 1000
      for (;;) {
        const task = await describeTask(parsed.target)
        if (!task) return { none: "the ECS task is gone" }
        if (task.lastStatus === "STOPPED") {
          const volId = taskEbsVolumeId(task)
          const name = tagValue(task, "sbxctl:name") ?? taskShortId(task.taskArn)
          const boot = tagValue(task, "sbxctl:boot") ?? parsed.boot
          const imageUri = tagValue(task, "sbxctl:image") ?? task.containers?.find((c) => c.name === "sandbox")?.image ?? ""
          const running = await listTasksByStatus("RUNNING")
          const companions = running.filter((t) => tagValue(t, "sbxctl:parent") === name && tagValue(t, "sbxctl:boot") === boot)
          await stopTasks(companions.map((c) => c.taskArn))
          if (!volId) return { none: "the stopped ECS task left no EBS volume" }
          const snapshot = await snapshotVolume(volId, name, imageUri)
          await deleteVolumeQuietly(volId)
          return { snapshot }
        }
        if (Date.now() >= deadline) throw new SbxError({ message: `ECS task ${taskShortId(parsed.target)} is still ${task.lastStatus ?? "RUNNING"}` })
        await transport.sleep(Math.min(3000, Math.max(200, deadline - Date.now())))
      }
    },

    discardExitSnapshot: async () => {},

    identity: async (sidecar: string) => {
      if (!ecs.oidcIssuer) {
        throw new SbxError({
          message: `nitro (ecs): sidecars.identity requires ecs.oidcIssuer to be configured for cluster ${ecs.cluster} (or use static keys with \`sbx secret aws\`)`,
        })
      }
      return {
        issuer: ecs.oidcIssuer,
        audience: "sts.amazonaws.com",
        subjects: [`sbx:ecs:${ecs.cluster}:${config.app}:${sidecar}`],
        account: `ECS cluster ${ecs.cluster}, sidecar ${sidecar}`,
      }
    },
  }
}
