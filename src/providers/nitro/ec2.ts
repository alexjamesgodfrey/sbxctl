/**
 * Direct Amazon EC2 backend for AWS Nitro Sandboxes.
 *
 * Talks to a Nitro-enabled parent EC2 instance (with `/dev/nitro_enclaves`) over SSH or AWS SSM
 * Session Manager / RunCommand, and launches sandboxes using either:
 *   - `containerd` (`ctr -n sbx` with `containerd-shim-nitro-sandbox-v2`, i.e. `io.containerd.nitro-sandbox.v2`)
 *   - `firecracker` (Firecracker v1.18+ with `"enclave": { "nitro_sandbox": true, "direct_mode": ... }`)
 *
 * Sidecars run as separate sibling Nitro Sandboxes on the parent host. Egress header injection
 * runs on the parent EC2 host (OUTSIDE the sandbox microVM) via `proxy.py egress`, and SSH connect
 * tokens route through `proxy.py connect` on the parent EC2 host.
 */
import { createHash, randomBytes } from "node:crypto"
import { mkdirSync } from "node:fs"
import { join } from "node:path"
import { Effect } from "effect"
import { sq, STATE_DIR } from "../../core/host.ts"
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import { NameInUse, SbxError, type CreateRequest, type ExitSnapshot, type ProviderInstance } from "../../core/provider.ts"
import { generateEphemeralCa, type AwsServices } from "./aws.ts"
import launchSh from "./guest/launch.sh" with { type: "text" }
import proxyPy from "./guest/proxy.py" with { type: "text" }
import { createEc2ImageBuilder } from "./images.ts"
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

/** Derive a deterministic private /30 or host IP on 10.77.x.y from a sandbox/sidecar name. */
const ipFromSeed = (seed: string, hostOffset = 2): string => {
  const digest = createHash("sha256").update(seed).digest()
  const b2 = 1 + (digest[0]! % 250)
  const b3 = digest[1]! & 0xfc
  return `10.77.${b2}.${b3 + hostOffset}`
}

export const buildFirecrackerConfig = (opts: {
  readonly kernelPath: string
  readonly rootfsPath: string
  readonly cpu: number
  readonly memoryMiB: number
  readonly isolation: "isolated" | "confidential"
  readonly guestIp: string
  readonly tapDev: string
  readonly cid: number
  readonly vsockUds: string
}) => ({
  "boot-source": {
    kernel_image_path: opts.kernelPath,
    boot_args: `console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw ip=${opts.guestIp}::10.77.0.1:255.255.0.0::eth0:off`,
  },
  "machine-config": {
    vcpu_count: Math.max(1, Math.ceil(opts.cpu)),
    mem_size_mib: Math.max(256, Math.round(opts.memoryMiB)),
  },
  enclave: {
    nitro_sandbox: true,
    direct_mode: opts.isolation !== "confidential",
  },
  drives: [
    {
      drive_id: "rootfs",
      path_on_host: opts.rootfsPath,
      is_root_device: true,
      is_read_only: false,
    },
  ],
  "network-interfaces": [
    {
      iface_id: "eth0",
      host_dev_name: opts.tapDev,
    },
  ],
  vsock: {
    guest_cid: opts.cid,
    uds_path: opts.vsockUds,
  },
})

export const createEc2Backend = (
  config: ResolvedNitroConfig,
  aws: AwsServices,
  transport: NitroTransport,
): NitroBackendDriver => {
  const ec2 = config.ec2!
  const D = ec2.dataDir

  const sshControlPath = () => {
    const ctlDir = join(STATE_DIR, "nitro", "ctl")
    mkdirSync(ctlDir, { recursive: true, mode: 0o700 })
    return join(ctlDir, "%C")
  }

  const hostExec = async (
    command: string,
    opts?: { input?: string; timeoutMs?: number; onStdout?: (text: string) => void },
  ): Promise<ExecResult> => {
    if (ec2.transport === "ssh") {
      const args = [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=15",
        "-o", "ControlMaster=auto",
        "-o", `ControlPath=${sshControlPath()}`,
        "-o", "ControlPersist=120",
        ...(ec2.sshKey ? ["-i", ec2.sshKey] : []),
        `${ec2.sshUser}@${ec2.host}`,
        command,
      ]
      const res = await transport.exec("ssh", args, {
        ...(opts?.input !== undefined ? { input: opts.input } : {}),
        ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
        timeoutMs: opts?.timeoutMs ?? 120_000,
      })
      if (res.code === 255) {
        throw new SbxError({ message: `ssh to ${ec2.sshUser}@${ec2.host} failed: ${res.stderr.trim().split("\n").pop() || "connection failed"}` })
      }
      return res
    }

    // AWS SSM SendCommand
    let script = command
    if (opts?.input !== undefined) {
      const b64 = Buffer.from(opts.input, "utf8").toString("base64")
      script = `printf '%s' ${sq(b64)} | base64 -d | bash -s <<'__SBX_SSM_END__'\n${command}\n__SBX_SSM_END__`
    }
    const sent = await aws.awsJson<{ Command: { CommandId: string } }>([
      "ssm", "send-command",
      "--instance-ids", ec2.host,
      "--document-name", "AWS-RunShellScript",
      "--parameters", JSON.stringify({ commands: [script] }),
    ])
    const cmdId = sent.Command.CommandId
    const deadline = Date.now() + (opts?.timeoutMs ?? 120_000)
    while (Date.now() < deadline) {
      const inv = await aws.awsJson<{
        Status?: string
        ResponseCode?: number
        StandardOutputContent?: string
        StandardErrorContent?: string
      }>(["ssm", "get-command-invocation", "--command-id", cmdId, "--instance-id", ec2.host]).catch(() => null)
      if (inv && inv.Status && !["Pending", "InProgress", "Delayed"].includes(inv.Status)) {
        const stdout = inv.StandardOutputContent ?? ""
        if (stdout && opts?.onStdout) opts.onStdout(stdout)
        return {
          code: inv.Status === "Success" ? 0 : (inv.ResponseCode || 1),
          stdout,
          stderr: inv.StandardErrorContent ?? "",
        }
      }
      await transport.sleep(500)
    }
    throw new SbxError({ message: `SSM command ${cmdId} on ${ec2.host} timed out` })
  }

  const hostOk = async (command: string, what: string, opts?: { input?: string; timeoutMs?: number }) => {
    const res = await hostExec(command, opts)
    if (res.code !== 0) {
      throw new SbxError({ message: `ec2 ${what} on ${ec2.host} failed: ${(res.stderr || res.stdout).trim().split("\n").pop() || `exit ${res.code}`}` })
    }
    return res.stdout
  }

  const images = createEc2ImageBuilder(config, hostExec, transport)

  let proxyUploaded = false
  const ensureHostAssets = async () => {
    if (proxyUploaded) return
    const b64Proxy = Buffer.from(proxyPy, "utf8").toString("base64")
    const b64Launch = Buffer.from(launchSh, "utf8").toString("base64")
    await hostOk(
      [
        `set -euo pipefail`,
        `mkdir -p ${sq(`${D}/bin`)} ${sq(`${D}/disks`)} ${sq(`${D}/snapshots`)} ${sq(`${D}/run`)}`,
        `printf '%s' ${sq(b64Proxy)} | base64 -d > ${sq(`${D}/bin/proxy.py`)}`,
        `printf '%s' ${sq(b64Launch)} | base64 -d > ${sq(`${D}/bin/launch.sh`)}`,
        `chmod 755 ${sq(`${D}/bin/proxy.py`)} ${sq(`${D}/bin/launch.sh`)}`,
      ].join("\n"),
      "host setup",
    )
    proxyUploaded = true
  }

  const execInSandbox = async (
    instName: string,
    guestIp: string,
    command: string,
    opts?: { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void },
  ): Promise<ExecResult> => {
    const timeoutMs = (opts?.timeoutSeconds ?? 120) * 1000
    if (ec2.runtime === "containerd") {
      return hostExec(`sudo ctr -n sbx task exec --exec-id ${sq(`ex-${rand(4)}`)} ${sq(instName)} bash -c ${sq(command)}`, {
        ...(opts?.stdin !== undefined ? { input: opts.stdin } : {}),
        ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
        timeoutMs,
      })
    }
    // Firecracker: execute over private host<->guest SSH/exec channel inside the microVM
    return hostExec(
      `ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -i ${sq(`${D}/bin/guest_id`)} root@${sq(guestIp)} ${sq(`bash -c ${sq(command)}`)}`,
      {
        ...(opts?.stdin !== undefined ? { input: opts.stdin } : {}),
        ...(opts?.onStdout ? { onStdout: opts.onStdout } : {}),
        timeoutMs,
      },
    )
  }

  const isInstanceAlive = async (instName: string): Promise<boolean> => {
    if (ec2.runtime === "containerd") {
      const res = await hostExec(`sudo ctr -n sbx task ls | awk '$1 == ${sq(instName)} { print $3 }'`)
      return res.code === 0 && res.stdout.trim() === "RUNNING"
    }
    const res = await hostExec(`pid=$(cat ${sq(`${D}/run/${instName}/fc.pid`)} 2>/dev/null || true); [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && echo running || echo stopped`)
    return res.code === 0 && res.stdout.trim() === "running"
  }

  const cleanupHostResources = async (instName: string, sidecars: ReadonlyArray<string>, keepDisk = false) => {
    const cmds: string[] = [
      `for p in ${sq(`${D}/run/${instName}/egress.pid`)}; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null || true; done`,
    ]
    for (const s of sidecars) {
      const sideInst = `${instName}-${s}`
      if (ec2.runtime === "containerd") {
        cmds.push(`sudo ctr -n sbx task kill -s SIGTERM ${sq(sideInst)} 2>/dev/null || true`)
        cmds.push(`sudo ctr -n sbx task rm -f ${sq(sideInst)} 2>/dev/null || true`)
        cmds.push(`sudo ctr -n sbx container rm ${sq(sideInst)} 2>/dev/null || true`)
      } else {
        cmds.push(`[ -f ${sq(`${D}/run/${sideInst}/fc.pid`)} ] && kill "$(cat ${sq(`${D}/run/${sideInst}/fc.pid`)})" 2>/dev/null || true`)
      }
      cmds.push(`rm -rf ${sq(`${D}/run/${sideInst}`)}`)
    }
    if (ec2.runtime === "containerd") {
      cmds.push(`sudo ctr -n sbx task kill -s SIGTERM ${sq(instName)} 2>/dev/null || true`)
      cmds.push(`sudo ctr -n sbx task rm -f ${sq(instName)} 2>/dev/null || true`)
      cmds.push(`sudo ctr -n sbx container rm ${sq(instName)} 2>/dev/null || true`)
    } else {
      cmds.push(`[ -f ${sq(`${D}/run/${instName}/fc.pid`)} ] && kill "$(cat ${sq(`${D}/run/${instName}/fc.pid`)})" 2>/dev/null || true`)
      cmds.push(`sudo ip link del ${sq(`tap-${instName.slice(-10)}`)} 2>/dev/null || true`)
    }
    cmds.push(`rm -rf ${sq(`${D}/run/${instName}`)}`)
    if (!keepDisk) cmds.push(`rm -f ${sq(`${D}/disks/${instName}.ext4`)}`)
    await hostExec(cmds.join("\n")).catch(() => undefined)
  }

  const createSnapshotFromDisk = async (instName: string, imageRef: string): Promise<string> => {
    const snapId = `${instName}-${rand(3)}`
    await hostOk(
      `mkdir -p ${sq(`${D}/snapshots`)} && cp --reflink=auto ${sq(`${D}/disks/${instName}.ext4`)} ${sq(`${D}/snapshots/${snapId}.ext4`)}`,
      "snapshot",
    )
    return formatNitroSnapshotId("ec2", "ext4", snapId, imageRef)
  }

  const wrap = (
    instName: string,
    boot: string,
    imageRef: string,
    guestIp: string,
    sidecars: ReadonlyArray<string>,
  ): ProviderInstance => ({
    id: formatNitroInstanceId("ec2", instName, boot),
    exec: (command, opts) =>
      Effect.tryPromise({
        try: () => execInSandbox(instName, guestIp, command, opts),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 exec: ${shortMessage(cause)}`, cause })),
      }),
    alive: Effect.tryPromise({
      try: () => isInstanceAlive(instName),
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 alive: ${shortMessage(cause)}`, cause })),
    }),
    snapshot: Effect.tryPromise({
      try: async () => {
        await execInSandbox(instName, guestIp, "sync", { timeoutSeconds: 60 }).catch(() => undefined)
        return createSnapshotFromDisk(instName, imageRef)
      },
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 snapshot: ${shortMessage(cause)}`, cause })),
    }),
    terminate: Effect.tryPromise({
      try: () => cleanupHostResources(instName, sidecars, false),
      catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 terminate: ${shortMessage(cause)}`, cause })),
    }),
    tunnelUrl: () => Effect.fail(new SbxError({ message: "the nitro (ec2) provider has no public tunnels" })),
    connectToken: (port, metadata) =>
      Effect.tryPromise({
        try: async () => {
          await ensureHostAssets()
          const secretHex = await aws.ensureConnectSigningKey()
          const gwCfg = JSON.stringify({ listen: "0.0.0.0", port: ec2.gatewayPort, secret_hex: secretHex, ready_file: `${D}/run/connect-gw.ready` })
          const b64Cfg = Buffer.from(gwCfg, "utf8").toString("base64")
          await hostOk(
            [
              `set -euo pipefail`,
              `mkdir -p ${sq(`${D}/run`)}`,
              `pid=$(cat ${sq(`${D}/run/connect-gw.pid`)} 2>/dev/null || true)`,
              `if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then`,
              `  printf '%s' ${sq(b64Cfg)} | base64 -d > ${sq(`${D}/run/connect-gw.json`)}`,
              `  chmod 600 ${sq(`${D}/run/connect-gw.json`)}`,
              `  rm -f ${sq(`${D}/run/connect-gw.ready`)}`,
              `  setsid nohup python3 ${sq(`${D}/bin/proxy.py`)} connect ${sq(`${D}/run/connect-gw.json`)} >> ${sq(`${D}/run/connect-gw.log`)} 2>&1 & echo $! > ${sq(`${D}/run/connect-gw.pid`)}`,
              `  for _ in $(seq 1 50); do [ -f ${sq(`${D}/run/connect-gw.ready`)} ] && break; sleep 0.1; done`,
              `fi`,
            ].join("\n"),
            "start connect gateway",
          )
          const baseUrl = config.connectGatewayUrl ?? `https://${ec2.host}:${ec2.gatewayPort}`
          const token = await aws.signConnectToken(guestIp, port, metadata)
          return { url: baseUrl.replace(/\/+$/, ""), token }
        },
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 connectToken: ${shortMessage(cause)}`, cause })),
      }),
    sidecarExec: (sidecar, command, opts) =>
      Effect.tryPromise({
        try: () => execInSandbox(`${instName}-${sidecar}`, ipFromSeed(`${instName}-${sidecar}`), command, opts),
        catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `ec2 sidecarExec (${sidecar}): ${shortMessage(cause)}`, cause })),
      }),
  })

  const startSidecarOnHost = async (
    instName: string,
    side: SidecarSpec,
    imageRef: string,
  ): Promise<{ readonly name: string; readonly ip: string }> => {
    const sideInst = `${instName}-${side.name}`
    const sideDir = `${D}/run/${sideInst}`
    const sideIp = ipFromSeed(sideInst)
    const envVars: Record<string, string> = { ...(side.env ?? {}) }
    for (const secName of side.secrets ?? []) {
      Object.assign(envVars, await aws.readSecret(secName))
    }
    const envText = Object.entries(envVars).map(([k, v]) => `${k}=${sq(v)}\n`).join("")
    const b64Env = Buffer.from(envText, "utf8").toString("base64")

    if (ec2.runtime === "containerd") {
      await hostOk(
        [
          `set -euo pipefail`,
          `mkdir -p ${sq(sideDir)}`,
          `printf '%s' ${sq(b64Env)} | base64 -d > ${sq(`${sideDir}/env`)}`,
          `chmod 600 ${sq(`${sideDir}/env`)}`,
          `sudo ctr -n sbx run -d --runtime ${sq(ec2.containerdRuntime)} --env-file ${sq(`${sideDir}/env`)} ${sq(imageRef)} ${sq(sideInst)} ${side.command.map(sq).join(" ")}`,
        ].join("\n"),
        `start sidecar ${side.name}`,
      )
    } else {
      const fcCfg = buildFirecrackerConfig({
        kernelPath: ec2.kernelPath,
        rootfsPath: imageRef,
        cpu: 1,
        memoryMiB: side.memoryMiB,
        isolation: config.isolation,
        guestIp: sideIp,
        tapDev: `tap-${sideInst.slice(-10)}`,
        cid: 100 + (createHash("sha256").update(sideInst).digest()[0]! % 1000),
        vsockUds: `${sideDir}/vsock.sock`,
      })
      const b64Cfg = Buffer.from(JSON.stringify(fcCfg), "utf8").toString("base64")
      await hostOk(
        [
          `set -euo pipefail`,
          `mkdir -p ${sq(sideDir)}`,
          `printf '%s' ${sq(b64Cfg)} | base64 -d > ${sq(`${sideDir}/fc.json`)}`,
          `setsid nohup sudo firecracker --no-api --config-file ${sq(`${sideDir}/fc.json`)} >> ${sq(`${sideDir}/fc.log`)} 2>&1 & echo $! > ${sq(`${sideDir}/fc.pid`)}`,
        ].join("\n"),
        `start sidecar ${side.name} (firecracker)`,
      )
    }
    return { name: side.name, ip: sideIp }
  }

  return {
    check: async () => {
      if (ec2.transport === "ssm") await aws.accountId()
      const probe = await hostExec(
        ec2.runtime === "containerd"
          ? `test -e /dev/nitro_enclaves && command -v ctr >/dev/null && command -v containerd-shim-nitro-sandbox-v2 >/dev/null && echo ok || echo missing`
          : `test -e /dev/nitro_enclaves && command -v firecracker >/dev/null && test -f ${sq(ec2.kernelPath)} && echo ok || echo missing`,
      )
      if (probe.code !== 0 || probe.stdout.trim() !== "ok") {
        throw new SbxError({
          message:
            ec2.runtime === "containerd"
              ? `EC2 host ${ec2.host} is missing /dev/nitro_enclaves, ctr, or containerd-shim-nitro-sandbox-v2`
              : `EC2 host ${ec2.host} is missing /dev/nitro_enclaves, firecracker, or kernel ${ec2.kernelPath}`,
        })
      }
    },

    create: async (request: CreateRequest, announceBuild: (message: string) => void): Promise<ProviderInstance> => {
      const { spec } = request
      if (spec.ports?.length || spec.inboundCidrs?.length) {
        throw new SbxError({ message: "the nitro (ec2) provider has no public tunnels" })
      }
      await ensureHostAssets()
      const instName = `${config.appPrefix}-${request.name}`
      if (await isInstanceAlive(instName)) {
        throw new NameInUse({ name: request.name })
      }

      let imageRef: string
      let snapHandle: string | undefined
      if ("snapshot" in request.image) {
        const parsed = parseNitroSnapshotId(request.image.snapshot)
        if (!parsed || parsed.backend !== "ec2") {
          throw new SbxError({
            message: `${request.image.snapshot} is not an AWS Nitro (ec2) snapshot: wake this sandbox with its original provider`,
          })
        }
        imageRef = parsed.image
        snapHandle = parsed.handle
      } else {
        imageRef = await images.ensure(request.image.spec, announceBuild)
      }

      const sidecarImages = await Promise.all(spec.sidecars.map((s) => images.ensure(s.image, announceBuild)))
      const boot = rand(4)
      const sidecarNames = spec.sidecars.map((s) => s.name)
      const guestIp = ipFromSeed(instName)
      const runDir = `${D}/run/${instName}`
      const diskPath = `${D}/disks/${instName}.ext4`

      try {
        // 1. Prepare working ext4 disk (fresh or CoW clone from snapshot)
        if (snapHandle) {
          await hostOk(
            `test -f ${sq(`${D}/snapshots/${snapHandle}.ext4`)} && cp --reflink=auto ${sq(`${D}/snapshots/${snapHandle}.ext4`)} ${sq(diskPath)}`,
            "restore snapshot disk",
          )
        } else if (ec2.runtime === "containerd") {
          await hostOk(`truncate -s ${config.diskGiB}G ${sq(diskPath)} && mkfs.ext4 -q -F ${sq(diskPath)}`, "create sandbox disk")
        } else {
          await hostOk(`cp --reflink=auto ${sq(imageRef)} ${sq(diskPath)}`, "clone firecracker rootfs")
        }

        // 2. Start sibling sidecars as separate Nitro Sandboxes
        const sidecarResults = await Promise.all(
          spec.sidecars.map((side, i) => startSidecarOnHost(instName, side, sidecarImages[i]!)),
        )
        const hostLines: string[] = sidecarResults.map((s) => `${s.ip} ${s.name} # sbx-nitro`)

        // 3. Start host-side egress header injection proxy (OUTSIDE the sandbox microVM)
        let egressCaCert = ""
        if (spec.egress.length > 0) {
          const routes = await aws.resolveEgressRoutes(spec.egress)
          const ca = generateEphemeralCa(`sbx-${request.name} egress`)
          egressCaCert = ca.caCert
          const egressListenIp = "127.0.0.1"
          const egressPort = 18000 + (createHash("sha256").update(instName).digest().readUInt16BE(0) % 10000)
          const cfg = JSON.stringify({
            listen: egressListenIp,
            port: egressPort,
            ca_cert: ca.caCert,
            ca_key: ca.caKey,
            routes,
            ready_file: `${runDir}/egress.ready`,
          })
          const b64Cfg = Buffer.from(cfg, "utf8").toString("base64")
          await hostOk(
            [
              `set -euo pipefail`,
              `mkdir -p ${sq(runDir)}`,
              `printf '%s' ${sq(b64Cfg)} | base64 -d > ${sq(`${runDir}/egress.json`)}`,
              `chmod 600 ${sq(`${runDir}/egress.json`)}`,
              `rm -f ${sq(`${runDir}/egress.ready`)}`,
              `setsid nohup python3 ${sq(`${D}/bin/proxy.py`)} egress ${sq(`${runDir}/egress.json`)} >> ${sq(`${runDir}/egress.log`)} 2>&1 & echo $! > ${sq(`${runDir}/egress.pid`)}`,
              `for _ in $(seq 1 50); do [ -f ${sq(`${runDir}/egress.ready`)} ] && break; sleep 0.1; done`,
            ].join("\n"),
            "start host egress proxy",
          )
          hostLines.push(`${egressListenIp} ${Object.keys(routes).join(" ")} # sbx-nitro`)
        }

        // 4. Write public runtime bundle (launch.sh, hosts, public egress CA cert only) + metadata
        const b64Hosts = Buffer.from(hostLines.length ? `${hostLines.join("\n")}\n` : "", "utf8").toString("base64")
        const b64Ca = Buffer.from(egressCaCert, "utf8").toString("base64")
        const b64Env = Buffer.from(
          Object.entries(spec.env).map(([k, v]) => `${k}=${v}\n`).join(""),
          "utf8",
        ).toString("base64")
        const meta = JSON.stringify({ boot, imageRef, guestIp, sidecars: sidecarNames })
        const b64Meta = Buffer.from(meta, "utf8").toString("base64")

        await hostOk(
          [
            `set -euo pipefail`,
            `mkdir -p ${sq(`${runDir}/cfg`)}`,
            `cp ${sq(`${D}/bin/launch.sh`)} ${sq(`${runDir}/cfg/launch.sh`)}`,
            `printf '%s' ${sq(b64Hosts)} | base64 -d > ${sq(`${runDir}/cfg/hosts`)}`,
            `printf '%s' ${sq(b64Ca)} | base64 -d > ${sq(`${runDir}/cfg/egress-ca.crt`)}`,
            `printf '%s' ${sq(b64Env)} | base64 -d > ${sq(`${runDir}/env`)}`,
            `printf '%s' ${sq(b64Meta)} | base64 -d > ${sq(`${runDir}/meta.json`)}`,
            `chmod 755 ${sq(`${runDir}/cfg/launch.sh`)}`,
            `chmod 600 ${sq(`${runDir}/env`)}`,
          ].join("\n"),
          "stage sandbox config",
        )

        // 5. Launch Nitro Sandbox via containerd or Firecracker
        if (ec2.runtime === "containerd") {
          await hostOk(
            [
              `set -euo pipefail`,
              `sudo ctr -n sbx task rm -f ${sq(instName)} 2>/dev/null || true`,
              `sudo ctr -n sbx container rm ${sq(instName)} 2>/dev/null || true`,
              `mkdir -p ${sq(`${runDir}/mnt`)}`,
              `sudo mount -o loop ${sq(diskPath)} ${sq(`${runDir}/mnt`)} 2>/dev/null || true`,
              `sudo ctr -n sbx run -d --runtime ${sq(ec2.containerdRuntime)} --env-file ${sq(`${runDir}/env`)} --mount type=bind,src=${sq(`${runDir}/mnt`)},dst=/sbx-disk,options=rbind:rw --mount type=bind,src=${sq(`${runDir}/cfg`)},dst=/run/sbx-nitro,options=rbind:ro --label sbxctl.boot=${sq(boot)} --label sbxctl.image=${sq(imageRef)} ${sq(imageRef)} ${sq(instName)} bash /run/sbx-nitro/launch.sh ${request.command.map(sq).join(" ")}`,
            ].join("\n"),
            "start Nitro Sandbox (containerd)",
          )
        } else {
          const fcCfg = buildFirecrackerConfig({
            kernelPath: ec2.kernelPath,
            rootfsPath: diskPath,
            cpu: request.cpu,
            memoryMiB: request.memoryMiB,
            isolation: config.isolation,
            guestIp,
            tapDev: `tap-${instName.slice(-10)}`,
            cid: 3 + (createHash("sha256").update(instName).digest()[0]! % 1000),
            vsockUds: `${runDir}/vsock.sock`,
          })
          const b64Fc = Buffer.from(JSON.stringify(fcCfg), "utf8").toString("base64")
          await hostOk(
            [
              `set -euo pipefail`,
              `printf '%s' ${sq(b64Fc)} | base64 -d > ${sq(`${runDir}/fc.json`)}`,
              `setsid nohup sudo firecracker --no-api --config-file ${sq(`${runDir}/fc.json`)} >> ${sq(`${runDir}/fc.log`)} 2>&1 & echo $! > ${sq(`${runDir}/fc.pid`)}`,
            ].join("\n"),
            "start Nitro Sandbox (firecracker)",
          )
        }

        return wrap(instName, boot, imageRef, guestIp, sidecarNames)
      } catch (cause) {
        await cleanupHostResources(instName, sidecarNames, false)
        throw cause
      }
    },

    find: async (id: string) => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "ec2") return null
      if (!(await isInstanceAlive(parsed.target))) return null
      const metaRes = await hostExec(`cat ${sq(`${D}/run/${parsed.target}/meta.json`)} 2>/dev/null || true`)
      let meta: { boot?: string; imageRef?: string; guestIp?: string; sidecars?: string[] } = {}
      try {
        if (metaRes.stdout.trim()) meta = JSON.parse(metaRes.stdout)
      } catch {
        // ignore
      }
      if (meta.boot && meta.boot !== parsed.boot) return null
      return wrap(parsed.target, parsed.boot, meta.imageRef ?? "", meta.guestIp ?? ipFromSeed(parsed.target), meta.sidecars ?? [])
    },

    deleteSnapshot: async (id: string) => {
      const parsed = parseNitroSnapshotId(id)
      if (!parsed || parsed.backend !== "ec2") {
        throw new SbxError({ message: `${id} is not an AWS Nitro (ec2) snapshot` })
      }
      await hostExec(`rm -f ${sq(`${D}/snapshots/${parsed.handle}.ext4`)}`)
    },

    exitSnapshot: async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
      const parsed = parseNitroInstanceId(id)
      if (!parsed || parsed.backend !== "ec2") return { none: "it is not an AWS Nitro (ec2) instance" }
      const instName = parsed.target
      const deadline = Date.now() + waitSeconds * 1000
      for (;;) {
        const alive = await isInstanceAlive(instName)
        if (!alive) {
          const checkDisk = await hostExec(`test -f ${sq(`${D}/disks/${instName}.ext4`)} && echo ok || true`)
          if (checkDisk.stdout.trim() !== "ok") return { none: "its working disk is gone" }
          const metaRes = await hostExec(`cat ${sq(`${D}/run/${instName}/meta.json`)} 2>/dev/null || true`)
          let meta: { imageRef?: string; sidecars?: string[] } = {}
          try {
            if (metaRes.stdout.trim()) meta = JSON.parse(metaRes.stdout)
          } catch {
            // ignore
          }
          const snapshot = await createSnapshotFromDisk(instName, meta.imageRef ?? "")
          await cleanupHostResources(instName, meta.sidecars ?? [], false)
          return { snapshot }
        }
        if (Date.now() >= deadline) throw new SbxError({ message: `${instName} is still running on ${ec2.host}` })
        await transport.sleep(Math.min(2000, Math.max(200, deadline - Date.now())))
      }
    },

    discardExitSnapshot: async () => {},

    identity: async (sidecar: string) => {
      if (!ec2.oidcIssuer) {
        throw new SbxError({
          message: `nitro (ec2): sidecars.identity requires ec2.oidcIssuer to be configured for ${ec2.host} (or use static keys with \`sbx secret aws\`)`,
        })
      }
      return {
        issuer: ec2.oidcIssuer,
        audience: "sts.amazonaws.com",
        subjects: [`sbx:ec2:${ec2.host}:${config.app}:${sidecar}`],
        account: `EC2 Nitro host ${ec2.host}, sidecar ${sidecar}`,
      }
    },
  }
}
