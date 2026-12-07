/**
 * Sandboxes on the cluster. Everything in here belongs to one sandbox and is labelled with it:
 * its pod (a Nitro Sandbox: `runtimeClassName`), its disk, and next to the pod the ones that hold
 * what the sandbox must not: a pod per sidecar and one for the egress proxy, each behind a Service,
 * with a NetworkPolicy that lets only this sandbox reach them.
 *
 * Nothing in here is setup. The namespace, the classes, the service account and the image
 * repository are expected to be there (`doctor` says which are not), and are never made here.
 *
 * A sandbox's disk outlives its pods, and is its one snapshot: sleeping removes the pod, waking
 * starts a new one on the same disk. Only `sbx rm` removes the disk. The disk holds everything the
 * sandbox wrote on top of its image, anywhere in its filesystem (guest/launch.sh).
 */
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, renameSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { STATE_DIR } from "../../core/host.ts"
import type { ExecResult, Finding, SidecarSpec } from "../../core/plugin.ts"
import { NameInUse, SbxError, type CreateRequest, type ExitSnapshot } from "../../core/provider.ts"
import { generateEphemeralCa, type AwsServices } from "./aws.ts"
import egressPy from "./guest/egress.py" with { type: "text" }
import launchSh from "./guest/launch.sh" with { type: "text" }
import type { ImageBuilder } from "./images.ts"
import { diskOf, parseInstanceId, parseSnapshotId, shortMessage, snapshotId, type NitroConfig, type NitroTransport } from "./types.ts"

type KubeObject = Record<string, any>
type ExecOptions = { timeoutSeconds?: number; stdin?: string; onStdout?: (text: string) => void }

/** A running sandbox pod, as the provider's instance uses it. */
export interface Running {
  readonly pod: string
  readonly boot: string
  /** The pods next to it, when this process started them: they may still be coming up. */
  readonly companions: ReadonlyArray<string>
}

const SANDBOX = "sbxctl.dev/sandbox"
const ROLE = "sbxctl.dev/role"
const BOOT = "sbxctl.dev/boot"
/** On a disk: the image its sandbox runs and the machine that image is for, and that a sandbox has run on it. */
const IMAGE = "sbxctl.dev/image"
const ARCH = "sbxctl.dev/arch"
const BOOTED = "sbxctl.dev/booted"
const EGRESS_IMAGE = "public.ecr.aws/docker/library/python:3.12-slim-bookworm"
/** A pod that has not been given a node for this long was left by an sbx that was stopped. */
const ABANDONED_PENDING_MS = 600_000
/** A pod is marked as booted within a moment of running: one that still is not after this long never will be. */
const UNMARKED_MS = 60_000
const IN_SANDBOX = ["bash", "/run/sbx-nitro/launch.sh", "--in"]
/** How long a sign-in token for the cluster is used: ten of the fifteen minutes it is good for. */
const TOKEN_KEPT_MS = 600_000
/** The pods next to a sandbox keep nothing: stopping one doesn't wait for it to finish anything. */
const GONE_AT_ONCE = 1
const IMAGE_TROUBLE = new Set(["ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError"])

const fail = (message: string) => new SbxError({ message })
const lastLine = (text: string) => text.trim().split("\n").pop() ?? ""
const k8sName = (raw: string) => raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "")

export const createCluster = (config: NitroConfig, aws: AwsServices, images: ImageBuilder, transport: NitroTransport) => {
  const ns = config.namespace

  // ---------------------------------------------------------------- kubectl

  /**
   * The provider's own way in to the cluster, so that the AWS credential is the only one a person
   * brings: a kubeconfig, and next to it the token that credential signs in with. A token is good
   * for fifteen minutes; one is kept for ten, for every sbx on this machine, because asking AWS for
   * one on each kubectl call costs most of a second.
   *
   * A token is also only as good as the AWS session that signed it, and that can end sooner (one
   * from `aws login` lasts fifteen minutes itself, so a token signed late in it is refused within
   * a few). So a call the cluster refuses for its token signs in again and is made once more
   * (`signedIn`).
   */
  const own = join(STATE_DIR, "nitro", `${config.region}-${config.cluster}`)
  const ownKubeconfig = `${own}.kubeconfig`
  const tokenFile = `${own}.token`
  const writeKubeconfig = async () => {
    const { cluster } = await aws.awsJson<{ cluster?: { endpoint?: string; certificateAuthority?: { data?: string } } }>(["eks", "describe-cluster", "--name", config.cluster])
    if (!cluster?.endpoint || !cluster.certificateAuthority?.data) throw fail(`EKS cluster ${config.cluster} has no address yet`)
    mkdirSync(join(STATE_DIR, "nitro"), { recursive: true, mode: 0o700 })
    const kubeconfig = {
      apiVersion: "v1",
      kind: "Config",
      "current-context": "sbx",
      clusters: [{ name: "sbx", cluster: { server: cluster.endpoint, "certificate-authority-data": cluster.certificateAuthority.data } }],
      users: [{ name: "sbx", user: { tokenFile } }],
      contexts: [{ name: "sbx", context: { cluster: "sbx", user: "sbx" } }],
    }
    writeFileSync(ownKubeconfig, JSON.stringify(kubeconfig), { mode: 0o600 })
  }
  const theirs = Boolean(config.kubeconfig || config.kubeContext)
  /** When the kept token was written; 0 when there is none. */
  const tokenAt = () => (existsSync(tokenFile) ? statSync(tokenFile).mtimeMs : 0)
  let signingIn: Promise<void> | undefined
  /** `refusedAt`: the token written then was refused, so only one from after it will do. */
  const signIn = async (refusedAt?: number): Promise<void> => {
    const good = () => (refusedAt === undefined ? Date.now() - tokenAt() < TOKEN_KEPT_MS : tokenAt() > refusedAt)
    // Another call of this process may be signing in right now: what it brings may do.
    if (signingIn) await signingIn.catch(() => undefined)
    if (existsSync(ownKubeconfig) && good()) return
    await (signingIn ??= (async () => {
      if (!existsSync(ownKubeconfig)) await writeKubeconfig()
      const made = await aws.awsJson<{ status?: { token?: string } }>(["eks", "get-token", "--cluster-name", config.cluster])
      if (!made.status?.token) throw fail(`aws eks get-token gave no token for ${config.cluster}`)
      writeFileSync(`${tokenFile}.${process.pid}`, made.status.token, { mode: 0o600 })
      renameSync(`${tokenFile}.${process.pid}`, tokenFile)
    })().finally(() => (signingIn = undefined)))
  }
  const kubeFlags = async (refusedAt?: number): Promise<string[]> => {
    if (theirs) return [...(config.kubeconfig ? ["--kubeconfig", config.kubeconfig] : []), ...(config.kubeContext ? ["--context", config.kubeContext] : [])]
    await signIn(refusedAt)
    return ["--kubeconfig", ownKubeconfig]
  }
  const REFUSED = /Unauthorized|must be logged in to the server/i
  /**
   * Run kubectl with the way in to the cluster. When the cluster refuses the kept token, sign in
   * again and run it once more; a kubeconfig of the person's own is theirs to keep signed in.
   */
  const signedIn = async <A>(run: (flags: string[]) => Promise<A>, refused: (result: A) => boolean, refusal: (error: unknown) => boolean = () => false): Promise<A> => {
    const flags = await kubeFlags()
    const used = tokenAt()
    const again = async () => run(await kubeFlags(used))
    try {
      const result = await run(flags)
      return !theirs && refused(result) ? await again() : result
    } catch (error) {
      if (theirs || !refusal(error)) throw error
      return again()
    }
  }
  /** A `kubectl port-forward` to a pod, on a local port of its own choosing (see NitroTransport.forward). */
  const forward = (pod: string, port: number) =>
    signedIn(
      (flags) => transport.forward("kubectl", [...flags, "-n", ns, "port-forward", "--address", "127.0.0.1", `pod/${pod}`, `:${port}`]),
      () => false,
      (error) => REFUSED.test(error instanceof Error ? error.message : String(error)),
    )

  const kubectl = async (args: ReadonlyArray<string>, options: { input?: string; timeoutMs?: number; namespaced?: boolean; onStdout?: (text: string) => void } = {}) => {
    const done = await signedIn(
      (flags) =>
        transport.exec("kubectl", [...flags, ...(options.namespaced === false ? [] : ["-n", ns]), ...args], {
          ...(options.input !== undefined ? { input: options.input } : {}),
          ...(options.onStdout ? { onStdout: options.onStdout } : {}),
          timeoutMs: options.timeoutMs ?? 60_000,
        }),
      (result) => result.code !== 0 && REFUSED.test(result.stderr),
    )
    if (done.code === -1 && done.stderr.includes("ENOENT")) throw fail("kubectl is not installed (or not on PATH)")
    return done
  }
  /** kubectl that must succeed: fails with what it said. */
  const kube = async (what: string, args: ReadonlyArray<string>, options: { input?: string; timeoutMs?: number } = {}) => {
    const done = await kubectl(args, options)
    if (done.code !== 0) throw fail(`${what}: ${lastLine(done.stderr) || `kubectl exit ${done.code}`}`)
    return done.stdout
  }
  const get = async (kind: string, name: string): Promise<KubeObject | null> => {
    const done = await kubectl(["get", kind, name, "-o", "json"])
    if (done.code === 0) return JSON.parse(done.stdout) as KubeObject
    if (/NotFound|not found/i.test(done.stderr)) return null
    throw fail(`looking at ${kind} ${name}: ${lastLine(done.stderr) || `kubectl exit ${done.code}`}`)
  }
  const apply = (what: string, objects: ReadonlyArray<KubeObject>) =>
    kube(what, ["apply", "-f", "-"], { input: JSON.stringify({ apiVersion: "v1", kind: "List", items: objects }) })

  /** A command in a pod. A sandbox's own runs in the sandbox's filesystem (guest/launch.sh), not the pod's. */
  const execIn = (podName: string, container: string, command: string, options: ExecOptions = {}): Promise<ExecResult> =>
    kubectl(["exec", "-i", podName, "-c", container, "--", ...(container === "sandbox" ? IN_SANDBOX : []), "bash", "-c", command], {
      ...(options.stdin !== undefined ? { input: options.stdin } : {}),
      ...(options.onStdout ? { onStdout: options.onStdout } : {}),
      timeoutMs: (options.timeoutSeconds ?? 120) * 1000,
    })

  // ---------------------------------------------------------------- what a sandbox is made of

  const meta = (name: string, pod: string, role: string, more: Record<string, string> = {}) => ({
    name,
    namespace: ns,
    labels: { "sbxctl.dev/app": config.app, [SANDBOX]: pod, [ROLE]: role, ...more },
  })

  /** What every pod of a sandbox has: its own microVM, an end, and no token for the cluster's API. */
  const podSpec = (arch: string, lifetimeSeconds: number, more: KubeObject): KubeObject => ({
    runtimeClassName: config.runtimeClass,
    restartPolicy: "Never",
    automountServiceAccountToken: false,
    nodeSelector: { "kubernetes.io/arch": arch },
    ...(lifetimeSeconds > 0 ? { activeDeadlineSeconds: lifetimeSeconds } : {}),
    ...more,
  })
  /** Auto Mode moves pods to pack nodes tighter. A pod that is not restarted must stay where it is. */
  const STAY = { "karpenter.sh/do-not-disrupt": "true" }

  const sidecarObjects = async (pod: string, side: SidecarSpec, image: string, arch: string, lifetimeSeconds: number): Promise<KubeObject[]> => {
    const name = `${pod}-${k8sName(side.name)}`
    const values: Record<string, string> = { ...(side.env ?? {}) }
    for (const secret of side.secrets ?? []) Object.assign(values, await aws.readSecret(secret))
    const ports = side.ports?.length ? side.ports : [443]
    const token = side.identityToken
      ? { volumes: [{ name: "identity", projected: { sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 3600, path: "token" } }] } }] }
      : {}
    return [
      { apiVersion: "v1", kind: "Secret", metadata: meta(name, pod, "sidecar"), type: "Opaque", stringData: values },
      { apiVersion: "v1", kind: "Service", metadata: meta(name, pod, "sidecar"), spec: { selector: { "sbxctl.dev/pod": name }, ports: ports.map((p) => ({ name: `p-${p}`, port: p, targetPort: p })) } },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, pod, "sidecar", { "sbxctl.dev/pod": name }), annotations: STAY },
        spec: podSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          ...(side.identityToken ? { serviceAccountName: config.sidecarServiceAccount } : {}),
          containers: [
            {
              name: "sidecar",
              image,
              command: [...side.command],
              envFrom: [{ secretRef: { name } }],
              ...(side.identityToken ? { env: [{ name: "SBX_IDENTITY_TOKEN_FILE", value: "/var/run/sbx-identity/token" }], volumeMounts: [{ name: "identity", mountPath: "/var/run/sbx-identity", readOnly: true }] } : {}),
              ports: ports.map((containerPort) => ({ containerPort })),
              resources: { requests: { cpu: "250m", memory: `${side.memoryMiB}Mi` }, limits: { memory: `${side.memoryMiB}Mi` } },
            },
          ],
          ...token,
        }),
      },
    ]
  }

  /** The egress proxy, and the certificate the sandbox is to trust. The rules' secrets and the
   * certificate authority's key go to the proxy's pod only. */
  const egressObjects = async (pod: string, request: CreateRequest, arch: string, lifetimeSeconds: number) => {
    const name = `${pod}-egress`
    const routes = await aws.resolveEgressRoutes(request.spec.egress)
    const ca = generateEphemeralCa(`${pod} egress`)
    const objects: KubeObject[] = [
      {
        apiVersion: "v1",
        kind: "Secret",
        metadata: meta(name, pod, "egress"),
        type: "Opaque",
        stringData: { "config.json": JSON.stringify({ listen: "0.0.0.0", port: 443, ca_cert: ca.caCert, ca_key: ca.caKey, routes }), "egress.py": egressPy },
      },
      { apiVersion: "v1", kind: "Service", metadata: meta(name, pod, "egress"), spec: { selector: { "sbxctl.dev/pod": name }, ports: [{ name: "https", port: 443, targetPort: 443 }] } },
      {
        apiVersion: "v1",
        kind: "Pod",
        metadata: { ...meta(name, pod, "egress", { "sbxctl.dev/pod": name }), annotations: STAY },
        spec: podSpec(arch, lifetimeSeconds, {
          terminationGracePeriodSeconds: GONE_AT_ONCE,
          containers: [
            {
              name: "egress",
              image: EGRESS_IMAGE,
              command: ["python3", "/etc/sbx-egress/egress.py", "/etc/sbx-egress/config.json"],
              volumeMounts: [{ name: "config", mountPath: "/etc/sbx-egress", readOnly: true }],
              resources: { requests: { cpu: "250m", memory: "256Mi" }, limits: { memory: "256Mi" } },
            },
          ],
          volumes: [{ name: "config", secret: { secretName: name } }],
        }),
      },
    ]
    return { name, domains: Object.keys(routes), certificate: ca.caCert, objects }
  }

  /** Only the sandbox's own pod reaches the pods that hold its credentials. */
  const fence = (pod: string): KubeObject => ({
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: meta(pod, pod, "fence"),
    spec: {
      podSelector: { matchLabels: { [SANDBOX]: pod }, matchExpressions: [{ key: ROLE, operator: "In", values: ["sidecar", "egress"] }] },
      policyTypes: ["Ingress"],
      ingress: [{ from: [{ podSelector: { matchLabels: { [SANDBOX]: pod, [ROLE]: "sandbox" } } }] }],
    },
  })

  const waitRunning = async (name: string, label: string, timeoutMs = 300_000): Promise<void> => {
    for (const deadline = Date.now() + timeoutMs; Date.now() < deadline; await transport.sleep(1000)) {
      const found = await get("pod", name)
      if (!found) throw fail(`${label} (${name}) disappeared while starting`)
      const phase = found.status?.phase as string | undefined
      const statuses = (found.status?.containerStatuses ?? []) as ReadonlyArray<KubeObject>
      if (phase === "Running" && found.status?.podIP && statuses.some((s) => s.state?.running)) return
      if (phase === "Failed" || phase === "Succeeded") throw fail(`${label} (${name}) stopped as it started: ${found.status?.message ?? found.status?.reason ?? phase}`)
      const stuck = statuses.map((s) => s.state?.waiting).find((w) => w && IMAGE_TROUBLE.has(w.reason))
      if (stuck) throw fail(`${label} (${name}) cannot start: ${stuck.reason}${stuck.message ? ` (${String(stuck.message).slice(0, 200)})` : ""}`)
    }
    throw fail(`${label} (${name}) was not running after ${Math.round(timeoutMs / 1000)}s: ${config.description} may have no node for it yet (kubectl -n ${ns} describe pod ${name})`)
  }

  /** Remove a sandbox's pods and what they had, and keep its disk. Fails if something stays. */
  const stop = async (pod: string) => {
    const mine = ["-l", `${SANDBOX}=${pod}`, "--ignore-not-found"]
    await kube(`stopping ${pod}`, ["delete", "pod", ...mine, "--wait=true", "--timeout=180s"], { timeoutMs: 200_000 })
    await kube(`removing what ${pod} had`, ["delete", "service,secret,configmap,networkpolicy", ...mine])
  }
  const removeDisk = (disk: string) => kube(`removing disk ${disk}`, ["delete", "pvc", disk, "--ignore-not-found", "--wait=true", "--timeout=120s"], { timeoutMs: 140_000 })

  // ---------------------------------------------------------------- lifecycle

  const create = async (request: CreateRequest, announce: (message: string) => void): Promise<Running> => {
    const { spec } = request
    if (spec.ports?.length || spec.inboundCidrs?.length) throw fail("the nitro provider has no public tunnels")
    const pod = k8sName(request.name)
    if (pod.length > 50) throw fail(`${request.name} is too long a name for a pod and what goes with it (50 characters)`)

    const first = "spec" in request.image
    let disk = diskOf(pod)
    const there = await get("pod", pod)
    if (there) {
      const phase = there.status?.phase as string | undefined
      const age = Date.now() - Date.parse(there.metadata?.creationTimestamp ?? "")
      // What an sbx that was stopped while creating left: a pod no node ever took; or, under a
      // sandbox that is only now being made, one that runs on a disk no sandbox was ever recorded on.
      const abandoned =
        (phase === "Pending" && !there.status?.startTime && age > ABANDONED_PENDING_MS) ||
        (first && phase === "Running" && !there.metadata?.deletionTimestamp && age > UNMARKED_MS && !(await get("pvc", disk))?.metadata?.annotations?.[BOOTED])
      if (!abandoned && (there.metadata?.deletionTimestamp || phase === "Running" || phase === "Pending")) throw new NameInUse({ name: request.name })
      await stop(pod)
    }

    let image: string
    // Its pods run where its image runs: a sandbox made for another kind of machine stays on that kind.
    let arch = config.platform.split("/")[1]!
    if ("snapshot" in request.image) {
      const parsed = parseSnapshotId(request.image.snapshot)
      if (!parsed) throw fail(`${request.image.snapshot} is not a disk of the nitro provider: wake this sandbox with the provider it was made with`)
      disk = parsed.disk
      const claim = await get("pvc", disk)
      if (!claim) throw fail(`the disk of ${request.name} (${disk}) is gone from ${config.description}`)
      image = claim.metadata?.annotations?.[IMAGE] ?? ""
      if (!image) throw fail(`disk ${disk} does not say which image its sandbox runs`)
      arch = claim.metadata?.annotations?.[ARCH] ?? arch
    } else {
      image = await images.ensure(request.image.spec, `linux/${arch}`, announce)
      const claim = await get("pvc", disk)
      if (claim?.metadata?.annotations?.[BOOTED]) {
        throw fail(
          `${config.description} already has a disk ${disk}: a sandbox of this name made from another machine, or one whose removal did not finish. ` +
            `Use another name, or remove the disk: kubectl -n ${ns} delete pvc ${disk}`,
        )
      }
      // One no sandbox ever ran on: what an sbx that was stopped while creating left.
      if (claim) await removeDisk(disk)
      await apply(`creating the disk of ${request.name}`, [
        {
          apiVersion: "v1",
          kind: "PersistentVolumeClaim",
          metadata: { name: disk, namespace: ns, labels: { "sbxctl.dev/app": config.app, "sbxctl.dev/disk-of": pod }, annotations: { [IMAGE]: image, [ARCH]: arch } },
          spec: { accessModes: ["ReadWriteOncePod"], storageClassName: config.storageClass, resources: { requests: { storage: `${config.diskGiB}Gi` } } },
        },
      ])
    }

    const boot = randomBytes(4).toString("hex")
    try {
      const sidecarImages = await Promise.all(spec.sidecars.map((side) => images.ensure(side.image, `linux/${arch}`, announce)))
      // The pods next to it end shortly after it would at the latest, with or without an sbx to stop them.
      const lifetime = request.timeoutSeconds > 0 ? request.timeoutSeconds + 600 : 0
      const sidecars = await Promise.all(spec.sidecars.map((side, i) => sidecarObjects(pod, side, sidecarImages[i]!, arch, lifetime)))
      const egress = spec.egress.length ? await egressObjects(pod, request, arch, lifetime) : null
      const next = [...sidecars.flat(), ...(egress?.objects ?? [])]
      const companions = next.filter((o) => o.kind === "Pod").map((o) => String(o.metadata.name))

      const hosts: string[] = []
      if (next.length) {
        await apply(`starting what runs next to ${request.name}`, [fence(pod), ...next])
        const services = JSON.parse(await kube("looking at its services", ["get", "service", "-l", `${SANDBOX}=${pod}`, "-o", "json"])) as { items?: ReadonlyArray<KubeObject> }
        const address = (name: string) => {
          const ip = services.items?.find((s) => s.metadata?.name === name)?.spec?.clusterIP as string | undefined
          if (!ip || ip === "None") throw fail(`service ${name} has no address`)
          return ip
        }
        for (const side of spec.sidecars) hosts.push(`${address(`${pod}-${k8sName(side.name)}`)} ${side.name} # sbx-nitro`)
        if (egress?.domains.length) hosts.push(`${address(egress.name)} ${egress.domains.join(" ")} # sbx-nitro`)
      }

      const resources = { cpu: String(request.cpu), memory: `${request.memoryMiB}Mi` }
      await apply(`starting ${request.name}`, [
        {
          apiVersion: "v1",
          kind: "ConfigMap",
          metadata: meta(`${pod}-cfg`, pod, "config"),
          // Nothing secret: this is mounted in the sandbox.
          data: { "launch.sh": launchSh, hosts: hosts.length ? `${hosts.join("\n")}\n` : "", "egress-ca.crt": egress?.certificate ?? "" },
        },
        {
          apiVersion: "v1",
          kind: "Pod",
          metadata: { ...meta(pod, pod, "sandbox", { [BOOT]: boot }), annotations: STAY },
          spec: podSpec(arch, request.timeoutSeconds, {
            containers: [
              {
                name: "sandbox",
                image,
                command: ["bash", "/run/sbx-nitro/launch.sh", ...request.command],
                env: Object.entries(spec.env).map(([name, value]) => ({ name, value })),
                // Root in its own microVM, not on the node: what layering its filesystem over the disk and Docker need.
                securityContext: { privileged: true },
                resources: { requests: resources, limits: resources },
                volumeMounts: [
                  { name: "disk", mountPath: "/sbx-disk" },
                  { name: "config", mountPath: "/run/sbx-nitro", readOnly: true },
                ],
              },
            ],
            volumes: [
              { name: "disk", persistentVolumeClaim: { claimName: disk } },
              { name: "config", configMap: { name: `${pod}-cfg`, defaultMode: 0o755 } },
            ],
          }),
        },
      ])
      await waitRunning(pod, `sandbox ${request.name}`)
      if (first) await kube(`marking disk ${disk}`, ["annotate", "pvc", disk, `${BOOTED}=${boot}`, "--overwrite"])
      return { pod, boot, companions }
    } catch (cause) {
      await stop(pod).catch(() => undefined)
      if (first) await removeDisk(disk).catch(() => undefined)
      throw cause
    }
  }

  const find = async (id: string): Promise<Running | null> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return null
    const found = await get("pod", parsed.pod)
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === parsed.boot ? { pod: parsed.pod, boot: parsed.boot, companions: [] } : null
  }

  const alive = async ({ pod, boot }: Running) => {
    const found = await get("pod", pod)
    return found?.status?.phase === "Running" && found.metadata?.labels?.[BOOT] === boot
  }

  /** The disk is the snapshot: all there is to do is to write to it what is still in memory. */
  const snapshot = async ({ pod }: Running) => {
    const saved = await execIn(pod, "sandbox", "sync", { timeoutSeconds: 120 })
    if (saved.code !== 0) throw fail(`writing ${pod}'s disk: ${lastLine(saved.stderr || saved.stdout) || `exit ${saved.code}`}`)
    return snapshotId(diskOf(pod))
  }

  const exitSnapshot = async (id: string, waitSeconds: number): Promise<ExitSnapshot> => {
    const parsed = parseInstanceId(id)
    if (!parsed) return { none: "it is not an instance of the nitro provider" }
    const disk = diskOf(parsed.pod)
    for (const deadline = Date.now() + waitSeconds * 1000; ; await transport.sleep(Math.min(3000, Math.max(200, deadline - Date.now())))) {
      const found = await get("pod", parsed.pod)
      if (found && found.metadata?.labels?.[BOOT] !== parsed.boot) throw fail(`${parsed.pod} was woken again since`)
      const phase = found?.status?.phase as string | undefined
      if (!found || phase === "Succeeded" || phase === "Failed") {
        // However its pod ended (by itself, at its lifetime limit, with its node), the disk has its work.
        const claim = await get("pvc", disk)
        if (!claim?.metadata?.annotations?.[BOOTED]) return { none: "its disk is gone" }
        await stop(parsed.pod)
        return { snapshot: snapshotId(disk) }
      }
      if (Date.now() >= deadline) throw fail(`${parsed.pod} is still ${phase ?? "running"}`)
    }
  }

  const deleteSnapshot = async (id: string) => {
    const parsed = parseSnapshotId(id)
    if (!parsed) throw fail(`${id} is not a disk of the nitro provider`)
    await removeDisk(parsed.disk)
  }

  const identity = async (sidecar: string) => {
    const described = await aws.awsJson<{ cluster?: { identity?: { oidc?: { issuer?: string } } } }>(["eks", "describe-cluster", "--name", config.cluster])
    const issuer = described.cluster?.identity?.oidc?.issuer
    if (!issuer) throw fail(`EKS cluster ${config.cluster} has no OIDC issuer`)
    return {
      issuer,
      audience: "sts.amazonaws.com",
      // Every sidecar of the profile signs in as this one account: the cluster knows no finer name.
      subjects: [`system:serviceaccount:${ns}:${config.sidecarServiceAccount}`],
      account: `${config.description}, service account ${config.sidecarServiceAccount} (sidecar ${sidecar})`,
    }
  }

  // ---------------------------------------------------------------- is the setup there?

  const doctor = async (): Promise<Finding[]> => {
    const setup = (key: string) => `it is part of the setup (infra/nitro in sbxctl's repository makes it); or name the one this cluster has: [nitro] ${key}`
    const described = await aws
      .awsJson<{ cluster?: { status?: string; version?: string } }>(["eks", "describe-cluster", "--name", config.cluster])
      .then((out) => out.cluster ?? {}, (cause: unknown) => shortMessage(cause))
    if (typeof described === "string") return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `${described}. ${setup("cluster")}` }]
    const [major = 0, minor = 0] = (described.version ?? "").split(".").map(Number)
    if (described.status !== "ACTIVE") return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it is ${described.status ?? "in an unknown state"}, not ACTIVE` }]
    if (major === 1 && minor < 36) return [{ level: "fix", label: `EKS cluster ${config.cluster}`, fix: `it runs Kubernetes ${described.version}: Nitro Sandboxes need 1.36 or later` }]
    const findings: Finding[] = [{ level: "ok", label: `EKS cluster ${config.cluster} (Kubernetes ${described.version})` }]

    if (!config.kubeconfig && !config.kubeContext) await writeKubeconfig()
    const namespace = await kubectl(["get", "namespace", ns, "-o", "name"], { namespaced: false })
    if (namespace.code !== 0) {
      const missing = /NotFound|not found/i.test(namespace.stderr)
      return [...findings, { level: "fix", label: `namespace ${ns}`, fix: missing ? setup("namespace") : `${lastLine(namespace.stderr)}. Does this AWS identity have an access entry on the cluster (SBX_USERS in infra/nitro)?` }]
    }
    findings.push({ level: "ok", label: `namespace ${ns}` })

    const piece = async (label: string, key: string, args: ReadonlyArray<string>, namespaced: boolean): Promise<Finding> =>
      (await kubectl(["get", ...args, "-o", "name"], { namespaced })).code === 0 ? { level: "ok", label } : { level: "fix", label, fix: setup(key) }
    const enforced = async (): Promise<Finding> => {
      const cni = await kubectl(["get", "configmap", "amazon-vpc-cni", "-n", "kube-system", "-o", "jsonpath={.data.enable-network-policy-controller}"], { namespaced: false })
      return cni.code === 0 && cni.stdout.trim() === "true"
        ? { level: "ok", label: "network policies are enforced" }
        : { level: "info", label: "network policies: could not confirm the cluster enforces them. Where it doesn't, any pod in the cluster can reach a sandbox's sidecars and egress proxy (infra/nitro turns them on)" }
    }
    // A sandbox whose image no node pool starts nodes for would wait for one until it gives up.
    const arch = config.platform.split("/")[1]!
    const nodes = async (): Promise<Finding> => {
      const listed = await kubectl(["get", "nodepools.karpenter.sh", "-o", "json"], { namespaced: false })
      if (listed.code !== 0) return { level: "info", label: `nodes for ${config.platform}: could not look at the cluster's node pools` }
      const pools = ((JSON.parse(listed.stdout) as { items?: ReadonlyArray<KubeObject> }).items ?? []).filter((pool) => {
        const template = pool.spec?.template?.spec ?? {}
        // A pool with a taint is for pods that say they bear it: the cluster's own, not a sandbox's.
        if (template.taints?.length) return false
        const wanted = ((template.requirements ?? []) as ReadonlyArray<KubeObject>).find((r) => r.key === "kubernetes.io/arch")
        return !wanted || (wanted.operator === "In" && (wanted.values as string[]).includes(arch))
      })
      const always = pools.filter((pool) => pool.spec?.replicas > 0).map((pool) => pool.metadata.name)
      return pools.length
        ? { level: "ok", label: `nodes for ${config.platform}: ${pools.map((pool) => pool.metadata.name).join(", ")}${always.length ? ` (always on: ${always.join(", ")})` : " (none always on: the first sandbox waits for one)"}` }
        : { level: "fix", label: `nodes for ${config.platform}`, fix: `no node pool of this cluster starts ${arch} nodes, so a sandbox would wait for one until it gives up. infra/nitro makes one; or build for what the cluster has: [nitro] platform` }
    }
    const repository = async (): Promise<Finding> =>
      aws.awsJson(["ecr", "describe-repositories", "--repository-names", config.ecrRepo]).then(
        (): Finding => ({ level: "ok", label: `ECR repository ${config.ecrRepo}` }),
        (): Finding => ({ level: "fix", label: `ECR repository ${config.ecrRepo}`, fix: setup("ecr_repo") }),
      )
    const builder = async (): Promise<Finding> =>
      (await transport.exec("docker", ["info", "--format", "{{.ServerVersion}}"], { timeoutMs: 20_000 })).code === 0
        ? { level: "ok", label: "Docker, to build sandbox images on this machine" }
        : { level: "fix", label: "Docker", fix: "start Docker: a sandbox image is built on this machine the first time it is used" }
    // Only for a profile that holds room ahead of time (`sbx reserve`): what lets a sandbox take that room.
    const reserving = async (): Promise<Finding[]> => {
      if (!config.reserve) return []
      const label = `priority class ${config.reservePriorityClass}, for sbx reserve`
      const found = await kubectl(["get", "priorityclass", config.reservePriorityClass, "-o", "name"], { namespaced: false })
      if (found.code === 0) return [{ level: "ok", label }]
      return /NotFound|not found/i.test(found.stderr)
        ? [{ level: "fix", label, fix: `this cluster's setup does not have it, so \`sbx reserve\` cannot hold room: infra/nitro in sbxctl's repository makes it. Or turn reserving off: [nitro] reserve = 0` }]
        : [{ level: "info", label: `${label}: could not look (${lastLine(found.stderr).slice(0, 120)})` }]
    }
    findings.push(
      ...(await reserving()),
      ...(await Promise.all([
        piece(`runtime class ${config.runtimeClass}`, "runtime_class", ["runtimeclass", config.runtimeClass], false),
        piece(`storage class ${config.storageClass}`, "storage_class", ["storageclass", config.storageClass], false),
        piece(`service account ${config.sidecarServiceAccount}`, "sidecar_service_account", ["serviceaccount", config.sidecarServiceAccount], true),
        nodes(),
        repository(),
        enforced(),
        builder(),
      ])),
    )
    return findings
  }

  return { create, find, alive, snapshot, stop, removeDisk, exitSnapshot, deleteSnapshot, identity, doctor, execIn, waitRunning, forward, kubectl, apply, sidecarPod: (pod: string, sidecar: string) => `${pod}-${k8sName(sidecar)}` }
}

export type Cluster = ReturnType<typeof createCluster>
