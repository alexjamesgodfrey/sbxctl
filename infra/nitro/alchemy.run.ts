/**
 * The recommended AWS setup for sbxctl's `nitro` provider, as an Alchemy stack.
 *
 * It makes, once per AWS account and region, everything the provider expects to find and never
 * makes itself: an EKS Auto Mode cluster (which runs Nitro Sandboxes with no node setup), and in
 * it a namespace, a StorageClass for running sandboxes' ephemeral disks, the service accounts for
 * AWS edges and S3 snapshot sidecars (with EKS Pod Identity), the node pools sandboxes run on (one
 * node of them always on), and what a person who uses sbx is allowed to do. In the account: the
 * image repository, the S3 snapshot bucket, the snapshot sidecar IAM role, and an IAM policy for
 * those people.
 *
 * The names are the provider's defaults, so a profile on this setup needs only
 * `[profiles.P.nitro] region = "…"`. Change one here and say the same in the profile.
 *
 *   SBX_USERS=arn:aws:iam::123456789012:role/dev bun alchemy deploy --stage sbx
 *
 * Nothing in here is per sandbox: pods, disks and the rest are the provider's, made on
 * `sbx up` and removed on `sbx rm`. sbxctl itself does not depend on Alchemy.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"
import { readFileSync } from "node:fs"
import * as AWS from "@alchemy.run/aws"
import * as Kubernetes from "@alchemy.run/kubernetes"
import * as Alchemy from "alchemy"
import * as Output from "alchemy/Output"
import * as Provider from "alchemy/Provider"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as Redacted from "effect/Redacted"

// ---------------------------------------------------------------- stable cluster egress CA

const derLen = (len: number): Buffer => {
  if (len < 0x80) return Buffer.from([len])
  const bytes: number[] = []
  let n = len
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
const derTag = (tag: number, content: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLen(content.length), content])
const derSeq = (...items: Buffer[]) => derTag(0x30, Buffer.concat(items))
const derSet = (...items: Buffer[]) => derTag(0x31, Buffer.concat(items))
const derInt = (bytes: Buffer): Buffer => {
  let i = 0
  while (i < bytes.length - 1 && bytes[i] === 0 && (bytes[i + 1]! & 0x80) === 0) i++
  const sliced = bytes.subarray(i)
  return derTag(0x02, sliced[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), sliced]) : sliced)
}
const derOid = (oid: string): Buffer => {
  const parts = oid.split(".").map(Number)
  const out = [parts[0]! * 40 + parts[1]!]
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!
    const enc = [v & 0x7f]
    while (v >= 0x80) {
      v >>= 7
      enc.unshift((v & 0x7f) | 0x80)
    }
    out.push(...enc)
  }
  return derTag(0x06, Buffer.from(out))
}
const derBitString = (bytes: Buffer, unusedBits = 0) => derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]))
const derOctet = (bytes: Buffer) => derTag(0x04, bytes)
const derUtf8 = (value: string) => derTag(0x0c, Buffer.from(value, "utf8"))
const derTime = (d: Date): Buffer => {
  const pad = (n: number) => String(n).padStart(2, "0")
  const y = d.getUTCFullYear()
  const rest = `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  return y >= 1950 && y < 2050 ? derTag(0x17, Buffer.from(`${pad(y % 100)}${rest}`, "ascii")) : derTag(0x18, Buffer.from(`${y}${rest}`, "ascii"))
}
const derExt = (oid: string, critical: boolean, value: Buffer) =>
  derSeq(derOid(oid), ...(critical ? [derTag(0x01, Buffer.from([0xff]))] : []), derOctet(value))

const x509SubjectHash = (commonName: string): string => {
  const canonical = commonName.trim().replace(/\s+/g, " ").toLowerCase()
  const rdn = derSet(derSeq(derOid("2.5.4.3"), derUtf8(canonical)))
  return createHash("sha1").update(rdn).digest().readUInt32LE(0).toString(16).padStart(8, "0")
}

/** Generate a 10-year EC P-256 self-signed X.509 v3 CA keypair + OpenSSL subject_hash in-process. */
const generateClusterEgressCa = (commonName: string) => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer
  const ski = createHash("sha1").update(spki.subarray(spki.length - 65)).digest()

  const serial = randomBytes(16)
  serial[0] = (serial[0]! & 0x7f) | 0x01
  const algId = derSeq(derOid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
  const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(commonName))))
  const now = Date.now()
  const validity = derSeq(derTime(new Date(now - 60_000)), derTime(new Date(now + 3650 * 86_400_000)))
  const extensions = derTag(
    0xa3,
    derSeq(
      derExt("2.5.29.19", true, derSeq(derTag(0x01, Buffer.from([0xff])), derInt(Buffer.from([0])))),
      derExt("2.5.29.15", true, derBitString(Buffer.from([0x04]), 2)),
      derExt("2.5.29.14", false, derOctet(ski)),
      derExt("2.5.29.35", false, derSeq(derTag(0x80, ski))),
    ),
  )

  const tbs = derSeq(derTag(0xa0, derInt(Buffer.from([2]))), derInt(serial), algId, subject, validity, subject, spki, extensions)
  const signature = sign("sha256", tbs, privateKey)
  const certDer = derSeq(tbs, algId, derBitString(signature, 0))
  const pemBody = certDer.toString("base64").match(/.{1,64}/g)!.join("\n")
  return {
    commonName,
    caKey: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    caCert: `-----BEGIN CERTIFICATE-----\n${pemBody}\n-----END CERTIFICATE-----\n`,
    caHash: x509SubjectHash(commonName),
  }
}

type EgressCa = Alchemy.Resource<
  "Sbx.EgressCa",
  { commonName?: string },
  {
    commonName?: string
    caKey: Redacted.Redacted<string>
    caCert: string
    caHash: string
  }
>

const EgressCa = Alchemy.Resource<EgressCa>("Sbx.EgressCa")

const EgressCaProvider = () =>
  Provider.succeed(EgressCa, {
    reconcile: ({ news = {}, output }) =>
      Effect.sync(() => {
        const expectedCn = news.commonName ?? "sbx-nitro egress proxy"
        const expectedHash = x509SubjectHash(expectedCn)
        if (
          output?.caKey &&
          output?.caCert &&
          output?.caHash &&
          output.caHash === expectedHash &&
          (!output.commonName || output.commonName === expectedCn)
        ) {
          return output.commonName ? output : { ...output, commonName: expectedCn }
        }
        const generated = generateClusterEgressCa(expectedCn)
        return {
          commonName: generated.commonName,
          caKey: Redacted.make(generated.caKey),
          caCert: generated.caCert,
          caHash: generated.caHash,
        }
      }),
    delete: () => Effect.void,
    read: ({ output }) => Effect.succeed(output),
    list: () => Effect.succeed([]),
  })

const readGuestScript = (name: string) =>
  readFileSync(new URL(`../../src/providers/nitro/guest/${name}`, import.meta.url), "utf8")

/** `sbx` as the provider reads it: `[nitro] app`. It names the namespace and prefixes the rest. */
const APP = Config.String("SBX_APP").pipe(Config.withDefault("sbx"))
/** `[nitro] cluster`. */
const CLUSTER = Config.String("SBX_CLUSTER").pipe(Config.withDefault("sbx"))
/** IAM roles or users, by ARN and separated by commas, who use sbx besides whoever deploys this. */
const USERS = Config.String("SBX_USERS").pipe(Config.withDefault(""))
/** `[nitro] snapshot_bucket`. Default: <prefix>-snapshots-<account id>-<region>. */
const SNAPSHOT_BUCKET = Config.String("SBX_SNAPSHOT_BUCKET").pipe(Config.withDefault(""))

/** Node ephemeral disk size in GiB (used for emptyDir scratch disks and cached images). */
const NODE_DISK_GB = Config.String("SBX_NODE_DISK_GB").pipe(Config.withDefault("300"))
/** Node gp3 ephemeral disk throughput in MiB/s. */
const NODE_DISK_THROUGHPUT = Config.String("SBX_NODE_DISK_THROUGHPUT").pipe(Config.withDefault("500"))
/** Node gp3 ephemeral disk IOPS. */
const NODE_DISK_IOPS = Config.String("SBX_NODE_DISK_IOPS").pipe(Config.withDefault("6000"))
/** "auto" (NVMe instance-store primary + gp3 fallback, default), "instance-store" (NVMe only), or "gp3" (node EBS only). */
const NODE_STORAGE = Config.String("SBX_NODE_STORAGE").pipe(Config.withDefault("auto"))
/** Per-node Tier 2 snapshot blob cache size in GiB ("0" disables it; "" picks 200 GiB on instance-store or disk/3 capped at 80 GiB on auto/gp3). */
const CACHE_MAX_GB = Config.String("SBX_CACHE_MAX_GB").pipe(Config.withDefault(""))

/** How many sandbox nodes stay up when no sandbox runs, so that `sbx up` never waits for one. 0: none. */
const WARM_NODES = Config.String("SBX_WARM_NODES").pipe(Config.withDefault("1"))
/** The size of such a node, in vCPUs. A default sandbox takes 4 of them. */
const WARM_NODE_CPU = Config.String("SBX_WARM_NODE_CPU").pipe(Config.withDefault("16"))
/** Optional comma-separated Graviton EC2 instance type(s) to pin sandbox nodes to (e.g. "m8gd.16xlarge"). Applies to scale-out and warm pools (unless SBX_WARM_NODE_INSTANCE_TYPE overrides warm). */
const NODE_INSTANCE_TYPE = Config.String("SBX_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))
/** Optional comma-separated Graviton EC2 instance type(s) specifically for the warm NodePool (defaults to SBX_NODE_INSTANCE_TYPE when unset; overrides SBX_WARM_NODE_CPU). */
const WARM_NODE_INSTANCE_TYPE = Config.String("SBX_WARM_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))

/** Optional dedicated CIDR (e.g. a /32 control-plane EC2 IP, never a sandbox subnet) allowed to
 * reach node-proxy (:8082, :8445) and snapshot-proxy (:8081) directly inside the VPC. */
const CONTROL_CIDR = Config.String("SBX_CONTROL_CIDR").pipe(Config.withDefault(""))
/** Optional IAM role/user ARNs (comma-separated) granted minimal system-namespace access
 * (`pods`, `pods/portforward`, `services`, and HMAC secrets — never egress-ca or pods/exec).
 * Defaults to SBX_USERS when unset. */
const CONTROL_PRINCIPALS = Config.String("SBX_CONTROL_PRINCIPALS").pipe(Config.withDefault(""))

function validateControlCidr(raw: string): void {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(raw)
  if (!m) {
    throw new Error(`SBX_CONTROL_CIDR must be an IPv4 CIDR with /24../32 prefix, not ${JSON.stringify(raw)}`)
  }
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])]
  const prefix = Number(m[5])
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    throw new Error(`SBX_CONTROL_CIDR has out-of-range IPv4 octet: ${JSON.stringify(raw)}`)
  }
  if (!Number.isInteger(prefix) || prefix < 24 || prefix > 32) {
    throw new Error(
      `SBX_CONTROL_CIDR prefix must be between /24 and /32 (to prevent opening node-proxy/snapshot-proxy/blob-cache to untrusted pods or the Internet), got /${prefix} in ${JSON.stringify(raw)}`,
    )
  }
  const [o0, o1, o2, o3] = octets as [number, number, number, number]
  if (o0 === 0 || o0 >= 224) {
    throw new Error(`SBX_CONTROL_CIDR cannot use unspecified, multicast, or reserved network range: ${JSON.stringify(raw)}`)
  }
  const ip = (((o0 << 24) | (o1 << 16) | (o2 << 8) | o3) >>> 0)
  const mask = prefix === 32 ? 0xffffffff : ((0xffffffff << (32 - prefix)) >>> 0)
  if (((ip & mask) >>> 0) !== ip) {
    throw new Error(`SBX_CONTROL_CIDR must use canonical network address (${raw}): host bits are non-zero`)
  }
}

const INSTANCE_TYPE_RE = /^[a-z][a-z0-9-]*\.[a-z0-9-]+$/

function parseNodeInstanceTypes(raw: string, envName: string): string[] {
  const trimmed = raw.trim()
  if (!trimmed) return []
  const parts = trimmed.split(",").map((s) => s.trim()).filter(Boolean)
  if (parts.length === 0) {
    throw new Error(`${envName} must list one or more EC2 instance types (e.g. "m8gd.16xlarge"), not ${JSON.stringify(raw)}`)
  }
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of parts) {
    if (!INSTANCE_TYPE_RE.test(part)) {
      throw new Error(`${envName} has invalid EC2 instance type ${JSON.stringify(part)} (expected e.g. "m8gd.16xlarge")`)
    }
    if (!seen.has(part)) {
      seen.add(part)
      out.push(part)
    }
  }
  return out
}

type NodePoolRequirement = { readonly key: string; readonly operator: "In" | "Gt"; readonly values: string[] }

function buildNodePoolRequirements(opts: {
  readonly zone: string
  readonly cpus?: string
  readonly nvme?: boolean
  readonly instanceTypes?: readonly string[]
}): NodePoolRequirement[] {
  const pinned = opts.instanceTypes && opts.instanceTypes.length > 0 ? [...opts.instanceTypes] : undefined
  return [
    // Launched able to run Nitro Sandboxes. A node that comes for a waiting sandbox is anyway;
    // one that is made ahead of time is only when the pool says so.
    { key: "eks.amazonaws.com/nitro-sandbox", operator: "In", values: ["true"] },
    { key: "kubernetes.io/arch", operator: "In", values: ["arm64"] },
    { key: "kubernetes.io/os", operator: "In", values: ["linux"] },
    { key: "karpenter.sh/capacity-type", operator: "In", values: ["on-demand"] },
    ...(pinned
      ? [{ key: "node.kubernetes.io/instance-type", operator: "In" as const, values: pinned }]
      : [
          // A node that is always there is a general purpose one, with 4 GiB to a vCPU: what a sandbox
          // is given of memory is its own, so memory is what runs out. One that comes for the
          // sandboxes waiting is whichever fits them.
          { key: "eks.amazonaws.com/instance-category", operator: "In" as const, values: opts.cpus ? ["m"] : ["c", "m", "r"] },
          { key: "eks.amazonaws.com/instance-generation", operator: "Gt" as const, values: ["6"] },
        ]),
    { key: "topology.kubernetes.io/zone", operator: "In", values: [opts.zone] },
    ...(opts.nvme ? [{ key: "eks.amazonaws.com/instance-local-nvme", operator: "Gt" as const, values: ["0"] }] : []),
    ...(!pinned && opts.cpus ? [{ key: "eks.amazonaws.com/instance-cpu", operator: "In" as const, values: [opts.cpus] }] : []),
  ]
}

/** Nitro Sandboxes need Kubernetes 1.36 or later. */
const KUBERNETES_VERSION = "1.37"

export default Alchemy.Stack(
  "sbx-nitro",
  {
    providers: Layer.mergeAll(AWS.providers(), Kubernetes.providers(), EgressCaProvider()),
    state: AWS.state({ name: "sbx" }),
  },
  Effect.gen(function* () {
    const { accountId, region } = yield* AWS.AWSEnvironment.current
    const app = yield* APP
    const clusterName = yield* CLUSTER
    const users = (yield* USERS).split(",").map((arn: string) => arn.trim()).filter(Boolean)
    const overrideBucket = yield* SNAPSHOT_BUCKET
    const controlCidr = (yield* CONTROL_CIDR).trim()
    if (controlCidr) validateControlCidr(controlCidr)
    const controlPrincipals = (yield* CONTROL_PRINCIPALS).split(",").map((arn: string) => arn.trim()).filter(Boolean)
    const nodeDiskGb = Number(yield* NODE_DISK_GB)
    if (!Number.isInteger(nodeDiskGb) || nodeDiskGb < 80) throw new Error(`SBX_NODE_DISK_GB must be an integer >= 80, not ${nodeDiskGb}`)
    const nodeDiskThroughput = Number(yield* NODE_DISK_THROUGHPUT)
    if (!Number.isInteger(nodeDiskThroughput) || nodeDiskThroughput < 125) {
      throw new Error(`SBX_NODE_DISK_THROUGHPUT must be an integer >= 125, not ${nodeDiskThroughput}`)
    }
    const nodeDiskIops = Number(yield* NODE_DISK_IOPS)
    if (!Number.isInteger(nodeDiskIops) || nodeDiskIops < 3000) throw new Error(`SBX_NODE_DISK_IOPS must be an integer >= 3000, not ${nodeDiskIops}`)
    const nodeStorage = yield* NODE_STORAGE
    if (nodeStorage !== "auto" && nodeStorage !== "gp3" && nodeStorage !== "instance-store") {
      throw new Error(`SBX_NODE_STORAGE must be "auto", "instance-store", or "gp3", not ${JSON.stringify(nodeStorage)}`)
    }
    const nodeInstanceTypes = parseNodeInstanceTypes(yield* NODE_INSTANCE_TYPE, "SBX_NODE_INSTANCE_TYPE")
    const warmNodeInstanceTypes = parseNodeInstanceTypes(yield* WARM_NODE_INSTANCE_TYPE, "SBX_WARM_NODE_INSTANCE_TYPE")
    const effectiveWarmInstanceTypes = warmNodeInstanceTypes.length > 0 ? warmNodeInstanceTypes : nodeInstanceTypes
    const rawCacheMaxGb = (yield* CACHE_MAX_GB).trim()
    const defaultCacheMaxGb =
      nodeStorage === "instance-store" ? 200 : Math.min(80, Math.max(20, Math.floor(nodeDiskGb / 3)))
    const cacheMaxGb = rawCacheMaxGb === "" ? defaultCacheMaxGb : Number(rawCacheMaxGb)
    // Cap gp3/auto cache at 50% of nodeDiskGb (smooth curve, matching README) while keeping instance-store uncapped by nodeDiskGb
    // since NVMe size comes from the instance type and runtime `max_fs_fraction: 0.5` enforces safety.
    const maxAllowedCacheGb =
      nodeStorage === "instance-store" ? Number.MAX_SAFE_INTEGER : Math.max(1, Math.floor(nodeDiskGb * 0.5))
    if (!Number.isInteger(cacheMaxGb) || cacheMaxGb < 0 || (cacheMaxGb > 0 && cacheMaxGb > maxAllowedCacheGb)) {
      throw new Error(
        nodeStorage === "instance-store"
          ? `SBX_CACHE_MAX_GB must be a non-negative integer, not ${JSON.stringify(rawCacheMaxGb)}`
          : `SBX_CACHE_MAX_GB must be 0 or an integer between 1 and ${maxAllowedCacheGb}, not ${JSON.stringify(rawCacheMaxGb)}`,
      )
    }
    const prefix = app.startsWith("sbx") ? app : `sbx-${app}`
    const group = `${prefix}-users`
    const labels = { "sbxctl.dev/app": app }

    // ---------------------------------------------------------------- the cluster

    const network = yield* AWS.EC2.Network("Network", { cidrBlock: "10.77.0.0/16", availabilityZones: 2, nat: "single", gatewayEndpoints: ["s3"] })

    // Auto Mode: nodes come and go with the sandboxes, and `runtimeClassName: isolated-sandbox`
    // works with no AMI or node group of ours. The API endpoint is public, behind IAM: it is what
    // `sbx` on a laptop talks to, and the only way in to a sandbox (there is no load balancer).
    const cluster = yield* AWS.EKS.Cluster("Cluster", {
      clusterName,
      compute: "auto",
      version: KUBERNETES_VERSION,
      resourcesVpcConfig: { subnetIds: network.privateSubnetIds, endpointPublicAccess: true, endpointPrivateAccess: true },
    })

    // ---------------------------------------------------------------- in the cluster

    const made = yield* Kubernetes.Manifest("Namespace", { cluster, manifest: { apiVersion: "v1", kind: "Namespace", metadata: { name: app, labels } } })
    // Taken from the namespace as it was made, so that what goes in it is applied after it.
    const namespace = made.name
    const systemNamespaceName = `${app}-system`
    const systemLabels = { ...labels, "sbxctl.dev/tier": "system" }
    const systemMade = yield* Kubernetes.Manifest("SystemNamespace", {
      cluster,
      manifest: { apiVersion: "v1", kind: "Namespace", metadata: { name: systemNamespaceName, labels: systemLabels } },
    })
    const systemNamespace = systemMade.name
    const appNsSelector = { matchLabels: { "kubernetes.io/metadata.name": app } }
    const systemNsSelector = { matchLabels: { "kubernetes.io/metadata.name": systemNamespaceName } }
    const manifest = (id: string, object: Alchemy.Input<Kubernetes.KubernetesManifest>) => Kubernetes.Manifest(id, { cluster, manifest: object })

    // A running sandbox's disk: an encrypted EBS volume attached for one boot via a Generic
    // Ephemeral Volume (`Delete` so Kubernetes removes the volume when the pod stops; snapshots
    // live in S3 so sleeping sandboxes cost no EBS).
    yield* manifest("StorageClass", {
      apiVersion: "storage.k8s.io/v1",
      kind: "StorageClass",
      metadata: { name: prefix, labels },
      provisioner: "ebs.csi.eks.amazonaws.com",
      volumeBindingMode: "WaitForFirstConsumer",
      reclaimPolicy: "Delete",
      parameters: { type: "gp3", encrypted: "true" },
    })

    // Room held ahead of time (`sbx reserve`): what holds it runs below every sandbox, so a
    // sandbox that finds no room is given its place, and it never takes anyone's place itself.
    // Nothing uses it unless a profile turns reserving on ([nitro] reserve).
    yield* manifest("ReservePriority", {
      apiVersion: "scheduling.k8s.io/v1",
      kind: "PriorityClass",
      metadata: { name: `${prefix}-reserve`, labels },
      value: -10,
      preemptionPolicy: "Never",
      globalDefault: false,
      description: "Room held for sandboxes to come (sbx reserve): a sandbox takes its place",
    })

    // System ServiceAccounts live in `${app}-system`, outside `UsersRole`, so sandbox workloads
    // and non-admin callers in `app` cannot bind Pods to the shared snapshot/sidecar identities.
    yield* manifest("SidecarAccount", { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: `${prefix}-sidecar`, namespace: systemNamespace, labels: systemLabels } })

    yield* manifest("SnapshotAccount", { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: `${prefix}-snapshot`, namespace: systemNamespace, labels: systemLabels } })

    if (cacheMaxGb > 0) {
      const blobCachePy = readGuestScript("blob-cache.py")
      const blobCacheConfigJson = JSON.stringify({
        listen: "0.0.0.0",
        port: 8081,
        peer_port: 8081,
        cache_dir: "/cache",
        max_bytes: cacheMaxGb * 1024 * 1024 * 1024,
        max_fs_fraction: 0.5,
        drain_timeout_seconds: 110,
        pending_s3_ttl_seconds: 3600,
        hmac_key_file: "/etc/sbx-cache/token",
      })
      const blobCacheHash = createHash("sha256").update(blobCachePy).update("\0").update(blobCacheConfigJson).digest("hex").slice(0, 16)
      const cacheKey = yield* Alchemy.Random("BlobCacheKey", { bytes: 32 })
      const cacheLabels = { ...systemLabels, "sbxctl.dev/role": "blob-cache" }
      const cacheName = `${prefix}-blob-cache`

      yield* manifest("BlobCacheAuth", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: `${cacheName}-auth`, namespace: systemNamespace, labels: systemLabels },
        type: "Opaque",
        stringData: { token: Output.map(cacheKey.text, (v) => Redacted.value(v)) },
      })
      yield* manifest("BlobCacheConfig", {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: cacheName, namespace: systemNamespace, labels: systemLabels },
        data: { "blob-cache.py": blobCachePy, "config.json": blobCacheConfigJson },
      })
      yield* manifest("BlobCacheService", {
        apiVersion: "v1",
        kind: "Service",
        metadata: { name: cacheName, namespace: systemNamespace, labels: systemLabels },
        spec: {
          internalTrafficPolicy: "Local",
          selector: cacheLabels,
          ports: [{ name: "http", port: 8081, targetPort: 8081 }],
        },
      })
      yield* manifest("BlobCachePolicy", {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: { name: cacheName, namespace: systemNamespace, labels: systemLabels },
        spec: {
          podSelector: { matchLabels: cacheLabels },
          policyTypes: ["Ingress"],
          ingress: [
            {
              from: [
                {
                  namespaceSelector: appNsSelector,
                  podSelector: {
                    matchLabels: labels,
                    matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby", "snapshot"] }],
                  },
                },
                {
                  podSelector: {
                    matchLabels: { ...systemLabels, "sbxctl.dev/role": "snapshot-proxy" },
                  },
                },
                {
                  podSelector: {
                    matchLabels: cacheLabels,
                  },
                },
              ],
              ports: [{ protocol: "TCP", port: 8081 }],
            },
            ...(controlCidr
              ? [
                  {
                    from: [{ ipBlock: { cidr: controlCidr } }],
                    ports: [{ protocol: "TCP", port: 8081 }],
                  },
                ]
              : []),
          ],
        },
      })
      yield* manifest("BlobCache", {
        apiVersion: "apps/v1",
        kind: "DaemonSet",
        metadata: { name: cacheName, namespace: systemNamespace, labels: systemLabels },
        spec: {
          updateStrategy: { type: "OnDelete" },
          selector: { matchLabels: cacheLabels },
          template: {
            metadata: { labels: cacheLabels, annotations: { "sbxctl.dev/config-hash": blobCacheHash } },
            spec: {
              automountServiceAccountToken: false,
              terminationGracePeriodSeconds: 120,
              nodeSelector: { "sbxctl.dev/app": app, "eks.amazonaws.com/nitro-sandbox": "true" },
              securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, fsGroup: 65534 },
              containers: [
                {
                  name: "blob-cache",
                  image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                  command: ["python3", "/etc/sbx-cache-cfg/blob-cache.py", "/etc/sbx-cache-cfg/config.json"],
                  ports: [{ containerPort: 8081 }],
                  readinessProbe: {
                    httpGet: { path: "/health", port: 8081 },
                    initialDelaySeconds: 0,
                    periodSeconds: 2,
                    timeoutSeconds: 2,
                    failureThreshold: 15,
                  },
                  livenessProbe: {
                    httpGet: { path: "/health", port: 8081 },
                    initialDelaySeconds: 5,
                    periodSeconds: 10,
                    timeoutSeconds: 2,
                    failureThreshold: 3,
                  },
                  securityContext: {
                    runAsNonRoot: true,
                    runAsUser: 65534,
                    readOnlyRootFilesystem: true,
                    allowPrivilegeEscalation: false,
                    capabilities: { drop: ["ALL"] },
                  },
                  volumeMounts: [
                    { name: "config", mountPath: "/etc/sbx-cache-cfg", readOnly: true },
                    { name: "auth", mountPath: "/etc/sbx-cache", readOnly: true },
                    { name: "cache", mountPath: "/cache" },
                    { name: "tmp", mountPath: "/tmp" },
                  ],
                  resources: { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "512Mi" } },
                },
              ],
              volumes: [
                { name: "config", configMap: { name: cacheName, defaultMode: 0o644 } },
                { name: "auth", secret: { secretName: `${cacheName}-auth`, defaultMode: 0o400 } },
                { name: "cache", emptyDir: { sizeLimit: `${cacheMaxGb}Gi` } },
                { name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "16Mi" } },
              ],
            },
          },
        },
      })
    }

    // ---------------------------------------------------------------- shared per-node proxies & static policies

    // Shared HMAC keys & cluster Egress CA private key live in `${app}-system` (never in `app`
    // where UsersRole has wildcard secrets access, and never mounted in sandboxes):
    // - node-proxy-auth: authenticates /admin/* on node-proxy (:8445)
    // - snapshot-proxy-auth: separate key authenticating /admin/* on snapshot-proxy (:8081)
    // - agent-master: derives per-pod SBX_AGENT_TOKEN_HASH and authenticates :8082 agent gateway
    const nodeProxyKey = yield* Alchemy.Random("NodeProxyKey", { bytes: 32 })
    yield* manifest("NodeProxyAuth", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: `${prefix}-node-proxy-auth`, namespace: systemNamespace, labels: systemLabels },
      type: "Opaque",
      stringData: { token: Output.map(nodeProxyKey.text, (v) => Redacted.value(v)) },
    })

    const snapshotProxyKey = yield* Alchemy.Random("SnapshotProxyKey", { bytes: 32 })
    yield* manifest("SnapshotProxyAuth", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: `${prefix}-snapshot-proxy-auth`, namespace: systemNamespace, labels: systemLabels },
      type: "Opaque",
      stringData: { token: Output.map(snapshotProxyKey.text, (v) => Redacted.value(v)) },
    })

    const agentMasterKey = yield* Alchemy.Random("AgentMasterKey", { bytes: 32 })
    yield* manifest("AgentMaster", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: `${prefix}-agent-master`, namespace: systemNamespace, labels: systemLabels },
      type: "Opaque",
      stringData: { token: Output.map(agentMasterKey.text, (v) => Redacted.value(v)) },
    })

    // Stable Cluster Egress CA generated once in Alchemy state so sandboxes reuse the same
    // trusted CA across boots and wakes (making sync_egress_ca a 0ms no-op). Private key stays
    // in `${app}-system`; only public cert/hash ConfigMap lives in `app`.
    const egressCa = yield* EgressCa("EgressCa", { commonName: `${prefix}-egress-ca` })
    yield* manifest("EgressCaSecret", {
      apiVersion: "v1",
      kind: "Secret",
      metadata: { name: `${prefix}-egress-ca`, namespace: systemNamespace, labels: systemLabels },
      type: "Opaque",
      stringData: {
        "ca.key": Output.map(egressCa.caKey, (v) => Redacted.value(v)),
        "ca.crt": egressCa.caCert,
        "ca.hash": egressCa.caHash,
      },
    })
    yield* manifest("EgressCaPub", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: `${prefix}-egress-ca-pub`, namespace, labels },
      data: {
        "ca.crt": egressCa.caCert,
        "ca.hash": egressCa.caHash,
      },
    })

    // Read-only pod-watch RBAC in `app` granted to `${app}-system` DaemonSet ServiceAccounts so both
    // DaemonSets evict sessions immediately on pod termination/IP reuse.
    const podWatchRules = [{ apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "watch"] }]
    yield* manifest("SnapshotWatchRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: `${prefix}-snapshot-watch`, namespace, labels },
      rules: podWatchRules,
    })
    yield* manifest("SnapshotWatchRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: `${prefix}-snapshot-watch`, namespace, labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: `${prefix}-snapshot-watch` },
      subjects: [{ kind: "ServiceAccount", name: `${prefix}-snapshot`, namespace: systemNamespace }],
    })
    yield* manifest("SidecarWatchRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: `${prefix}-sidecar-watch`, namespace, labels },
      rules: podWatchRules,
    })
    yield* manifest("SidecarWatchRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: `${prefix}-sidecar-watch`, namespace, labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: `${prefix}-sidecar-watch` },
      subjects: [{ kind: "ServiceAccount", name: `${prefix}-sidecar`, namespace: systemNamespace }],
    })
    yield* manifest("SnapshotSystemWatchRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: `${prefix}-snapshot-system-watch`, namespace: systemNamespace, labels: systemLabels },
      rules: podWatchRules,
    })
    yield* manifest("SnapshotSystemWatchRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: `${prefix}-snapshot-system-watch`, namespace: systemNamespace, labels: systemLabels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: `${prefix}-snapshot-system-watch` },
      subjects: [{ kind: "ServiceAccount", name: `${prefix}-snapshot`, namespace: systemNamespace }],
    })

    const sbxDaemonLibPy = readGuestScript("sbx_daemon_lib.py")

    // Shared per-node snapshot proxy DaemonSet (reuses <prefix>-snapshot SA & EKS Pod Identity).
    const snapshotDaemonPy = readGuestScript("snapshot-daemon.py")
    const snapshotProxyName = `${prefix}-snapshot-proxy`
    const snapshotProxyLabels = { ...systemLabels, "sbxctl.dev/role": "snapshot-proxy" }
    const snapshotProxyConfigJson = JSON.stringify({
      listen: "0.0.0.0",
      port: 8080,
      admin_port: 8081,
      hmac_key_file: "/etc/sbx-proxy-auth/token",
      ...(cacheMaxGb > 0
        ? {
            blob_cache_key_file: "/etc/sbx-cache/token",
            blob_cache_url: `http://${prefix}-blob-cache.${systemNamespaceName}.svc.cluster.local:8081`,
            async_s3_writeback: true,
          }
        : {}),
      drain_timeout_seconds: 105,
      k8s_watch: { namespace: app, blob_cache_namespace: systemNamespaceName },
      state_file: "/run/sbx-proxy-state/sessions.enc",
      region,
    })
    const snapshotProxyHash = createHash("sha256")
      .update(sbxDaemonLibPy)
      .update("\0")
      .update(snapshotDaemonPy)
      .update("\0")
      .update(snapshotProxyConfigJson)
      .digest("hex")
      .slice(0, 16)

    yield* manifest("SnapshotProxyConfig", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: snapshotProxyName, namespace: systemNamespace, labels: systemLabels },
      data: {
        "sbx_daemon_lib.py": sbxDaemonLibPy,
        "snapshot-daemon.py": snapshotDaemonPy,
        "config.json": snapshotProxyConfigJson,
      },
    })
    yield* manifest("SnapshotService", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: `${prefix}-snapshot`, namespace: systemNamespace, labels: systemLabels },
      spec: {
        internalTrafficPolicy: "Local",
        selector: snapshotProxyLabels,
        ports: [{ name: "http", port: 8080, targetPort: 8080 }],
      },
    })
    yield* manifest("SnapshotProxyPolicy", {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name: snapshotProxyName, namespace: systemNamespace, labels: systemLabels },
      spec: {
        podSelector: { matchLabels: snapshotProxyLabels },
        policyTypes: ["Ingress"],
        ingress: [
          {
            from: [
              {
                namespaceSelector: appNsSelector,
                podSelector: {
                  matchLabels: labels,
                  matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby"] }],
                },
              },
            ],
            ports: [{ protocol: "TCP", port: 8080 }],
          },
          ...(controlCidr
            ? [
                {
                  from: [{ ipBlock: { cidr: controlCidr } }],
                  ports: [{ protocol: "TCP", port: 8081 }],
                },
              ]
            : []),
        ],
      },
    })
    yield* manifest("SnapshotProxy", {
      apiVersion: "apps/v1",
      kind: "DaemonSet",
      metadata: { name: snapshotProxyName, namespace: systemNamespace, labels: systemLabels },
      spec: {
        updateStrategy: { type: "OnDelete" },
        selector: { matchLabels: snapshotProxyLabels },
        template: {
          metadata: { labels: snapshotProxyLabels, annotations: { "sbxctl.dev/config-hash": snapshotProxyHash } },
          spec: {
            serviceAccountName: `${prefix}-snapshot`,
            terminationGracePeriodSeconds: 120,
            nodeSelector: { "sbxctl.dev/app": app, "eks.amazonaws.com/nitro-sandbox": "true" },
            securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, fsGroup: 65534 },
            containers: [
              {
                name: "snapshot-proxy",
                image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                command: ["python3", "/etc/sbx-snapshot-cfg/snapshot-daemon.py", "/etc/sbx-snapshot-cfg/config.json"],
                env: [
                  { name: "NODE_NAME", valueFrom: { fieldRef: { fieldPath: "spec.nodeName" } } },
                  { name: "POD_NAMESPACE", valueFrom: { fieldRef: { fieldPath: "metadata.namespace" } } },
                ],
                ports: [
                  { name: "http", containerPort: 8080 },
                  { name: "admin", containerPort: 8081 },
                ],
                readinessProbe: {
                  httpGet: { path: "/readyz", port: 8080 },
                  initialDelaySeconds: 0,
                  periodSeconds: 2,
                  timeoutSeconds: 2,
                  failureThreshold: 15,
                },
                livenessProbe: {
                  httpGet: { path: "/livez", port: 8080 },
                  initialDelaySeconds: 5,
                  periodSeconds: 10,
                  timeoutSeconds: 2,
                  failureThreshold: 3,
                },
                securityContext: {
                  runAsNonRoot: true,
                  runAsUser: 65534,
                  readOnlyRootFilesystem: true,
                  allowPrivilegeEscalation: false,
                  capabilities: { drop: ["ALL"] },
                },
                volumeMounts: [
                  { name: "config", mountPath: "/etc/sbx-snapshot-cfg", readOnly: true },
                  { name: "auth", mountPath: "/etc/sbx-proxy-auth", readOnly: true },
                  ...(cacheMaxGb > 0 ? [{ name: "cache-auth", mountPath: "/etc/sbx-cache", readOnly: true }] : []),
                  { name: "state", mountPath: "/run/sbx-proxy-state" },
                  { name: "tmp", mountPath: "/tmp" },
                ],
                resources: { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "2Gi" } },
              },
            ],
            volumes: [
              { name: "config", configMap: { name: snapshotProxyName, defaultMode: 0o644 } },
              { name: "auth", secret: { secretName: `${prefix}-snapshot-proxy-auth`, defaultMode: 0o440 } },
              ...(cacheMaxGb > 0 ? [{ name: "cache-auth", secret: { secretName: `${prefix}-blob-cache-auth`, defaultMode: 0o440 } }] : []),
              { name: "state", emptyDir: { medium: "Memory", sizeLimit: "32Mi" } },
              { name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "64Mi" } },
            ],
          },
        },
      },
    })

    // Shared per-node AWS/GitHub edge, Egress MITM, and :8082 Agent Gateway DaemonSet.
    const nodeProxyPy = readGuestScript("node-proxy.py")
    const nodeProxyName = `${prefix}-node-proxy`
    const nodeProxyLabels = { ...systemLabels, "sbxctl.dev/role": "node-proxy" }
    const nodeProxyConfigJson = JSON.stringify({
      listen: "0.0.0.0",
      edge_port: 8443,
      egress_port: 8444,
      admin_port: 8445,
      gateway_port: 8082,
      hmac_key_file: "/etc/sbx-proxy-auth/token",
      agent_hmac_key_file: "/etc/sbx-agent-auth/token",
      egress_ca_cert_file: "/etc/sbx-egress-ca/ca.crt",
      egress_ca_key_file: "/etc/sbx-egress-ca/ca.key",
      k8s_watch: { namespace: app },
      state_file: "/run/sbx-proxy-state/sessions.enc",
      identity_token_file: "/var/run/sbx-identity/token",
    })
    const nodeProxyHash = createHash("sha256")
      .update(sbxDaemonLibPy)
      .update("\0")
      .update(nodeProxyPy)
      .update("\0")
      .update(nodeProxyConfigJson)
      .digest("hex")
      .slice(0, 16)

    yield* manifest("NodeProxyConfig", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: nodeProxyName, namespace: systemNamespace, labels: systemLabels },
      data: {
        "sbx_daemon_lib.py": sbxDaemonLibPy,
        "node-proxy.py": nodeProxyPy,
        "config.json": nodeProxyConfigJson,
      },
    })
    yield* manifest("EdgeService", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: `${prefix}-edge`, namespace: systemNamespace, labels: systemLabels },
      spec: {
        internalTrafficPolicy: "Local",
        selector: nodeProxyLabels,
        ports: [{ name: "https", port: 443, targetPort: 8443 }],
      },
    })
    yield* manifest("EgressService", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: `${prefix}-egress`, namespace: systemNamespace, labels: systemLabels },
      spec: {
        internalTrafficPolicy: "Local",
        selector: nodeProxyLabels,
        ports: [{ name: "https", port: 443, targetPort: 8444 }],
      },
    })
    yield* manifest("AgentGatewayService", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: `${prefix}-agent-gateway`, namespace: systemNamespace, labels: systemLabels },
      spec: {
        internalTrafficPolicy: "Local",
        selector: nodeProxyLabels,
        ports: [{ name: "http", port: 8082, targetPort: 8082 }],
      },
    })
    yield* manifest("NodeProxy", {
      apiVersion: "apps/v1",
      kind: "DaemonSet",
      metadata: { name: nodeProxyName, namespace: systemNamespace, labels: systemLabels },
      spec: {
        updateStrategy: { type: "OnDelete" },
        selector: { matchLabels: nodeProxyLabels },
        template: {
          metadata: { labels: nodeProxyLabels, annotations: { "sbxctl.dev/config-hash": nodeProxyHash } },
          spec: {
            serviceAccountName: `${prefix}-sidecar`,
            terminationGracePeriodSeconds: 15,
            nodeSelector: { "sbxctl.dev/app": app, "eks.amazonaws.com/nitro-sandbox": "true" },
            securityContext: { runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, fsGroup: 65534 },
            containers: [
              {
                name: "node-proxy",
                image: "public.ecr.aws/docker/library/python:3.12-slim-bookworm",
                command: ["python3", "/etc/sbx-node-proxy-cfg/node-proxy.py", "/etc/sbx-node-proxy-cfg/config.json"],
                env: [
                  { name: "NODE_NAME", valueFrom: { fieldRef: { fieldPath: "spec.nodeName" } } },
                  { name: "POD_NAMESPACE", valueFrom: { fieldRef: { fieldPath: "metadata.namespace" } } },
                  { name: "SBX_IDENTITY_TOKEN_FILE", value: "/var/run/sbx-identity/token" },
                ],
                ports: [
                  { name: "edge", containerPort: 8443 },
                  { name: "egress", containerPort: 8444 },
                  { name: "admin", containerPort: 8445 },
                  { name: "gateway", containerPort: 8082 },
                ],
                readinessProbe: {
                  httpGet: { path: "/readyz", port: 8445 },
                  initialDelaySeconds: 0,
                  periodSeconds: 2,
                  timeoutSeconds: 2,
                  failureThreshold: 15,
                },
                livenessProbe: {
                  httpGet: { path: "/livez", port: 8445 },
                  initialDelaySeconds: 5,
                  periodSeconds: 10,
                  timeoutSeconds: 2,
                  failureThreshold: 3,
                },
                securityContext: {
                  runAsNonRoot: true,
                  runAsUser: 65534,
                  readOnlyRootFilesystem: true,
                  allowPrivilegeEscalation: false,
                  capabilities: { drop: ["ALL"] },
                },
                volumeMounts: [
                  { name: "config", mountPath: "/etc/sbx-node-proxy-cfg", readOnly: true },
                  { name: "auth", mountPath: "/etc/sbx-proxy-auth", readOnly: true },
                  { name: "agent-auth", mountPath: "/etc/sbx-agent-auth", readOnly: true },
                  { name: "egress-ca", mountPath: "/etc/sbx-egress-ca", readOnly: true },
                  { name: "identity", mountPath: "/var/run/sbx-identity", readOnly: true },
                  { name: "state", mountPath: "/run/sbx-proxy-state" },
                  { name: "tmp", mountPath: "/tmp" },
                ],
                resources: { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "512Mi" } },
              },
            ],
            volumes: [
              { name: "config", configMap: { name: nodeProxyName, defaultMode: 0o644 } },
              { name: "auth", secret: { secretName: `${prefix}-node-proxy-auth`, defaultMode: 0o440 } },
              { name: "agent-auth", secret: { secretName: `${prefix}-agent-master`, defaultMode: 0o440 } },
              { name: "egress-ca", secret: { secretName: `${prefix}-egress-ca`, defaultMode: 0o440 } },
              {
                name: "identity",
                projected: {
                  defaultMode: 0o440,
                  sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 3600, path: "token" } }],
                },
              },
              { name: "state", emptyDir: { medium: "Memory", sizeLimit: "64Mi" } },
              { name: "tmp", emptyDir: { medium: "Memory", sizeLimit: "64Mi" } },
            ],
          },
        },
      },
    })

    // Static NetworkPolicy isolating all sandbox/standby pods from one another, allowing ingress
    // on the in-pod agent port (19222) strictly from the local node-proxy DaemonSet in `${app}-system`.
    yield* manifest("SandboxIsolationPolicy", {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name: `${prefix}-sandbox-isolation`, namespace, labels },
      spec: {
        podSelector: {
          matchLabels: labels,
          matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby"] }],
        },
        policyTypes: ["Ingress"],
        ingress: [
          {
            from: [{ namespaceSelector: systemNsSelector, podSelector: { matchLabels: nodeProxyLabels } }],
            ports: [{ protocol: "TCP", port: 19222 }],
          },
        ],
      },
    })

    // Static NetworkPolicy in `${app}-system` restricting node-proxy ingress: sandboxes in `app`
    // reach ONLY :8443/:8444; :8445 admin API and :8082 agent gateway are denied to all sandboxes.
    yield* manifest("NodeProxyPolicy", {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: { name: nodeProxyName, namespace: systemNamespace, labels: systemLabels },
      spec: {
        podSelector: { matchLabels: nodeProxyLabels },
        policyTypes: ["Ingress"],
        ingress: [
          {
            from: [
              {
                namespaceSelector: appNsSelector,
                podSelector: {
                  matchLabels: labels,
                  matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "standby"] }],
                },
              },
            ],
            ports: [
              { protocol: "TCP", port: 8443 },
              { protocol: "TCP", port: 8444 },
            ],
          },
          ...(controlCidr
            ? [
                {
                  from: [{ ipBlock: { cidr: controlCidr } }],
                  ports: [
                    { protocol: "TCP", port: 8082 },
                    { protocol: "TCP", port: 8445 },
                  ],
                },
              ]
            : []),
        ],
      },
    })

    // Network policies are off on a new Auto Mode cluster. The provider writes one per sandbox,
    // so that only that sandbox reaches the pods holding its credentials.
    yield* manifest("NetworkPolicies", {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: { name: "amazon-vpc-cni", namespace: "kube-system" },
      data: { "enable-network-policy-controller": "true" },
    })

    // Everything the provider does in the cluster, and nothing else: this is the list.
    yield* manifest("UsersRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: group, namespace, labels },
      rules: [
        { apiGroups: [""], resources: ["pods", "pods/exec", "pods/portforward", "pods/log", "persistentvolumeclaims", "services", "secrets", "configmaps"], verbs: ["*"] },
        { apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["*"] },
        { apiGroups: [""], resources: ["serviceaccounts"], verbs: ["get", "list"] },
      ],
    })
    yield* manifest("UsersRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: group, namespace, labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: group },
      subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: group }],
    })
    const controlGroup = `${prefix}-control`
    const systemRoleGroup = controlPrincipals.length > 0 ? controlGroup : group
    // Minimal resourceNames-scoped RBAC in `${app}-system` for control-plane secret reads &
    // port-forwarding; never grants pods/exec, egress-ca private key, configmaps, or networkpolicies.
    yield* manifest("SystemControlRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: systemRoleGroup, namespace: systemNamespace, labels: systemLabels },
      rules: [
        { apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "watch"] },
        { apiGroups: [""], resources: ["pods/portforward"], verbs: ["create"] },
        { apiGroups: [""], resources: ["services"], verbs: ["get", "list"] },
        {
          apiGroups: [""],
          resources: ["secrets"],
          resourceNames: [
            `${prefix}-node-proxy-auth`,
            `${prefix}-snapshot-proxy-auth`,
            `${prefix}-agent-master`,
            ...(cacheMaxGb > 0 ? [`${prefix}-blob-cache-auth`] : []),
          ],
          verbs: ["get"],
        },
      ],
    })
    yield* manifest("SystemControlRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: systemRoleGroup, namespace: systemNamespace, labels: systemLabels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: systemRoleGroup },
      subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: systemRoleGroup }],
    })
    // What `sbx doctor` looks at outside the namespace: the classes, and whether network policies are on.
    yield* manifest("UsersNetworkPoliciesRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: group, namespace: "kube-system", labels },
      rules: [{ apiGroups: [""], resources: ["configmaps"], resourceNames: ["amazon-vpc-cni"], verbs: ["get"] }],
    })
    yield* manifest("UsersNetworkPoliciesRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: { name: group, namespace: "kube-system", labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: group },
      subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: group }],
    })
    yield* manifest("UsersClusterRole", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRole",
      metadata: { name: group, labels },
      rules: [
        { apiGroups: [""], resources: ["namespaces"], verbs: ["get"] },
        { apiGroups: [""], resources: ["nodes"], verbs: ["get", "list", "watch"] },
        { apiGroups: ["node.k8s.io"], resources: ["runtimeclasses"], verbs: ["get"] },
        { apiGroups: ["storage.k8s.io"], resources: ["storageclasses"], verbs: ["get"] },
        { apiGroups: ["karpenter.sh"], resources: ["nodepools"], verbs: ["get", "list"] },
        { apiGroups: ["eks.amazonaws.com"], resources: ["nodeclasses"], verbs: ["get", "list"] },
        { apiGroups: ["scheduling.k8s.io"], resources: ["priorityclasses"], verbs: ["get"] },
      ],
    })
    yield* manifest("UsersClusterRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: { name: group, labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: group },
      subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: group }],
    })

    // ---------------------------------------------------------------- the nodes sandboxes run on

    // Custom NodeClass giving sandbox nodes fast 300 GiB @ 500 MB/s gp3 ephemeral storage (or NVMe
    // instance-store when SBX_NODE_STORAGE=instance-store), so emptyDir disks start in milliseconds.
    const nodeClass = yield* manifest("NodeClass", {
      apiVersion: "eks.amazonaws.com/v1",
      kind: "NodeClass",
      metadata: { name: prefix, labels },
      spec: {
        role: cluster.managedNodeRoleName,
        subnetSelectorTerms: network.privateSubnetIds.map((id) => ({ id })),
        securityGroupSelectorTerms: [{ id: cluster.resourcesVpcConfig.clusterSecurityGroupId }],
        ephemeralStorage: {
          size: `${nodeDiskGb}Gi`,
          iops: nodeDiskIops,
          throughput: nodeDiskThroughput,
        },
      },
    })

    // Graviton: an image built on an Apple Silicon machine runs there as it is, and a sandbox gets
    // whole cores (on Intel and AMD nodes two sandboxes never share a core's two threads, which
    // leaves them about half the vCPUs). Kept in one zone to avoid cross-AZ NAT charges (S3
    // traffic uses the gateway endpoint and snapshots wake in any zone). A profile that builds for
    // linux/amd64 lands on Auto Mode's own `general-purpose` pool instead.
    const zone = network.availabilityZones[0]!
    const nodes = (opts?: { readonly cpus?: string; readonly nvme?: boolean; readonly instanceTypes?: readonly string[] }) => ({
      metadata: { labels },
      spec: {
        nodeClassRef: { group: "eks.amazonaws.com", kind: "NodeClass", name: nodeClass.name },
        requirements: buildNodePoolRequirements({ zone, ...opts }),
      },
    })
    const useGp3Fallback = nodeStorage === "auto" && nodeInstanceTypes.length === 0
    const preferNvme = nodeInstanceTypes.length > 0 ? nodeStorage === "instance-store" : nodeStorage !== "gp3"
    // Nodes that come when sandboxes need them and go ten minutes after the last one left.
    // Under SBX_NODE_STORAGE=auto (default, when unpinned), prefer NVMe instance-store (weight 50) with a
    // gp3 fallback NodePool (weight 10) if NVMe capacity is unavailable in the AZ.
    yield* manifest("Nodes", {
      apiVersion: "karpenter.sh/v1",
      kind: "NodePool",
      metadata: { name: prefix, labels },
      spec: {
        ...(useGp3Fallback ? { weight: 50 } : {}),
        template: nodes({ nvme: preferNvme, ...(nodeInstanceTypes.length > 0 ? { instanceTypes: nodeInstanceTypes } : {}) }),
        disruption: { consolidationPolicy: "WhenEmpty", consolidateAfter: "10m" },
      },
    })
    if (useGp3Fallback) {
      yield* manifest("NodesGp3", {
        apiVersion: "karpenter.sh/v1",
        kind: "NodePool",
        metadata: { name: `${prefix}-gp3`, labels },
        spec: {
          weight: 10,
          template: nodes({ nvme: false }),
          disruption: { consolidationPolicy: "WhenEmpty", consolidateAfter: "10m" },
        },
      })
    }
    // And the ones that stay: with one always there, a sandbox starts on a node that is up and has its image.
    const warm = Number(yield* WARM_NODES)
    if (warm > 0) {
      yield* manifest("WarmNodes", {
        apiVersion: "karpenter.sh/v1",
        kind: "NodePool",
        metadata: { name: `${prefix}-warm`, labels },
        spec: {
          replicas: warm,
          limits: { nodes: warm + 1 },
          template: nodes({
            cpus: yield* WARM_NODE_CPU,
            nvme: nodeStorage === "instance-store",
            ...(effectiveWarmInstanceTypes.length > 0 ? { instanceTypes: effectiveWarmInstanceTypes } : {}),
          }),
        },
      })
    }

    // ---------------------------------------------------------------- in the account

    // Sandbox images: built on the machine that runs `sbx up`, pushed here, pulled by the nodes.
    const images = yield* AWS.ECR.Repository("Images", { repositoryName: `${prefix}-images`, tags: labels })

    const arn = (service: string, resource: string) => `arn:aws:${service}:${region}:${accountId}:${resource}`
    const snapshotBucketName = overrideBucket || `${prefix}-snapshots-${accountId}-${region}`
    const snapshotBucketArn = `arn:aws:s3:::${snapshotBucketName}`

    // Immutable sandbox snapshots while asleep, reached free over the VPC's S3 gateway endpoint.
    const snapshots = yield* AWS.S3.Bucket("Snapshots", {
      bucketName: snapshotBucketName,
      encryption: { sseAlgorithm: "AES256", bucketKeyEnabled: true },
      publicAccessBlock: { blockPublicAcls: true, ignorePublicAcls: true, blockPublicPolicy: true, restrictPublicBuckets: true },
      objectOwnership: "BucketOwnerEnforced",
      lifecycleRules: [
        {
          ID: "abort-incomplete-uploads",
          Status: "Enabled",
          Filter: { Prefix: "" },
          AbortIncompleteMultipartUpload: { DaysAfterInitiation: 1 },
        },
        {
          ID: "expire-exit-pointers",
          Status: "Enabled",
          Filter: { Prefix: "exits/" },
          Expiration: { Days: 7 },
        },
      ],
      tags: labels,
    })

    // Least-privilege IAM role for `<prefix>-snapshot` sidecars: can read/write snapshots and exit
    // records, never delete or list.
    const snapshotRole = yield* AWS.IAM.Role("SnapshotRole", {
      roleName: `${prefix}-snapshot`,
      description: "What sbxctl's nitro snapshot sidecar does with S3 on behalf of a sandbox",
      assumeRolePolicyDocument: {
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: { Service: "pods.eks.amazonaws.com" },
            Action: ["sts:AssumeRole", "sts:TagSession"],
          },
        ],
      },
      inlinePolicies: {
        Snapshots: {
          Version: "2012-10-17",
          Statement: [
            { Effect: "Allow", Action: ["s3:GetObject"], Resource: [`${snapshotBucketArn}/snapshots/*`] },
            {
              Effect: "Allow",
              Action: ["s3:PutObject", "s3:AbortMultipartUpload"],
              Resource: [`${snapshotBucketArn}/snapshots/*`, `${snapshotBucketArn}/exits/*`, `${snapshotBucketArn}/refs/*`],
            },
          ],
        },
      },
      tags: labels,
    })

    yield* AWS.EKS.PodIdentityAssociation("SnapshotPodIdentity", {
      clusterName: cluster.clusterName,
      namespace: systemNamespaceName,
      serviceAccount: `${prefix}-snapshot`,
      roleArn: snapshotRole.roleArn,
      tags: labels,
    })

    // Everything the provider does in the account, and nothing else: attach it to whoever uses sbx.
    const policy = yield* AWS.IAM.Policy("UsersPolicy", {
      policyName: group,
      description: "What sbxctl's nitro provider does with AWS on behalf of the person running it",
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Action: ["eks:DescribeCluster", "eks:ListPodIdentityAssociations"], Resource: [cluster.clusterArn] },
          { Effect: "Allow", Action: ["ecr:GetAuthorizationToken"], Resource: ["*"] },
          {
            Effect: "Allow",
            Action: [
              "ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
              "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage",
            ],
            Resource: [images.repositoryArn],
          },
          // S3 snapshots: `sbx doctor` checks the bucket, wake/exit read manifests/exit records,
          // and `sbx rm` / `keep_snapshots` pruning manage ref-counted tombstones and delete old snapshot objects.
          { Effect: "Allow", Action: ["s3:ListBucket", "s3:GetBucketLocation"], Resource: [snapshotBucketArn] },
          {
            Effect: "Allow",
            Action: ["s3:GetObject", "s3:DeleteObject"],
            Resource: [`${snapshotBucketArn}/snapshots/*`, `${snapshotBucketArn}/exits/*`, `${snapshotBucketArn}/refs/*`, `${snapshotBucketArn}/tombstones/*`],
          },
          { Effect: "Allow", Action: ["s3:PutObject"], Resource: [`${snapshotBucketArn}/tombstones/*`] },
          // Named secrets (`sbx secret …`), kept as `<prefix>/secret/<name>`.
          {
            Effect: "Allow",
            Action: ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "secretsmanager:CreateSecret", "secretsmanager:RestoreSecret", "secretsmanager:TagResource"],
            Resource: [arn("secretsmanager", `secret:${prefix}/secret/*`)],
          },
          // A shared profile's sandboxes, with the AWS state provider ([state] provider = "aws"): the
          // DynamoDB table of that name, made once with `sbx state setup`.
          { Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan", "dynamodb:DescribeTable"], Resource: [arn("dynamodb", "table/sbx-state")] },
        ],
      },
    })

    // Whoever deploys this is the cluster's admin. Everyone else comes in through the group.
    const controlSet = new Set(controlPrincipals)
    const userSet = new Set(users)
    for (const [index, principalArn] of users.entries()) {
      const groups = controlSet.has(principalArn) ? [group, controlGroup] : [group]
      yield* AWS.EKS.AccessEntry(`User${index}`, { clusterName: cluster.clusterName, principalArn, kubernetesGroups: groups })
    }
    let extraControlIdx = 0
    for (const principalArn of controlPrincipals) {
      if (userSet.has(principalArn)) continue
      yield* AWS.EKS.AccessEntry(`Control${extraControlIdx++}`, {
        clusterName: cluster.clusterName,
        principalArn,
        kubernetesGroups: [group, controlGroup],
      })
    }

    return {
      /** Paste into `[profiles.P.nitro]`; with the defaults, `region` is the only line. */
      profile: {
        region,
        ...(app === "sbx" ? {} : { app }),
        ...(clusterName === "sbx" ? {} : { cluster: clusterName }),
        ...(overrideBucket ? { snapshot_bucket: overrideBucket } : {}),
      },
      cluster: cluster.clusterName,
      namespace: app,
      systemNamespace: systemNamespaceName,
      images: images.repositoryUri,
      snapshots: snapshots.bucketName,
      snapshotRole: snapshotRole.roleArn,
      /** Attach to each of SBX_USERS. */
      usersPolicy: policy.policyArn,
      /** For deploying infra/control inside this VPC (SBX_CONTROL_VPC, SBX_CONTROL_SUBNET, SBX_CONTROL_LET_IN). */
      vpcId: network.vpcId,
      privateSubnetIds: network.privateSubnetIds,
      clusterSecurityGroupId: cluster.resourcesVpcConfig.clusterSecurityGroupId,
    }
  }),
)
