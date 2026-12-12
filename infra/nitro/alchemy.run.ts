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
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import * as AWS from "@alchemy.run/aws"
import * as Kubernetes from "@alchemy.run/kubernetes"
import * as Alchemy from "alchemy"
import * as Output from "alchemy/Output"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as Redacted from "effect/Redacted"
import {
  buildNodePools,
  buildSystemControlRoleRules,
  parseNodeInstanceTypes,
  resolveStorageConfig,
  validateControlCidr,
} from "./spec.ts"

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
/** Optional comma-separated Graviton EC2 instance type(s) to pin sandbox nodes to (e.g. "m8gd.16xlarge"). */
const NODE_INSTANCE_TYPE = Config.String("SBX_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))
/** Optional comma-separated Graviton EC2 instance type(s) specifically for the warm NodePool (defaults to SBX_NODE_INSTANCE_TYPE when unset; overrides SBX_WARM_NODE_CPU). */
const WARM_NODE_INSTANCE_TYPE = Config.String("SBX_WARM_NODE_INSTANCE_TYPE").pipe(Config.withDefault(""))
/** Per-node Tier 2 snapshot blob cache size in GiB ("0" disables it; "" picks 200 GiB on instance-store or disk/3 capped at 80 GiB on auto/gp3). */
const CACHE_MAX_GB = Config.String("SBX_CACHE_MAX_GB").pipe(Config.withDefault(""))
/** Optional ECR/container image containing shared node daemons (reserved for PR 3+). */
const DAEMON_IMAGE = Config.String("SBX_DAEMON_IMAGE").pipe(Config.withDefault(""))

/** How many sandbox nodes stay up when no sandbox runs, so that `sbx up` never waits for one. 0: none. */
const WARM_NODES = Config.String("SBX_WARM_NODES").pipe(Config.withDefault("1"))
/** The size of such a node, in vCPUs. A default sandbox takes 4 of them. */
const WARM_NODE_CPU = Config.String("SBX_WARM_NODE_CPU").pipe(Config.withDefault("16"))
/** Optional dedicated `/24`..`/32` CIDR (never a sandbox subnet) allowed to reach internal node services directly inside the VPC. */
const CONTROL_CIDR = Config.String("SBX_CONTROL_CIDR").pipe(Config.withDefault(""))
/** Optional IAM role/user ARNs (comma-separated) granted minimal system-namespace access (defaults to SBX_USERS when unset). */
const CONTROL_PRINCIPALS = Config.String("SBX_CONTROL_PRINCIPALS").pipe(Config.withDefault(""))

/** Nitro Sandboxes need Kubernetes 1.36 or later. */
const KUBERNETES_VERSION = "1.37"

export default Alchemy.Stack(
  "sbx-nitro",
  { providers: Layer.mergeAll(AWS.providers(), Kubernetes.providers()), state: AWS.state({ name: "sbx" }) },
  Effect.gen(function* () {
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
    const nodeInstanceTypes = parseNodeInstanceTypes(yield* NODE_INSTANCE_TYPE, "SBX_NODE_INSTANCE_TYPE")
    const warmNodeInstanceTypes = parseNodeInstanceTypes(yield* WARM_NODE_INSTANCE_TYPE, "SBX_WARM_NODE_INSTANCE_TYPE")
    const storageConfig = resolveStorageConfig({
      nodeStorage: yield* NODE_STORAGE,
      nodeDiskGb,
      rawCacheMaxGb: yield* CACHE_MAX_GB,
      nodeInstanceTypes,
      warmNodeInstanceTypes,
    })
    const { cacheMaxGb } = storageConfig
    const _daemonImage = (yield* DAEMON_IMAGE).trim()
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

    // What an AWS edge next to a sandbox signs in as (`sbx aws-setup` makes a role trust it).
    yield* manifest("SidecarAccount", { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: `${prefix}-sidecar`, namespace, labels } })

    // What the snapshot sidecar next to a sandbox signs in as to reach S3 (via EKS Pod Identity).
    yield* manifest("SnapshotAccount", { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: `${prefix}-snapshot`, namespace, labels } })

    if (cacheMaxGb > 0) {
      const blobCachePy = readFileSync(new URL("../../src/providers/nitro/guest/blob-cache.py", import.meta.url), "utf8")
      const blobCacheConfigJson = JSON.stringify({
        listen: "0.0.0.0",
        port: 8081,
        cache_dir: "/cache",
        max_bytes: cacheMaxGb * 1024 * 1024 * 1024,
        hmac_key_file: "/etc/sbx-cache/token",
      })
      const blobCacheHash = createHash("sha256").update(blobCachePy).update("\0").update(blobCacheConfigJson).digest("hex").slice(0, 16)
      const cacheKey = yield* Alchemy.Random("BlobCacheKey", { bytes: 32 })
      const cacheLabels = { ...labels, "sbxctl.dev/role": "blob-cache" }
      const cacheName = `${prefix}-blob-cache`

      yield* manifest("BlobCacheAuth", {
        apiVersion: "v1",
        kind: "Secret",
        metadata: { name: `${cacheName}-auth`, namespace, labels },
        type: "Opaque",
        stringData: { token: Output.map(cacheKey.text, (v) => Redacted.value(v)) },
      })
      yield* manifest("BlobCacheConfig", {
        apiVersion: "v1",
        kind: "ConfigMap",
        metadata: { name: cacheName, namespace, labels },
        data: { "blob-cache.py": blobCachePy, "config.json": blobCacheConfigJson },
      })
      yield* manifest("BlobCacheService", {
        apiVersion: "v1",
        kind: "Service",
        metadata: { name: cacheName, namespace, labels },
        spec: {
          internalTrafficPolicy: "Local",
          selector: cacheLabels,
          ports: [{ name: "http", port: 8081, targetPort: 8081 }],
        },
      })
      yield* manifest("BlobCachePolicy", {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: { name: cacheName, namespace, labels },
        spec: {
          podSelector: { matchLabels: cacheLabels },
          policyTypes: ["Ingress"],
          ingress: [
            {
              from: [
                {
                  podSelector: {
                    matchLabels: labels,
                    matchExpressions: [{ key: "sbxctl.dev/role", operator: "In", values: ["sandbox", "snapshot"] }],
                  },
                },
              ],
              ports: [{ protocol: "TCP", port: 8081 }],
            },
          ],
        },
      })
      yield* manifest("BlobCache", {
        apiVersion: "apps/v1",
        kind: "DaemonSet",
        metadata: { name: cacheName, namespace, labels },
        spec: {
          selector: { matchLabels: cacheLabels },
          template: {
            metadata: { labels: cacheLabels, annotations: { "sbxctl.dev/config-hash": blobCacheHash } },
            spec: {
              automountServiceAccountToken: false,
              terminationGracePeriodSeconds: 5,
              nodeSelector: { "sbxctl.dev/app": app, "eks.amazonaws.com/nitro-sandbox": "true" },
              containers: [
                {
                  name: "blob-cache",
                  image: "public.ecr.aws/docker/library/python:3.12-slim-trixie",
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
                  volumeMounts: [
                    { name: "config", mountPath: "/etc/sbx-cache-cfg", readOnly: true },
                    { name: "auth", mountPath: "/etc/sbx-cache", readOnly: true },
                    { name: "cache", mountPath: "/cache" },
                  ],
                  resources: { requests: { cpu: "100m", memory: "128Mi" }, limits: { memory: "512Mi" } },
                },
              ],
              volumes: [
                { name: "config", configMap: { name: cacheName, defaultMode: 0o644 } },
                { name: "auth", secret: { secretName: `${cacheName}-auth`, defaultMode: 0o400 } },
                { name: "cache", emptyDir: { sizeLimit: `${cacheMaxGb}Gi` } },
              ],
            },
          },
        },
      })
    }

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
      rules: buildSystemControlRoleRules(prefix, cacheMaxGb),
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
    const warm = Number(yield* WARM_NODES)
    for (const pool of buildNodePools({
      prefix,
      nodeClassName: nodeClass.name as unknown as string,
      zone,
      labels,
      warmNodes: warm,
      warmCpu: yield* WARM_NODE_CPU,
      storage: storageConfig,
      nodeInstanceTypes,
    })) {
      yield* manifest(pool.manifestId, {
        apiVersion: "karpenter.sh/v1",
        kind: "NodePool",
        metadata: { name: pool.name, labels },
        spec: pool.spec,
      })
    }

    // ---------------------------------------------------------------- in the account

    // Sandbox images: built on the machine that runs `sbx up`, pushed here, pulled by the nodes.
    const images = yield* AWS.ECR.Repository("Images", { repositoryName: `${prefix}-images`, tags: labels })

    const { accountId, region } = yield* AWS.AWSEnvironment.current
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
      namespace: app,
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
            Action: ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "secretsmanager:CreateSecret", "secretsmanager:RestoreSecret", "secretsmanager:DeleteSecret", "secretsmanager:TagResource"],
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
