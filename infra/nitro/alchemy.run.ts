/**
 * The recommended AWS setup for sbxctl's `nitro` provider, as an Alchemy stack.
 *
 * It makes, once per AWS account and region, everything the provider expects to find and never
 * makes itself: an EKS Auto Mode cluster (which runs Nitro Sandboxes with no node setup), and in
 * it a namespace, a StorageClass for the sandboxes' disks, the service account an AWS edge takes
 * its identity from, the node pools sandboxes run on (one node of them always on), and what a
 * person who uses sbx is allowed to do. In the account: the image
 * repository and an IAM policy for those people.
 *
 * The names are the provider's defaults, so a profile on this setup needs only
 * `[profiles.P.nitro] region = "…"`. Change one here and say the same in the profile.
 *
 *   SBX_USERS=arn:aws:iam::123456789012:role/dev bun alchemy deploy --stage sbx
 *
 * Nothing in here is per sandbox: pods, disks and the rest are the provider's, made on
 * `sbx up` and removed on `sbx rm`. sbxctl itself does not depend on Alchemy.
 */
import * as AWS from "@alchemy.run/aws"
import * as Kubernetes from "@alchemy.run/kubernetes"
import * as Alchemy from "alchemy"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"

/** `sbx` as the provider reads it: `[nitro] app`. It names the namespace and prefixes the rest. */
const APP = Config.String("SBX_APP").pipe(Config.withDefault("sbx"))
/** `[nitro] cluster`. */
const CLUSTER = Config.String("SBX_CLUSTER").pipe(Config.withDefault("sbx"))
/** IAM roles or users, by ARN and separated by commas, who use sbx besides whoever deploys this. */
const USERS = Config.String("SBX_USERS").pipe(Config.withDefault(""))

/** How many sandbox nodes stay up when no sandbox runs, so that `sbx up` never waits for one. 0: none. */
const WARM_NODES = Config.String("SBX_WARM_NODES").pipe(Config.withDefault("1"))
/** The size of such a node, in vCPUs. A default sandbox takes 4 of them. */
const WARM_NODE_CPU = Config.String("SBX_WARM_NODE_CPU").pipe(Config.withDefault("16"))

/** Nitro Sandboxes need Kubernetes 1.36 or later. */
const KUBERNETES_VERSION = "1.37"

export default Alchemy.Stack(
  "sbx-nitro",
  { providers: Layer.mergeAll(AWS.providers(), Kubernetes.providers()), state: AWS.state({ name: "sbx" }) },
  Effect.gen(function* () {
    const app = yield* APP
    const clusterName = yield* CLUSTER
    const users = (yield* USERS).split(",").map((arn: string) => arn.trim()).filter(Boolean)
    const prefix = app.startsWith("sbx") ? app : `sbx-${app}`
    const group = `${prefix}-users`
    const labels = { "sbxctl.dev/app": app }

    // ---------------------------------------------------------------- the cluster

    const network = yield* AWS.EC2.Network("Network", { cidrBlock: "10.77.0.0/16", availabilityZones: 2, nat: "single" })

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
    const manifest = (id: string, object: Alchemy.Input<Kubernetes.KubernetesManifest>) => Kubernetes.Manifest(id, { cluster, manifest: object })

    // A sandbox's disk: an encrypted EBS volume that outlives its pod, which is how a sandbox
    // sleeps and wakes. `Delete` so that `sbx rm` takes the volume with the claim.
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
        { apiGroups: ["node.k8s.io"], resources: ["runtimeclasses"], verbs: ["get"] },
        { apiGroups: ["storage.k8s.io"], resources: ["storageclasses"], verbs: ["get"] },
        { apiGroups: ["karpenter.sh"], resources: ["nodepools"], verbs: ["get", "list"] },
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

    // Graviton: an image built on an Apple Silicon machine runs there as it is, and a sandbox gets
    // whole cores (on Intel and AMD nodes two sandboxes never share a core's two threads, which
    // leaves them about half the vCPUs). All in one zone: a sandbox's disk lives in a zone, and it
    // can only wake on a node there. A profile that builds for linux/amd64 lands on Auto Mode's own
    // `general-purpose` pool instead.
    const zone = network.availabilityZones[0]!
    const nodes = (always?: { readonly cpus: string }) => ({
      metadata: { labels },
      spec: {
        nodeClassRef: { group: "eks.amazonaws.com", kind: "NodeClass", name: "default" },
        requirements: [
          // Launched able to run Nitro Sandboxes. A node that comes for a waiting sandbox is anyway;
          // one that is made ahead of time is only when the pool says so.
          { key: "eks.amazonaws.com/nitro-sandbox", operator: "In", values: ["true"] },
          { key: "kubernetes.io/arch", operator: "In", values: ["arm64"] },
          { key: "kubernetes.io/os", operator: "In", values: ["linux"] },
          { key: "karpenter.sh/capacity-type", operator: "In", values: ["on-demand"] },
          // A node that is always there is a general purpose one, with 4 GiB to a vCPU: what a sandbox
          // is given of memory is its own, so memory is what runs out. One that comes for the
          // sandboxes waiting is whichever fits them.
          { key: "eks.amazonaws.com/instance-category", operator: "In", values: always ? ["m"] : ["c", "m", "r"] },
          { key: "eks.amazonaws.com/instance-generation", operator: "Gt", values: ["6"] },
          { key: "topology.kubernetes.io/zone", operator: "In", values: [zone] },
          ...(always ? [{ key: "eks.amazonaws.com/instance-cpu", operator: "In", values: [always.cpus] }] : []),
        ],
      },
    })
    // Nodes that come when sandboxes need them and go ten minutes after the last one left.
    yield* manifest("Nodes", {
      apiVersion: "karpenter.sh/v1",
      kind: "NodePool",
      metadata: { name: prefix, labels },
      spec: { template: nodes(), disruption: { consolidationPolicy: "WhenEmpty", consolidateAfter: "10m" } },
    })
    // And the ones that stay: with one always there, a sandbox starts on a node that is up and has its image.
    const warm = Number(yield* WARM_NODES)
    if (warm > 0) {
      yield* manifest("WarmNodes", {
        apiVersion: "karpenter.sh/v1",
        kind: "NodePool",
        metadata: { name: `${prefix}-warm`, labels },
        spec: { replicas: warm, limits: { nodes: warm + 1 }, template: nodes({ cpus: yield* WARM_NODE_CPU }) },
      })
    }

    // ---------------------------------------------------------------- in the account

    // Sandbox images: built on the machine that runs `sbx up`, pushed here, pulled by the nodes.
    const images = yield* AWS.ECR.Repository("Images", { repositoryName: `${prefix}-images`, tags: labels })

    const { accountId, region } = yield* AWS.AWSEnvironment.current
    const arn = (service: string, resource: string) => `arn:aws:${service}:${region}:${accountId}:${resource}`

    // Everything the provider does in the account, and nothing else: attach it to whoever uses sbx.
    const policy = yield* AWS.IAM.Policy("UsersPolicy", {
      policyName: group,
      description: "What sbxctl's nitro provider does with AWS on behalf of the person running it",
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Action: ["eks:DescribeCluster"], Resource: [cluster.clusterArn] },
          { Effect: "Allow", Action: ["ecr:GetAuthorizationToken"], Resource: ["*"] },
          {
            Effect: "Allow",
            Action: [
              "ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
              "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage",
            ],
            Resource: [images.repositoryArn],
          },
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
    for (const [index, principalArn] of users.entries()) {
      yield* AWS.EKS.AccessEntry(`User${index}`, { clusterName: cluster.clusterName, principalArn, kubernetesGroups: [group] })
    }

    return {
      /** Paste into `[profiles.P.nitro]`; with the defaults, `region` is the only line. */
      profile: { region, ...(app === "sbx" ? {} : { app }), ...(clusterName === "sbx" ? {} : { cluster: clusterName }) },
      cluster: cluster.clusterName,
      namespace: app,
      images: images.repositoryUri,
      /** Attach to each of SBX_USERS. */
      usersPolicy: policy.policyArn,
    }
  }),
)
