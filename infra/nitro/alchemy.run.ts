/**
 * The recommended AWS setup for sbxctl's `nitro` provider, as an Alchemy stack.
 *
 * It makes, once per AWS account and region, everything the provider expects to find and never
 * makes itself: an EKS Auto Mode cluster (which runs Nitro Sandboxes with no node setup), and in
 * it a namespace, a StorageClass for the sandboxes' disks, the service account an AWS edge takes
 * its identity from, and what a person who uses sbx is allowed to do. In the account: the image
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

/** Nitro Sandboxes need Kubernetes 1.36 or later. */
const KUBERNETES_VERSION = "1.37"

export default Alchemy.Stack(
  "sbx-nitro",
  { providers: Layer.mergeAll(AWS.providers(), Kubernetes.providers()), state: AWS.state() },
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
      ],
    })
    yield* manifest("UsersClusterRoleBinding", {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: { name: group, labels },
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: group },
      subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: group }],
    })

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
              "ecr:DescribeImages", "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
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
          // The registry of a shared profile, kept as parameters under `/sbx/<app>/kv/`.
          { Effect: "Allow", Action: ["ssm:GetParameter", "ssm:GetParametersByPath", "ssm:PutParameter", "ssm:DeleteParameter"], Resource: [arn("ssm", `parameter/sbx/${app}/kv/*`), arn("ssm", `parameter/sbx/${app}/kv`)] },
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
