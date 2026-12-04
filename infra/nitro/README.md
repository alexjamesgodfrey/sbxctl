# The recommended AWS setup for the `nitro` provider

sbxctl's `nitro` provider runs sandboxes on an EKS cluster and never makes the cluster or anything
else that stays when no sandbox runs. This is that part: an [Alchemy](https://alchemy.run) stack
that makes it once per AWS account and region. sbxctl does not depend on it. A cluster made any
other way works too: [what the provider expects](#what-the-provider-expects) is the whole contract.

It has been type-checked against Alchemy 2.0.0-beta.88 and has not been deployed yet.

## Deploy

You need Bun, AWS credentials that can make a VPC, an EKS cluster and IAM roles, and a region
(`AWS_REGION`, or your AWS profile's).

```sh
bun install
bun alchemy plan --stage sbx       # what it would make
SBX_USERS=arn:aws:iam::123456789012:role/dev,arn:aws:iam::123456789012:user/sam \
  bun alchemy deploy --stage sbx   # about 15 minutes, most of it the cluster
```

Keep the stage the same for everyone who deploys it: Alchemy keeps a stack's state per stage, in a
DynamoDB table in the account.

| Input | Default | |
| --- | --- | --- |
| `SBX_USERS` | none | IAM roles or users who use sbx, by ARN, separated by commas. Whoever deploys is the cluster's admin and needs no entry |
| `SBX_APP` | `sbx` | `[nitro] app`: the namespace, and the prefix of the names below |
| `SBX_CLUSTER` | `sbx` | `[nitro] cluster` |

Then attach the policy it prints (`usersPolicy`) to each of `SBX_USERS`, give the profile its region,
and ask sbx:

```toml
[profiles.work.nitro]
region = "us-west-2"
```

```sh
sbx doctor -p work
```

## What it makes

- A VPC with two private subnets and one NAT gateway.
- An EKS Auto Mode cluster, `sbx`, Kubernetes 1.37, with a public API endpoint behind IAM. Auto Mode
  starts nodes when sandboxes need them and removes them after; it runs Nitro Sandboxes with no
  node setup.
- In the cluster: the namespace `sbx`; the StorageClass `sbx` (encrypted gp3, removed with its claim);
  the service account `sbx-sidecar`; network policies turned on; and a role, bound to the group
  `sbx-users`, that allows what the provider does and nothing else.
- In the account: the ECR repository `sbx-images`; the IAM policy `sbx-users` (the cluster's name,
  that repository, secrets under `sbx/secret/`, parameters under `/sbx/sbx/kv/`); and an access
  entry on the cluster for each of `SBX_USERS`.

There is no load balancer and nothing that listens on the internet except the cluster's API.

It costs while no sandbox runs: the cluster's control plane (about $73 a month) and the NAT gateway
(about $33 a month, plus traffic). Nodes are paid for only while sandboxes are awake, and a sleeping
sandbox costs its volume.

## Remove

Remove the sandboxes first (`sbx rm`), so that their volumes go with them, then:

```sh
bun alchemy destroy --stage sbx
```

Secrets (`sbx/secret/…`) and the registry (`/sbx/sbx/kv/…`) are sbx's data, not the stack's: they stay
until you delete them.

## What the provider expects

For a cluster set up another way, this is all of it. Each has a key in `[profiles.P.nitro]` for when
its name differs.

| | Default name | Key |
| --- | --- | --- |
| An EKS cluster on Auto Mode, Kubernetes 1.36 or later | `sbx` | `cluster` |
| A RuntimeClass for Nitro Sandboxes in isolated mode | `isolated-sandbox` | `runtime_class` |
| A namespace | `sbx` | `namespace` |
| An EBS StorageClass: `WaitForFirstConsumer`, reclaim policy `Delete` | `sbx` | `storage_class` |
| A service account in the namespace, for sidecars that sign in to AWS | `sbx-sidecar` | `sidecar_service_account` |
| An ECR repository the cluster's nodes can pull from | `sbx-images` | `ecr_repo` |
| Network policies enforced (without them any pod can reach a sandbox's sidecars) | | |

A person who uses sbx needs, in the namespace, every verb on pods (with `exec`, `portforward` and
`log`), volume claims, services, secrets, config maps and network policies; and in the account what
the `sbx-users` policy in [alchemy.run.ts](alchemy.run.ts) lists. With `kubeconfig` set in the
profile, sbx reaches the cluster with that file as it is; without, it signs in with the AWS
credential (`aws eks update-kubeconfig`, into its own file).
