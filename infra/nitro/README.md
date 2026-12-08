# The recommended AWS setup for the `nitro` provider

sbxctl's `nitro` provider runs sandboxes on an EKS cluster and never makes the cluster or anything
else that stays when no sandbox runs. This is that part: an [Alchemy](https://alchemy.run) stack
that makes it once per AWS account and region. sbxctl does not depend on it. A cluster made any
other way works too: [what the provider expects](#what-the-provider-expects) is the whole contract.

Written against Alchemy 2.0.0-beta.88, which is a beta: expect to adjust it when Alchemy changes.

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
DynamoDB table in the account. The table is sbx's own (`alchemy-state-sbx`, with its own KMS key),
not the one every other Alchemy project in the account shares, so nothing else you deploy with
Alchemy can touch it. The first deploy makes it.

If you deployed this before it had a table of its own, its state is still in the shared one
(`alchemy-state`), and a deploy from here would start from nothing. Move the stage first: Alchemy
moves state between stores through S3, so roll it back out of the shared table with the old
`alchemy.run.ts` (`bun alchemy state migrate --stack sbx-nitro --stage sbx --rollback`), then move it
in with this one, once, with `migrateFrom: { bucketName: "alchemy-state-<account>-<region>-an" }`
added to `AWS.state({ name: "sbx" })` (`bun alchemy state migrate --stack sbx-nitro --stage sbx`).
`bun alchemy plan --stage sbx` must show what it showed before.

| Input | Default | |
| --- | --- | --- |
| `SBX_USERS` | none | IAM roles or users who use sbx, by ARN, separated by commas. Whoever deploys is the cluster's admin and needs no entry |
| `SBX_APP` | `sbx` | `[nitro] app`: the namespace, and the prefix of the names below |
| `SBX_CLUSTER` | `sbx` | `[nitro] cluster` |
| `SBX_WARM_NODES` | `1` | Sandbox nodes that stay up when no sandbox runs, so that `sbx up` never waits for one. `0`: none |
| `SBX_WARM_NODE_CPU` | `16` | The vCPUs of such a node. A default sandbox reserves 4, so three fit on 16 |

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
- Two node pools for sandboxes, both Graviton (arm64) and in one zone, because a sandbox's disk lives in
  a zone and it can only wake on a node there: `sbx-warm`, the node that is always on (an
  `m7g.4xlarge` or the like), and `sbx`, nodes that come when that one is full and go ten minutes
  after the last sandbox left them.
- In the cluster: the namespace `sbx`; the StorageClass `sbx` (encrypted gp3, removed with its claim);
  the service account `sbx-sidecar`; network policies turned on; the priority class `sbx-reserve`,
  which nothing uses unless a profile holds room ahead of time (`sbx reserve`); and a role, bound to
  the group `sbx-users`, that allows what the provider does and nothing else.
- In the account: the ECR repository `sbx-images`; the IAM policy `sbx-users` (the cluster's name,
  that repository, secrets under `sbx/secret/`, parameters under `/sbx/sbx/kv/`); and an access
  entry on the cluster for each of `SBX_USERS`.

There is no load balancer and nothing that listens on the internet except the cluster's API.

It costs while no sandbox runs, about $640 a month in all: the cluster's control plane (about $73),
the NAT gateway (about $33, plus traffic) and the node that is always on (about $535 for 16 vCPUs,
with Auto Mode's fee). `SBX_WARM_NODES=0` leaves that node out: sandboxes then wait a minute or two
for a node whenever none is up. Other nodes are paid for only while sandboxes are on them, and a
sleeping sandbox costs its volume.

## Remove

Remove the sandboxes first (`sbx rm`), so that their volumes go with them, then:

```sh
bun alchemy destroy --stage sbx
```

Secrets (`sbx/secret/…`) and a shared profile's DynamoDB table (`sbx-state`) are sbx's data, not the
stack's: they stay until you delete them.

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
| A node pool that starts nodes for the profile's images (Auto Mode's own starts `amd64` only) | arm64 | `platform` |
| Network policies enforced (without them any pod can reach a sandbox's sidecars) | | |
| Only for `sbx reserve` (`[nitro] reserve`): a PriorityClass below 0 that never preempts | `sbx-reserve` | |

A person who uses sbx needs, in the namespace, every verb on pods (with `exec`, `portforward` and
`log`), volume claims, services, secrets, config maps and network policies; and in the account what
the `sbx-users` policy in [alchemy.run.ts](alchemy.run.ts) lists. With `kubeconfig` set in the
profile, sbx reaches the cluster with that file as it is; without, it signs in with the AWS
credential (`aws eks get-token`, kept for ten minutes in sbx's own state folder).
