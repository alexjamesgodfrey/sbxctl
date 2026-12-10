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
| `SBX_NODE_INSTANCE_TYPE` | none | Optional comma-separated Graviton (`arm64`) EC2 instance type(s) to pin sandbox `NodePool`s to (e.g. `m8gd.16xlarge`). Applies to both scale-out and warm pools (unless `SBX_WARM_NODE_INSTANCE_TYPE` overrides warm), overrides `SBX_WARM_NODE_CPU`, and omits the unpinned `gp3` fallback pool under `SBX_NODE_STORAGE=auto` |
| `SBX_WARM_NODE_INSTANCE_TYPE` | `SBX_NODE_INSTANCE_TYPE` | Optional comma-separated Graviton (`arm64`) EC2 instance type(s) specifically for the warm `NodePool` (`<prefix>-warm`), overriding `SBX_WARM_NODE_CPU` without pinning scale-out pools |
| `SBX_SNAPSHOT_BUCKET` | `<prefix>-snapshots-<account>-<region>` | `[nitro] snapshot_bucket`: private S3 bucket for sleeping sandboxes' snapshots |
| `SBX_NODE_DISK_GB` | `300` | Node ephemeral disk size (GiB) on the custom EKS Auto Mode `NodeClass` (minimum 80) |
| `SBX_NODE_DISK_THROUGHPUT` | `500` | Node `gp3` ephemeral disk throughput (MiB/s) |
| `SBX_NODE_DISK_IOPS` | `6000` | Node `gp3` ephemeral disk IOPS |
| `SBX_NODE_STORAGE` | `auto` | `auto` (Graviton NVMe primary `NodePool` + `gp3` fallback `NodePool`), `instance-store` (NVMe only, e.g. `m7gd`/`c7gd`/`r7gd`), or `gp3` (fast node EBS volume only) |
| `SBX_CACHE_MAX_GB` | auto (`200` on `instance-store`; `min(80, max(20, floor(disk/3)))` on `auto`/`gp3`, clamped to 50% of node disk) | Per-node Tier 2 snapshot blob cache size in GiB on the node's fast disk (`0` disables it) |
| `SBX_CONTROL_CIDR` | none | Optional dedicated `/24`–`/32` CIDR (e.g. a `/32` in-VPC `sbx serve` host IP, never a sandbox subnet) allowed to reach `node-proxy` (`:8082`, `:8445`), `snapshot-proxy` (`:8081`), and `blob-cache` (`:8081`) directly |
| `SBX_CONTROL_PRINCIPALS` | `SBX_USERS` | Optional comma-separated IAM ARNs granted minimal `${app}-system` read/port-forward access (HMAC secrets only, never `sbx-egress-ca` or `pods/exec`) |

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

- A VPC with two private subnets, one NAT gateway, and an S3 Gateway VPC Endpoint (so snapshot transfers to S3 stay off the NAT gateway and cost nothing in data processing).
- An EKS Auto Mode cluster, `sbx`, Kubernetes 1.37, with a public API endpoint behind IAM. Auto Mode
  starts nodes when sandboxes need them and removes them after; it runs Nitro Sandboxes with no
  node setup.
- Graviton (`arm64`) sandbox node pools in one zone (to avoid cross-AZ NAT traffic; S3 snapshots
  wake on nodes in any zone), backed by a custom EKS Auto Mode `NodeClass` (`sbx`) with `300 GiB`
  gp3 ephemeral storage at `500 MiB/s` / `6000 IOPS` so running `emptyDir` sandboxes start with zero
  EBS attach delay. Under the default `SBX_NODE_STORAGE=auto`: `sbx-warm` stays on (without a hard
  NVMe requirement so static warm replicas never deadlock when NVMe capacity is absent), `sbx`
  (`weight: 50`) scales out on NVMe instance-store nodes (`m7gd`/`c7gd`/`r7gd`), and `sbx-gp3`
  (`weight: 10`) provides an automatic gp3 fallback pool if NVMe capacity is unavailable in the AZ.
- In the cluster: the sandbox namespace `sbx` (and public `ConfigMap/sbx-egress-ca-pub`, `StorageClass` `sbx`, `PriorityClass` `sbx-reserve`, and `NetworkPolicy` `sbx-sandbox-isolation`), plus the isolated system namespace `sbx-system` outside `sbx-users` wildcard RBAC holding: service accounts `sbx-sidecar` and `sbx-snapshot` (each with read-only pod-watch RBAC on `sbx`), the shared per-node DaemonSets (`sbx-node-proxy` serving AWS/GitHub edge on `sbx-edge:443 -> 8443`, Egress MITM on `sbx-egress:443 -> 8444` using `Secret/sbx-egress-ca`, and the `:8082` Agent Gateway on `sbx-agent-gateway` behind `Secret/sbx-agent-master`; `sbx-snapshot-proxy` with `2Gi` memory limit serving `sbx-snapshot:8080` with EKS Pod Identity, write-through local NVMe + async background S3 flush, and a `120s` termination grace period so queued S3 flushes drain cleanly on node scale-down; and `sbx-blob-cache` holding up to `SBX_CACHE_MAX_GB` GiB with a pinned tier and intra-AZ peer-node pull-through behind `Secret/sbx-blob-cache-auth`, all sharing `sbx_daemon_lib.py` where applicable, using `internalTrafficPolicy: Local` and `OnDelete` updates, with admin APIs authenticated by separate secrets `Secret/sbx-node-proxy-auth` and `Secret/sbx-snapshot-proxy-auth`), and static cluster-level `NetworkPolicy` resources (`sbx-node-proxy` and `sbx-snapshot-proxy` using cross-namespace pod selectors and denying `:8082`, `:8445`, and `:8081` admin traffic from sandboxes, plus `sbx-blob-cache` allowing `:8081` from sandboxes, proxies, and peer `sbx-blob-cache` pods for intra-AZ pull-through); network policies turned on; a role in `sbx`, bound to `sbx-users`, that allows sandbox operations (including read-only `nodes` `get`/`list`/`watch`) and a minimal `resourceNames`-scoped role in `sbx-system` for reading the HMAC secrets and port-forwarding (never `sbx-egress-ca` or `pods/exec`).
- Stack outputs include `namespace`, `systemNamespace`, `vpcId`, `privateSubnetIds`, and `clusterSecurityGroupId` for wiring
  `infra/control` directly into the cluster VPC (`SBX_CONTROL_VPC`, `SBX_CONTROL_SUBNET`,
  `SBX_CONTROL_LET_IN`).
- In the account: the ECR repository `sbx-images`; the private encrypted S3 bucket
  `sbx-snapshots-<account>-<region>` (with lifecycle rules aborting incomplete multipart uploads
  after 1 day and expiring exit-pointer records after 7 days); the IAM role `sbx-snapshot` bound to
  `sbx-system/sbx-snapshot` via an EKS Pod Identity Association (`s3:GetObject` on `snapshots/*`,
  `s3:PutObject` and `s3:AbortMultipartUpload` on `snapshots/*`, `exits/*`, and `refs/*`); the IAM
  policy `sbx-users` (cluster describe/Pod Identity listing, ECR, S3 snapshot/ref/tombstone
  operations, secrets under `sbx/secret/`, DynamoDB state table `sbx-state`); and an access entry on
  the cluster for each of `SBX_USERS` (and `SBX_CONTROL_PRINCIPALS` when set).

There is no load balancer and nothing that listens on the internet except the cluster's API.

It costs while no sandbox runs, about $680 a month in all: the cluster's control plane (about $73),
the NAT gateway (about $33, plus traffic) and the node that is always on (about $575 for 16 vCPUs
with a 300 GiB @ 500 MB/s gp3 volume and Auto Mode's fee). `SBX_WARM_NODES=0` leaves that node out:
sandboxes then wait a minute or two for a node whenever none is up. Other nodes are paid for only
while sandboxes are on them, and a sleeping sandbox costs only its compressed S3 snapshot.

## Remove

Remove the sandboxes first (`sbx rm`), so that their snapshots and volumes go with them, then empty
the S3 snapshot bucket if any snapshots or prebuilt baked images remain, then:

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
| An EBS StorageClass (only when `[nitro] disk = "ebs"` or waking legacy PVCs): `WaitForFirstConsumer`, reclaim policy `Delete` | `sbx` | `storage_class` |
| A service account in the namespace, for sidecars that sign in to AWS | `sbx-sidecar` | `sidecar_service_account` |
| A service account in the namespace, bound via EKS Pod Identity (or IRSA) to an S3 snapshot role | `sbx-snapshot` | `snapshot_service_account` |
| A private S3 bucket for sandbox snapshots | `sbx-snapshots-<account>-<region>` | `snapshot_bucket` |
| An ECR repository the cluster's nodes can pull from | `sbx-images` | `ecr_repo` |
| A node pool that starts nodes for the profile's images (Auto Mode's own starts `amd64` only) | arm64 | `platform` |
| Network policies enforced (without them any pod can reach a sandbox's sidecars) | | |
| Only for `sbx reserve` (`[nitro] reserve`): a PriorityClass below 0 that never preempts | `sbx-reserve` | |

A person who uses sbx needs, in the namespace, every verb on pods (with `exec`, `portforward` and
`log`), volume claims, services, secrets, config maps and network policies; and in the account what
the `sbx-users` policy in [alchemy.run.ts](alchemy.run.ts) lists. With `kubeconfig` set in the
profile, sbx reaches the cluster with that file as it is; without, it signs in with the AWS
credential (`aws eks get-token`, kept for ten minutes in sbx's own state folder).
