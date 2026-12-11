# The recommended GCP setup for a control plane

A control plane is an `sbx` that runs where a team's credentials are (`sbx serve`), so that the
people who use the team's profile need only a sign-in: it makes, wakes and removes their sandboxes
as them. sbxctl never makes the place it runs in. This is that part: an
[Alchemy](https://alchemy.run) stack that makes it once per team on Google Cloud. sbxctl does not
depend on it: `sbx serve` runs on any machine that is always on, and [what it needs](../control/README.md#what-it-needs) is the
whole contract.

Written against Alchemy 2.0.0-beta.88, which is a beta: expect to adjust it when Alchemy changes.

## What it makes

- **One Compute Engine VM** (`e2-medium`, Debian 12) in a private subnet with Cloud NAT, running
  `sbx serve` as a service, with the profile's configuration. It has no public IP address:
  operators get a shell through Identity-Aware Proxy (`gcloud compute ssh --tunnel-through-iap`).
  It also has Docker and `kubectl`, for profiles whose provider builds images or talks to a
  cluster, and a persistent data disk of its own (`/var/lib/sbx`).
- **A service account** for the VM, with the roles, Secret Manager secrets and Cloud Storage
  buckets you name: what the profile's provider, state and knowledge store need in GCP.
- **A Global External HTTPS Load Balancer** with a reserved IPv4 address, HTTP->HTTPS redirect and
  a Google-managed TLS certificate for your domain. With `SBX_CONTROL_WILDCARD=true`, it creates
  a Certificate Manager DNS-authorized wildcard certificate covering `domain` and `*.domain` for
  `[gateway]`.
- **A Secret Manager secret** (`<name>-release`) that says which sbxctl the VM runs and with which
  configuration. The VM polls it every minute and brings itself to it.

Nothing of it is about one sandbox provider. A profile whose sandboxes run on Modal needs the VM's
service account to read one secret (`SBX_CONTROL_READ_SECRETS`); one using GCP-native state and
knowledge also uses Firestore and Cloud Storage.

## Prerequisites

You need Bun, GCP credentials with permission to create VPC networks, Compute Engine instances,
load balancers, service accounts, Secret Manager secrets and (when used) Certificate Manager / Cloud
DNS resources, and a GCP project:

```sh
gcloud auth application-default login
export GOOGLE_CLOUD_PROJECT=my-gcp-project
export GOOGLE_CLOUD_REGION=us-central1   # optional; defaults to us-central1
```

## Deploy

```sh
bun install
SBX_CONTROL_CONFIG=../../team/config.toml SBX_CONTROL_DOMAIN=sbx.example.com bun alchemy plan --stage sbx
SBX_CONTROL_CONFIG=../../team/config.toml SBX_CONTROL_DOMAIN=sbx.example.com bun alchemy deploy --stage sbx
```

| Input | Default | |
| --- | --- | --- |
| `SBX_CONTROL_CONFIG` | (needed) | the profile's configuration, as a file on this machine: a `config.toml`, or config as code. It holds no secret, and becomes the instance's own. Its profiles need an auth provider (`[auth]`): one without is not served |
| `SBX_CONTROL_DOMAIN` | (needed) | the DNS name for the control plane, such as `sbx.example.com`: Google-managed TLS certificates require a domain name |
| `SBX_CONTROL_WILDCARD` | `false` | `true`: provision a Certificate Manager wildcard certificate covering `domain` and `*.domain` for `[gateway]` |
| `SBX_CONTROL_DNS_ZONE` | none | a Cloud DNS managed zone name in the project: creates the `A` record(s) and, when `SBX_CONTROL_WILDCARD=true`, the DNS authorization `CNAME` record automatically |
| `SBX_CONTROL_SBXCTL` | `main` | which sbxctl it runs: a commit, a tag or a branch |
| `SBX_CONTROL_SBXCTL_REPO` | `https://github.com/alexjamesgodfrey/sbxctl.git` | the git repository cloned onto the VM |
| `SBX_CONTROL_ROLES` | none | project IAM roles for the VM's service account, by role name with commas between (e.g. `roles/datastore.user,roles/cloudsql.client`) |
| `SBX_CONTROL_READ_SECRETS` | none | Secret Manager secrets the VM's service account may read (`roles/secretmanager.secretAccessor`), by secret ID or `projects/<project>/secrets/<id>`, with commas between |
| `SBX_CONTROL_BUCKETS` | none | Cloud Storage buckets the VM's service account may read and write (`roles/storage.objectUser`), by bucket name with commas between |
| `SBX_CONTROL_ENV` | none | environment for `sbx serve`, `NAME=VALUE` with commas between (no spaces or quotes): what the configuration reads from its environment. `SBX_SANDBOX_CONTROL_URL` and `SBX_CONTROL_PUBLIC_URL` default to `https://<domain>` |
| `SBX_CONTROL_NETWORK`, `SBX_CONTROL_SUBNET` | a VPC, subnet and Cloud NAT of its own | an existing VPC network and subnetwork (`selfLink` or path), to run in a network there is already |
| `SBX_CONTROL_ZONE` | `<region>-a` | the Compute Engine zone for the VM and its persistent disk |
| `SBX_CONTROL_MACHINE` | `e2-medium` | machine type (`t2a-*`, `c4a-*`, `n4a-*` select Debian 12 arm64; others x86_64) |
| `SBX_CONTROL_DISK_GIB` | `80` | persistent data disk size in GiB (`/var/lib/sbx`, Docker images, state and board SQLite) |
| `SBX_CONTROL_BUN` | `1.4.4` | Bun version installed on the VM |
| `SBX_CONTROL_NAME` | `sbx-control` | what everything is called |

It prints `url`, `ip`, `serviceAccount`, `instance`, `zone`, `ssh`, and (with `SBX_CONTROL_WILDCARD=true`) `dnsValidation`.

A change to `SBX_CONTROL_CONFIG`, `SBX_CONTROL_SBXCTL` or `SBX_CONTROL_ENV` updates the Secret
Manager release secret and takes effect within a minute as the VM pulls it and restarts `sbx-serve`.
A change to the VM itself (machine type, startup script) replaces the instance while keeping the
same persistent disk (`/var/lib/sbx`).

## Example GCP-native `config.toml`

A profile on GCP needs no AWS credentials at all: secrets come from GCP Secret Manager, shared
state from Cloud Firestore (or `"file"` on the persistent disk when only the control plane writes
it), and session/run archives from Google Cloud Storage:

```toml
default_profile = "work"

[defaults.secrets]
provider = "gcp"
project = "my-gcp-project"

[defaults.state]
provider = "gcp"
project = "my-gcp-project"
database = "sbx-state"
# or single-control-plane SQLite on the persistent disk:
# provider = "file"
# path = "/var/lib/sbx/state.db"

[defaults.knowledge]
backend = "gcs"
bucket = "my-sbx-knowledge"
project = "my-gcp-project"

[defaults.auth]
provider = "oidc"
issuer = "https://accounts.google.com"
client_id = "your-oidc-client-id"
allow_domain = "example.com"
admins = ["ada@example.com"]

[profiles.work.modal]
secret = "team-modal-token"   # Secret Manager secret holding {"token_id":"...","token_secret":"..."}
environment = "dev"

[profiles.work.ssh]
enabled = true

[profiles.work.sandbox]
repo = "acme/app"

[profiles.work.gateway]
enabled = true
domain = "sbx.example.com"
client_id = "your-gateway-oidc-client-id"
```

When using Firestore (`[state] provider = "gcp"`), create the database once before deploying or
with the VM's service account role `roles/datastore.user`:

```sh
sbx state setup -p work
```

Pass the needed secrets, buckets and roles at deploy time:

```sh
SBX_CONTROL_CONFIG=../../team/config.toml \
SBX_CONTROL_DOMAIN=sbx.example.com \
SBX_CONTROL_WILDCARD=true \
SBX_CONTROL_READ_SECRETS=team-modal-token \
SBX_CONTROL_BUCKETS=my-sbx-knowledge \
SBX_CONTROL_ROLES=roles/datastore.user \
bun alchemy deploy --stage sbx
```

## DNS

- **With Cloud DNS (`SBX_CONTROL_DNS_ZONE`):** name an existing public Cloud DNS zone in the same
  project and the stack creates the `A` record for `domain`, plus `*.domain` and the DNS
  authorization `CNAME` record when `SBX_CONTROL_WILDCARD=true`.
- **With external DNS:** point an `A` record for `domain` (and `*.domain` when using
  `SBX_CONTROL_WILDCARD=true`) at the `ip` output. With `SBX_CONTROL_WILDCARD=true`, also add the
  `CNAME` record printed in `dnsValidation` (`name` -> `data`) so Certificate Manager can issue the
  wildcard certificate.

Google-managed certificates typically provision within 10-30 minutes after DNS resolves to the
load balancer's `ip`.

## Operator SSH (IAP)

The VM has no public IP. Operators reach it through Identity-Aware Proxy using the `ssh` output:

```sh
gcloud compute ssh <instance> --zone <zone> --tunnel-through-iap
```

On the VM, `sbx` runs as the `sbx` service user with the control plane's own configuration and
state (`sbx doctor`, `sudo journalctl -u sbx-serve`).

## Databases (PostgreSQL / Cloud SQL)

To store telemetry and `"sql"` session search indexes in PostgreSQL instead of SQLite on the
persistent disk, pass `SBX_TELEMETRY_DATABASE_URL` / `SBX_SESSIONS_DATABASE_URL` or keep the URL
in GCP Secret Manager and pass:

```sh
SBX_CONTROL_ENV="SBX_SESSIONS_DATABASE_SECRET=projects/my-gcp-project/secrets/sbx-sessions-db,SBX_TELEMETRY_DATABASE_SECRET=projects/my-gcp-project/secrets/sbx-telemetry-db"
```

Include those secrets in `SBX_CONTROL_READ_SECRETS` so the VM's service account can access them.

## Destroy

```sh
bun alchemy destroy --stage sbx
```

Sandboxes stay in Firestore/the sandbox provider; nobody reaches them through this control plane any
more.
