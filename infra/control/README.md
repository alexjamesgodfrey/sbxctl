# The recommended AWS setup for a control plane

A control plane is an `sbx` that runs where a team's credentials are (`sbx serve`), so that the
people who use the team's profile need only a sign-in: it makes, wakes and removes their sandboxes
as them. sbxctl never makes the place it runs in. This is that part: an
[Alchemy](https://alchemy.run) stack that makes it once per team. sbxctl does not depend on it:
`sbx serve` runs on any machine that is always on, and [what it needs](#what-it-needs) is the
whole contract.

Written against Alchemy 2.0.0-beta.88, which is a beta: expect to adjust it when Alchemy changes.

## What it makes

- **One EC2 instance** (`t4g.medium`, Amazon Linux 2023) in a private subnet, running `sbx serve`
  as a service, with the profile's configuration. It has no address on the internet and no ssh.
  It also has Docker and `kubectl`, for a profile whose provider builds images or talks to a
  cluster, and a data disk of its own.
- **A role** for it, with the policies you name: what the profile's provider does in the account.
- **A CloudFront distribution**, which is the HTTPS address. It reaches the instance inside the
  VPC (a VPC origin), by way of a small network load balancer there, so that the address stays
  what it is when the instance is made anew. The security groups let nothing else in.
- **A parameter** (`/sbx-control/release`) that says which sbxctl the instance runs and with which
  configuration. The instance looks at it every minute and brings itself to it.

Nothing of it is about one sandbox provider. A profile whose sandboxes run on Modal needs the role
to read one secret; one on the nitro provider needs that stack's `usersPolicy` and an entry on the
cluster.

## In the dashboard

Open **Infrastructure** to see the release's stack. Pick a service for its role and
Alchemy resource names. **Stack inputs** shows the options used at deploy time.
It shows counts for policies, secrets, security groups and environment variables.
The diagram also shows the sign-in service and providers in your visible profiles.

The stack passes this description to `sbx serve` as `SBX_CONTROL_STACK` through the
release parameter. Leave that variable to the stack. No extra AWS permissions are
needed. The diagram describes the deployment and does no live AWS discovery.
An older release, a host outside this stack or a release without room for the
description in its 8 KiB parameter shows runtime connections alone.

## Deploy

You need Bun, AWS credentials that can make an instance, a role and a distribution, a region
(`AWS_REGION`, or your AWS profile's), and the control plane's configuration as a file.

```sh
bun install
SBX_CONTROL_CONFIG=../../team/config.toml bun alchemy plan --stage sbx     # what it would make
SBX_CONTROL_CONFIG=../../team/config.toml bun alchemy deploy --stage sbx   # about ten minutes, most of it CloudFront
```

| Input | Default | |
| --- | --- | --- |
| `SBX_CONTROL_CONFIG` | (needed) | the control plane's own `config.toml`, as a file on this machine: `[defaults.state]` (where its database is) and `[defaults.auth]` (provider, issuer, client_id), and nothing else. It holds no secret and names no person, and becomes the instance's own. Who signs in, the team's settings and the profiles are kept in that database: the first admin signs in with the setup code in its log |
| `SBX_CONTROL_SBXCTL` | `main` | which sbxctl it runs: a commit, a tag or a branch |
| `SBX_CONTROL_SBXCTL_REPO` | upstream sbxctl | Git repository to fetch the revision from |
| `SBX_CONTROL_BUN` | `1.4.4` | version of Bun installed at boot |
| `SBX_CONTROL_POLICIES` | none | managed policies for its role, by ARN, with commas between |
| `SBX_CONTROL_READ_SECRETS` | none | Secrets Manager secrets its role may read, by name, with commas between: what the profile's secret provider holds for a sandbox provider (a Modal token) |
| `SBX_CONTROL_ENV` | none | environment for `sbx serve`, `NAME=VALUE` with commas between: what the configuration reads from its environment. Never a secret |
| `SBX_BOARD_DIR`, `SBX_BOARD_SECRET` | `<stateDir>/board`, auto-generated `0600` file | optional SQLite storage directory (`--board-dir`) and HMAC signing key for `[board]` hosted alongside `sbx serve` under `/v1/board/<profile>` |
| `SBX_CONTROL_SUBNET`, `SBX_CONTROL_VPC` | a small network of its own, with a NAT gateway | a private subnet that has a way out, and its VPC: to run it in a network there is already. The VPC needs an internet gateway, which CloudFront asks of a VPC it reaches into |
| `SBX_CONTROL_LET_IN` | none | security groups that let the instance in on 443, the agent gateway port and admin ports 8445 and 8081, by ID with commas between. For a cluster whose address is a private one inside the VPC the instance is in (an EKS cluster with private access): the cluster's security group |
| `SBX_CONTROL_AGENT_PORT` | `8082` | TCP port for the agent gateway on those security groups. Use `0` to disable the gateway rule or `443` to share the HTTPS rule |
| `SBX_CONTROL_DOMAIN` | none: CloudFront's own name | a name of your own for its address, such as `sbx.example.com`. It needs a public Route 53 zone in the account that has the name (a subdomain delegated to it is enough): the certificate is validated there and the record made there. CloudFront's own name keeps working |
| `SBX_CONTROL_INSTANCE` | `t4g.medium` | arm64 by default: the nitro provider's nodes are, and it builds their images |
| `SBX_CONTROL_DISK_GIB` | `80` | its data disk: the images Docker builds, and what sbx notes |
| `SBX_CONTROL_NAME` | `sbx-control` | what everything is called |

It prints three things:

- `url`: give it to the profile, in the configuration everyone uses: `[profiles.P.control] url`.
  Each person then runs `sbx login` once.
- `role`: what the instance is in the account. Give it what the profile's provider asks of a
  person. For the nitro provider: add it to `SBX_USERS` and deploy that stack again.
- `instance`: `aws ssm start-session --target <instance>` is a shell on it, where `sbx` is the
  service's own (`sbx doctor`, `sudo journalctl -u sbx-serve`). It reads the control plane's profiles
  from its database, as the service's user: the commands that only read, and `sbx init`, `sbx sessions
  setup` and `sbx telemetry setup`. `default_profile` in the file picks the one meant without `-p`.
  People, profiles and settings are changed through the control plane, signed in.

A change to the configuration, to which sbxctl it runs or to its environment is a deploy of
seconds: the instance takes it up within a minute and restarts the service, which stops what it
was doing for anyone at that moment. A change to the instance itself (its type, this stack's own
setup) makes a new instance in place of the old one, which takes a few minutes during which
nobody can wake a sandbox. What is worth keeping is on the data disk, which the new instance is
given: the images Docker built. The sandboxes themselves are in the profile's state provider.

With its database in DynamoDB, the role needs these on that table: `dynamodb:GetItem`, `PutItem`,
`DeleteItem`, `ConditionCheckItem`, `Scan` and `DescribeTable`. Without `ConditionCheckItem` people sign
in and use sandboxes, and every change to a profile or a setting is refused. The nitro stack
gives them to whoever `SBX_USERS` names, from this version on: deploy it first.

While the database does not answer, the control plane goes on with what it read last until that is two
minutes old, and then signs nobody in (503) until it can read it again. It tries by itself, at most 15
seconds apart, and its log says when that began and when it was over. No schedule is acted
on while nobody can sign in. After a change made here nothing is answered until that change was read.

To take it away: `bun alchemy destroy --stage sbx`. Sandboxes stay; nobody reaches them through
it any more.

## What it needs

For a control plane made another way: a machine that is always on, with Bun, git and sbxctl; the
profile's configuration (`SBX_CONFIG_DIR`); whatever the profile's provider needs to sign in with
(a role, a key file) and the tools it uses (`docker`, `kubectl`, the `aws` CLI); `sbx serve --host
0.0.0.0 --port N` kept running; and HTTPS in front of it, with WebSockets, that passes
`Authorization` on and does not end a response that is silent for ten seconds. Only profiles with
an auth provider are served to other machines, and they must all sign people in the same way.

### Telemetry database (PostgreSQL)

Sandboxes reach the control plane themselves, as the sandbox (their own `sbx`, README "The sandbox's
own sbx"): telemetry reports and sessions. Each gets a token signed at boot with a key in
`$SBX_STATE_DIR/control/sandbox-signing.key` (made on first use; `SBX_SANDBOX_SECRET` or
`SBX_SANDBOX_SECRET_FILE` to give it), and finds the control plane at `SBX_SANDBOX_CONTROL_URL` set in
`/etc/sbx/env` (its address as sandboxes reach it, the CloudFront URL), or a profile's
`[control] sandbox_url`. Without either, sandboxes made here reach no control plane: their sessions are
stored only at sleep and wake, and telemetry stays inside them.

### Sessions database (PostgreSQL)

A profile with `[sessions] stores = ["knowledge", "sql"]` keeps an index of every session here. Give it
`SBX_SESSIONS_DATABASE_URL=postgres://...` (or `SBX_SESSIONS_DATABASE_URL_FILE`, or `sbx serve --sessions-db postgres://...`) in `/etc/sbx/env`.
With its password in Secrets Manager instead (an RDS database that keeps its own password there),
the URL holds none, and `SBX_SESSIONS_DATABASE_SECRET` names the secret: a whole URL, or JSON with
`username` and `password`, read with the instance's role (which may read it: `SBX_CONTROL_READ_SECRETS`);
`SBX_TELEMETRY_DATABASE_SECRET` does the same for telemetry;
without one it is a SQLite file, `$SBX_STATE_DIR/sessions.db`. Run `sbx sessions setup` once to
verify connectivity and create the tables and `tsvector`/GIN full-text indexes, or let `sbx serve`
create them automatically on startup. Fill a new one from the knowledge store with
`sbx sessions reindex -p PROFILE`.

When profiles enable `[telemetry]`, sandboxes send hardware and Program Status Protocol (OSC 7501)
status reports to `POST /v1/telemetry/report` using per-boot HMAC bearer tokens. To store telemetry
in PostgreSQL instead of the default local SQLite file (`$SBX_STATE_DIR/telemetry.db`), provide the
connection URL on the control plane host only (never in `config.toml`):

- Pass `SBX_TELEMETRY_DATABASE_URL=postgres://...` (or `SBX_TELEMETRY_DATABASE_URL_FILE=/path/to/url`)
  in `/etc/sbx/env` / `SBX_CONTROL_ENV` (use `_FILE` or instance secrets for credentials).
- Or pass `--telemetry-db postgres://...` directly to `sbx serve`.
- Run `sbx telemetry setup` once to verify connectivity and create tables, or let `sbx serve` create
  them automatically on startup.
