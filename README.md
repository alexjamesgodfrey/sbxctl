# sbxctl

Sleepable cloud dev sandboxes that show up in T3 Code and Rex ([sbxctl.dev](https://sbxctl.dev)). The
command is `sbxctl`, with `sbx` installed alongside as a short alias; the examples use `sbx`. Credentials live at the network edge,
not in the sandbox. Nothing goes into your project repos: a workspace is just a name plus a git URL.

```
T3 Code / Rex.app (your devices) ── Tailscale HTTPS ──► <prefix><name>.<tailnet>.ts.net
                                                        Modal sandbox (gVisor)
                                                          t3 serve · rex · claude · codex · repo
                                                          sees only placeholder credentials
   GitHub   ◄── Modal egress policy adds the token ───────┤
   AWS      ◄── edge sidecar re-signs SigV4 ──────────────┤  (role assumed via Modal OIDC; no stored keys)
   models   ◄── your model proxy, via `tailscale serve` ◄──┘  (over the tailnet; the policy is the gate)

broker host (e.g. your Mac):  sbx CLI, state, Modal credentials, `sbx reap` every minute
model host (always on):       your model proxy (e.g. CLIProxyAPI), so agents keep model access
                              while the broker host is closed
```

The broker host is wherever you run `sbx`; it should be the Mac running T3 Code and Rex.app if you want
automatic pairing. The model host can be the same machine.

## Profiles

A **profile** is one work context (for example `work` and `personal`). Every workspace belongs to exactly
one, and everything that touches credentials or the network comes from it:

| Per profile | Where it lives |
| --- | --- |
| Modal workspace + environment | `[profiles.P.modal] profile/environment` (a `~/.modal.toml` profile) |
| AWS role | `sbx aws-setup -p P --aws-profile X`: Modal OIDC provider + `sbx-<modal profile>-<env>` role in that account |
| GitHub token, edge CA | Modal Secrets in that profile's Modal workspace (`sbx secret github -p P`, `sbx init -p P`) |
| Tailnet tag, hostnames, Rex label | `tag:P-sandbox`, `P-<name>` (overridable in `[profiles.P.tailscale]`) |
| Setup scripts | `~/.config/sbx/profiles/P/setup.sh`, and one per repo in `profiles/P/repos/<repo>/setup.sh` (optional) |
| Repo panes | `[profiles.P.repo.<repo>] panes` (optional) |
| Model proxy, sizing, runtime and Docker, agents, nvim, git author, Rex | shared `[defaults.*]`, overridable per profile |

Config lives in `~/.config/sbx/config.toml` (see [examples/config.toml](examples/config.toml)); every
option and its default is in [sbxctl/config.py](sbxctl/config.py). Layering: built-in defaults ← `[defaults.*]`
← `[profiles.P.*]`. `sbx profile show -p P` prints the merged result.

Commands on an existing workspace use its own profile; new ones use `-p P`, else `default_profile`. One
process serves one profile (Modal's SDK binds its profile at import), so `sbx reap` runs a subprocess per
profile.

Isolation between profiles comes from the tailnet policy: each profile's tag is granted only the model
proxy's port, so sandboxes of different profiles can't reach each other or your machines.

## Lifecycle

| command | what happens |
| --- | --- |
| `sbx up NAME [-p P] [--repo URL] [--branch B]` | first time: build/boot, join the tailnet, clone, start T3 and Rex, pair with T3 Code and add the host to Rex.app |
| `sbx up NAME` | wake from the latest snapshot (≈15–30 s): same address, same pairing, all threads. Right after a sleep it first waits for the old sandbox to finish stopping (up to ≈40 s on the VM runtime) |
| `sbx sleep NAME` | archive thread transcripts to the broker, stop the repo panes, T3, Rex and Docker cleanly, snapshot the filesystem, stop (≈10–15 s) |
| automatic | `sbx reap` sleeps workspaces idle for `idle_minutes` (30) or near Modal's 24 h limit |
| `sbx rm NAME [more…]` | refuses while T3 still lists threads (`--force` to override); copies transcripts, deletes sandbox, snapshots, tailnet devices and Rex host |
| `sbx ls / pair / logs / run NAME -- cmd / setup NAME` | inspect, re-pair, run commands, re-run the setup script |

Snapshots are kept with no TTL (Modal's default is 30 days); the two newest per workspace are kept.
Transcripts of every sleep and rm are kept on the broker at `~/.local/state/sbx/archive/<name>/`.

While the broker host is asleep the reaper doesn't run: idle workspaces stay awake (and billed) until it
wakes. Modal stops any sandbox after 24 h; if that happens before a `sleep`, changes since the last
snapshot are lost. T3 Code has no API to remove a saved connection, so after `sbx rm` remove it in
T3 → Settings → Connections.

## First boot

A new workspace opens ready to use (`[welcome]`, on by default):
- **Rex session named after the workspace:** the enabled agents stacked on the left (Codex above Claude),
  each sent `prompt`; nvim in the repo fills the right half, with any [repo panes](#repo-panes) under it.
- **T3:** a "Hello from Claude" and/or "Hello from Codex" thread, each sent `prompt`
  (`claude_model`, `codex_model`).
- **Repos:** `[workspace] repo` is the main repo when `sbx up NAME` has no `--repo`; `repos` are cloned
  next to it into `/work/<name>`, through the profile's GitHub token, and each becomes a T3 project.
- `IS_SANDBOX=1` lets Claude run T3's full-access mode as root.

## Agents

`[agents] claude` / `codex` turn an agent on or off per profile. Off removes its CLI from the sandbox,
disables its T3 provider and Rex pane, and skips its credentials; turning it back on restores it on the
next boot. `[models] codex_auth = "api-key"` sends Codex straight to api.openai.com with a key stored as
Modal Secret `sbx-openai` (`sbx secret openai -p P`), added at the egress; the default `"gateway"` uses the
model proxy like Claude.

## Setup scripts

Scripts on the broker host that sbx runs as root inside a workspace on **every boot**, after the repos, the
tailnets, Docker and T3 are up, and before the first-boot welcome and the repo panes:

1. the profile's, `~/.config/sbx/profiles/<profile>/setup.sh`, in `/root`
   (see [examples/setup.sh](examples/setup.sh));
2. then one per repo the workspace has, `~/.config/sbx/profiles/<profile>/repos/<repo>/setup.sh`, in
   `/work/<repo>` (see [examples/repo-setup.sh](examples/repo-setup.sh)). `<repo>` is the repo's directory
   name: the last part of its URL.

Use the repo script for what that codebase needs to be ready to work in: toolchains, dependency installs,
files it expects. Installs survive sleep and wake, so write each step to be skipped once done.

The workspace is usable meanwhile, and a failing script stops neither the workspace nor the scripts after
it. Output goes to `/var/log/sbx-setup.log` and the last result to `/var/lib/sbx/setup-status`. The `SBX_*`
settings (`SBX_NAME`, `SBX_WORKDIR`, `SBX_REPO`, …) are available. Agents don't read shell profiles, so
put tools on the default `PATH` (`/usr/local/bin`) rather than exporting one.

- Apply an edit to a running workspace without restarting it: `sbx setup <name>`.
- `sbx doctor -p <profile>` lists the scripts a profile has.

## Repo panes

Long-running commands a repo needs while you work on it, such as a dev server, each in its own Rex pane:

```toml
[profiles.P.repo.app]             # "app" is the repo's directory name under /work
panes = [{ label = "dev", command = "./dev.sh" }]
```

A pane is a shell in `/work/<repo>`, in the workspace's Rex session under nvim, with the command typed in.
So you can Ctrl-C it and run it again by hand. sbx starts the panes on every boot, after the setup scripts:
Rex restores panes as plain shells after a wake, so the command is typed again (a pane that is already
running something is left alone). Before a sleep, sbx sends each pane Ctrl-C and waits for it to exit.

## Docker and the VM runtime

```toml
[profiles.P.sandbox]
docker = true        # also selects runtime = "vm"
```

Modal's default runtime (gVisor) can't run Docker. `runtime = "vm"` gives the workspace a full virtual
machine with its own kernel, at the same price, and `docker = true` adds Docker Engine with the buildx and
compose plugins. dockerd starts on every boot. Images, volumes and containers live in the snapshot; before
a sleep sbx stops the running containers and dockerd cleanly, and on wake it starts those containers again.

- **Existing workspaces** pick the setting up on their next wake: they move to the VM runtime and install
  Docker then.
- **Inside a container** the edge isn't set up. Ordinary internet access works. For the hosts whose
  credentials are added at the egress (GitHub, and OpenAI in api-key mode), give the container the
  sandbox's CA bundle, e.g. `-v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro`.
  AWS calls from inside a container are not signed; make them from the sandbox itself.
- **Private registries on AWS:** `aws ecr get-login-password | docker login …` and `docker pull` work as
  they are.

## SSH to hosts on a second tailnet

A profile can also join a second tailnet (for example a company tailnet) through a second userspace
tailscaled, used only for SSH (`[profiles.P.extra_tailnet]`: `tailnet`, `tag`, `oauth_file`, and `ssh`
entries `{alias, host, user}`). Each entry becomes `Host <alias>` in the sandbox's `~/.ssh/config`, so
`ssh <alias>` logs in to that host through Tailscale SSH. The tailnet identity is the credential, so no
key exists anywhere; that tailnet's policy decides which hosts and users the tag may reach. If its OAuth
file is missing, sbx skips it with a warning and the sandbox joins on its next wake.

## T3 pairing

`sbx up` opens the `t3code://pair` link. T3 always asks "Add the backend at …?" and has no API or setting
to skip it. With `[t3] auto_confirm` (on by default), sbx clicks Confirm through macOS accessibility, only
in a prompt that names that workspace's exact origin. This needs Accessibility permission for the app
running sbx; without it, you confirm by hand. After confirming, sbx waits for T3's session to appear in
the sandbox and pairs once more if it doesn't.

## Rex

Every workspace also runs a [Rex](https://www.superlogical.com/rex) server. Each boot starts it in the
sandbox, and Tailscale Serve publishes it at `https://<prefix><name>.<tailnet>.ts.net:8443`. Tailscale
identifies who is calling and Rex admits only identified tailnet users. Rex saves its sessions when the
workspace sleeps and restores them on wake.

Rex.app shows only the hosts in its own list. That list lives in its preferences (`RexSync.servers`), and
the app mirrors it into the Rex home; `rex hosts add` writes only the home and is never imported into the
app. So `sbx up` writes the app's list directly, using the same record shape as "Add Remote Host…". The
app only rereads that list at launch, so sbx quits Rex.app, writes the record and relaunches it in the
background; terminals keep running in Rex's servers. `sbx rm` removes the record the same way.
`[rex] app_relaunch = false` writes the list without relaunching. This relies on Rex.app's private
preferences, which a Rex update could change.

## How credentials stay out

- **GitHub**: Modal's `_experimental_outbound_policy` replaces the `Authorization` header on HTTPS
  requests to `*.github.com` and `raw.githubusercontent.com`. The token is a Modal Secret, resolved
  outside the container. `git` and `gh` work with no credential helper.
- **AWS**: a sidecar container (`sbxctl/edge/edge.py`) assumes the profile's role with its Modal OIDC token
  (no stored keys). In the main container `libnss_sbx` (`sbxctl/assets/nss_sbx.c`) resolves
  `*.amazonaws.com` to the sidecar, which terminates TLS with a CA that only the sandbox trusts. The CA is
  name-constrained to `amazonaws.com`. The sidecar discards the placeholder signature and re-signs with
  the real credentials. The re-signer is tested against botocore (`tests/test_sigv4.py`).
  Only requests signed with the placeholder key are re-signed. A request signed with a real key (for
  example credentials a program got from `sts:AssumeRole`, or a URL presigned by AWS such as an ECR layer
  download) passes through untouched.
  Statically linked Go binaries skip NSS, so common endpoints for the region are also listed in
  `/etc/hosts`. Anything that bypasses both reaches AWS with placeholder keys and fails.
  Not supported yet: presigned URLs made inside the sandbox, and S3's signed streaming uploads.
- **OpenAI (optional)**: with `codex_auth = "api-key"`, the egress policy adds the key to requests to
  api.openai.com.
- **Models**: your model proxy (any Anthropic/OpenAI-compatible endpoint, such as CLIProxyAPI) is
  published on a tailnet port (8318) with `tailscale serve`. Agents send the token `sbx-placeholder`,
  which the proxy accepts; the tailnet policy, which lets sandboxes reach only that port, is what
  keeps everyone else out. The proxy's upstream logins stay on its host.

## Setup

On the broker host: install with `uv tool install --editable .`, which puts both `sbxctl` and `sbx` on
your PATH (or run `uv run sbx`), and have a Modal
profile in `~/.modal.toml` for each profile's Modal workspace.

### 1. Config
Copy [examples/config.toml](examples/config.toml) to `~/.config/sbx/config.toml` and fill in your tailnet,
model proxy URL and profiles.

### 2. Tailnet policy
In the Tailscale admin console (Access controls → JSON editor), make sure there's no allow-all rule that
would also cover the sandbox tags, then add for each profile P (and the model host's name):
```jsonc
"tagOwners": { "tag:P-sandbox": ["autogroup:admin"] },
"grants": [
  // You and devices shared with you: unchanged.
  { "src": ["autogroup:member", "autogroup:shared"], "dst": ["*"], "ip": ["*"] },
  // Sandboxes: the model proxy, nothing else.
  { "src": ["tag:P-sandbox"], "dst": ["<model-host>"], "ip": ["tcp:8318"] },
],
"tests": [
  { "src": "tag:P-sandbox", "accept": ["<model-host>:8318"], "deny": ["<model-host>:22", "<broker-host>:22"] },
],
```
(`tests` can only name hosts aliases or IPs, so add `hosts` entries for the machines you test against.)

Then create an OAuth client (Settings → Trust credentials → OAuth) with **Keys → Auth Keys: Write** and
**Devices → Core: Write**, both scoped to the profiles' tags, and save it on the broker host as
`~/.config/sbx/tailscale-oauth.json` = `{"client_id": "...", "client_secret": "..."}`, mode 600. One
client can cover several profiles' tags, or a profile can use its own via `[profiles.P.tailscale] oauth_file`.

### 3. Per profile
```sh
sbx init -p P                                   # edge CA; the key lives only in P's Modal workspace
sbx secret github -p P < token                  # then [profiles.P.github] enabled = true
sbx aws-setup -p P --aws-profile <aws-profile>  # OIDC provider + role; prints the [profiles.P.aws] block
sbx secret openai -p P < key                    # only for codex_auth = "api-key"
sbx doctor -p P                                 # repeat until it says ready
```
`sbx secret github -p P --from-profile Q` copies a token another profile already has.

The AWS role trusts any container in that Modal workspace, environment and app `sbx` (the OIDC token's
`sub` is `modal:workspace_id:<id>:environment_name:<env>:app_name:sbx:sandbox_id:…`), and the session name
is the workspace, so CloudTrail shows which workspace did what. Attach only the permissions agents need.
Fallback without OIDC: a dedicated IAM user's keys via `sbx secret aws -p P --aws-profile <that user>`, with `role_arn = ""`.

### 4. Model host
On the always-on machine running your model proxy (listening on 127.0.0.1, here port 8317): add
`sbx-placeholder` to the client keys it accepts, make sure its management API is off or needs its own
secret (requests through `tailscale serve` arrive from 127.0.0.1), publish it with
`tailscale serve --bg --https=8318 http://127.0.0.1:8317`, and point `[defaults.models]` at
`https://<model-host>.<tailnet>.ts.net:8318`.

### 5. Reaper
Run `sbx reap` every minute on the broker host, e.g. a launchd agent (`~/Library/LaunchAgents/dev.sbx.reap.plist`
with `ProgramArguments` = `[<path to sbx>, "reap"]`, `StartInterval` 60, output to
`~/.local/state/sbx/reap.log`).

## Testing

See [TESTING.md](TESTING.md).

## Development

`uv run --with pytest --with botocore python -m pytest tests/` · `experiments/` holds throwaway probes of
Modal behaviour. Test without Tailscale: `network.mode = "tunnel"` plus
`tunnel_allow_cidrs = ["<your ip>/32"]`.
