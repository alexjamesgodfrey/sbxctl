# sbxctl

Sleepable cloud dev sandboxes that show up in T3 Code and Rex ([sbxctl.dev](https://sbxctl.dev)). The
command is `sbxctl`, with `sbx` installed alongside as a short alias; the examples use `sbx`. Credentials live at the network edge,
not in the sandbox. A sandbox is a name plus a git URL; a repo can also carry a [config of its
own](#in-a-repo-one-sandbox-definition-for-everyone) that a whole team uses.

```
T3 Code / Rex.app / ssh / a browser (your devices)
   ── Tailscale HTTPS ──► <prefix><name>.<tailnet>             (network: tailscale)
   ── ssh through the provider's proxy, forwards to localhost  (network: ssh; nothing public)
                                                        Modal sandbox (gVisor, or a VM)
                                                          t3 serve · rex · claude · codex · repo
                                                          sees only placeholder credentials
   GitHub   ◄── Modal egress policy adds the token, or the edge adds each person's ──┤
   AWS      ◄── edge sidecar re-signs SigV4 ─────────────────────────────────────────┤  (role assumed via Modal OIDC)
   models   ◄── your model proxy: on the tailnet, or public with a key added at egress ┘

broker host (e.g. your Mac):  sbx (a Bun CLI), config, state, Modal credentials. It need not be on for
                              a sandbox to sleep: an idle one puts itself to sleep
model host (always on):       your model proxy (e.g. CLIProxyAPI), published on the tailnet, so agents
                              keep model access while the broker host is closed
```

The broker host is wherever you run `sbx`; it should be the Mac running T3 Code and Rex.app if you want
automatic pairing. The model host can be the same machine.

sbxctl is written in TypeScript on [Bun](https://bun.sh). Everything specific (Modal, Tailscale, GitHub,
AWS, the agents, T3, Rex) is a plugin, and you can add your own: see [docs/plugins.md](docs/plugins.md).

## Install

```sh
curl -fsSL https://sbxctl.dev/install | bash
```

On macOS or Linux, this puts `sbx` and `sbxctl` in `~/.sbx/bin` and adds that to your PATH. It is one
file with Bun inside, so nothing else is needed. `sbx update` updates it (or run the script again); `sbx update --version v0.3.0`
installs a given release, and `sbx uninstall` takes it off again (your configuration stays). The files come from this repo's [releases](https://github.com/alexjamesgodfrey/sbxctl/releases),
checked against their `SHA256SUMS` (the script is [site/install.sh](site/install.sh)). To work on
sbxctl itself, run it from a checkout instead ([Setup](#setup)).

With no configuration yet, the install then asks for one (`sbx config setup`, which you can run
any time): the file a teammate sent you, your team's [control plane](#a-control-plane) (its address:
you sign in in your browser, and its profiles are yours with nothing of the provider on your
machine), or a profile of your own on Modal, exe.dev or AWS Nitro;
which of your AWS profiles (or 1Password accounts) reads the team's credentials; and your default
profile. A teammate's file whose profile names a control plane (`[control] url`) is signed in to
right then. Each answer is a command: `sbx config import FILE` adds a teammate's
profiles to yours, `sbx login URL` signs you in to a control plane (yours to run, in a browser), `sbx profile add NAME --provider exe --ssh-key FILE` makes one of your own
(Modal when no provider is named; `N` in `sbx tui` does the same, with its plugins as boxes to check)
with Codex, Claude, LazyVim and sleep, and T3, Rex and the others only when `--plugins` names them, `sbx config aws-profile P`
names your AWS profile, once for every profile, `sbx profile default NAME`. A repo's own
`.sbxctl/config.toml` works with no checkout of the repo: when it names its repo
(`[profiles.NAME.sandbox] repo`) its sandboxes get that repo and run its `.sbxctl/setup.sh`
(`sandbox.repo_setup`); `--repo OWNER/NAME` says which when it does not.

### Shell tab completion

```sh
sbx completion setup         # auto-detects your shell (zsh, bash, fish, powershell, nushell, elvish)
```

This writes a small completion hook and adds a zero-fork `source` line to your shell's startup file
(or autoloads into Fish's completions directory), registering both `sbx` and `sbxctl`. Tab
completion covers commands, flags, profiles (including control-plane profiles from the local cache,
refreshing stale caches quietly in the background), `profile set`/`unset` setting keys with
descriptions and value choices (`true`/`false`, enums, local AWS/Modal/SSH profiles), sandboxes,
snapshots, tags, repos and git branches. To wire it up yourself, `sbx completion zsh` (or `bash`,
`fish`, `powershell`, `nushell`, `elvish`) prints the script; `sbx completion remove` takes it out
again.

## Profiles

A **profile** is one work context (for example `work` and `personal`). Every sandbox belongs to exactly
one, and everything that touches credentials or the network comes from it:

| Per profile | Where it lives |
| --- | --- |
| Sandbox provider: a Modal workspace + environment, or an exe.dev account | `[profiles.P.modal] profile/environment` (a `~/.modal.toml` profile), or `secret` (a token kept with the profile's [secret provider](#secret-providers)). Or `[profiles.P.exe] ssh_key` (see [Providers](#providers)) |
| Secret provider: where the sandbox provider's own credentials are kept, for a team | `[profiles.P.secrets] provider` (`"aws"` or `"1password"`); none needed when they are on your machine |
| State provider: where a [shared](#shared-sandboxes) profile keeps its sandboxes, for everyone | `[profiles.P.state] provider` (`"aws"` or `"cloudflare"`); none for a profile whose sandboxes are each machine's own |
| Plugins | the profile's sections in `config.toml`, or its `plugins` list in `sbxctl.config.ts` |
| AWS role | `sbx aws-setup -p P --aws-profile X`: Modal OIDC provider + role `sbx-P` in that account |
| GitHub token, OpenAI key, edge CA key | Modal Secrets in that profile's Modal environment (`sbx secret github -p P`, `sbx init -p P`); or, with [one store](#sandbox-secrets-in-one-store), AWS Secrets Manager only |
| Network | `[tailscale] enabled` (tag `tag:P-sandbox`, names `P-<name>`) or `[ssh] enabled` (host `sbx-<name>`) |
| Setup scripts, edge CA certificate | `~/.config/sbx/profiles/P/`: `setup.sh`, one per repo in `repos/<repo>/setup.sh` (optional), `edge-ca.crt` |
| Repo panes | `[profiles.P.repo.<repo>] panes` (optional) |
| Model proxy, sizing, runtime and Docker, agents, LazyVim, git author, Rex | shared defaults, overridable per profile |

Commands on an existing sandbox use its own profile; new ones use `-p P`, else the default profile.
Every command runs in one profile; `sbx ls` goes through each profile that has a sandbox awake.
Sandbox names are unique across profiles.

Isolation between profiles comes from the tailnet policy: each profile's tag is granted only the model
proxy's port, so sandboxes of different profiles can't reach each other or your machines.

## Plugins

A profile is a sandbox provider (what a sandbox runs on) plus a list of plugins. Each plugin's kind
says which question about a sandbox it answers:

- **network**: how people reach it
- **credential**: what it may use without the secret going inside
- **harness**: which coding agent runs in it
- **client**: which app on your machine it is added to
- **tool**: what is in it for people or agents to use
- **core**: sbxctl's own behaviour, written as plugins

The built-in ones:

| Plugin | Kind | What it does | `config.toml` | `sbxctl.config.ts` | Needs from the provider |
| --- | --- | --- | --- | --- | --- |
| base | core | base image, repos cloned into `/work`, setup scripts | always on; `[sandbox] repo`, `repos`, `image`, `[git]` | always on; `repo`, `repos`, `image`, `git` | |
| tailscale | network | the sandbox joins your tailnet as a tagged device, at `https://<prefix><name>.<tailnet>`; the profile's [published ports](#published-ports) are reached there too | `[tailscale] enabled = true` | `tailscale({ tailnet })` | |
| ssh | network | [plain ssh](#networks-tailscale-or-ssh) through the provider's proxy, an account per person, T3, Rex and published ports forwarded to each person's localhost; nothing public, nothing to install | `[ssh] enabled = true` | `ssh()` | `connectTokens` |
| tailscale-ssh | network | a second tailnet, only for Tailscale SSH to hosts there | `[extra_tailnet] name = "…"` | `tailscaleSsh({…})` | |
| gateway | core | the control plane serves the sandboxes' published ports in the browser to the profile's people, at `https://<sandbox>.<domain>` ([the gateway](#the-gateway)) | `[gateway] enabled = true`, `domain`, `client_id` | `gateway: { domain, clientId, auth }` | `connectTokens` (or a port-forward the control plane holds) |
| models | credential | tells the agents where your model proxy is: on the tailnet (`tailnet_forwards`), or at a public address with its key added at the egress (`key_secret`, `sbx secret models`) | `[models] anthropic_base_url`, `openai_base_url`, `tailnet_forwards`, `key_secret` | `models({…})` | with a key: `egress.headerInjection`, `secrets` |
| github | credential | your GitHub token, added to requests at the egress; or, `per_person`, each person's sandboxes as them (their `gh auth token`, added by the edge; a sandbox acts as its maker only); or, `broker`, each person as them with no token kept (the edge gets the maker's from an identity broker) | `[github] enabled = true`, `per_person`, `broker` | `github({ perPerson, broker })` | `egress.headerInjection`, `secrets`; per person: `sidecars`, `secrets` and the aws plugin; with a broker: `sidecars` and a control plane |
| aws | credential | the edge sidecar that re-signs AWS requests | `[aws] enabled = true`, `[edge]` | `aws({ roleArn })` | `sidecars`, `secrets`; with a role also `sidecars.identity` |
| egress-`<domain>` | credential | headers from a secret, set on requests to one domain | `[[egress.header]]` | `egressHeader({…})` | `egress.headerInjection` |
| codex | harness | Codex, through the model proxy or with an API key added at the egress | `[codex] enabled` (on), `model`, `auth`, `secret` | `codex({ model, auth, secret })` | with an API key: `egress.headerInjection`, `secrets` |
| claude | harness | Claude Code, through the model proxy or with an API key added at the egress | `[claude] enabled` (on), `model`, `auth`, `secret` | `claude({ model, auth, secret })` | with an API key: `egress.headerInjection`, `secrets` |
| antigravity | harness | [Google Antigravity](#antigravity): Google's own client, which T3 runs and a terminal has as `agy`. A person signs in to it themselves, inside the sandbox | `[antigravity] enabled` (on) | `antigravity()` | |
| opencode | harness | [OpenCode](#opencode), with model providers of yours whose keys are added at the egress | `[opencode] enabled = true`, `model`, `providers` | `opencode({ model, providers })` | with a provider secret: `egress.headerInjection`, `secrets` |
| mcp | tool | [MCP servers](#mcp-servers) of your own for every agent: a command, or an HTTP server whose secret headers are added at the egress | `[mcp.servers.NAME]` | `mcp({…})` | with a secret: `egress.headerInjection`, `secrets` |
| browse | tool | the agents use [a person's real browser](#the-browser), lent from that person's own machine while they are connected | `[browse] enabled = true` | `browse()` | the ssh network |
| sessions | tool | the agents' [sessions](#sessions) are kept in every store of a list (the knowledge store, a database with a full-text index), at sleep and wake and from the sandbox itself, to list, search and read after the sandbox is gone, from outside and from inside | `[sessions] enabled = true`, `stores`, `push_seconds`, `in_sandbox`, `[knowledge] backend`, `bucket`, `volume` | `sessions({ stores })` | |
| board | tool | cross-agent message board (`@vercel/board`) alongside the control plane: private-by-default ad-hoc & member-scoped channels, public shared channels, threads, tasks, mention wake-ups, `vb` CLI, and `board` MCP server | `[board] enabled = true`, `url`, `secret`, `can`, `channels`, `wake_on_inbox` | `board({ can, channels, wakeOnInbox })` | with external `secret`: `egress.headerInjection`, `secrets` |
| image | tool | [images built once](#images-built-ahead-of-time): a base image of your own, and an image with the repo cloned and its setup run, for new sandboxes to start from | `[image] enabled = true`, `base`, `prebuilt` | `image({ base, prebuilt })` | for `sbx image build` and `bake`: `images` |
| coauthors | tool | a commit made by the sandbox's shared account [names the people connected](#co-authors) at that moment, in `Co-authored-by:` trailers | `[coauthors] enabled = true` | `coauthors()` | the ssh network |
| cache | tool | [a cache that outlives sandboxes](#the-cache): a volume that keeps what package managers downloaded and bare mirrors of the repos, each person's sandboxes in a part of their own | `[cache] enabled = true`, `volume`, `mount_path`, `git_mirrors`, `pkg_caches` | `cache({…})` | `volumes` |
| docker | tool | Docker Engine with buildx and compose, on the VM runtime | `[sandbox] docker = true` | `docker()` | `runtime.vm` |
| lazyvim | tool | LazyVim: Neovim with your config, and lazygit (`lg`); the editor pane of the first-boot layout | `[editor] lazyvim` (on) | `lazyvim()` | |
| t3 | client | the T3 server, pairing with T3 Code, first-boot threads, transcripts | `[t3] enabled` (on); `app = false` leaves your T3 Code alone; `[sandbox] t3_version` | `t3({ app })` | |
| rex | client | the Rex server, the host in Rex.app, the first-boot layout, repo panes | `[rex] enabled` (on) | `rex()` | |
| t3-link | client | [linked environments](#linked-environments): T3 Code on your machine (S3 Code) is linked to each sandbox's T3 server, so its agents can work there, and sandboxes to each other on request | `[t3_link] enabled = true`, `access`, `sandboxes` | `t3Link({ access })` | the t3 plugin; S3 Code on your machine |
| codex-app | client | each sandbox as a remote connection in [the Codex desktop app](#the-codex-app) on your machine, its repos as project folders; nothing of it is in the sandbox | `[codex_app] enabled = true` | `codexApp()` | the ssh network, and the codex plugin |
| start | core | [a command the sandbox runs by itself](#a-start-command) on every wake, how it ended, and what it left: with a wake schedule, a job | `[start] command`, `timeout_minutes` | `start({ command, timeoutMinutes, store })` | |
| sleep | core | [when a sandbox sleeps](#sleeping): the rule, and the watchdog that lets it put itself to sleep | `[sleep]` (on) | `sleep()` | |
| telemetry | tool | hardware usage (CPU, memory, disk, power, network) and agents' status by the Program Status Protocol (OSC 7501, `sbx psp` inside), sampled by the sandbox's own `sbx daemon` and reported to the control plane database (PostgreSQL or SQLite) | `[telemetry] enabled = true`, `interval_seconds`, `retention_hours` | `telemetry({…})` | |
| webhooks | core | [webhooks](#webhooks) at the control plane: a service's signed request wakes a sandbox or starts a run | `[webhooks] enabled = true` | `webhooks({ verifiers })` | nothing |

A plugin that needs something the profile's provider can't do is refused by name as soon as the profile
is used; see [Providers](#providers). `sbx profile ls` shows each profile's plugins.

## Configuration

Config lives in `~/.config/sbx/`, in one of two forms. If `sbxctl.config.ts` exists it is used and
`config.toml` is ignored.

- **`config.toml`**: the built-in plugins declared as data ([examples/config.toml](examples/config.toml)),
  plus external plugin packages loaded from source links (`[profiles.P.plugins.NAME]` or `sbx plugin add SOURCE`,
  governed by lockable `[plugin_policy]`; git URLs, GitHub `owner/repo`, npm packages, tarball URLs, or local directories shipping `sbx-plugin.toml` — see [docs/plugins.md](docs/plugins.md#using-a-plugin)).
  Every section and its default is in [src/core/toml.ts](src/core/toml.ts). Layering: built-in defaults ←
  `[defaults.*]` ← `[profiles.P.*]`. The provider is Modal, exe.dev or AWS Nitro (see [Providers](#providers)).
- **`sbxctl.config.ts`**: config as code ([examples/sbxctl.config.ts](examples/sbxctl.config.ts)), which
  you need for custom providers, local Docker, or programmatic config. It needs no `package.json`:
  `import … from "sbxctl"` resolves to the sbxctl that is running. A profile has exactly the plugins you
  list; nothing is on by default. `defaults` is shared: a profile's own settings win, and its plugins are
  added after the shared ones. A plugin can be in a profile once.

The same profile both ways:

<table>
<tr><th><code>config.toml</code></th><th><code>sbxctl.config.ts</code></th></tr>
<tr><td valign="top">

```toml
default_profile = "work"

[defaults.tailscale]
enabled = true
tailnet = "example.ts.net"

[defaults.models]
anthropic_base_url = "https://model-host.example.ts.net:8318"
openai_base_url = "https://model-host.example.ts.net:8318/v1"
tailnet_forwards = ["model-host.example.ts.net:8318"]

# on unless turned off: codex, claude,
# antigravity, lazyvim, t3, rex

[profiles.work.modal]
profile = "acme"
environment = "dev"

[profiles.work.github]
enabled = true

[profiles.work.aws]
enabled = true
role_arn = "arn:aws:iam::123456789012:role/sbx-work"

[profiles.work.sandbox]
docker = true
repo = "acme/app"

[profiles.work.sleep]
idle_minutes = 45
ignore = ["pane:dev"]

[profiles.work.repo.app]
panes = [{ label = "dev", command = "./dev.sh" }]
```

</td><td valign="top">

```ts
import {
  aws, claude, codex, defineConfig, docker, github,
  lazyvim, modal, models, rex, sleep, t3, tailscale,
} from "sbxctl"

const proxy = "model-host.example.ts.net:8318"

export default defineConfig({
  defaultProfile: "work",
  defaults: {
    plugins: [
      tailscale({ tailnet: "example.ts.net" }),
      models({
        anthropicBaseUrl: `https://${proxy}`,
        openaiBaseUrl: `https://${proxy}/v1`,
        forwards: [proxy],
      }),
      codex(), claude(), lazyvim(), t3(), rex(),
    ],
  },
  profiles: {
    work: {
      provider: modal({ profile: "acme", environment: "dev" }),
      plugins: [
        github(),
        aws({ roleArn: "arn:aws:iam::123456789012:role/sbx-work" }),
        docker(),
        sleep({ idleMinutes: 45, ignore: ["pane:dev"] }),
      ],
      repo: "acme/app",
      repoPanes: { app: [{ label: "dev", command: "./dev.sh" }] },
    },
  },
})
```

</td></tr>
</table>

In `sbxctl.config.ts` the order of the list matters in two places: agents appear in the first-boot layout
in list order, and clients are introduced in list order (T3 before Rex, so its pairing prompt comes first).

Settings that belong to the profile itself rather than to a plugin:

| Setting | `config.toml` | `sbxctl.config.ts` | Default |
| --- | --- | --- | --- |
| CPU, memory | `[sandbox] cpu`, `memory` | `cpu`, `memoryMiB` | 4, 8192 MiB |
| Minutes without use before a sandbox [sleeps](#sleeping) | `[sleep] idle_minutes` (or `[sandbox] idle_minutes`) | `idleMinutes` | 30 |
| The provider's lifetime limit: how long a sandbox can stay awake at a stretch (Modal; exe.dev has none) | `[sandbox] timeout_hours` | `timeoutHours` | 24 |
| Snapshots kept per sandbox (on exe.dev a sandbox's VM is its one snapshot) | `[sandbox] keep_snapshots` | `keepSnapshots` | 2 |
| Region | `[sandbox] region` | `region` | the provider's choice |
| Runtime (`"vm"` for a full virtual machine) | `[sandbox] runtime` | `runtime` | the provider's (gVisor on Modal) |
| Commit author and clone mode in sandboxes | `[git] name`, `email`, `clone` (`"full"` \| `"thin"` \| `"blobless"`) | `git` | broker host's `git config`, `"full"` |
| First-boot welcome (each person's own) | `[welcome] enabled`, `prompt`, `threads` | `welcome` | on, `"hello world"`, threads off |
| Main repo, and repos cloned next to it | `[sandbox] repo`, `repos` (for one sandbox: `sbx up NAME --repo MAIN --repo OTHER`) | `repo`, `repos` | none |
| Repo panes | `[repo.<repo>] panes` | `repoPanes` | none |
| Image layers of the profile's own (Dockerfile commands) | `[sandbox] image` | `image` | none |
| [Published ports](#published-ports) | `[sandbox] ports` | `ports` | none |
| What differs in a [preview](#previews) | `[preview] idle_minutes`, `ports`, `wake_url`, `[preview.repo.<repo>] panes` | `preview` | nothing |
| [Shared](#shared-sandboxes) between everyone who uses the profile | `[state] provider` | `state` | no |
| What acts on [scheduled wakes](#scheduled-wakes) with nobody's machine on | `[cron] provider`, `role_arn`, `secret` | `cron` | nothing |

`sbx profile ls` lists the profiles; `sbx profile show P` prints one with its defaults filled in.

## Networks: Tailscale or SSH

A profile has one network, switched on by its section: how people reach its sandboxes.

- **Tailscale** (`[tailscale] enabled = true`): each sandbox joins your tailnet as a tagged device, and
  clients reach it at `https://<prefix><name>.<tailnet>`. The tailnet policy decides who may. Good for
  you alone, on machines that are already on your tailnet.
- **SSH** (`[ssh] enabled = true`): nothing to install and nothing public, which is what a team needs.
  Inside, sshd listens on loopback only, behind a relay that the provider's HTTPS proxy reaches with a
  connect token: a short-lived token minted by whoever holds the provider's credentials. On each person's
  machine sbx keeps:
  - **A host per sandbox**, `sbx-<name>`, in its own ssh config, included from `~/.ssh/config`. Its
    ProxyCommand mints the token and wakes the sandbox if it is asleep, so `ssh sbx-api`, editors (VS
    Code, Cursor, Zed) and `sbx ssh api` just work.
  - **A host that never wakes it**, `sbx-<name>.nowake`: the same sandbox, but a connection to it
    fails at once (exit 255) while the sandbox sleeps, instead of waking it. For anything that
    connects again by itself, an app, a script or a monitor, which would otherwise keep every
    sandbox it knows awake. `sbx ssh api --no-wake` is the same from sbx, and `SBX_SSH_NO_WAKE=1`
    in the environment of `ssh` makes any connection to `sbx-<name>` one that never wakes.
  - **An account in the sandbox** for each person, named after them (`SBX_USER`, else their login),
    with their key, their git name and email, and sudo. Accounts say who did what; they don't keep
    people apart. Everyone in the sandbox's `sbx` group can work in `/work`, whoever made a file
    there: another person, or the sandbox itself (the clone, T3 and the agents run as root).
  - **A forwarder** while the sandbox is awake (`sbx up` starts it): T3's server and Rex's are on
    `http://127.0.0.1:<port>`, the same ports every time, and each [published
    port](#published-ports) on `localhost` at its own number when that is free. An app that knows its
    own origin (`http://localhost:3010`) then works as it does on your machine. The forwarder ends
    when the sandbox sleeps; `sbx up NAME` brings it back.
  - **A lender**, when your machine lends the sandbox something ([your browser](#the-browser)): a
    second connection of its own, which puts a socket in the sandbox that leads back to your
    loopback. It ends and comes back with the sandbox like the forwarder, reconnects by itself
    after your machine was offline, and neither can take the other down.

  **From far away**, most of a short command's time is making its connection. With `[ssh]
  reuse_connections = true`, later `ssh`, `rsync` and `git` commands to `sbx-<name>` go over the
  first one's connection, which stays for a minute after the last (OpenSSH's `ControlMaster`; not on
  Windows, nor for `sbx-<name>.nowake`). `scp` uses one that is there, but never opens it. It takes effect at the next `sbx up`; sbx ends the connection
  when it puts the sandbox to sleep, removes it or makes it anew, and an idle one does not keep a
  sandbox awake. It is off by default, because ssh then behaves differently:
  - A forward (`ssh -L`) belongs to the shared connection and stays after its command ends: the same
    local port may then still lead to the earlier app. `ssh -S none -L ...` has a connection of its own.
  - `ssh -A` finds no agent when the first command had none; `-S none` helps here too.
  - When a connection can't be made, ssh ends with 255 and doesn't print sbx's reason (`sbx up NAME` does).
  - After your network changed, or your laptop slept, the next command can wait up to 40 seconds.
  - For up to a minute more you count as connected, which [co-authors](#co-authors) goes by.

  What the sandbox itself runs (its agents, T3, Rex and their panes) is shared by everyone who joins it.

## In a repo: one sandbox definition for everyone

A repo can carry its own sandbox config, so that everyone who clones it gets the same sandboxes:
`.sbxctl/config.toml` (or `.sbxctl/config.ts`) at its root, and next to it `.sbxctl/setup.sh`, the
script that prepares a sandbox for the repo. There are two ways to write one.

**For a team: a profile that stands by itself.** Everything comes from what teammates already have,
which is usually one cloud sign-in, so someone who clones the repo runs one command and has sandboxes:

```toml
# .sbxctl/config.toml
[profiles.app.state]        # the team's sandboxes, not one machine's: kept in a DynamoDB table
provider = "aws"            # (or "cloudflare"); see "Shared sandboxes" below

[profiles.app.modal]
secret = "team/dev/modal"   # the Modal token, read from the profile's secret provider
environment = "dev"

[profiles.app.secrets]      # the secret provider: AWS Secrets Manager, with each person's AWS sign-in
provider = "aws"            # or "1password"; see "Secret providers" below
region = "us-west-2"

[profiles.app.ssh]
enabled = true            # plain ssh; nothing to install, nothing public

[profiles.app.aws]
enabled = true
role_arn = "arn:aws:iam::123456789012:role/sbx-app"

[profiles.app.edge]
ca_secret = "sbx-app-edge-ca"

[profiles.app.github]
enabled = true
per_person = true         # each person's sandboxes act on GitHub as them

[profiles.app.sandbox]
docker = true
ports = [{ name = "web", port = 3000 }]

[profiles.app.repo.app]
panes = [{ label = "dev", command = "./dev.sh" }]
```

and a launcher in the repo, `./sbx`, for people with nothing installed. The config pins the sbxctl
everyone runs the repo with, `sbxctl = "<commit>"` at its top: the launcher fetches that commit and runs
it with `SBX_TRUST_REPO` set to the repo (running the repo's own script already trusts its code, so
there is no `sbx trust` step), and an installed `sbx` started in the repo runs that commit instead of
itself (`SBX_NO_PIN=1` turns that off). See [examples/repo/sbx](examples/repo/sbx) and [examples/repo/team.toml](examples/repo/team.toml). Set up once, by someone who can: the
token in the cloud secret, the AWS role (`sbx aws-setup`), the edge CA (`sbx init`) and the state table (`sbx state setup`).

**Yours only, for a repo's profile.** What is personal stays out of the repo: give the repo's profile
sections in your own `~/.config/sbx/config.toml`, which nobody else sees and which win over the repo's.
A model proxy of your own, for example:

```toml
# ~/.config/sbx/config.toml
[profiles.app.models]
anthropic_base_url = "https://my-proxy.example.com/models"
openai_base_url = "https://my-proxy.example.com/models/v1"
key_secret = "sbx-models-key-dana"   # `sbx secret models -p app < key-file`, once
```

A model proxy is only ever used in sandboxes you made, so waking a teammate's sandbox doesn't hand it
your proxy. It is kept with each sandbox you make (its addresses and the name of the key's secret; the
key itself stays with the provider), so whoever wakes one of yours later, a teammate or a
[scheduled wake](#scheduled-wakes), makes it with your proxy and not with theirs or with none. The same
goes for your OpenCode model and providers. What is kept is what you had when you last woke it yourself.
Anyone who joins one of yours uses what runs in it, though: its agents act with your proxy, as they act
on GitHub as you.

**Your AWS sign-in, once.** Which profile of the `aws` CLI you sign in with is yours and your
machine's, and the same whichever profile or repo you work in. Say it once:

```sh
sbx config aws-profile acme     # aws_profile = "acme", at the top of your config.toml
sbx config aws-profile          # which it is, and which your machine has
```

sbx then signs in to AWS with it wherever a profile names no sign-in of its own: to read a
provider's credentials (`[secrets]`), to reach the team's list of sandboxes (`[state]`), an AWS
Nitro cluster (`[nitro]`) and an S3 knowledge store (`[knowledge]`). Without it, it is the `aws`
CLI's default sign-in. A profile in another AWS account names its own (`secrets.profile`,
`state.profile`, `nitro.aws_profile`, `knowledge.aws_profile`). A repo's config cannot say it for
you.

In a **shared** profile, yours are limited to what only touches your own machine: the sandboxes are
everyone's, and whoever wakes one makes it from their configuration. Those settings are:

| Setting | What it does |
| --- | --- |
| `secrets.profile`, `secrets.account` | your sign-in at the secret provider, for this profile only: the AWS profile (when it is not the one of `sbx config aws-profile`), or the 1Password account, that reads the sandbox provider's token |
| `secrets.keep_hours` | for 1Password, which asks you to approve: how long what was read is kept on your machine (12; `0`: never) |
| `models.anthropic_base_url`, `openai_base_url`, `key_secret` | your model proxy |
| `rex.app` (`false`: leave Rex.app alone; sandboxes still run their Rex server), `rex.cli`, `rex.icon`, `rex.app_relaunch` | Rex.app here |
| `t3.app` (`false`: leave T3 Code alone, no pairing; sandboxes still run their T3 server), `t3.auto_pair`, `t3.auto_confirm` | T3 Code here |
| `codex_app.enabled` (`true`: sandboxes are added to [the Codex app](#the-codex-app)) | the Codex app here |
| `t3_link.enabled`, `t3_link.access` (`true`: T3 Code here is [linked to each sandbox](#linked-environments), at that access) | T3 Code here |
| `git.name`, `git.email` | your commit author |

Anything else of yours for a shared profile is ignored, and `sbx doctor` and `sbx profile show` say
which. In a profile that isn't shared, all of yours win — unless the repo or team config locks a
setting with `locked = [...]`:

```toml
[profiles.app]
locked = ["aws.bedrock", "models.*"]   # or ["*"] to lock every setting; additive from [defaults]
```

Anything listed in `locked` (`"section.key"`, `"section.*"`, or `"*"`) cannot be overwritten by
personal settings in your own `config.toml` or through a control plane (`sbx profile set` refuses
it, and existing overrides are ignored and noted by `sbx doctor` and `sbx profile settings`).

To see and change them without opening the file:

```sh
sbx profile settings app                  # every setting, where it comes from (default, repo, yours), * for yours to change
sbx profile set app rex.app false         # written to your config.toml, keeping the rest of it as it is
sbx profile unset app rex.app
sbx config check                          # is everything in order: a setting sbx does not know, a profile that does not resolve
```

`profile set` refuses a name that is not a setting (`Did you mean sandbox.memory?`), and keeps the file
as it was beside it. A config edited by hand has no such guard: sbx ignores a setting it does not
know, so a typo does nothing, quietly. `sbx config check` names those; `sbx profile unset` takes one
out.

In `sbx tui`, a profile has the same as **c** (settings) and **e** (turn one of your on/off settings).

**For people who have sbxctl set up: a profile that `extends` one of theirs.** The repo names a profile
each person has in `~/.config/sbx`, which holds the accounts, and adds what is the same for everyone:

```toml
# .sbxctl/config.toml
[profiles.app]
extends = "work"          # a profile of your own: it holds the accounts

[profiles.app.state]
provider = "aws"          # shared: everyone's sandboxes are kept in a DynamoDB table

[profiles.app.sandbox]
docker = true
ports = [{ name = "web", port = 3000 }]

[profiles.app.repo.app]
panes = [{ label = "dev", command = "./dev.sh" }]
```

Either way, inside the repo `sbx up mybox` makes a sandbox of profile `app`, with the repo cloned into
it (the profile's default repo is the repo it lives in). With `extends`, the split is:

| Yours, in `~/.config/sbx` | The repo's, in `.sbxctl/` |
| --- | --- |
| The provider account (your Modal profile and environment) | Which profile of yours it builds on, by name |
| The network: tailnet, tag and OAuth client | Sizing, runtime, Docker, extra image layers |
| GitHub, AWS and model access | Repos, setup, panes, published ports |
| Your own setup script and editor config | The sleep rule, previews, whether sandboxes are shared and where they are kept |

A profile that `extends` one of yours gets its provider, plugins and settings, and adds its own on top. Its
tailnet names and tag, its secrets and its role are the base profile's, so nothing has to be set up twice.
If your profile has another name than the repo expects, say so once: `sbx trust --base NAME`. To change
something of the repo's profile for yourself only, give it sections in your own `config.toml`
(`[profiles.app.sandbox] memory = 16384`); those win, wherever the profile is used from. A repo can make
one of its own profiles the default inside its checkout, never one of yours.

**Setup script.** `.sbxctl/setup.sh` runs in the repo's directory in every sandbox of the repo's
profile, on every boot, from the checkout inside the sandbox. So it follows the branch that is checked
out there: a preview of a branch runs that branch's script, as it runs that branch's code. Your own
scripts ([Setup scripts](#setup-scripts)) still run, before and after it. A repo that is merely cloned
into a sandbox of another profile runs nothing by itself, whatever it has under `.sbxctl/`.

**Trust.** A repo's config decides what runs in your sandboxes, which act with your profile's
credentials, and a `config.ts` is code that runs on your machine. sbx therefore reads one only after
`sbx trust`, run in the repo (`sbx trust --revoke` takes it back):

- A `config.toml` whose profiles all extend one of yours and set only `[sandbox]`, `[repo.*]`,
  `[preview]`, `[sleep]`, `[welcome]`, `[antigravity]`, `[codex]` and `[claude] enabled` and `model` is
  trusted once, for the clone and its worktrees. It can change freely within that: none of it reaches your accounts.
  (`[cache]` is not on that list: its volume is where one sandbox leaves things for the next, so a
  repo's config that sets it is trusted only as it is.) Which of your
  profiles it builds on is part of what you agreed to, since that is whose credentials its sandboxes
  act with: if it comes to name another one, or brings a new profile, sbx asks again.
- Anything else is trusted as it is: a `config.ts`, or a `config.toml` that brings its own provider,
  credentials, egress rules, network or `[state]` (where everyone's sandboxes are kept is read and
  written with your sign-in, so a table somewhere else would hand them out). When a file under `.sbxctl/` changes, or a file that a
  `config.ts` imports by relative path from elsewhere in the repo, sbx stops and asks again. (Packages
  it imports by name are not looked at.)
- A config with a link in it (`.sbxctl` itself, or anything under it) is never trusted: what a link
  points at can change without the config looking any different.

In a repo whose config you haven't trusted, commands stop and say so; `SBX_REPO=off` runs one without it.
Profiles of the repos you trust work from any directory, which is how `sbx ls` and `sbx up NAME` find
them. `SBX_TRUST=1` trusts whatever config is there, for machines that only ever see one repo, such as CI.
`SBX_TRUST_REPO=<the repo's root>` trusts that one repo's config only: what a repo's own launcher sets.

In `.sbxctl/config.ts` the same profile is `defineConfig({ profiles: { app: { extends: "work", state:
awsState(), plugins: [docker()], ports: [...] } } })`; a plugin with the id of one of the base's replaces it. A
`config.toml` can only build on a profile that is itself in a `config.toml`.
See [examples/repo](examples/repo).

### Shared sandboxes

A profile with a **state provider** keeps its sandboxes there, and each machine's state file is its copy.
Everyone who uses the profile then sees the same sandboxes:

```
$ sbx ls
NAME      PROFILE  STATUS  SINCE        BY     REPO
api       app      awake   12-03 09:14  dana   https://github.com/acme/app
pr-812    app      asleep  12-02 18:40  ci     https://github.com/acme/app  (preview of feat/search)
```

`sbx up api` wakes a sandbox whoever made it, or finds it awake; `sbx up api --pair` adds it to your
T3 Code and Rex. Two people changing the same sandbox at once are served one after the other, and the
second is told who is at it (`api is busy: dana is waking it`). `sbx rm` removes it for everyone. A
command that is held up for more than twenty minutes (a laptop that slept in the middle) loses its turn
to whoever comes next, and stops when it comes back instead of carrying on over them.

What a teammate needs: for a profile that stands by itself, what it reads its accounts with (an AWS
sign-in, say) and the launcher; for one that extends, access to the same provider account, the network
and a profile of their own; and a way into the state provider (below). What they share by using it: the credentials of that account's environment.
Sandboxes act with the AWS role stored there and, unless GitHub is `per_person`, with the GitHub token
stored there, so for a team those should be a team's, not one person's. With `per_person`, each person's
token is kept as a secret in that environment, which everyone who can use it could read, and a
sandbox acts as its maker: someone let in to another's sandbox has no GitHub there (and no AWS, with
a role per person), since everyone in a sandbox has sudo and nothing there tells people apart.

#### State providers

Where the sandboxes are kept is a store of its own, apart from the sandbox provider, so that any
provider can be shared and the list doesn't depend on the compute. A profile has one or none:

```toml
[profiles.app.state]
provider = "aws"            # a DynamoDB table, with each person's AWS sign-in
# table = "sbx-state"
# region = ""               # "": [secrets] region when the secret provider is AWS, else us-west-2
# profile = ""              # yours: the AWS profile to use, when it isn't the one you sign in with everywhere (`sbx config aws-profile`)
```

```toml
[profiles.app.state]
provider = "cloudflare"     # a D1 database, through Cloudflare's API
account_id = "0123abcd…"
# database = "sbx-state"
secret = "team/cloudflare"  # a secret of the profile's secret provider, with the field api_token
```

| `[state] provider` | Kept in | Reached with | Made by `sbx state setup` |
| --- | --- | --- | --- |
| `"aws"` | a DynamoDB table (on demand: a team's sandboxes cost nothing to speak of) | your AWS sign-in, the same one the AWS secret provider reads with | the table, with the key `k` |
| `"cloudflare"` | a D1 database, table `sbx_state` | an API token with "D1: Edit" on the account, kept with the profile's secret provider: nobody needs anything of Cloudflare's on their machine | the database and its table |

Someone allowed to makes the store once: `sbx state setup -p app`. After that `sbx doctor -p app` says
whether this machine reaches it. A store has to answer every read with every write made before it, and
write a key only when it is absent, at once for everyone: the lock that serves two people one after the
other is made of that. That is why Cloudflare's is D1 and not Workers KV, which has no such write and can
show what was there up to a minute before. Another store is an object with five functions, in a profile
written as code ([docs/plugins.md](docs/plugins.md#writing-a-state-provider)):

```ts
import { awsSecrets, cloudflareState, defineConfig, modal } from "sbxctl"

const secrets = awsSecrets({ region: "us-west-2" })
export default defineConfig({ profiles: { app: {
  provider: modal({ secret: { from: secrets, name: "team/dev/modal" } }),
  state: cloudflareState({ accountId: "0123abcd…", token: { from: secrets, name: "team/cloudflare" } }),
} } })
```

**Moving a profile to a state provider**, or to another one: every machine that has a copy of a sandbox
puts it into the new store the next time it runs `sbx`, so nothing anyone has seen is lost. A sandbox no
machine has a copy of (one made by CI, say) is not carried over; remove those first, or let CI make them
again. `shared = true`, which was how a profile was shared before (in the sandbox provider's own store),
is refused with what to write instead.

sbx rewrites an entry nobody has touched for two days, and a machine that finds a sandbox of its own copy
missing from the store puts it back: only `sbx rm` forgets a sandbox.

### A control plane

Sharing a profile as above gives everyone the same sandboxes, and with them the same cloud account:
each person signs in to the provider themselves, and so could read every secret kept there, each
other's GitHub tokens among them. A **control plane** takes that away. It is an `sbx` that runs
where the team's credentials are (`sbx serve`), and people's machines hold only a sign-in to it:

```
your machine:  sbx up api          the control plane:  sbx up api, as you, with the profile's provider
               ssh sbx-api                             a way in to api's ssh, for you
               T3, Rex, your ports                     (nothing: that is your machine's half)
```

```toml
# config.toml on the control plane: where what it keeps is, and how people sign in. Nothing else.
[defaults.state]
provider = "aws"                      # a DynamoDB table; or "cloudflare", or "file" with a path (SQLite)
region = "us-east-1"

[defaults.auth]
provider = "oidc"
issuer = "https://auth.example.com"   # your company's sign-in: any OpenID Connect issuer
client_id = "sbx"                     # a public client there, with the device authorization grant
```

It starts with no one. Its log has a setup code, and whoever signs in with it is the first admin:
`pbpaste | sbx login https://sbx.example.com --setup-code-stdin`, or on its dashboard's sign-in page. From
there on people are added on it, and nothing on your machine but the sign-in is needed:

```
$ sbx login https://sbx.example.com
sbx: to sign in, open https://auth.example.com/device?user_code=WDJB-MJHT
sbx: signed in to https://sbx.example.com as ada (ada@example.com)
$ sbx up api                          # as before; no AWS, no Modal token, no kubectl on this machine
$ ssh sbx-api                         # your own key, as before
```

What changes with it:

- **A person needs nothing of the provider.** The control plane makes, wakes, puts to sleep and
  removes sandboxes with the profile as it has it. A person's machine keeps its own half: its ssh
  host entry and key, its forwards, T3 Code and Rex. `sbx ls`, `sbx up`, `sbx sleep` and `sbx rm`
  work as they did; `inspect`, `activity`, `logs`, `run`, `setup`, `plan`, `wake`, `tag`, `cron status` and
  `doctor` run on the control plane and print here.
- **Who you are is who signed in.** An issuer signs in anyone it knows; who of them are people here is
  kept on the control plane, in its database, and in no file. A person is one entry: their name in
  sandboxes (what stands before the `@` of their email, unless they are given another), every email
  they sign in with, and whether they are an admin. `sbx team ls` lists them, and an admin changes
  them, there or on the dashboard's Team page:

  | | |
  | --- | --- |
  | `sbx team add EMAIL [--name NAME] [--admin]` | someone new |
  | `sbx team email add NAME EMAIL`, `sbx team email rm EMAIL` | another email of someone who is there; one they no longer have |
  | `sbx team change NAME --admin`, `--not-admin` | an admin, or no longer one |
  | `sbx team rm NAME` | taken off: none of their emails signs in, and what of theirs outlives a sign-in (a sandbox's edge token) is no longer honoured. The connections this control plane carries for them end; one that goes straight to the provider (`POST /v1/connect` gave its token) lasts until that token expires |
  | `sbx team domain example.com`, `--off` | everyone at the domain joins when they first sign in, as no admin |
  | `sbx team merge NAME --into NAME` | two entries that are one person |

  An email is one person's at most, a name is never given to someone else once it was someone's, and
  there is always an admin: the last can't be taken off. Being taken off is of the emails that person had:
  with a team domain set, someone who has another address there, verified at the issuer, can join again
  by it, as someone new and no admin, with none of what was theirs (close the domain, or take that one off
  too). What is open is ended when its person is taken off or the profile is not open to them any more:
  their browser's sessions, and the connections this control plane carries. One that goes straight to the
  provider's own proxy (Modal, exe.dev) lives as long as its token there. If no admin can sign in all the same (their
  emails are gone, say), whoever runs the control plane says who is one, on its machine and as its
  service's user: `sbx team recover EMAIL`.
- **Two people who are one can be merged.** `sbx team merge ada-l --into ada` makes every email of
  `ada-l` sign in as `ada`, and gives `ada` what was theirs under the old name: their sandboxes
  (asleep; each renames the old account in it, home and all, on its next boot), their own settings,
  secrets and sessions, the board scopes and profiles they made, and the settings that name them.
  The old name is kept with them (`formerly`): nobody signs in as it again, and its AWS roles go.
  `--dry-run` says what it would do; a merge that stopped half way (a sandbox that woke meanwhile)
  is finished by running it again.
- **A profile can be for some of them.** `sbx profile set api access.people '["ada", "bo"]'`, an
  admin's: anyone else is refused, and an admin who is not named may change its settings and not use
  it. Without it, a profile is everyone's.
- **Secrets are kept where only the control plane reads them.** A person keeps the ones that are
  theirs: what a plugin keeps for each person (your GitHub token, with `[github] per_person`), and
  any under `p.<your name>.`. What is the team's (`sbx secret github`, `sbx secret openai`) only an
  admin keeps. Nobody reads a secret back, and the sidecar that holds them at a sandbox's edge is
  not reachable from a person's machine. Inside one sandbox people are still not kept apart: use
  separate sandboxes for that.
- **All of them in one store, if you like** ([below](#sandbox-secrets-in-one-store)).
- **Settings change on the control plane, with no file edited and nothing deployed.** `sbx profile
  set NAME SECTION.KEY VALUE` keeps what is a person's own (their model proxy, their apps, their
  commit author) for them alone; anything else is the profile's, for everyone, and its maker's or an
  admin's to change: `sbx profile set app sandbox.cpu 8`, `sbx profile set app codex.enabled false`;
  `unset` gives the team's value back. `--team` sets one of the settings that are otherwise each
  person's own for everyone (`--team git.name ...`: the default for those who set none). The layers,
  each over the last: built in, the team's settings (`sbx team set`, below), the profile's, a
  person's own. `sbx profile settings NAME` says which each value comes from, and `sbx profile
  history NAME` lists every change, newest first, with who made it. Which credentials and secrets a
  profile uses, and the addresses one is sent to, only an admin sets; how people sign in and where
  things are kept is in the control plane's own file alone.
- **Profiles and people are made on it, too.** `sbx profile add api --control --repo acme/api`
  makes a profile for everyone signed in to the control plane, on the team's settings (its
  provider, credentials and plugins) with what is given over them, kept in `[defaults.state]`:
  nothing is deployed, and every machine signed in to it has the profile from its next command.
  `--like web` starts from another profile, `--set SECTION.KEY=VALUE` and `--settings FILE` (TOML
  or JSON) give its settings. Anyone signed in makes one; what names credentials or a secret, or
  who may use it, only an admin. Its maker and the admins change it with `sbx profile set` and
  remove it with `sbx profile rm`. Programs have the
  same as HTTP: `/v1/profiles` (GET, POST), `/v1/profiles/NAME` (GET, PATCH, DELETE),
  `/v1/profiles/NAME/history`, `/v1/team` (GET, POST), `/v1/team/NAME` (PUT, DELETE),
  `/v1/team/NAME/emails` (POST), `/v1/team/emails/EMAIL` (DELETE) and `/v1/team/NAME/merge` (POST), each
  answering with what the command prints.
- **And the team's settings.** What every profile on it is on (its provider and credentials,
  sandbox defaults, where things are kept) is kept on the control plane too: `sbx team settings`,
  and for an admin `sbx team set SECTION.KEY VALUE`, `sbx team unset` and `sbx team history`
  (`/v1/team/settings`, also on the dashboard's Team page). Its own file says only where all of it
  is kept (`[defaults.state]`) and how people sign in (`[defaults.auth]` provider, issuer and
  client_id), and it does not start with more. A new one starts from that alone, and its first admin
  sets them with `sbx team set`.
  With `aws_roles.scopes` set there, the control plane makes each person of the team their own AWS
  roles (`<path><person>.<scope>`, only that person's tokens trusted), under the path, identity
  provider and permissions boundary its deployment gives it (`SBX_AWS_ROLES_PATH`,
  `SBX_AWS_ROLES_PROVIDER_ARN`, `SBX_AWS_ROLES_BOUNDARY`), and takes away those of people taken off.
- **ssh goes where the provider's way in is.** `ssh sbx-api` asks the control plane for a way in. On
  Modal and exe.dev that is a token for the provider's own proxy, and the connection goes there
  straight from your machine. On AWS Nitro there is no such proxy, so the control plane carries the
  connection itself. Either way it is ssh end to end, with your key: the control plane cannot read
  it. When a client of a connection it carries reads more slowly than the sandbox sends, up to 16 MB
  waits for it, and past that the sandbox's side is held back until the client caught up. On Nitro
  that can't be done yet: there the connection is closed with code 1013 once 24 MB waits. The WebSockets of
  [the gateway](#the-gateway) are held to the same.
- **Schedules need no cron.** The control plane acts on the [scheduled wakes](#scheduled-wakes) of the
  shared profiles it serves that have no cron provider of their own, every minute: for each person who made a sandbox with a
  schedule, it runs `sbx wake --due` as them, so a sandbox it wakes comes up as its maker's (their
  GitHub sign-in, their model proxy, their own settings). `sbx cron status` says so, and when it
  last ran.
- **[Webhooks](#webhooks) arrive at it.** A service's signed request wakes a sandbox or starts a run,
  as whoever made the webhook.
- Not through a control plane yet: `sbx preview BRANCH` (use `sbx up NAME --branch B`), and what
  sets up the team's cloud account (`sbx state setup`, `sbx cron setup`, `sbx init`), which whoever
  holds the credentials does where they are: `SBX_CONTROL=off sbx ...` uses the profile without its
  control plane.

**Running one.** `sbx serve --host 0.0.0.0 --port 8321`, on a machine that is always on and has the
configuration above and what its providers sign in with, behind HTTPS. Only one with a sign-in
(`[defaults.auth]`) is served to other machines. It adds nothing of its own: a request is one sbx command, run
as a process of its own as the person who signed in, and answered with what it printed, so the
control plane always does exactly what that sbx does. [infra/control](infra/control/README.md) is the
recommended setup on AWS (one small EC2 instance behind CloudFront); nothing in it is about one
provider, and a profile whose sandboxes run on Modal needs none of the rest of AWS.

**In the browser.** Start the server with `--dashboard` or set `SBX_DASHBOARD=1`. Open
`/dashboard` on its HTTPS address. Sign in through [the gateway](#the-gateway). On a server
without a gateway, set `SBX_DASHBOARD_ORIGIN=https://sbx.example.com` to use the issuer's
device flow on that host. Only use the code your own browser shows you. A local server with
no sign-in keeps its monitor. A dashboard read token cannot edit profiles or manage the team.

Sandboxes opens first. Infrastructure shows an AWS reference diagram. Configuration shows
where each value came from and who can edit it. Click your avatar for your overrides.
Repositories includes additional checkouts and their branches. Team lets an admin grant
access and copy an invitation. Changes take effect on this control plane immediately.
Set `SBX_DASHBOARD_LABEL` to distinguish environments. Otherwise the header shows the host.
Set `[defaults.tags]` or `[profiles.NAME.tags]` (such as `team = "infra"`, `project = "web"`) to apply
default tags to new sandboxes and display them on the dashboard (`sbx tag NAME ...` overrides per
sandbox, `""` clears an inherited default, and `SBX_DASHBOARD_TEAM` still acts as a fallback for
`team`); team charts and filters stay hidden when no sandboxes have a team.

The dashboard ships with the server. The footer links to the running version. For admins
the server checks GitHub for a newer release at most once an hour. To update, install the
release on the server and restart it. On the AWS stack, change `SBX_CONTROL_SBXCTL` to
a release tag or commit and redeploy. Restarting ends browser sessions and can interrupt
in-flight commands. Refresh and sign in again. For UI development, see the
[preview instructions](scripts/dashboard/README.md).

**For programs.** `sbx serve` without `[auth]`, on loopback (the default), is the same thing for
your own machine: whoever reaches it is you, and every command runs as you would run it. An app
drives sbx through it without spawning it:

| | |
| --- | --- |
| `GET /v1` | what it is, the profiles it serves, how to sign in |
| `GET /v1/commands` | every command, with its options and where it runs |
| `POST /v1/call` | one command, answered at its end: `{ "command": "up", "args": ["api"], "options": { "repo": "acme/app", "json": true } }` (or `"argv": [...]`) gives `{ exit, stdout, stderr, document }`, `document` being what `--json` printed |
| `POST /v1/run` | the same, answered as it runs: a line of JSON for each piece it prints (`{"out": ...}`, `{"err": ...}`) and one for how it ended (`{"exit": 0}`). For a command that prints a lot: the command does not wait for its reader, and what a slow one has not read yet waits on the control plane's disk |
| `POST /v1/connect`, `POST /v1/secret`, `GET /v1/me` | a way in to a port of a running sandbox; keep or look for a provider secret; who you are |

A request to a team's control plane carries the issuer's ID token as `Authorization: Bearer`
(`SBX_TOKEN` gives `sbx` one in place of `sbx login`, for a script). `GET /v1/openapi.json` is the
whole REST API as an OpenAPI 3.1 document.

**As an MCP server.** Everything above is also an MCP server, at `/mcp`: Claude, ChatGPT, Codex
or any MCP client uses the control plane with nothing of sbx on its machine. Each command, each
resource of the API and each route of a profile's board is an operation, and each operation is a
tool of its own (`sbx profile ls` is `profile_ls`), with its input and output schema and what it
does (read-only, destructive, idempotent).

The tools are made for a client that calls them from code (Claude Code's code mode, a client that
types each tool from its schemas, an agent's script) as much as for a model reading them:

- **Every answer is in its tool's declared shape** (`outputSchema`), checked before it is sent. A
  client that holds the schema fails a call whose answer differs, so one that would is the error
  `answer_shape` instead, which names the difference and still carries the data.
- **Lists come in pages, the same way everywhere:** `limit` (50, at most 100), `cursor` and
  `filter` (every word, ignoring case) in, one page with `nextCursor` (null at the end) out.
- **An answer past 100,000 characters** has its longest strings cut, each with a mark that says so,
  and keeps its shape.

`/mcp?mode=code`, asked for, is **code mode** on the server, for a client without code of its own:
two tools, about a thousand tokens. `search` finds operations and gives each as a TypeScript
signature; `execute` runs a short JavaScript program that calls them (`await sbx.up({ name: "api"
})`) in QuickJS, with no network, files or timers.

Each call runs as the person signed in, exactly as the same command or route would. It speaks
MCP 2026-07-28 (each request stands alone, `server/discover`, the `Mcp-Method` and `Mcp-Name`
headers) and the earlier versions that start with `initialize`, on the same endpoint, and keeps no
session: any instance answers any request. A long call (a sandbox woken) is a stream that shows
what it is doing.

On a team's control plane, an MCP client signs the person in by itself: the control plane is an
OAuth 2.1 server for its own MCP endpoint (`/.well-known/oauth-protected-resource/mcp`,
`/.well-known/oauth-authorization-server`). A client says who it is with a Client ID Metadata
Document or registers (`/oauth/register`); the person signs in in the browser with the profile's
own sign-in (through `[gateway] domain` and `client_id`, the same sign-in the gateway and
the dashboard use, whether or not the gateway is on), is asked whether the app may act for them,
and the app gets a token for the MCP endpoint alone (an hour), with a refresh token that changes
each time it is used. Scopes: `sbx:read`, and `sbx:write` for anything that changes something. Who
may is the profile's people, checked again on every call. A program already signed in to the
issuer exchanges that sign-in for a token at `/oauth/token` (RFC 8693) without a browser.

```sh
claude mcp add --transport http sbx https://sbx.example.com/mcp      # Claude Code: it signs you in
# ChatGPT: Settings → Apps → Create, with https://sbx.example.com/mcp and OAuth
```

On your own machine, `sbx serve` (loopback, no `[auth]`) is an MCP server for you with no sign-in,
and only for pages on this machine: `claude mcp add --transport http sbx http://127.0.0.1:8321/mcp`.

**A program as a caller.** A workflow has no email to be let in by. An issuer that signs in
programs is named as one more issuer, with the name everything it signs for goes by. An admin gives it to
the profile it is for, `sbx profile add jobs --control --settings jobs.toml`:

```toml
[[auth.also]]
issuer = "https://token.actions.githubusercontent.com"     # GitHub Actions
audience = "https://sbx.example.com"                       # what the workflow asks its token for
person = "ci"                                              # its name in sbx: no email, never an admin

[auth.also.require]                          # which of the issuer's programs: it signs for anyone's
repository = "acme/app"
ref = "refs/heads/main"
```

A token of that issuer that carries every `require` claim is `ci`: it makes, wakes and runs
commands in the profile's sandboxes like any person of the profile, keeps no team secret, and
has no secrets of its own unless someone keeps them under its name. `require` has to name a
claim, and the name may not be a person's. Say it in the profiles a program is for, not in
`[defaults]`: whoever can run that workflow can then run commands in every sandbox of the
profile. In a GitHub workflow (`permissions: id-token: write`), each command gets a token of its
own, since they last minutes:

```sh
token() { curl -sSf -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://sbx.example.com" | jq -r .value; }
token | sbx login https://sbx.example.com --token-stdin    # once: the control plane hands over its profiles
SBX_TOKEN=$(token) sbx up nightly -p jobs --no-open --json
```


### Sandbox secrets in one store

Without it, each of a profile's providers keeps its own copy of every secret its sandboxes use (a
person's GitHub token, `p.<person>.NAME`, a header rule's secret, the edge's CA) and gives it to the
sandbox's edge itself: a Modal secret in the profile's Modal environment, an AWS secret
`sbx/secret/NAME` for Nitro. Anyone who can read the provider's secrets can read them, and each
has several copies. With the one store they are kept once, in AWS Secrets Manager, and nowhere else:

```toml
[profiles.app.sandbox_secrets]
store = "aws"          # "": each provider keeps its own copy, as before
region = ""            # "": [secrets] region, else us-west-2
prefix = "sbx/store/"  # each secret is sbx/store/NAME; the control plane's role may use these, and need no other
```

- **Only the control plane reads or writes it.** `sbx secret set`, `sbx secret github`, `sbx init`
  and the rest keep their secret there, through the control plane; no provider is given a copy.
- **The edge fetches what its sandbox needs** when it starts, from the control plane
  (`POST /v1/sandbox/secrets`), with a token of its own that the control plane signed when it made
  the sandbox's spec and that names those secrets, each the maker's own or the team's. It keeps
  them in memory only, never in the sandbox, a file or a log, and fetches them again every few
  minutes and when a service refuses what it added, so that a rotated one is used. A fetch that
  fails is tried again soon (at start, for two minutes, after which the edge stops and says why:
  it serves nothing without its CA), and a request that needs a secret it lacks is told why. It
  fetches over https only (`control.sandbox_url`), or from a control plane on the machine itself.
  The edge CA is the store's: `sbx init` makes one only when the store has none, and
  `--rotate-ca` keeps every name the store's one signed for; awake sandboxes keep the old CA
  until they sleep. The headers of
  rules with a secret (GitHub's token for the profile, `[[egress.header]]`, a model key) are added
  by the edge itself, so the edge's CA must sign for their hosts: `sbx doctor` says when to
  `sbx init --rotate-ca`. On AWS Nitro the node proxy does the same.
- **A sandbox acts as its maker only.** On every fetch the control plane checks the edge's token,
  that the sandbox is still there, awake or waking, and that the token is its current boot's (each
  wake records its boot before the instance is made, and every way a sandbox stops clears it: an
  earlier boot's token, a removed sandbox's of the same name or a given-up wake's is refused), that
  each secret is one its spec named, the maker's
  own or the team's and never another person's, and that the maker may still use the profile. A
  sandbox made for a delegator is given none of a person's. Someone let in to another's sandbox is
  given nothing of their own there, and the edge tells them to use a sandbox of their own.
- **GitHub per person with fine-grained tokens.** With `[github] per_person`, each person keeps a
  fine-grained personal access token (`pbpaste | sbx github token --stdin -p app`): only the
  repos and permissions they chose (Contents, Pull requests and Issues read and write, Workflows if
  they change them, Metadata read), and an expiry. A classic token or `gh auth token`'s is refused,
  saying how to make one. Nothing of a person's machine is read. `sbx doctor` says when theirs runs
  out, and the edge logs it as GitHub says so.
- **GitHub with no token kept.** With `[github] broker = { token_endpoint, audience }`, no GitHub
  token is kept anywhere: each person links their GitHub account at an identity broker once, and
  the edge gets the maker's token there for each sandbox ([GitHub from an identity
  broker](#github-from-an-identity-broker)).
- **Turning it on.** Fill the store first, `sbx secret migrate -p app --keep-copies` (which copies
  and leaves the providers' copies), then `sbx profile set app sandbox_secrets.store aws`: a sandbox
  made or woken with the store on and empty would have no edge CA.
- **Moving what the providers kept.** `sbx secret migrate -p app --dry-run` says what it would move:
  each provider's copy of a person's own secret or one the profile's sandboxes use. Without
  `--dry-run` (an admin) it puts each in the store (keeping the store's value where it has one)
  and takes the provider's copy away; anything else a provider keeps is left alone. Run it again
  and it finds nothing. A person's GitHub token that is not a fine-grained one is not kept: they
  keep a new one. It is refused while another profile uses the same provider without the store,
  whose sandboxes still read those copies; `--keep-copies` copies them into the store meanwhile and
  leaves the providers' copies, for a profile turned on before the others.

### Published ports

`ports` are what people open from outside a sandbox: a dev server, a preview.

```toml
[profiles.app.sandbox]
ports = [{ name = "web", port = 3000 }, { name = "api", port = 8080, serve = false, local = 8000 }]
```

On a tailnet each is reached at `https://<sandbox's name>.<tailnet>:<port>`, by whoever the tailnet
policy lets in. sbx maps that address to the app's port on the sandbox's loopback: the same number, or
`local` when the app listens on another. With `serve = false` the app publishes the port itself
(`tailscale serve`) and sbx only knows where it is. `sbx url NAME` prints the addresses, programs inside
find them as `SBX_URL_<NAME>` (and `SBX_URL` for the sandbox), and a connection to the app behind a
port counts as use. Over [ssh](#networks-tailscale-or-ssh) each port is forwarded to your own
`localhost`, at the same number when that is free there; `local` and `serve` work the same way.

### The gateway

With `[gateway]` on, a profile's control plane serves its sandboxes' published ports in the browser, so
a phone or a teammate opens a dev server with nothing on their machine: `https://<sandbox>.<domain>` is
the sandbox's first port, `https://<sandbox>--<port>.<domain>` the others. Opening one signs the browser
in at the profile's issuer, and whoever may use the profile (everyone on the team, or its `access.people`) gets in: **turning it on shares
every sandbox's published ports with all of the profile's people**, not only with whoever made the
sandbox. A sleeping sandbox is woken by opening its address. It is off unless a profile turns it on.

```toml
[profiles.app.gateway]
enabled = true
domain = "sbx.example.com"        # the control plane's own name; *.sbx.example.com points at it too
client_id = "sbx-control"         # a public client at [auth] issuer, redirect https://sbx.example.com/v1/auth/callback

[profiles.app.sandbox]
# enter: run once per browser, as root in the main repo; the browser goes to the last address it prints
ports = [{ name = "web", port = 5733, enter = "./scripts/pairing-link.sh" }]
```

The app is shown each request as if it were opened on the sandbox's loopback (Host and Origin are
`http://127.0.0.1:<port>`, and its redirects to there come back to the gateway's address), so a dev
server that only takes `localhost` works as it is. The gateway's own cookies never reach the app, and a
request that says it comes from another site, another sandbox's address among them, is refused, as is
one another site's page makes without being opened there (an image, a script). The app learns who
opened it from the header `X-Sbx-User`, JSON such as `{"person": "ada", "email": "ada@example.com"}`,
the same on every provider; the provider's own identity headers (Modal's `x-verified-user-data`,
exe.dev's `X-Exedev-*`), which name the account that owns the sandbox, are taken out.

Inside the sandbox the gateway has a port of its own, 9933, on the sandbox's address, where the
provider's proxy arrives; from there each request goes on to its app on loopback. That port takes
only the gateway's requests, which carry a secret of the sandbox's own, and reaches only published
ports, so nothing else on the provider's network gets in through it. No app may publish 9933. The app
may listen on loopback or on every address at its own port, and a connection through the gateway
counts as use of the port. A sandbox started by an older sbx gets this when it next wakes.
An upload goes on to the app as it comes, up to 5 GB (128 MB on the nitro provider, and
where nobody signs in: a public profile); larger ones are refused with 413.
A profile without a control plane may have `[gateway] enabled` (one shared with a control plane, say):
there it does nothing.
`/__sbx/enter` runs `enter` again, `/__sbx/sign-out` signs the browser out. `sbx url NAME` lists the
gateway's addresses too. It needs a provider with connect tokens (Modal, exe.dev) or one the control
plane can port-forward to (the nitro provider).

### Previews

A preview is a sandbox for one branch, to look at the running app: the same as any other,
at that branch's head.

```sh
sbx preview                 # the branch you are on, as it is on the remote
sbx preview feat/search     # another one
sbx preview --comment       # and say where it is on the branch's pull request
```

It is called `pr-<number>` when the branch has an open pull request (looked up with `gh`), else
`br-<branch>`. Running `sbx preview` again brings it to the branch's head: it is put to sleep and woken
on the new code, which runs the setup script and the panes again; anything changed in it by hand is put
aside with `git stash`. `sbx preview ls` lists them and `sbx preview rm NAME…` or `sbx preview rm
--closed` (those whose pull request was merged or closed) removes them.

A preview is not added to T3 Code or Rex and starts no first-boot agents; `sbx up NAME --pair` joins it
when something needs fixing in place. `[preview]` holds what differs from the profile's other sandboxes:
a shorter `idle_minutes`, its own `ports`, and panes of its own per repo (`[preview.repo.<repo>] panes`),
for an app that is started differently for reviewers.

A preview sleeps like any sandbox and keeps its state, so many can exist at little cost. A sleeping one
does not answer by itself: `sbx up NAME` wakes it, as does `sbx preview` on the branch, or a link through
the doorman:

**The doorman.** `sbx doorman` is a small web server for a machine that is always on. `GET /NAME` wakes
the sandbox if it is asleep, shows a page that waits, and then sends the browser on to its first
published port (`/NAME/PORT` for another, `/` for a list). It can do nothing but wake. It listens on
loopback, port 8320; publish it to the people who may wake sandboxes, e.g. `tailscale serve --bg
--https=8320 http://127.0.0.1:8320`. With `[preview] wake_url = "https://<that host>:8320"` in the
profile, `sbx preview` prints that link and puts it first in the pull request comment. The machine needs
what any broker host has: the configuration, the provider's credentials, and for a repo's profile a
trusted checkout of the repo.

For previews made by CI see [examples/repo/preview.yml](examples/repo/preview.yml): a workflow on a
machine with the same profile makes one per pull request, comments its address and removes it when the
pull request closes.

## Lifecycle and commands

A sandbox lasts from `sbx up` to `sbx rm`: its name, repo, address and snapshots stay. What runs at the
provider while it is awake is its **instance** (a Modal Sandbox, a Docker container). A sandbox is awake
while it has a running instance; sleeping snapshots the filesystem and stops the instance, and every wake
starts a new one from the latest snapshot.

| command | what happens |
| --- | --- |
| `sbx up NAME [-p P] [--repo URL]... [--branch B] [--clone full\|thin\|blobless] [--provider X] [--tag KEY=VALUE] [--wait-setup] [--no-start]` | first time: build/boot, join the tailnet, clone, start T3 and Rex, pair with T3 Code and add the host to Rex.app. `--repo` more than once: the first is the main repo, the others (`REPO#BRANCH` for a branch of their own) are cloned next to it in `/work` and kept on the sandbox for every wake. `--clone`: `full` (default: depth-1 then unshallowed in background), `thin` (depth-1 single-branch without background unshallowing, fetching history/tags/branches lazily via `git` or `sbx git fetch`), or `blobless` (target branch history with historical blobs fetched on demand). `--provider`: which of the profile's [providers](#providers) it is made on, for a profile with several. `--tag` (as often as needed): a tag to set on it, as `sbx tag` does. `--wait-setup`: wait for setup scripts to finish (and fail if one exits non-zero). `--no-start`: do not run the profile's [start command](#a-start-command) on this boot |
| `sbx up NAME` | wake from the latest snapshot (≈15–30 s): same address, same pairing, all threads. Right after a sleep it first waits for its previous instance to finish stopping (≈30 s on the VM runtime). `--pair` pairs it with T3 Code again; `--no-open` prints links instead of opening apps |
| `sbx sleep NAME [--until TIME]` | archive thread transcripts to the broker, stop T3, the repo panes, Rex, Docker and Tailscale cleanly, snapshot the filesystem, stop (≈10–15 s). `--until`: wake again by itself then, once |
| `sbx wake NAME [--cron "…"] [--at TIME] [--tz ZONE] [--off] [--json]` | when it [wakes by itself](#scheduled-wakes): on a cron line, once at a time, or (`--off`) never. Without those: its schedule; without NAME: every schedule. `sbx wake --due` wakes what is due now, and is what a cron runs every minute |
| `sbx repos NAME [--add REPO[#BRANCH]]... [--rm REPO]... [--json]` | the repos next to its main one: without options, list them; `--add` keeps one on it (cloned at once when it is awake, else on its next wake), `--rm` takes one of its own away (no longer cloned; its checkout stays in `/work`). Wakes nothing |
| `sbx tag NAME [KEY=VALUE...] [--rm KEY] [--json]` | note something on it as tags: any keys, any values (`sbx tag api team=search ticket=ENG-812`). Sets the ones given, takes away each `--rm KEY` and leaves the rest; without either, prints its tags. `sbx ls` shows them, `sbx ls --json` has them as `tags`, and `sbx ls --tag team=search` (or `--tag team`, for any value) lists only the sandboxes that have it. In a [shared profile](#shared-sandboxes) they are kept with the sandbox, for everyone |
| `sbx webhook add\|change\|ls\|deliveries\|test\|rm [--json]` | [webhooks](#webhooks): an address on the control plane that wakes a sandbox, or starts a run, when a service sends to it |
| `sbx cron setup\|status\|rm [--json]` | the profile's [cron provider](#scheduled-wakes): what runs `sbx wake --due` every minute with nobody's machine on |
| `sbx activity NAME [--json]` | what is in use in a running sandbox (each agent, T3, each terminal) and whether it would sleep now |
| `sbx inspect NAME [--json]` | what runs in a running sandbox: the boot's state, the last setup run, T3's threads, Docker containers (the TUI's `i`) |
| `sbx url NAME [--json]` | where a running sandbox and its [published ports](#published-ports) are reached |
| `sbx preview [BRANCH] [--name N] [--pair] [--comment]` | a [preview](#previews) of a branch, made or brought to the branch's head. `sbx preview ls`, `sbx preview rm NAME…`, `sbx preview rm --closed` |
| `sbx state setup [--json]` | make the store a [shared](#state-providers) profile keeps its sandboxes in, once: by someone allowed to |
| `sbx trust [--base PROFILE] [--revoke]` | use the [config of the repo](#in-a-repo-one-sandbox-definition-for-everyone) you are in on this machine |
| `sbx doorman [--port N]` | serve links that wake a sandbox when opened and send the browser on to it (see [Previews](#previews)) |
| `sbx secret set NAME [--team]`, `sbx secret has NAME [--team]`, `sbx secret rm NAME [--team]` | keep a secret of your own with each of the profile's providers, since a sandbox reads its secrets where it runs (`KEY=VALUE` lines on stdin; `--provider P`: that one alone), or with `--team` one for everyone; say whether it is kept; take it away (on AWS, Secrets Manager holds it 7 days, and `secret set` brings it back). A setting names yours `p.{person}.NAME`: in each sandbox, the secret of whoever made it |
| `sbx login [URL] [--token-stdin] [--setup-code-stdin] [--no-open]`, `sbx logout [URL]`, `sbx whoami [URL]` | sign in to a profile's [control plane](#a-control-plane), forget the sign-in, say who it takes you to be |
| `sbx serve [--host H] [--port N] [--telemetry-db URL] [--sessions-db URL] [--board-dir DIR]` | sbx's commands and agent board over HTTP: for programs on this machine, as a team's [control plane](#a-control-plane), and for [sandboxes' own sbx](#the-sandboxs-own-sbx) |
| `sbx board status\|channels\|read\|post\|reply\|tasks\|actors\|grants\|inbox [--json]` | read, post (brand-new channels are private unless `--public`), scope channels to member sandboxes, and follow channels/inboxes on the profile's cross-agent message board (`[board] enabled = true`) |
| `sbx rm NAME [MORE…]` | refuses while T3 still lists unarchived threads, or when it can't check because the sandbox is asleep (`--force` to override), and while the provider can't say whether it runs (`--forget` takes it off the list anyway, and leaves what runs there); copies transcripts, deletes its running instance, its snapshots (`--keep-snapshot` keeps them), tailnet devices and the Rex host. Several names must be of one profile |
| `sbx ls [--local] [--json]` | every sandbox of every profile: profile, status, since when, who made it, repo, and which provider it is on once a profile has several. Reads the state provider of shared profiles first, and records the sandboxes that [went to sleep by themselves](#sleeping); `--local` shows what this machine last saw |
| `sbx pair NAME [--no-open]` | add it to this machine's apps again: T3 Code's pairing, Rex.app's host list. A teammate runs this (or `sbx up NAME`) to get a shared sandbox into their own apps |
| `sbx logs NAME [-n LINES]` | the boot log (with the time each boot step took), T3's and tailscaled's |
| `sbx run NAME [--cwd DIR] [--timeout SECONDS] [--stdin] -- COMMAND…` | run a command in a sandbox, streaming stdout; a single quoted argument is run as a shell command line |
| `sbx setup NAME` | upload the setup scripts as they are now and run them |
| `sbx plan NAME [-p P] [--repo URL] [--provider X] [--json]` | what the sandbox would be made of. Creates and mints nothing; works for names that don't exist yet |
| `sbx tui` | a [terminal UI](#terminal-ui) over these commands |
| `sbx profile ls`, `sbx profile show P`, `sbx doctor [-p P] [--provider X]` | the profiles; one resolved; is a profile ready (on each of its providers, or on one) |
| `sbx config path`, `sbx config check` | where the configuration and the state are; is the configuration in order (settings sbx does not know, profiles that do not resolve), without touching anything |
| `sbx config aws-profile [NAME] [--unset]` | your AWS sign-in on this machine, once for every profile: the `aws` CLI profile sbx uses wherever a profile names none of its own. Without `NAME`: which it is |
| `sbx commands`, `sbx version` | every command, with the ones the profile's plugins add; which sbxctl this is |
| `sbx external` | the commands of the profile's external plugins, each run as `sbx external NAME ...` (through a control plane: there) |
| `sbx skill show`, `sbx skill setup`, `sbx skill status`, `sbx skill remove` | the guide for [coding agents](#from-a-coding-agent), and its skill in each agent on this machine |

Every command that reads something prints it as JSON with `--json`, and `up`, `sleep`, `rm`, `preview`
and `profile set` print their result that way too. Progress is on stderr and the result on stdout; a
failure exits 1 with its reason as the last line on stderr, and a command or an option that does not
exist exits 2. `sbx COMMAND --help` says how one command is used.

Plugins add commands of their own, in the profiles that have them: `sbx secret github`, `sbx secret openai`,
`sbx init`, `sbx aws-setup`, `sbx secret aws` (see [Setup](#3-per-profile)), `sbx browse …` (see [The
browser](#the-browser)). `-p P` can go before or after the command.

`sbx plan` prints the result of putting a profile's plugins together:

```
$ sbx plan api -p work
api (profile work, Modal acme/dev)
  4 CPU, 8192 MiB, runtime vm, up to 24 h
  image: python:3.12-slim-trixie + base, node, cli-tools, tailscale, t3, codex, claude, lazyvim, rex, aws-nss, docker
  environment: ANTHROPIC_AUTH_TOKEN, ANTHROPIC_BASE_URL, AWS_ACCESS_KEY_ID, …
  egress headers added for: github.com, api.github.com, uploads.github.com, raw.githubusercontent.com
  sidecars: edge (512 MiB, own identity)
  boot steps: 10-aws 20-tailscale 30-docker 60-repos 65-claude 66-codex 70-rex 80-t3
  after ready: 08-lazyvim 10-setup 20-rex-welcome 25-t3-welcome 30-rex-panes
  before sleep: 10-t3 20-rex-panes 30-rex 40-docker 50-tailscale
  one-shot values minted at boot: TS_AUTHKEY
```

`--json` has everything: each image layer's commands, every environment value (settings and
placeholders, never a credential) and the files uploaded for a boot.

Snapshots are kept with no TTL (Modal's default is 30 days); the two newest per sandbox are kept.
Transcripts of every sleep and rm are kept on the broker at `~/.local/state/sbx/archive/<name>/`.
Only threads that changed since the last time are read again; `.saved.json` there remembers which, and
without it all are read.
Sandbox state is one SQLite file, `~/.local/state/sbx/state.db`.

The broker host can be asleep or off: an idle sandbox [puts itself to sleep](#sleeping). Modal stops
any instance after 24 h and snapshots it as it does, so the next `sbx up` still starts from where
it was. T3 Code has no API to remove a saved connection, so after
`sbx rm` remove it in T3 → Settings → Connections.

### Sleeping

A sandbox sleeps when nothing in it has been used for `idle_minutes` (30). It decides that
itself: a watchdog inside it checks once a minute, stops everything cleanly and ends its instance, and the
provider snapshots the filesystem as it exits. No other machine has to be on for that. The broker learns
of it the next time it looks: `sbx up NAME` wakes the sandbox from the snapshot it left, and `sbx ls`
(or a refresh in `sbx tui`) records it as asleep (`NAME went to sleep by itself`).

What counts as use is reported by the plugins, each under a name; `sbx activity NAME` shows them:

```
$ sbx activity api
api, awake 42m
  t3          in use
  pane:dev    3m ago
  claude      12m ago
  codex       2h 05m ago
  tty:6       40m ago
stays awake: in use (t3)
```

| Source | In use when |
| --- | --- |
| `claude`, `codex`, `opencode` | the agent writes to a session's transcript (OpenCode: its database), whoever started it (T3, a terminal, a script) |
| `antigravity` | it writes to a conversation, in T3 or at a terminal |
| `t3` | a thread is running or has background tasks; otherwise, when a thread last changed |
| `pane:<label>` | that Rex pane is typed into or prints something: an agent working in it, a dev server logging requests. The editor's pane (`pane:nvim`) only when it is typed into: an editor redraws by itself |
| `tty:<N>` | the same for any other terminal (T3's, tmux) |
| `load` | with `load` set: the 5-minute load average is at least that |
| your own names | with `keep_awake`: your command exits 0 |

The rule is the `sleep` plugin's, and so are its settings:

| `[sleep]` | `sleep({…})` | |
| --- | --- | --- |
| `idle_minutes = 30` | `idleMinutes` | minutes without use before it sleeps. Waking a sandbox counts as using it |
| `ignore = ["pane:dev"]` | `ignore` | sources that don't count, e.g. a dev server that logs all day. A trailing `*` matches any ending: `"tty:*"`, `"pane:*"` |
| `load = 1.5` | `load` | stay awake while the load average is at least this, for builds and jobs nothing else notices. 0 (the default) is off |
| `keep_awake = [{ name = "training", command = "pgrep -f train.py" }]` | `keepAwake` | conditions of your own: awake while the command exits 0 |
| `check_seconds = 60` | `checkSeconds` | how often the watchdog checks |
| `enabled = false` | leave `sleep()` out | no idle sleep at all: only `sbx sleep` and, on Modal, the lifetime limit |

Things to know:

- It needs a provider that snapshots an instance as it exits. Modal and local Docker both do, and a
  provider has to. On exe.dev the VM is paused, which is its snapshot.
- Nothing outside the sandbox checks on it. If its watchdog stops, the sandbox stays awake, and billed,
  until the provider's lifetime limit (on exe.dev, which has none, until `sbx sleep`);
  `sbx activity NAME` and `/var/log/sbx-sleep.log` in it show why.
- The sandbox also puts itself to sleep 40 minutes before the provider's lifetime limit, busy or not. If
  it is killed at the limit anyway, the snapshot the provider takes then is still picked up. A provider
  without a limit (exe.dev) has no such sleep.
- The gVisor runtime doesn't record when a terminal is used, so there `pane:` and `tty:` sources only
  show when the terminal was opened. Agents and T3 are seen on both runtimes; on gVisor, typing in a
  terminal alone doesn't keep a sandbox awake.
- An agent run that prints nothing and writes no transcript for longer than `idle_minutes` (a long tool
  call started from a script) looks idle. `load` or a `keep_awake` command covers that.
- Thread transcripts are copied to the broker host by `sbx sleep` and `sbx rm`, not when a sandbox sleeps
  by itself.
- Inside a sandbox, `/run/sbx/sleep.sh` puts it to sleep right away, and `/var/log/sbx-sleep.log` has
  what the watchdog decided and why.

### Scheduled wakes

A sandbox can come up by itself at set times, with nobody's machine on: before the workday, for a
nightly job that runs in it, once at six tonight.

```sh
sbx wake api --cron "0 8 * * 1-5" --tz America/Los_Angeles   # weekdays at 08:00 there
sbx wake api --at +3h                                        # once, three hours from now
sbx wake api                                                 # its schedule, and when it is next
sbx wake                                                     # every sandbox that has one
sbx wake api --off                                           # only when someone wakes it, again
sbx sleep api --until +2h                                    # to sleep now, and up again in two hours
```

`--cron` is a cron line of five fields (minute, hour, day of month, month, day of week), read in
`--tz` (UTC without it). `--at` is a single time: `2026-12-08T08:00` in `--tz` or your machine's
zone, one with a zone of its own (`2026-12-08T16:00Z`), or `+90m`, `+2h`, `+3d` from now. Each
changes only what it names: `--at` keeps the cron line, and `--cron` keeps a single time still to
come.

**From inside.** A sandbox sets its own schedule with its own `sbx`, through the control plane,
which lets a sandbox do that for itself and no other: `sbx wake --at +2h`, `sbx wake --cron "0 6
* * *"`, `sbx wake --off`, and `sbx sleep --until +2h` to sleep now and carry on later (an agent
waiting on a slow review, say). Times without a zone are UTC there.

A wake only wakes. The sandbox boots as it does on `sbx up`, with its repo panes and whatever its
boot starts, and goes back to sleep by [the usual rule](#sleeping); a job for it to run then is the
profile's [start command](#a-start-command). It is woken as its maker's sandbox, whoever made the
schedule: their GitHub sign-in, their model proxy (see [Shared sandboxes](#shared-sandboxes)). One
that is awake at its time is left alone. A wake that fails is tried once and said (`sbx wake NAME`),
not tried again every minute; one that was missed by more than an hour is skipped.

**What acts on the schedules.** A sandbox that is asleep runs nothing, so it cannot wake itself. The
schedule is kept with the sandbox, and something that is always on runs this every minute:

```sh
sbx wake --due -p work     # wake the profile's sandboxes whose schedule says now
```

That can be a line in any machine's own cron. A shared profile used through a
[control plane](#a-control-plane) needs nothing more: the control plane runs it. For another
[shared](#shared-sandboxes) profile it can be the profile's **cron provider**, which needs no machine of yours:

```toml
[profiles.work.cron]
provider = "modal"                                         # a Modal function, in [modal]'s workspace
role_arn = "arn:aws:iam::123456789012:role/sbx-cron-work"  # for secrets or state in AWS
```

```sh
sbx cron setup -p work     # once, and again after the profile's config changed
sbx cron status -p work    # is it set up, and when did `sbx wake --due` last run
sbx cron rm -p work        # take it away; the schedules stay, and nothing acts on them
```

`sbx cron setup` deploys a Modal app, `sbx-cron-work`, with one function on a one-minute schedule. It
runs sbx with the profile's configuration as a person called `cron`: for a repo's profile the repo's
`.sbxctl/`, for one of your own your `config.toml` without your other profiles. Setting it up needs
Modal's `modal` command on the machine that does it (`pip install modal`); nothing else does. It costs
a few seconds of a small container a minute.

It signs in as itself, never as you:

- The Modal token it reads the way a teammate's machine does, from the profile's secret provider
  (`[modal] secret`). A profile whose token is a `profile` in one machine's `~/.modal.toml` is refused.
- For secrets or state in AWS, `role_arn` is a role it takes with its Modal identity. The role needs to
  read the secret that holds the Modal token and to read and write the state table, and nothing else;
  `sbx cron setup` prints who the role has to trust (Modal's OIDC provider, and the function's
  subject).
- `secret` names a Modal secret whose keys it gets in its environment, for whatever else it needs (a
  Cloudflare token for a D1 state provider, a 1Password service account).

`sbx doctor` says whether it ran in the last five minutes, and `sbx wake NAME` warns when nothing is
acting on the schedule it just set. Without a state provider a profile's sandboxes are known to one
machine only, and only that machine's own cron can act on their schedules.

### A start command

A profile can name one command for its sandboxes to run by themselves, on every wake:

```toml
[profiles.jobs.start]
command = ".sbxctl/jobs/nightly.sh"   # a shell command line, in the main repo's directory
timeout_minutes = 45                  # ended after that (exit 124); 0: no limit. Default 60

[profiles.jobs.sandbox]
fresh = true                          # every wake starts from the profile's image
```

It runs as root after the [setup scripts](#setup-scripts), with its output in
`/var/log/sbx-start.log`, and what it wants kept it writes as text files under `$SBX_OUT`. With a
[schedule](#scheduled-wakes) that is a job: `sbx wake nightly --cron "0 3 * * *"` wakes the
sandbox, the command runs, and the sandbox goes back to sleep when it has ended, unless something
else in it is in use by then. A sandbox someone woke by hand (`sbx up NAME`) runs it too, and then
stays up until it is idle, like any other; `sbx up NAME --no-start` wakes one without running it.
While the command runs the sandbox counts as in use (`start` in `sbx activity`).

**Telling a run something.** Whoever wakes the sandbox notes it as [tags](#lifecycle-and-commands)
first (`sbx tag nightly ref=4f2a91c pr=812`): each boot finds the sandbox's tags, as they were
when it began, in `/run/sbx/tags.json`, and `$SBX_PROFILE` and `$SBX_NAME` say which profile and
sandbox it is, for a script that serves several.

**How it ended** is read out of the sandbox, which is given no credential for that, by whatever
acts on the profile's schedules: every `sbx wake --due` also looks at the sandboxes that are
awake, so within a minute of the command ending its result is taken. `sbx sleep NAME` takes it
too. The exit status is noted on the sandbox (`lastRun` in `sbx ls --json`), and the end of the
log and the files in `$SBX_OUT` are kept in the profile's [knowledge store](#sessions), next to
the sessions:

```
v1/repos/<owner>/<name>/people/<person>/runs/_index/<sandbox>.jsonl
v1/repos/<owner>/<name>/people/<person>/runs/items/<sandbox>/<run>/status.json, log.txt, out/<file>
```

```sh
sbx runs ls                 # every run that was kept, newest first; --sandbox NAME for one sandbox's
sbx runs show RUN           # how it ended, the end of its log, its files (--json: their contents)
```

Up to 200 text files of 1 MiB each are kept, 8 MiB in all, and the last 256 KiB of the log; what
is left out is listed in the run's `status.json`. Anything larger belongs where the command puts
it itself.

**`fresh`.** A sandbox wakes from the snapshot its last sleep left, so one run's files, installs
and mistakes are there for the next. With `[sandbox] fresh = true` every wake starts from the
profile's image instead (the [prebuilt](#images-built-ahead-of-time) one, when the profile has
one), as a new sandbox does. A snapshot is still taken at each sleep: `sbx restore NAME` wakes the
sandbox from it, without running the command again, to look at what a run left. A bake never
runs the start command, only the setup scripts.

Things to know:

- The command runs with everything the profile's sandboxes may reach, and nobody watching. Give a
  profile that runs one only what the job needs.
- Where nothing acts on the profile's schedules, nothing reads a result out; `sbx sleep NAME` still
  does, and the last run's status and log are in the sandbox until its next boot.
- After a scheduled wake the sandbox waits up to three minutes for its result to be taken before
  it sleeps, and sleeps then in any case.

### A new sandbox for each run

A profile can make its own sandboxes on a cron line, one for each run of its start command, with
no sandbox to make or schedule by hand:

```toml
[profiles.nightly.start]
command = ".sbxctl/jobs/nightly.sh"

[profiles.nightly.schedule]
cron = "0 6,14,22 * * *"   # five fields, as for `sbx wake --cron`
tz = "UTC"
owner = "ana"              # whose sandboxes they are: their settings and credentials
keep_failed = true         # the newest failed run's sandbox stays, asleep, to look into
```

When the line is due, a sandbox named after the profile and the time (`nightly-12100600`, tagged
`schedule=nightly`) is made from the profile's [image](#images-built-ahead-of-time), runs the
command, and sleeps when it has ended, as after a scheduled wake. The next minute it is removed if
the command succeeded; of the failed ones the newest stays (`sbx restore NAME` to look around in
it) and the older ones go. Nothing is made up for: a run missed by more than an hour is not made,
and while the last run is still awake the next one is skipped. Whatever acts on the profile's
schedules does this ([`sbx wake --due`](#scheduled-wakes)), so it needs a control plane or `sbx cron
setup`, and it runs as `owner`.
`sbx wake --run -p nightly` makes a run now, and a [webhook](#webhooks) with `--schedule` when something
happened: both by `owner` alone, and beside the cron line.

### Webhooks

What a [schedule](#scheduled-wakes) does at a time, a webhook does when something happened: a push, a
paid invoice, a build that ended. It is an address on the [control plane](#a-control-plane) that a
service sends to. They are off until a profile (or the team, for every profile) turns them on: `[webhooks]
enabled = true`, or `webhooks()` in a config that is code.

```sh
sbx webhook add deploy --wake api --verify github --event push --command './deploy.sh "$SBX_INPUT"'
sbx webhook add jobs --run              # a new sandbox for each request: the profile's [endpoint]
sbx webhook add rebuild --schedule --verify github --event push   # the profile's scheduled job, now
sbx webhook ls                          # each with its address, its last delivery and its last refusal
sbx webhook test deploy --event push --wait   # as the service would send it, and how it ended
sbx webhook deliveries deploy           # what arrived, and what came of it
sbx webhook change deploy --pause       # or --resume, --command, --event, --new-secret ...
sbx webhook rm deploy
```

`add` prints the address and, once, the secret. The dashboard's Webhooks page does the same.

**What it does.** With `--wake` the sandbox comes up as on `sbx up`, and `--command`, if there is one,
then runs in it as root in the main repo's directory, also when it was awake already. The request is JSON in the file `$SBX_INPUT`:
`webhook`, `delivery`, `event`, `receivedAt`, `headers` and `body`. The sandbox counts as in use while
the command runs (15 minutes at most, `--timeout-minutes` up to 60), and sleeps by its usual rule after.
One sandbox does one request at a time, in the order they came, and a webhook acts on 60 in any hour at most, or `--per-hour N`: whoever can cause a request (a customer with a form) can wake a sandbox, which is billed. With `--run` the request goes to the
profile's [endpoint](#a-sandbox-for-each-request) as its input, within its limits. With `--schedule` it starts
the profile's [scheduled job](#a-start-command), which does not get the request; what arrives while one is
going is served by one more run.

**Who.** All of it is done as the person who made the webhook, by what they may do at that time:
once they are off the team, or the profile is closed to them, it does nothing. Others do not see it.
An admin sees every one, and can pause or remove it, but not change what it does as someone else.

**How a request is checked.** `--verify` says which service it is from: `github`, `linear`, `stripe`,
`slack`, `standard` ([Standard Webhooks](https://www.standardwebhooks.com): Svix, Clerk), `hmac` (HMAC-SHA256
of the body in `--header`) or `token` (the default: the secret itself in `Authorization: Bearer`,
`X-Sbx-Token` or `--header`). Linear's, Stripe's, Slack's and Standard Webhooks' requests are refused when
more than five minutes old. A service with a secret of its own gives it with `--secret-stdin`. A plugin
can add [another service](docs/plugins.md#checking-a-services-webhooks). Requests are 256 KiB at most.

| answer | when |
| --- | --- |
| 202 | written down, and done next |
| 200 | nothing to do: the same delivery again, an event it does not take, GitHub's ping, Slack's challenge |
| 401, 403, 404 | the signature is wrong; it is paused, or webhooks are off in the profile; there is no such webhook |
| 429 | it has done as many as it does in an hour, or 100 are waiting already; `Retry-After` says when there is room |

Webhooks and the last 200 deliveries of each (two weeks) are in `webhooks.sqlite` in the control
plane's `SBX_STATE_DIR`; the secrets are encrypted there with its signing key. A request that was
waiting when it restarts is done after; a command that was running is not run a second time.

### A sandbox for each request

A profile can accept jobs even with no sandboxes awake. The control plane keeps the queue and
the results on its own disk. One controller owns that disk. Mount `SBX_STATE_DIR` on persistent
storage and back it up with its credentials. Use an authenticated control plane for shared jobs.

```toml
[profiles.reports.endpoint]
enabled = true
command = 'cd /work/reports && ./report "$SBX_INPUT" > "$SBX_OUT/report.txt" 2> "$SBX_OUT/raw.txt"'
input_type = "object"
outputs = ["report.txt", "raw.txt"]
mcp_outputs = ["report.txt"]
submitters = ["sam"]
concurrency = 2
daily_limit = 20
timeout_minutes = 10
retention_days = 7
```

Send `POST /v1/profiles/reports/runs` with the usual sign-in and JSON such as
`{"key":"report-42","input":{"month":"April"}}`. The answer (202) has `id`, `sandbox` and a
relative `statusUrl`. Retry with the same key and input if the reply was lost. Keys are per
caller and profile for the retention period. Changing the input under a key gives 409.
Use a new key only for a new job. The queue holds up to 100 waiting requests per profile.

The command reads a private JSON file, never an argument or a tag. `SBX_RUN_ID` identifies
the job. The sandbox's ordinary start command is skipped. The controller keeps only the named
UTF-8 files (96 KiB total) after success, discards the input at completion and removes the sandbox.
An interrupted job fails without replay when the controller restarts. It retries cleanup.
A profile with shared state (`[state]`) also has a copy of each run there, `run/<profile>/<id>`,
which goes when the run does, after `retention_days`: it is not a lasting record.
The profile's permissions apply to its jobs. Disable unnecessary plugins, credentials and
network access. Treat the submitted data and the returned files as untrusted.

Read `GET /v1/profiles/reports/runs?after=0` and keep the last `sequence` as a cursor.
If a submission lost its response and you want to cancel, `GET /v1/profiles/reports/runs?key=job-123`
looks up only your own submission. Reading a missing key starts nothing.
Read a single `statusUrl` for its `outputs` or POST to `statusUrl/cancel` to stop the job.
People see their own runs and admins see everyone's. Over MCP, choose **Only read runs · reports**
at consent (or ask for `run_profile=reports` when authorizing) to grant only `profile_runs` and `profile_run` for this profile. The restriction
stays on refresh. Revoking the grant stops that connection. Use `mcp_outputs` to share
only a subset of the retained files with MCP clients, or `[]` for status only.

A service can use just these four HTTP routes. Generate `sbxrun_` followed by 32 cryptographically
random bytes in unpadded base64url. Keep that whole string in the service's secret store and send
it as a bearer token. A signed-in profile admin registers **only its SHA-256 hex digest** with
`PUT /v1/profiles/reports/run-keys/worker` and `{"sha256":"…"}`. The fixed job runs as that
admin with the profile's settings. Each key sees and can cancel only the runs it submitted.
List names with `GET /v1/profiles/reports/run-keys`. DELETE the named key to revoke it,
including pending launches. Never use a service key in a public client.

Optionally set `SBX_RUN_WEBHOOKS_FILE` on the controller to a private JSON file mapping each
profile to `{"url":"https://example.org/done","key":"…"}`. Use a separate random signing key.
The HTTPS POST body contains only `profile`, `id`, `status` and `sequence`. Verify
`x-sbx-signature` as the hex HMAC-SHA256 of `x-sbx-timestamp` (Unix seconds), a dot and the
raw body. Reject stale timestamps and deduplicate by profile and sequence. Failed deliveries
retry until retention expires. Read back the run with your own credential.

### Terminal UI

`sbx tui` opens a terminal UI over the same commands. Every action runs the `sbx` command you could
type, shown before it runs, and its output streams into a run screen.

- **Sandboxes** (home): grouped by profile, each with its status, and the details of the selected one
  beside the list. `/` filters by name, profile, repo or tag; `enter` opens one; `i` reads what runs in an
  awake sandbox (boot state, the last setup run, T3 threads, Docker containers).
- **Actions:** `w` wake, `s` sleep, `p` connect this machine's apps again, `t` run the setup scripts, `l` logs, `a` plan,
  `m` tags (set some as `KEY=VALUE`, take some away as `-KEY`), `x` remove (you type the name to confirm; `f` removes anyway once `sbx` refused), `n` new sandbox
  (its name, profile, repo, branch and tags, and in a profile with several providers, which one it is made on).
  A key acts only where it applies: a sleeping sandbox has no sleep.
- **Profiles** (`tab`): the providers, plugins and sandboxes of each, and profiles that don't resolve with
  their error. `d` runs doctor.
- `o` returns to the last action's output, `r` reads everything again, `?` lists the keys, `q` quits.

One action runs at a time, and leaving the run screen keeps it running. The list reads the local state
again every few seconds, so it also follows what other terminals do. `r`, and the end of every action,
also asks the providers which sandboxes went to sleep by themselves, as `sbx ls` does.

### From a coding agent

Everything sbx does can be done, and read, by a coding agent: there is no prompt anywhere, every
action of the TUI is a command, and what the TUI shows is what `--json` prints. What an agent needs
to know to use it well ships with sbx itself:

```sh
sbx skill setup        # once per machine: the skill, into Claude Code, Codex, OpenCode and Pi
sbx skill status       # which agents have it
sbx skill show         # the guide an agent follows; `sbx skill show config` for the configuration
```

What `setup` installs is a stub of a few lines (`~/.claude/skills/sbxctl/SKILL.md`, and
`~/.agents/skills/sbxctl/SKILL.md` for the agents that share that directory) that tells the agent to
run `sbx skill show`. The guide therefore comes from the sbxctl that is installed (in a repo that pins
one, from that one), and an update of sbxctl updates it with nothing to install again. `--project`
puts the stub into the repo you are in instead, to commit for everyone who clones it; `--dry-run`
says what would change; an agent's files go where its own variable says (`CLAUDE_CONFIG_DIR`,
`CODEX_HOME`), so with more than one such directory run `setup` once in each; a skill named `sbxctl` that sbx did not install is left alone unless
`--force`. `sbx skill remove` takes out only what sbx put there.

Nothing installs the skill by itself: not `sbx up`, not `sbx init`, not a plugin, and the guide
tells agents to run `sbx skill setup` only when you asked for it. It is suggested: by `sbx --help`,
by `sbx doctor` when an agent on the machine is without it or has an old one, and by an agent you
ask how to get it.

The guide tells an agent, among other things, to pass `--no-open` (so that your T3 Code and Rex.app
are left alone unless you asked), to put a sandbox back to sleep when it woke it, and to leave
`sbx rm` and `sbx trust` to you.

### From Python

A Python 3.10+ SDK lives in [sdk/python](sdk/python/README.md) with zero third-party runtime
dependencies. It talks to a persistent `sbx bridge --stdio` subprocess, so `sbxctl.config.ts`,
all providers, secrets, and egress rules work as they do from the CLI:

```python
from sbxctl import Mount, Sandbox

sbx = Sandbox(
    profile="work",
    reserve=4,
    mounts=[Mount.from_local_dir("./evals", "/work/evals")],
)

@sbx.function(pool_size=4, discard_on_error=True)
def run_eval(x: int) -> int:
    return x * x

with sbx.run():
    print(run_eval.map([1, 2, 3, 4]))

    # Or drive individual sandbox instances imperatively on the same client:
    inst = sbx.up("dev")
    print(inst.run("pytest -q", check=True).stdout)
```

It covers full sandbox lifecycle management (`up`, `spawn`, `sleep`, `wake`, `snapshot`,
`restore`, `fork`, `rm` returning `SandboxInstance`), file and directory sync (`upload`,
`upload_dir`, `download_dir`, `Mount`), snapshot checkpoints (`with inst.checkpoint():`), live
streaming, AWS Nitro reservations (`reserve`), warm pools (`pool`), Modal-style remote Python
functions (`@sbx.function` with `.remote()`, `.local()`, `.map()`, `.aio`), and `AsyncSandbox`.

## First boot

A new sandbox opens ready to use (`[welcome]`, on by default):
- **Rex session named after the sandbox:** the enabled agents stacked on the left (Codex, Claude, Antigravity),
  each sent `prompt`; nvim in the repo fills the right half, with any [repo panes](#repo-panes) under it.
- **T3, only with `[welcome] threads = true`:** a "Hello from Claude" and/or "Hello from Codex" thread,
  each sent `prompt` with that agent's `model` (`[claude] model`, `[codex] model`). Off by default.
  Antigravity gets no thread: nobody has signed in to it yet, and in its Rex pane `agy` asks for that first.
- **Repos:** `[sandbox] repo` is the main repo when `sbx up NAME` has no `--repo`; `repos` are cloned
  next to it into `/work/<name>`, through the profile's GitHub token, and each becomes a T3 project.
  `sbx up NAME --repo A --repo B --repo C` gives one sandbox its own: A is its main repo, B and C are
  cloned next to it (before the profile's `repos`) and kept on it, so later wakes need no `--repo`.
  `B#BRANCH` (here and in `repos`) clones B on that branch, made when B lacks it. `sbx repos NAME
  --add R` / `--rm R` adds one (cloned at once when the sandbox is awake) or takes one away (its
  checkout stays in `/work`), without waking anything.
  A repo is `owner/name` on GitHub or a git URL. `--branch B` checks that branch out, creating it if the
  repo doesn't have it.
- `IS_SANDBOX=1` lets Claude run T3's full-access mode as root.

In `sbxctl.config.ts`: `welcome: { enabled, prompt }`, `claude({ model })`, `codex({ model })` and
`t3({ welcomeThreads })`.

`[welcome]` is each person's own: `sbx profile set NAME welcome.enabled false` (or `threads`, or
`prompt`) changes it for the sandboxes they make, in a shared profile and on a control plane too,
unless the profile locks it.

## Agents

New sandboxes check for the latest releases of their enabled agents, even with a cached image.
An explicit OpenCode version stays pinned. If an update fails, the sandbox logs a warning and
keeps the image's copy. Waking a snapshot keeps the installed agents.

Each agent has a section of its own:

```toml
[profiles.work.codex]
enabled = true            # the default
model = "gpt-6.3-astra"     # for its first-boot pane and thread
auth = "proxy"            # or "api-key"
secret = "sbx-openai"     # for "api-key": the provider secret that holds the key

[profiles.work.claude]
enabled = true
model = "claude-opus-5-5"

[profiles.work.antigravity]
enabled = true            # the default
```

`enabled` turns an agent on or off per profile (in `sbxctl.config.ts`, list `claude()` and `codex()` or
leave them out; `antigravity()` is the third). Off removes its CLI from the sandbox's `PATH`, disables its T3 provider, closes its Rex
pane and skips its credentials; turning it back on restores it on the next boot.
`[codex] auth = "api-key"` (`codex({ auth: "api-key" })`) sends Codex straight to api.openai.com with a
key stored as the provider secret `sbx-openai` (`sbx secret openai -p P`), added at the egress; the
default `"proxy"` uses the model proxy like Claude. Claude Code has the same choice:
`[claude] auth = "api-key"` (`claude({ auth: "api-key" })`) sends it straight to api.anthropic.com with
the key in the provider secret `sbx-anthropic` (`sbx secret anthropic -p P`), added at the egress, for a
profile without a model proxy: sandboxes that run with nobody signed in, say.

### Antigravity

Antigravity is Google's own client, unmodified, installed by Google's install script
(`antigravity.google/cli/install.sh`). T3 finds it on `PATH` and runs it as its Antigravity provider, the
way it does on your own machine; in a terminal, and in its Rex pane, it is `agy`. Nothing of it goes
through your model proxy, and sbx holds no credential for it.

**You sign in yourself, inside each sandbox, with your own Google account.** Neither way needs a browser
in the sandbox: each shows a Google link to open on your machine, and takes the code Google's page gives
you back.

| Where | How |
| --- | --- |
| T3 Code | in the sandbox's environment, the Antigravity provider's settings: sign in there. The first `sbx up` of a new sandbox reminds you |
| a terminal in the sandbox (its Rex pane, `sbx ssh`) | `agy`, which asks the first time. T3 keeps a profile of its own for Antigravity, so this is a second sign-in, for that account |

**That login is then inside the sandbox**, and in its snapshots: it is the one credential that is, because
Google's client holds its own login and its terms forbid handing that to anything else, a model proxy
included. So:

- **Sign in only in a sandbox that is yours alone.** Whoever can use the sandbox can use Antigravity as you,
  and Google's terms forbid sharing one person's plan among several people. sbx does not check this: in a
  [shared profile](#shared-sandboxes) it is on like everywhere else, and it is yours not to sign in there. A repo or
  a profile that wants none of it sets `[antigravity] enabled = false`.
- `sbx rm` deletes the sandbox and its snapshots, and the login with them. To sign out and keep the
  sandbox: `/logout` in `agy`, and sign out in T3's provider settings.
- Turning it off parks `agy` out of `PATH` and disables T3's provider; a sign-in that was made stays in the
  sandbox until you sign out or remove it.

The registered [MCP servers](#mcp-servers) are in `~/.gemini/config/mcp_config.json`, which both `agy` and
T3's profile read.

### OpenCode

OpenCode is off unless turned on. It reaches the model providers you declare, each one OpenCode's own
provider block (as in its `opencode.json`), with `secret` in place of `apiKey`: OpenCode sends a
placeholder, and the provider adds the key from that secret to requests to the provider's
`options.baseURL` host as they leave the sandbox. Once you declare providers they are the only ones OpenCode uses:
it would otherwise also offer any it finds credentials for in the sandbox (Bedrock, with `[aws]`).

```toml
[profiles.work.opencode]
enabled = true
model = "morph/morph-kimik3"        # "provider/model": its default, and its first-boot pane and thread
version = "latest"                  # or pin a release such as "2.4.4"

[profiles.work.opencode.providers.morph]
npm = "@ai-sdk/openai-compatible"
name = "Morph"
options = { baseURL = "https://api.morphllm.com/v1" }
secret = "sbx-morph"                # sbx secret opencode morph -p work < key-file
[profiles.work.opencode.providers.morph.models.morph-kimik3]
name = "Kimi K3 (Morph)"
tool_call = true
reasoning = true
interleaved = { field = "reasoning_content" }
limit = { context = 1000000, output = 32768 }
```

`providers` and `model` are yours, like a model proxy: in a shared repo profile the repo turns
OpenCode on and your own config declares them, and they are given only to sandboxes you made. A
teammate who wakes one of yours gets OpenCode without your providers. sbx writes them, with the
registered MCP servers, into `~/.config/opencode/opencode.json` for root and each person; what you add
to that file yourself is kept. T3 gets an OpenCode provider and a first-boot thread with `model`.

These settings were spread over three sections before, and those names still work: `[agents] codex` and
`claude` (now `enabled`), `[welcome] codex_model` and `claude_model` (now `model`), `[models] codex_auth`
and `openai_secret` (now `[codex] auth` and `secret`). Where a file gives both names for one setting, the
agent's own section counts. `sbx profile settings` shows them under today's names.

## Sessions

With `[sessions] enabled = true`, what the agents in a sandbox said is copied out of it whenever it is put
to sleep and whenever it wakes (which catches one that slept by itself), and, where the sandbox reaches a
control plane, by the sandbox itself every few minutes. It is kept where it outlasts the sandbox, by repo
and by person:

```toml
[profiles.work.sessions]
enabled = true
stores = ["knowledge", "sql"]  # every one takes every session; "sql" (an index) answers searches
push_seconds = 300             # how often a sandbox sends what is new (0: only at sleep and wake)

[profiles.work.knowledge]      # where; a directory on this machine unless you say otherwise
backend = "s3"                 # a bucket a team shares (infra/knowledge makes it)
bucket = "sbx-knowledge-123456789012"
region = "us-west-2"
```

```sh
sbx sessions ls                      # every stored session, newest first
sbx sessions ls --repo acme/app --person sam --harness claude --sandbox api
sbx sessions ls --branch main --since 7d --until 2026-12-10 --limit 50 --offset 0
sbx sessions search login TypeError  # best matches first, with a snippet
sbx sessions show ID                 # one transcript (the start of an id is enough; --max-chars, --offset)
sbx sessions restore ID NAME         # put one into the awake sandbox NAME, to go on with
sbx sessions sync NAME               # store what is new in an awake sandbox now
sbx sessions reindex                 # fill a new "sql" store from the knowledge store
sbx sessions setup                   # verify or initialize the "sql" store schema
sbx sessions rm [ID] [--sandbox S]   # delete one session or all sessions of a sandbox
```

Each takes `--json`. For a profile with a control plane they run there, where the stores are. T3's threads and the sessions of Claude Code, Codex, OpenCode and Antigravity are
stored, each as the text a person would read: what was asked and answered, without tool calls. A thread T3
ran with an agent is there twice, once as T3 shows it and once as the agent kept it.

| Harness | `restore` |
| --- | --- |
| OpenCode | its own `session import`: `opencode -s ID` goes on with it |
| Claude Code | the session file is put back where Claude Code looks: `claude --resume ID`. The file's format is Claude Code's own and may change between its versions |
| Codex, Antigravity, T3 | they have no way to take a session back: the transcript is put in the sandbox as a file (`/var/lib/sbx/knowledge/restored/`), for a new session to read |

For the two that can be restored, the harness's own record is stored next to the transcript. Unlike the
transcript it holds everything the agent saw, tool output included: in a shared bucket, whoever may read
the bucket may read that too.

**Where they are kept** is a list (`[sessions] stores`), and every store in it takes every session:

| store | |
| --- | --- |
| `"knowledge"` (the default) | the profile's knowledge store, below: transcripts, and the harness's own record for `restore`. Search reads every transcript it is asked about: fine for hundreds of sessions |
| `"sql"` | a database with a full-text index: PostgreSQL (`SBX_SESSIONS_DATABASE_URL`, or `SBX_SESSIONS_DATABASE_URL_FILE`, with its password in the URL or in Secrets Manager, `SBX_SESSIONS_DATABASE_SECRET`, on the machine that stores sessions: the control plane, for a shared profile; never in a config file or a sandbox), else a SQLite file in sbx's state directory. Words are stemmed and ranked; `"a phrase"` and `-word` work. What that does not find is looked for as it is written, a file name or a part of a word: with PostgreSQL, `sbx serve` keeps two tables of its own beside the sessions (`sandbox_session_grams`, `sandbox_session_grams_done`) so that this need not read every transcript. They change no answer, and may be dropped |

The first store with an index answers `ls`, `search` and `show`. A session that comes twice is skipped
where a store can tell, so the two ways in can overlap. A new `"sql"` store is filled from the knowledge
store with `sbx sessions reindex`, which is also how to rebuild one after its schema or ranking changes.

**From inside a sandbox** its agents search the same sessions with the sandbox's own `sbx` (below):
`sbx sessions search|ls|show`, or the MCP server `sessions` (`search_sessions`, `list_sessions`,
`read_session`, with `offset` + `max_chars` chunking), which is the same commands. With a control plane the sandbox can reach, they ask it as the
sandbox, with a token it gets at each boot; the sandbox holds no credential of the store. Its daemon also
sends what is new every `push_seconds`, and once more before a sleep, so a session is found while the
sandbox is still awake: of a session that only grew, only what was added. One that is not taken holds up no
other, and is tried again after 5 minutes, then 10, 20, up to 6 hours. Kept of a session are the first
2,000,000 characters of its text and 8,000,000 of the harness's own record. Without one, when a sandbox you made wakes it is handed the newest stored sessions
of its repo as files under `/var/lib/sbx/knowledge/sessions/`, and its `sbx sessions` reads those. A
sandbox someone else made is handed nothing by you. `[sessions] in_sandbox = false` turns both off.

**The knowledge store** is the place, and sessions are its first folder. A profile has one, the way it has
one secret provider, and its layout is the same whatever holds it:

```
v1/repos/<owner>/<name>/people/<person>/sessions/_index/<sandbox>.jsonl      one line per session
v1/repos/<owner>/<name>/people/<person>/sessions/items/<sandbox>/<harness>/<id>/transcript.md
```

The repo is on top, by its GitHub name (`_none/_none` for a sandbox without one). `<person>` is whoever
made the sandbox: for you, your GitHub name as `gh` knows it (`[knowledge] person` says another). A writer
only writes under its own person and sandbox, so several machines can write at once, and a shared backend
keeps people from changing each other's with one rule. Another folder (notes, memories) is another plugin
writing next to `sessions/`, with the same kind of index.

| `[knowledge] backend` | |
| --- | --- |
| `"local"` (the default) | a directory on this machine: `path`, or `knowledge/` in sbx's state directory |
| `"s3"` | a bucket: `bucket`, `region`, and `aws_profile` when it isn't the sign-in you named for every profile (`sbx config aws-profile`). [infra/knowledge](infra/knowledge) makes the bucket and the policy with which everyone reads all of it and writes only under their own name. sbx keeps a copy on your machine and brings it up to date once per command that lists or searches, so both are fast; one sandbox's index it asks S3 for by itself |
| `"modal"` | a Modal Volume v2 in `[modal]`'s workspace and environment: `volume` (default `"sbx-knowledge"`, created on first use). Reached through Modal's API with the profile's Modal credentials — nothing is mounted into sandboxes. sbx keeps a local copy keyed by each file's remote mtime and size, so listing and searching only download what changed |

In `sbxctl.config.ts` anything that can `list`, `get` and `put` text by key can be a knowledge store
(`KnowledgeStore`), and the sessions' stores are a list:
`sessions({ stores: () => [knowledgeSessions(s3Store({ bucket })), sqlSessions()] })`.

## The sandbox's own sbx

Every sandbox has an `sbx` of its own, the same release as the sbx that booted it: its source is put in on
every boot (`/usr/local/lib/sbx`, run by the image's Bun), so what runs inside never lags what runs
outside. It is not the sbx on your machine: it can't make or wake sandboxes, and it holds no credential.

| Inside a sandbox | |
| --- | --- |
| `sbx sessions search QUERY`, `ls`, `show ID` | the profile's stored [sessions](#sessions), every sandbox's and person's (`--json`, and the same filters as outside) |
| `sbx sessions push` | send what is new in this sandbox's sessions now; exit 1, and why, when some of it was not taken |
| `sbx status` | this sandbox's hardware use and its agents' status, now ([telemetry](#plugins)) |
| `sbx psp STATE --app A --msg M` | say an agent's status by the Program Status Protocol (OSC 7501) |
| `sbx mcp` | the sessions commands as an MCP server (every agent has it as `sessions`: `search_sessions`, `list_sessions`, `read_session`) |
| `sbx daemon` | what runs in the background: telemetry samples and the sessions' push. Started at boot when a plugin asks for it, stopped before a sleep, with a last word from each |
| `sbx git status`, `sbx git fetch [BRANCH...] [--deepen N] [--unshallow] [--all-branches] [--tags] [--blobs] [-c\|--checkout]` | inspect whether a repo in the sandbox is `thin` / `blobless` (`shallow`, `promisor`, commits, tracked refspecs) and lazily fetch another branch, more commits, tags, or missing blobs on demand |
| `sbx config`, `sbx version` | what it knows: the sandbox, its profile and repo, its control plane, what plugins asked of it |

It reaches the profile's control plane (`[control] url`; on the control plane itself, `[control]
sandbox_url` or `SBX_SANDBOX_CONTROL_URL`) as the sandbox, with a token signed for this sandbox and boot
(`/run/sbx/token`, readable by root and the `sbx` group, which every person's account is in). With it the
control plane runs only the commands a plugin lets a sandbox run, in that sandbox's profile: reading the
stored sessions and adding its own. A plugin asks the daemon for something with a file of its own in
`/run/sbx/guest.d`.

## MCP servers

MCP servers are registered once per profile and every agent gets them: Claude Code in
`~/.claude.json`, Codex in `~/.codex/config.toml`, Antigravity in `~/.gemini/config/mcp_config.json`, OpenCode in `~/.config/opencode/opencode.json`, for the sandbox itself (root, which its agents and
T3 run as) and for each person's account. A plugin registers its own (browse does); a profile names
more:

```toml
# a program the agent starts and talks to on stdio
[profiles.work.mcp.servers.tools]
command = "tools-mcp"
args = ["--stdio"]
env = { TOOLS_MODE = "read-only" }      # settings, never credentials: readable in the sandbox

# an HTTP server whose token stays outside the sandbox
[profiles.work.mcp.servers.linear]
url = "https://mcp.linear.example/mcp"
secret = "sbx-linear"                    # a provider secret; $NAME below is one of its keys
headers = { Authorization = "Bearer $LINEAR_TOKEN" }
```

With `secret`, the agents' configuration has the address only, and the headers are set on HTTPS
requests to that host as they leave the sandbox, whoever in it makes them (the same mechanism as
`[[egress.header]]`). Headers are added per host, on HTTPS to port 443: give such a server a host
of its own, not one another setting already adds headers for (a model proxy's, say). Two that set
different headers for one host are refused when a sandbox is made. Without `secret`, `headers` are
written into the agents' configuration as they are, so they are for things that aren't secret. The command of a stdio server must be in the sandbox:
install it in `[sandbox] image` or a [setup script](#setup-scripts).

The servers are written on every boot, and one that is no longer registered is taken out again. A
server you add yourself inside a sandbox lasts for Claude (`claude mcp add --scope user`) and for
Antigravity (`agy mcp add`), which keep what sbx didn't write. It does not last for Codex when sbx sets Codex's model provider (a
model proxy, or an OpenAI key): its `config.toml` is then written anew on every boot, so what
`codex mcp add` put there is gone after the next sleep. Add a server that should stay as
`[mcp.servers.NAME]`.

In a shared profile the servers in its config are the team's, for everyone's sandboxes. You can add
servers of your own next to them: in your own config for a shared repo profile, or with
`sbx profile set` for one used through a control plane, which keeps them for you:

```sh
sbx profile set work mcp.servers '{ notes = { url = "https://mcp.example.com/mcp?connection=abc123" } }'
```

That sets all of your servers at once (`sbx profile unset work mcp.servers` takes them out). Yours go
only into sandboxes you made, never into a teammate's, even when you wake theirs: so an address that
works like a token, as this one does, stays with you. A teammate who wakes a sandbox of yours wakes it
with the team's servers only, and yours are back the next time you wake it. One of yours named like
one of the team's is left out, and one with a `secret` names a secret of yours,
`secret = "p.{person}.NAME"`. In a sandbox of yours, the people you let in see the servers too, as
they see everything else in it. `locked = ["mcp.servers"]` keeps a profile's servers the team's only.

## The browser

`[browse] enabled = true` gives every agent [browse](https://opencode.ai/browse): tools that drive a
real Chrome-family browser, with its logins, while its owner watches. The browser is not in the
sandbox, and nothing of it is public. It stays on a person's own machine and is lent to a sandbox
while that person is connected to it:

```
your machine                                      the sandbox
  browser + browse extension                        agent ── browse mcp
        │                                                      │
  browse relay (loopback, its own token)            /usr/local/bin/browse
        │                                                      │
  sbx's proxy (loopback) ◄──── your ssh connection ──── /run/sbx-lend/browse/<you>.sock
```

Once per machine: `sbx browse setup`. It installs browse there if it is missing and pairs a browser
with it (a code to enter in the extension's settings). Nothing is installed on a machine by `sbx up`,
and a machine that was never set up lends nothing.

Then `sbx up NAME` lends your browser to the sandboxes you made, and says so. In the sandbox,
`browse` and its MCP server (registered for every agent, see [MCP servers](#mcp-servers)) use:

- in a person's account: that person's browser, from their own machine;
- for the sandbox itself (root, which its agents and T3 run as): the browser of whoever made the
  sandbox, or of the one other person who lends theirs when that person doesn't.

When nobody's machine is connected, a tool call fails with what to do about it, and works again as
soon as someone connects; a wake by `ssh` or an editor brings the browser back the same way it
brings the forwards back. The agent is told that the browser is elsewhere: `localhost` there is
that machine's, and of the sandbox it reaches only the [published ports](#published-ports).

A tab opened with browse's `tabs` or `navigate` tool is put in a tab group called `sbx-<sandbox>`,
so you can tell whose it is and close a sandbox's tabs at once (`browse tabs close --group=sbx-NAME`).
A tab that a script opens (`page.goto()` in `execute`) has no label unless the script gives one:
browse has no way to set it from outside, so the agent is asked to.

Files stay on their own side. A screenshot comes back into the sandbox; a path given to a tool is a
path on your machine, so to upload a file of the sandbox an agent sends its bytes, and is told so.

Whose browser, and for which sandboxes, is each person's own setting (also in a shared repo profile):

| | |
| --- | --- |
| `[browse] lend` | `"own"` (default): the sandboxes you made. `"all"`: every sandbox you connect to. `"off"`: none |
| `sbx browse attach NAME`, `sbx browse detach NAME` | lend it to one sandbox (a teammate's, say), or stop; applies at once, and is remembered |
| `[browse] context` | which relay of yours is lent: by default the machine's own, which your own agents use too |
| `sbx browse context add NAME`, `context ls`, `context rm NAME` | a relay of its own, with its own directory, port, token and pairings |
| `sbx browse status`, `sbx browse pair` | what this machine has, and which sandboxes its browser is lent to right now; pair another browser or browser profile |
| `[browse] version` | the release of browse that sandboxes get, `"0.3.0"` say. Without it they have the one that was current when their image was built, which may be older than your machine's; the two need not match |

**What a sandbox can touch.** Everything the lent relay can: one of browse's tools runs a script on
the relay that may use any tab of any browser paired with it, so sbx cannot hold a sandbox to its
own tabs, and tab groups are labels, not walls. Everyone in a sandbox can use sudo, so a browser lent
to a sandbox is lent to everyone in it. Lend accordingly: for anything but your own sandboxes, make
a context and pair it with a browser profile kept for agents (`sbx browse context add agents`, then
`sbx profile set P browse.context agents`). A context's file tools are held to a directory of its own.

## Co-authors

In a sandbox, T3, Rex and the agents all run as one account, so a commit made there can't say who asked
for it. With `[coauthors] enabled = true` (it needs the [ssh network](#networks-tailscale-or-ssh)), git
adds a trailer to such a commit for each person who is connected to the sandbox at that moment:

```
Retry the upload once

Co-authored-by: Dana Example <dana@example.com>
Co-authored-by: Sam Example <sam@example.com>
```

Connected means a machine of theirs has an ssh login open in the sandbox: the forwarder that `sbx up`
starts keeps one for as long as the sandbox is awake, and a terminal or an editor is one too. The name
and email are those of the person's own account there (its `git config --global`, which sbx sets from
their machine's when it makes the account); an account without both is left out. The commit's own
author is never added, so alone in a sandbox you made, your commits are as they were. Nor is a trailer
that the message has already. A commit you make from your own account (`ssh sbx-api`, an editor) is
yours already and gets none.

It works through git's hooks, for that one command. A `git commit` by the shared account is given one
more config file (by `GIT_CONFIG_COUNT`, with its key and value, in the command's environment), which
points `core.hooksPath` at a directory of sbx's. Each hook there first runs the repo's own hook of that
name, from `.git/hooks` or from the repo's own `core.hooksPath` (husky sets one), and the one for commit
messages then adds the trailers. So it reaches the clones and worktrees that are there already, and
writes nothing into a repo or into anyone's git config.

What gives a commit that environment is a small `git` of sbx's at `/usr/local/bin/git`, ahead of the real
one: it looks whether the command is `commit` and whether the shared account runs it, and runs the real
git. Every other git command, and everyone's own git, is git as it is. So a tool that installs hooks
where git says they go (lefthook, Git LFS, the Python `pre-commit`) installs them into the repo as usual,
and they run on every commit as before. What to know:

- Only `git commit` gets them: not an alias of your own for it, not a merge, and not a commit that
  `git rebase` or `git cherry-pick` makes by itself. A git started by its full path (`/usr/bin/git`)
  is the real one, without the plugin.
- `git commit --no-verify` skips the hooks, and the co-authors with them.
- A sandbox whose image has a git of its own at `/usr/local/bin/git` keeps it, and gets no co-authors;
  the boot log says so.
- A login that has ended doesn't count, also where its process stays listed (on Modal it does).

## Setup scripts

Scripts that sbx runs as root inside a sandbox on **every boot**, after the repos, the tailnets, Docker
and T3 are up, and before the first-boot welcome and the repo panes:

1. yours for the profile, `~/.config/sbx/profiles/<profile>/setup.sh` on the broker host, in `/root`
   (see [examples/setup.sh](examples/setup.sh));
2. then, for each repo the sandbox has, in `/work/<repo>`:
   - the repo's own, `.sbxctl/setup.sh` in its checkout, shared by everyone who uses the repo. Only in
     sandboxes of that repo's own profile, the one whose config you trusted
     (see [In a repo](#in-a-repo-one-sandbox-definition-for-everyone));
   - yours for that repo, `~/.config/sbx/profiles/<profile>/repos/<repo>/setup.sh` on the broker host
     (see [examples/repo-setup.sh](examples/repo-setup.sh)). `<repo>` is the repo's directory name: the
     last part of its URL.

`<profile>` is the profile whose accounts are used: for a repo's profile, the one of yours it extends.

Use a repo script for what that codebase needs to be ready to work in: toolchains, dependency installs,
files it expects. Installs survive sleep and wake, so write each step to be skipped once done. What is
slow and rarely changes can go into the image instead (`[sandbox] image`), where a new sandbox finds
it already there.

The sandbox is usable meanwhile, and a failing script stops neither the sandbox nor the scripts after
it. Output goes to `/var/log/sbx-setup.log` and the last result to `/var/lib/sbx/setup-status`. The `SBX_*`
settings (`SBX_NAME`, `SBX_WORKDIR`, `SBX_REPO`, …) are available. Agents don't read shell profiles, so
put tools on the default `PATH` (`/usr/local/bin`) rather than exporting one.

- Apply an edit to a running sandbox without restarting it: `sbx setup <name>`. It uploads your
  scripts as they are now and runs them all (the repo's own as it is in the sandbox's checkout),
  prints that run's log, and its exit status is the scripts'.
- `sbx doctor -p <profile>` lists the scripts a profile has.

## Images built ahead of time

Off unless a profile turns it on:

```toml
[profiles.work.image]
enabled = true
base = "ubuntu:24.04"     # optional: what the image is built on, in place of python:3.12-slim-trixie
prebuilt = ""             # the id `sbx image build` or `sbx image bake` printed
rebake = ""               # a cron line (UTC): when the control plane bakes it anew and sets prebuilt
```

```sh
sbx image build -p work                 # build the profile's image now; prints its id
sbx image bake -p work                  # an image with the repo cloned and its setup run; prints its id
sbx profile set work image.prebuilt 'modal/9c1f0a.4be2d1/im-01JX...'
```

`base` is a registry reference, Debian or Ubuntu underneath. The plugins' layers still go on top.

`sbx image bake` makes a sandbox of its own, waits for its setup scripts, snapshots it and removes it.
New sandboxes of a profile whose `prebuilt` is that id start from the snapshot: the repo is there and is
brought to the head of its branch, and the setup scripts, which run on every boot, find their work done.
It saves the clone and what the setup did, so it pays off with a large repo or a slow setup, and saves
seconds otherwise. It works on Modal, AWS Nitro and local Docker; exe.dev builds an image per sandbox
and refuses both commands.

The sandbox a bake uses runs only the clone, the setup scripts and the credential plugins (GitHub, AWS,
the model proxy). No account is made in it and no agent, T3 or Rex starts there, so nothing of a person is
in the image. It has no Docker either: a setup script that needs Docker fails the bake.

The id says which layers the image has. A profile that has gained a layer since (a plugin turned on)
still works: the layer is added on top, and `sbx plan NAME` and `sbx up` name it. An image built on another
`base` is refused. sbx never deletes an image; remove old ones at the provider.

### Thin and blobless clones

By default (`[git] clone = "full"`), a new sandbox performs a `--depth=1 --single-branch --no-tags` clone at boot and unshallows all branches, commits, and tags in the background (`post-unshallow.sh`). On large repositories you can skip the background full-history fetch either per profile, in a repo's `.sbxctl/config.toml`, or per sandbox (`sbx up NAME --clone thin`, `sbx image bake --clone thin`):

- **`thin`** (`[git] clone = "thin"`): runs `git clone --depth=1 --single-branch --no-tags` and skips background unshallowing. Only the current state of the target branch (HEAD) is downloaded in a single request; additional history, tags, or other branches can be fetched on demand.
- **`blobless`** (`[git] clone = "blobless"`): runs `git clone --single-branch --no-tags --filter=blob:none` without unshallowing other branches or historical blobs. Full commit and tree history of the target branch is available locally while historical blobs are fetched lazily on read.

Inside a sandbox, `sbx git status [--json]` shows the clone state and `sbx git fetch` pulls additional branches (`sbx git fetch feat/other --checkout`), history (`--deepen N`, `--depth N`, `--unshallow`), `--all-branches`, `--tags`, or all missing `--blobs` on demand.

## Repo panes

Long-running commands a repo needs while you work on it, such as a dev server, each in its own Rex pane:

```toml
[profiles.P.repo.app]             # "app" is the repo's directory name under /work
panes = [{ label = "dev", command = "./dev.sh" }]
```

In `sbxctl.config.ts`: `repoPanes: { app: [{ label: "dev", command: "./dev.sh" }] }`.

A pane is a shell in `/work/<repo>`, in the sandbox's Rex session under nvim, with the command typed in.
So you can Ctrl-C it and run it again by hand. sbx starts the panes on every boot, after the setup scripts:
Rex restores panes as plain shells after a wake, so the command is typed again (a pane that is already
running something is left alone). Before a sleep, sbx sends each pane Ctrl-C and waits for it to exit.

## The cache

```toml
[profiles.P.cache]
enabled = true
# volume = "sbx-cache"            # its name at the provider
# mount_path = "/mnt/sbx-cache"   # where it is in a sandbox
# git_mirrors = true
# pkg_caches = true
```

Off unless turned on (`cache()` in a config written as code). A sandbox starts from an image and has
nothing an earlier sandbox downloaded. With the cache on, every sandbox of the profile mounts a named
Docker volume that outlives them all: it is in no snapshot, `sbx rm` leaves it, and the next sandbox
finds it as the last one left it. Local Docker provides `volumes`; on Modal, exe.dev, and Nitro a
profile with `[cache]` is refused (because network filesystems like Modal Volumes are slower than
downloading fresh; use `sbx image bake` on Modal instead). Two things are kept in it:

- **What package managers downloaded** (`pkg_caches`). uv, pip, npm, pnpm, bun and Go's module cache
  are pointed at `pkg/` in it, each through its own setting (`UV_CACHE_DIR`, `PIP_CACHE_DIR`,
  `npm_config_cache`, `pnpm_config_store_dir`, `BUN_INSTALL_CACHE_DIR`, `GOMODCACHE`), in the sandbox's
  own environment, so agents, terminals and setup scripts all use it. Go's build cache is left where it
  is: it holds compiled output.
- **Mirrors of the repos** (`git_mirrors`). After a boot, each of the sandbox's repos is mirrored into
  `git/` in the background: a bare clone of its branches, fetched and repacked when needed on later
  boots (`/var/log/sbx-cache-mirror.log`). A new sandbox's clone runs concurrently with boot (`t3`,
  `docker`) and borrows the objects the mirror has (`git clone --reference-if-able … --dissociate`),
  while still checking the real remote for current commits and any missing objects. A mirror that is
  behind, missing or broken costs time and nothing else, and the clone doesn't depend on it afterwards.

**Each person has a part of their own.** A sandbox mounts only `users/<account>` of the volume, the
account being that of whoever made the sandbox (their user name on their machine, or `SBX_USER`). In a
profile a team shares, your sandboxes therefore never install or clone from what a teammate's sandbox
wrote, and can't change theirs. `sbx doctor` says which part is yours. What this does not do:

- It does not keep the volume from anyone with access to the host Docker daemon (`docker run -v`), and
  who a person is comes from their own machine, so someone who sets `SBX_USER` to your name mounts
  your part.
- It does not keep your own sandboxes apart. What runs in one of them (a repo's install script, an
  agent) can leave a package or a git object where your next sandbox, for another repo, takes its from.
  That is why a repo's config can't turn the cache on unseen, and a reason to leave it off in a profile
  for code you don't trust.
- It does not keep people in one sandbox apart, as nothing does there. A person's own account in a
  sandbox (the ssh network) gets package caches of its own, `people/<account>/pkg`, because the
  sandbox's are written by root.

Nothing is ever run from the volume: it holds downloads and git objects, never programs that a boot
unpacks.

On local Docker the volume is a local disk: a second sandbox clones in ~0.4 s instead of ~0.7 s and
installs from the cache without the network (e.g. uv 0.2 s instead of 1.4 s, npm 0.6 s instead of 3.8 s).
On Modal, volumes are a remote network filesystem (`virtiofs`) whose cold per-file latency is slower
than downloading fresh or running `sbx image bake`, so `[cache]` is not offered there.

To empty it, remove the volume while no sandbox uses it: `docker volume rm sbx-cache`. sbx never deletes it.

## Docker and the VM runtime

```toml
[profiles.P.sandbox]
docker = true        # also selects runtime = "vm"
```

In `sbxctl.config.ts`: `docker()`, or `runtime: "vm"` alone for the VM without Docker.

Modal's default runtime (gVisor) can't run Docker. `runtime = "vm"` gives the sandbox a full virtual
machine with its own kernel, at the same price, and `docker = true` adds Docker Engine with the buildx and
compose plugins. dockerd starts on every boot. Images, volumes and containers live in the snapshot; before
a sleep sbx stops the running containers and dockerd cleanly, and on wake it starts those containers again.

- **Existing sandboxes** pick the setting up on their next wake: they move to the VM runtime and install
  Docker then.
- **Memory:** on the VM runtime a sidecar's memory comes out of the sandbox's own, so with AWS enabled
  the edge's 512 MiB (`[edge] memory`) is taken from `[sandbox] memory`.
- **Inside a container** the edge isn't set up. Ordinary internet access works. For the hosts whose
  credentials are added at the egress (GitHub, and OpenAI in api-key mode), give the container the
  sandbox's CA bundle, e.g. `-v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro`.
  AWS calls from inside a container are not signed; make them from the sandbox itself.
- **Private registries on AWS:** `aws ecr get-login-password | docker login …` and `docker pull` work as
  they are.

## SSH to hosts on a second tailnet

A profile can also join a second tailnet (for example a company tailnet) through a second userspace
tailscaled, used only for SSH (`[profiles.P.extra_tailnet]`: `name`, `tag`, `oauth_file`, and `ssh`
entries `{alias, host, user}`; setting `name` turns it on. In `sbxctl.config.ts`: `tailscaleSsh({…})`).
Each entry becomes `Host <alias>` in the sandbox's `~/.ssh/config`, so `ssh <alias>` logs in to that host
through Tailscale SSH. The tailnet identity is the credential, so no key exists anywhere; that tailnet's
policy decides which hosts and users the tag may reach. If the sandbox can't be given a key for that
tailnet (its OAuth file is missing, say), sbx skips it with a message and the sandbox joins on its next wake.

## T3 pairing

`sbx up` opens the `t3code://pair` link. T3 always asks "Add the backend at …?" and has no API or setting
to skip it. With `[t3] auto_confirm` (on by default), sbx clicks Confirm through macOS accessibility, only
in a prompt that names that sandbox's exact origin. This needs Accessibility permission for the app
running sbx, and `swiftc` (the Xcode command line tools) the first time, to build the small helper that
does it; without them, you confirm by hand. After confirming, sbx waits for T3's session to appear in
the sandbox and pairs once more if it doesn't. `[t3] auto_pair = false`, or `--no-open`, only prints the links.

The T3 server in a sandbox is the version of the T3 desktop app on the broker host
(`[sandbox] t3_version = "auto"`, read from `~/.t3/bin/t3 --version`), installed again on the next wake
after the app updates. Or pin an npm version of `t3`.

## S3 Connect

For S3 Code (a fork of T3 Code with its own Connect relay): `s3Connect({ relayUrl, accounts })` in a
profile written as code links each new sandbox to its maker's S3 Connect account, so that it shows up on
their phone and other devices with nothing paired or approved. It needs `t3()` in the profile.

```ts
s3Connect({ relayUrl: "https://relay.example.com", accounts: { ada: "ada@personal.example" } })
```

It links where the profile's credentials are (on a control plane, as the person who signed in to it),
with the relay's service link secret, kept as the team secret `s3-connect` (field `S3_LINK_SECRET`).
That secret can only link and unlink, and only for the accounts the relay lists. Nothing of it enters the
sandbox. A sandbox stays linked across sleeps, and `sbx rm` unlinks it. `accounts` maps a person's name
in sandboxes to their S3 account's email, where that is not the email they signed in to the control
plane with.

A sandbox that [wakes on a schedule](#scheduled-wakes) is woken as its maker's, so it is in their
S3 Connect then too. One that starts every wake from the profile's image (`[sandbox] fresh`) has a
new T3 server each time: it is linked again on each wake, and the link the last server had is
taken away. One sandbox is in one account: S3 Code's server keeps a single account it is linked
to, so a teammate sees someone else's sandbox in the list of the control plane's sandboxes, not
among their own environments.

## Linked environments

`[t3_link] enabled = true` links T3 Code on your machine to each sandbox's T3 server, so that the agents
in T3 Code there can work in the sandbox: list its threads and start them, send to them, delegate a task
to it (`delegate_task` with the sandbox's environment), move a thread to it. It needs S3 Code (T3 Code's
fork with linked environments) on your machine and in the sandbox, and the t3 plugin. A link goes one
way: the sandbox's agents get nothing of your machine. It is yours to turn on, for your machine, also in
a shared profile (`sbx profile set app t3_link.enabled true`); `t3_link.access` is what your agents may
do there, T3's modes from `"read-only"` to `"full-access"` (the default).

`sbx up NAME` links it. A link is made in two halves:

- **A ticket**, minted in the sandbox by whatever reaches into it: the sandbox's T3 environment id, the
  addresses any machine reaches its T3 server at, and a pairing code good for one use within five
  minutes. `sbx t3-link ticket NAME --json` prints one. It runs where the profile's credentials are: for
  a profile with a [control plane](#a-control-plane) that is the control plane, where it is an operation
  of its API and its MCP server too. The addresses are S3 Connect's tunnel first (`[s3]`), so the link
  works wherever you are, then the network's own address where the network publishes the sandbox (a
  tailnet). Neither is needed: with the ssh network the ticket may have none.
- **The linking**, done by the T3 server that keeps the link: `t3 environment link` against its own
  data. On your machine sbx adds its ssh forward to the ticket's addresses (it only works while sbx
  forwards), and T3 keeps them all, using one that answers each time.

T3 Code does not need sbx to link a sandbox: S3 Code, which makes and wakes sandboxes through a control
plane with nothing of sbx on your machine, asks the control plane for a ticket and links the sandbox
itself. That is also how a link from one sandbox to another is made: the other sandbox's T3 server is
the one that takes the ticket.

A link lasts 30 days from its last use. `sbx up` leaves one that answers as it is, and makes it again when
it stopped answering, is near its end, or the sandbox has a new T3 server (`[sandbox] fresh` makes one
each wake). `--no-open` leaves T3 Code alone. `sbx rm` unlinks it on the machine that removes the
sandbox. `sbx t3-link ls` lists this machine's links to a profile's sandboxes and whether each answers;
one removed from another machine shows as `gone`, and `sbx t3-link rm NAME` takes it away. `sbx t3-link
add NAME [--access MODE]` links one by hand. A link shows in the sandbox's T3 under Settings → Sharing &
access → Authorized clients, where it can be revoked.

### Between sandboxes

`[t3_link] sandboxes = true` (the team's setting, off by default) lets the profile's sandboxes be linked
to each other, on request: `sbx t3-link sandbox add FROM NAME [--access MODE]` lets the agents in FROM
work in NAME, as yours do from your machine. An agent in one sandbox can then hand tasks to others and
follow them, with no machine of yours on. It is the same two halves: a ticket minted in NAME, taken by
FROM's T3 server. Both have to be awake (nothing is woken), and NAME needs an address FROM reaches: S3
Connect (`[s3]`) or a tailnet. It runs where the profile's credentials are, so on a control plane it is
an operation of its API and its MCP server. The link is noted with FROM: `sbx t3-link sandbox ls FROM`
lists FROM's links and whether each answers, and `sbx t3-link sandbox rm FROM NAME` takes one away, also
to a NAME removed since (it shows as `gone`; the link would otherwise stop answering and lapse after 30
days). Removing FROM takes its links with it. `t3_link.sandboxes` without `t3_link.enabled` links
nothing to your own machine.

The sandbox's T3 server is told to accept links (`linkedEnvironmentsEnabled`, which servers older than S3
0.1.16 need) when a ticket is minted. One too old to keep a linked agent's limits is refused, saying so.

## Rex

Every sandbox also runs a [Rex](https://www.superlogical.com/rex) server, one for the sandbox, which
everyone who joins it shares. Rex saves its sessions when the sandbox sleeps and restores them on wake.

- On a tailnet, Tailscale Serve publishes it at `https://<prefix><name>.<tailnet>:8443`. Tailscale
  identifies who is calling and Rex admits only identified tailnet users.
- Over ssh, it also listens on the sandbox's loopback, and each person's forwarder brings that to
  `http://127.0.0.1:<port>` on their machine, which is the host Rex.app gets. (Rex.app 1.0.0 quits at
  launch with a host it reaches only through `ssh://`; the `rex` CLI reaches it that way too:
  `rex -S ssh://<you>@sbx-<name>`, whose own server in the sandbox is the shared one.)

Rex.app shows only the hosts in its own list. That list lives in its preferences (`RexSync.servers`), and
the app mirrors it into the Rex home; `rex hosts add` writes only the home and is never imported into the
app. So `sbx up` writes the app's list directly, using the same record shape as "Add Remote Host…". The
app only rereads that list at launch, so sbx quits Rex.app, writes the record and relaunches it in the
background; terminals keep running in Rex's servers. `sbx rm` removes the record the same way, with one
relaunch however many sandboxes it removes.
`[rex] app_relaunch = false` writes the list without relaunching. This relies on Rex.app's private
preferences, which a Rex update could change.

## The Codex app

`[codex_app] enabled = true` adds each sandbox to the Codex desktop app on your machine as a remote
connection, with its repos as project folders. The app runs Codex inside the sandbox over ssh, in your
own account there, so the profile needs the [ssh network](#networks-tailscale-or-ssh) and Codex
(`[codex]`). Nothing of it is in the sandbox: it is yours to turn on, for your machine, also in a shared
profile (`sbx profile set app codex_app.enabled true`).

`sbx up NAME` writes the sandbox into the app's setup file, `~/.codex/codex-app/config.json`
(under `$CODEX_HOME` when that is set):

```json
{ "version": 1,
  "remoteConnections": [{ "sshAlias": "sbx-api.nowake", "projects": [{ "remotePath": "/work/app", "label": "app (api)" }] }] }
```

The file may be your own. sbx changes only the connections it put there, which it keeps a record of in
its state directory, keeps everything else in it, and leaves a file it doesn't understand untouched,
saying why. An app that is running is then told to read the file again, in the background, and connects;
it asks once before it uses a new project folder. An app that isn't running is not started: it reads the
file when it next starts. `--no-open` leaves both alone.

The app connects to the hosts it knows again by itself, when it starts and whenever a connection drops.
By the sandbox's usual name, `sbx-<name>`, that would wake every sandbox it knows, and none would stay
asleep. So the app gets the sandbox's second name, `sbx-<name>.nowake`: the same host, but a connection
to it never wakes the sandbox. A sandbox that sleeps drops out
of the app, and `sbx up NAME` brings it back. While it sleeps the app tries again every twenty seconds;
sbx remembers for a few minutes that it found the sandbox asleep, so those tries ask nobody and cost
nothing (one woken by a teammate is therefore back in your app within five minutes, or at once with
`sbx up NAME`). What Codex does for the app counts as use (`codex` in `sbx activity`), so a sandbox stays
awake while it works there.

Codex runs in the sandbox as it does for T3: through your model proxy (`[models]`) or with an API key
added at the egress (`[codex] auth = "api-key"`). In a profile with neither, the app connects and then
asks you to sign in to OpenAI for that sandbox.

The app has no way to forget a connection for you. `sbx rm` takes the sandbox out of the file and says
so: remove it in the app's Settings → Connections. Turning the setting off leaves the file and the app
as they are; what belonged to a sandbox removed meanwhile is taken out of the file the next time it is on.
This relies on what version 26.1123 of the app reads, which an update could change.

## How credentials stay out

- **GitHub**: Modal's outbound policy replaces the `Authorization` header on HTTPS requests to
  `github.com`, `api.github.com`, `uploads.github.com` and `raw.githubusercontent.com`. The token is a
  Modal Secret, resolved outside the container. `git` and `gh` work with no credential helper.
  With `per_person`, the edge sidecar handles GitHub's hosts too (its CA then also covers `github.com`
  and `githubusercontent.com`): each account sends a placeholder of its own (`sbx-gh-<account>`, as
  `GH_TOKEN` and as git's password), and the edge swaps the maker's for their token. A sandbox acts
  as its maker only: anyone else's placeholder is refused, saying to use a sandbox of their own.
- **GitHub from an identity broker**: with `[github] broker`, no GitHub token is kept by sbx at all.<a id="github-from-an-identity-broker"></a>
  Each person links their GitHub account once at a broker that keeps (and refreshes) their GitHub
  token, and trusts the control plane as an OpenID Connect issuer (below). The edge trades the
  sandbox's identity token at the broker's RFC 8693 token endpoint, with `resource=github`, for its
  maker's GitHub token, holds it in memory, and gets it again at 80% of its life (and once more
  when GitHub answers 401). Inside, nothing changes: the same placeholders (`sbx-gh-<account>` as
  `GH_TOKEN` and as git's password) go out, and the edge rebuilds them with the token: git's Basic
  as `x-access-token:<token>`, gh's `token`/`Bearer` with the token. A request that carries no
  placeholder goes as it was. When the broker refuses (the maker has not linked an account, say),
  the request is answered 403 with the broker's `error_description`, and asked again within a
  minute. A sandbox acts as its maker only, and one made for a delegator is not given the exchange
  at all. On Nitro the node's proxy does this; a sandbox with the broker is made only on a node whose
  proxy says it can (`features` in its `/admin/health`), and on one with an older sbx-node-daemon
  image it is refused, saying to roll the node-proxy DaemonSet to a new one.

  ```toml
  [profiles.app.github]
  enabled = true
  broker = { token_endpoint = "https://auth.example.com/oauth2/token", audience = "https://auth.example.com" }
  # resource = "github"   (the default)
  ```
- **AWS**: a sidecar container (`src/plugins/aws/edge/edge.py`) assumes the profile's role with its Modal
  OIDC token (no stored keys). In the main container `libnss_sbx` (`src/plugins/aws/nss_sbx.c`) resolves
  `*.amazonaws.com` to the sidecar, which terminates TLS with a CA that only the sandbox trusts. The CA is
  name-constrained to `amazonaws.com`. The sidecar discards the placeholder signature and re-signs with
  the real credentials. The re-signer is tested against botocore (`src/plugins/aws/edge/test_sigv4.py`).
  Only requests signed with the placeholder key are re-signed. A request signed with a real key (for
  example credentials a program got from `sts:AssumeRole`, or a URL presigned by AWS such as an ECR layer
  download) passes through untouched.
  Statically linked Go binaries skip NSS, so common endpoints for the region are also listed in
  `/etc/hosts`. Anything that bypasses both reaches AWS with placeholder keys and fails.
  Not supported yet: presigned URLs made inside the sandbox, and S3's signed streaming uploads.
- **Services that trust the sandbox itself (token exchange)**: a plugin can ask the edge for a
  service's own token, got for each sandbox and never stored (`EdgeExchange`,
  [docs/plugins.md](docs/plugins.md#the-edge)). The control plane is then an OpenID Connect issuer:
  it signs each sandbox a five-minute identity token (`sub` = `sbx:<person>:<profile>/<sandbox>`,
  `sbx_emails` every address that person signs in to the control plane with, EdDSA, keys at
  `<issuer>/.well-known/jwks.json`), which only the sandbox's edge sidecar can ask
  for (`POST /v1/sandbox/identity-token`, with a token of its own that the sandbox never has). The
  edge trades it at the service (RFC 8693) for a short-lived token, and puts that on the sandbox's
  requests there in place of the placeholder the sandbox sent. The issuer is `SBX_OIDC_ISSUER`, else
  the address sandboxes reach the control plane at (`SBX_SANDBOX_CONTROL_URL`, `[control]
  sandbox_url`); its key is `SBX_OIDC_KEY` (an Ed25519 PEM), `SBX_OIDC_KEY_FILE`, or one made once in
  `<state>/control/oidc-signing.pem`. Control planes behind one issuer share the key.
- **Anthropic (optional)**: with `[claude] auth = "api-key"`, the egress policy sets the key as
  `x-api-key` on requests to api.anthropic.com (`sbx secret anthropic -p P`); Claude Code in the
  sandbox sends a placeholder in its place.
- **OpenAI (optional)**: with `[codex] auth = "api-key"`, the egress policy adds the key to requests to
  api.openai.com.
- **Antigravity**: the exception. sbx gives it nothing, and a person who signs in to it does so inside the
  sandbox, where that login then is ([Antigravity](#antigravity)).
- **Anything else that takes a token in a header**: `[[egress.header]]` (`egressHeader({…})`) does for one
  domain what the GitHub plugin does, from a Modal Secret you create. One that is each person's own is
  named for them: `secret = "p.{person}.linear"` is, in each sandbox, the secret its maker keeps with
  `sbx secret set linear` (`printf 'LINEAR_API_KEY=%s\n' "$KEY" | sbx secret set linear`). An [MCP server](#mcp-servers) with
  a `secret` gets its headers the same way.
- **Where a sandbox may connect to**: anywhere, unless the profile holds its sandboxes to a list:

  ```toml
  [profiles.jobs.egress]
  allow = ["registry.npmjs.org", "*.githubusercontent.com", "203.0.113.0/24"]
  ```

  They then reach those, the hosts their credentials are for (GitHub's, a model's key, each
  `[[egress.header]]`), and nothing else. A domain is reached as TLS on port 443, by the name the
  client asks for (`*.example.com`: its subdomains, not the domain itself); a CIDR on any port.
  `allow = []` leaves only the credentials' hosts. It is enforced outside the sandbox, by the
  provider, so nothing in the sandbox can lift it, root included: an agent that was told what to
  do by something it read cannot send what it found to an address of its choosing. It is for
  sandboxes that run with nobody watching ([a start command](#a-start-command)); what a person
  works in usually needs the whole internet. Package registries, a sign-in page, an MCP server:
  whatever the work needs has to be on the list, and what is missing fails as a refused
  connection. On Modal; a profile with a list on another provider is refused, with that said.
  Only the profile's file changes it, not `sbx profile set` on a control plane.
- **The browser**: the relay's token and the browser's sessions stay on the machine that lends it. The
  sandbox has a socket and no token; sbx's proxy on that machine adds the token and passes on only
  what browse's clients ask of a relay (its version, tools, instructions, tool calls and status), not
  pairing and not the extension's own connection.
- **Models**: your model proxy (any Anthropic/OpenAI-compatible endpoint, such as CLIProxyAPI) is
  published on a tailnet port (8318) with `tailscale serve`, and agents talk to it directly over the
  tailnet. They send the token `sbx-placeholder`, which the proxy accepts as a client key and which
  identifies nothing: the tailnet policy, which lets sandboxes reach only that port, is what keeps
  everyone else out. The provider keys and logins stay on the proxy's host. A proxy at a public address
  (Tailscale Funnel, say) takes a key of its own instead: `[models] key_secret` names the provider secret
  holding it, and the egress adds it to requests to the proxy's host. Never let such a proxy accept
  `sbx-placeholder`.
- **The tailnet itself**: the broker mints a single-use auth key that expires in 15 minutes for a
  sandbox's first boot; after that the device's identity lives in its snapshot. The OAuth client that
  mints keys never leaves the broker host.

## Turning a plugin on or off for existing sandboxes

A sandbox's image is built once, for its first boot. After that it wakes from its own snapshot, so a
plugin enabled later can't count on its image layers. Instead, the boot steps of the profile's plugins
are uploaded fresh on every wake, and they install what the snapshot lacks:

| Plugin turned on | On the sandbox's next wake |
| --- | --- |
| aws | builds the name-service module and trusts the edge CA (also after `sbx init --rotate-ca`) |
| claude, codex, antigravity, opencode | installs the CLI, or puts it back on `PATH` |
| docker | moves to the VM runtime and installs Docker Engine |
| lazyvim | installs the configured versions of Neovim and lazygit; your config is copied on every boot anyway |
| browse | installs browse and its command; the agents get its MCP server |
| coauthors | `git commit` by the shared account goes through sbx's hooks, in the repos that are there already too |
| cache | mounts the volume and points the package managers at it; the repos that are there already are mirrored |
| mcp | the agents get the servers (a stdio server's command is yours to install) |
| rex | installs the Rex server |
| t3 | installs the wanted version when the snapshot has another |
| tailscale | installs Tailscale |
| base | clones repos added to `repos` |

Turning a plugin off works the other way. While a plugin is enabled, every boot saves its cleanup script
in the snapshot. On the first boot without the plugin, that script runs once:

| Plugin turned off | On the first boot without it |
| --- | --- |
| aws | AWS hostnames resolve normally again |
| claude, codex, antigravity, opencode | the CLI is moved out of `PATH`; T3 disables the agent's provider and Rex closes its pane |
| tailscale-ssh | the SSH aliases are removed from `~/.ssh/config` |
| browse | its command is removed; the agents lose its MCP server, as with any server no longer registered |
| coauthors | its hooks and its `git` are removed, and git runs each repo's own hooks directly again |

The other plugins have no cleanup: what they installed stays in the snapshot and simply isn't started.
What a plugin registered outside the sandbox (a device on the second tailnet, a host in Rex.app) is removed
by `sbx rm`, by that plugin, so remove it by hand if the plugin is gone from the profile by then.

## Providers

The **provider** owns compute: images, instances, running commands in them, snapshots. A profile has one.
Each provider declares what it can do, and each plugin declares what it can't work without:

| Capability | What it is | Modal | exe.dev | AWS Nitro | local Docker | Needed by |
| --- | --- | --- | --- | --- | --- | --- |
| `snapshots` | filesystem snapshots | yes | yes | yes | yes | sleep and wake |
| `egress.headerInjection` | request headers set from a secret, outside the sandbox | yes | yes | yes | no | github, egress headers, codex with an API key |
| `secrets` | named secrets stored with the provider | yes | yes | yes | no | github, aws, codex with an API key |
| `sidecars` | containers next to the sandbox, with their own secrets | yes | yes | yes | no | aws |
| `sidecars.identity` | a sidecar gets an OIDC identity token of its own | yes | yes | yes | no | aws with a role |
| `runtime.vm` | a full VM with its own kernel | yes | always | always | no | docker |
| `tunnels` | public HTTPS to a port | yes | no | no | no | |
| `connectTokens` | short-lived tokens through the provider's proxy to one port | yes | yes | yes | no | ssh |
| `images` | images built ahead of a sandbox, that any number of sandboxes start from | yes | no | yes | yes | `sbx image build` and `bake` |
| `volumes` | persistent named volumes mounted into sandboxes | yes | no | no | yes | cache |
| `egress.allowlist` | a sandbox held to a list of destinations, everything else refused outside it | yes | no | no | no | `[egress] allow` |

- **Modal** (`[profiles.P.modal]`, or `modal({ profile, environment, app })`). Credentials
  come from a profile in `~/.modal.toml`. Instances are created in the Modal app `sbx` of the environment
  (default `dev`). The AWS role's trust policy names the app, so change it with care.
  Modal bills the CPUs a sandbox asks for (`sandbox.cpu`, 4 by default) all the time it is awake, used
  or not. `cpu_reserved = 1` asks for one and leaves the rest to be used, and billed, when needed: less
  for sandboxes that mostly wait, with no promise of more than one core on a busy host.
- **exe.dev** (`[profiles.P.exe]`, or `exe({ sshKey, app, placement, pool, disk, llm })`): sandboxes are
  VMs of your [exe.dev](https://exe.dev) account. The same plugins work as on Modal; see
  [exe.dev](#exedev) below for how, and for changing a profile from one to the other.
- **AWS Nitro Sandboxes** (`[profiles.P.nitro]`, or `nitro({ region, ... })`): a sandbox is a pod in a
  microVM of its own on an EKS cluster in your AWS account. The same plugins work as on Modal. AWS is
  not a finished service the way Modal and exe.dev are, so there is a setup to make first, once; see
  [AWS Nitro Sandboxes](#aws-nitro-sandboxes) below.
- **Local Docker** (`dockerLocal()`, in `sbxctl.config.ts` only): a sandbox runs as a container named
  `sbx-<name>` on this machine, and a snapshot is a committed image. It costs nothing and needs no account,
  so it is for trying sbxctl out and for testing plugins. What works: the whole lifecycle (create, run,
  setup scripts, sleep, wake, remove), repos that clone without credentials, plugins that need
  no capability, and `cache()` (a volume is a named Docker volume). What is refused: `github()`, `aws()`, `egressHeader()`, `codex({ auth: "api-key" })`,
  `docker()` and `ssh()`, with a message such as

  ```
  profile local: the github plugin needs "egress.headerInjection", which the docker provider doesn't have
  ```

  That is the point of capabilities: without a way to add a credential outside the sandbox, the choice
  would be to put the token inside it, and sbx refuses instead of doing that quietly. With no network
  plugin nothing reaches into the container from outside; use `sbx run`, or `docker exec -it sbx-<name> bash`.
  [TESTING.md](TESTING.md#without-a-cloud-account) walks through it.

Writing another provider: [docs/plugins.md](docs/plugins.md#writing-a-provider).

### Secret providers

A sandbox provider needs credentials of its own before sbx can do anything: Modal's token, exe.dev's key.
On one person's machine they can simply be there (`[modal] profile`, a profile in `~/.modal.toml`;
`[exe] ssh_key`, a key file). A team keeps them in a store everyone already signs in to, so that a repo's
config works for anyone who can sign in there and has nothing else set up. That store is the profile's
**secret provider**, and `[modal] secret` or `[exe] secret` names a secret in it:

```toml
[profiles.app.secrets]
provider = "1password"      # or "aws", the default
vault = "Engineering"

[profiles.app.modal]
secret = "sbx-modal"        # an item with the fields token_id and token_secret
```

| `[secrets] provider` | A secret is | Read with | Settings |
| --- | --- | --- | --- |
| `"aws"` | a secret in AWS Secrets Manager whose value is a JSON object, `{"token_id": "…", "token_secret": "…"}` | the `aws` CLI and your AWS sign-in (`aws login`, SSO, `AWS_PROFILE`) | `region` (`us-west-2`); `profile`, yours: the AWS profile to read with, when it is not the one you named for every profile (`sbx config aws-profile`) |
| `"1password"` | an item, by its title or id; its fields are the item's fields by their labels | 1Password's `op` CLI (version 2): the desktop app asks you to approve (turn on Settings > Developer > "Integrate with 1Password CLI"), or `OP_SERVICE_ACCOUNT_TOKEN` on a machine without the app | `vault` (any you can read); yours: `account`, the account to read with when you have several, and `keep_hours` (12) |

What each sandbox provider wants in its secret: Modal `token_id` and `token_secret`; exe.dev `ssh_key`, the
private key. A secret is read when a command first needs the provider, once per command (exe.dev's key is
kept in a file of sbx's for a day, since ssh needs one). `sbx profile show P` says where a profile's
credentials come from, and `sbx doctor -p P` that and whether they work.

**In 1Password:**

- For Modal, any item with two fields labelled exactly `token_id` and `token_secret` (a Secure Note with
  two fields added will do). The labels are what counts, not the kind of item: a Login's username and
  password are not taken for them. Of two fields with one label, the one outside any section counts.
- For exe.dev, an item of the kind **SSH Key**: its private key is the `ssh_key`. A key pasted into an
  ordinary text field loses its lines, and is refused.
- Name the item by its title, or by its id where two items share a title; a team says which `vault`. An
  `op://` reference names one field, not an item, and is not taken.
- **You are asked once a day.** With the desktop app, 1Password asks you to approve (Touch ID) for every
  new terminal, for every program that isn't started from one, and again after ten minutes without use;
  sbx reads the secret from all of those (a command in a new tab, the forwarder in the background, an
  app's connection). So what was read is kept on your machine for `keep_hours`, twelve unless you say
  otherwise, in a file only you can read (`~/.local/state/sbx/secrets/`), and every sbx until then uses
  that. It is forgotten as soon as the provider refuses it (a token that was rotated) and asked for anew.
  `sbx profile set P secrets.keep_hours 0` keeps nothing, and you approve every time. What AWS gives is
  never kept: the `aws` CLI asks nobody.
- **A prompt you didn't answer is not followed by more.** An app that keeps a connection to a sandbox
  tries again every few minutes, also while you are away; once what was kept has run out, each try
  would put a prompt on your screen. So after a prompt that wasn't approved, anything without a terminal
  (an app's connection, a background process, a coding agent's command) is refused at once and says so,
  for twelve hours. Any sbx command you run in a terminal asks again, and approving there puts all of it
  right: `sbx doctor -p P`.
- With `OP_SERVICE_ACCOUNT_TOKEN`, set `vault` (a service account must be told one); `account` is left out.

These are not the secrets sbx keeps *for sandboxes* (`sbx secret github`, `sbx secret openai`): those live
with the sandbox provider and are added to requests outside a sandbox ([How credentials stay out](#how-credentials-stay-out)).

Before secret providers the same was written as `aws_secret`, `aws_region` and `aws_profile` in `[modal]`
or `[exe]`. Those names still work, and mean `secret` there and `region` and `profile` in `[secrets]`.

In `sbxctl.config.ts` a secret is given with the provider it comes from, and a secret provider of your own
is an object with one function (see [docs/plugins.md](docs/plugins.md#writing-a-secret-provider)):

```ts
import { defineConfig, modal, onePassword } from "sbxctl"

const secrets = onePassword({ vault: "Engineering" })
export default defineConfig({ profiles: { app: { provider: modal({ secret: { from: secrets, name: "sbx-modal" } }) } } })
```

### exe.dev

```toml
[profiles.work.exe]
ssh_key = "~/.ssh/exe_dev_sbx"   # a key of your exe.dev account; or secret = "<a secret with the field ssh_key>"
# app = "sbx"                    # what this profile's VMs are grouped under (their tag)
# placement = "standalone"       # a sandbox's VM is billed while it is awake; or "pool"
# pool = ""                      # the pool for placement "pool" and for sbx's own small VMs
# disk = "50GB"
# llm = false                    # see below
```

The key: `ssh-keygen -t ed25519 -N "" -f ~/.ssh/exe_dev_sbx`, then add `~/.ssh/exe_dev_sbx.pub` to the
account (exe.dev, Security; or `ssh exe.dev ssh-key add`). It is the profile's whole credential: removing
it from the account cuts sbx off. For a team, keep the private key with the profile's
[secret provider](#secret-providers), in the field `ssh_key`, and name that secret with `secret`, as with
Modal's token. A team needs standalone VMs
allowed (`ssh exe.dev team settings standalone all-users`), or `placement = "pool"`.

An exe.dev VM lasts, with its disk, so a sandbox's VM is its own snapshot. What you see:

| | On exe.dev |
| --- | --- |
| `sbx up` of a new sandbox | a copy of the image's VM, in seconds. The image is built once, by running its steps in a VM (about a minute), not by a Docker build: it knows `RUN`, `ENV` and `WORKDIR` |
| `sbx sleep`, and a sandbox sleeping by itself | the VM is paused: a standalone VM costs nothing for CPU and memory while it is, and its disk stays |
| `sbx up` of one that sleeps | the same VM restarts: a cold boot, as on Modal, in a few seconds |
| `sbx rm` | the VM is removed, with what sbx made for it |
| Lifetime | none: `timeout_hours` limits nothing, and a busy sandbox is never put to sleep for its age |
| Snapshots | one, the VM itself: `keep_snapshots` has nothing to keep |
| Region | the account's or the pool's (`ssh exe.dev set-region`); `[sandbox] region` is refused |
| Runtime | always a VM, so Docker works |

Credentials stay outside the sandbox the same way as on Modal, with exe.dev's own means:

- **Header rules** (GitHub's token, an OpenAI key, `[[egress.header]]`): each becomes an exe.dev
  integration that adds the header outside the VM. Programs in the sandbox still call the real host
  name: a forwarder in the sandbox ends TLS with a certificate authority that exists only in that VM,
  and passes the request to the integration. A rule's domain is reached on port 443 there: a service on
  another port can't have a header rule on exe.dev.
- **AWS**: the edge runs in a VM of its own next to the sandbox's, made on each wake and removed on each
  sleep. Only that VM can get exe.dev's identity token, which is what the role trusts
  (`sbx aws-setup`, as on Modal). The sandbox reaches the edge through exe.dev's VM-to-VM link, which
  tells the edge which VM is calling.
- **Secrets**: exe.dev has no store for them, so sbx keeps them on a small VM
  (`<app>-vault-…`) that no sandbox can reach and that has no way out to the internet. Whoever holds the
  profile's key can read it, as whoever holds a Modal token can read a Modal Secret.
- **A sandbox putting itself to sleep** needs exe.dev to pause its VM. It asks through an integration
  that holds a key for pausing that one VM and nothing else, so there is no key in the sandbox either.

So next to each sandbox's VM, `ssh exe.dev ls` shows a few of sbx's own: one `<app>-img-…` per image
(paused), `<app>-vault-…`, and a `…-edge-…` per awake sandbox that uses AWS. They are small and go in the
account's pool. A plan with a limit on VMs counts them: with AWS, an awake sandbox is two. Each VM's
note says what it is (`sbx sandbox api`, `sbx edge sidecar of …`).

Several `sbx up` at once, in several terminals or by several people, share the work: an image is built
once, and the others wait for that build (`waiting for the image: another sbx is building it`). A
sandbox's image and its edge's are built at the same time.

**An sbx that is stopped midway.** A VM at exe.dev runs, and is paid for, until something pauses it,
and nothing ends it for its age. So what a stopped `sbx up` leaves (a closed terminal, a lost
connection) would stay up for good. Every `sbx up` therefore also looks for that, and says what it
did:

- a sandbox's VM that has been up for ten minutes with no sandbox running in it is paused if one ever
  ran there (`paused … : it was up with no sandbox running in it`; the sandbox is asleep, as sbx has
  it), and removed if none did (`removed … : a VM for a sandbox that was never finished`);
- an edge's VM with no sandbox awake next to it is removed, as are sbx's integrations that are attached
  to nothing, the keys of VMs that are gone, and an image's VM whose build was stopped.

It looks only at what is this profile's (its tag, or a copy of its images named as sbx names them),
never at a VM that is asleep, and never at anything made in the last ten minutes. A sandbox whose boot
fails is still left up for you to look at, and `sbx up` says that on exe.dev it stays up until
`sbx sleep` or `sbx rm`.

`llm`: a new exe.dev account has its model gateway (the `llm` integration) attached to every VM, so any
program in a sandbox can use models at the account's cost. exe.dev can't leave out single VMs, so
`llm = false` detaches it from all of them, once, and says so; `llm = true` attaches it to each sandbox;
left out, sbx leaves the account as it is.

**More than one provider in a profile.** Give the profile a section for each, and say which one a new
sandbox is made on when nothing else is asked for:

```toml
[profiles.work]
provider = "modal"        # where a new sandbox goes, unless another is asked for

[profiles.work.modal]
profile = "acme"
[profiles.work.nitro]
region = "us-west-2"
```

```sh
sbx up api                    # on Modal
sbx up big --provider nitro   # on AWS
sbx sleep big                 # no --provider: a sandbox knows where it is
```

`sbx tui` asks which when it makes a sandbox in such a profile, listing the ones the profile has. A
sandbox stays on the provider it was made on. That is noted with the sandbox (for a
[shared](#shared-sandboxes) profile in its state provider, so every teammate's machine knows), and
every later command finds it by itself; `--provider` with a sandbox that is on another one is refused.
`sbx ls` shows which each is on, `sbx profile ls` each profile's providers. In `sbxctl.config.ts`:
`provider: modal({ ... }), providers: [nitro({ region: "us-west-2" })]`.

Everything else in the profile is the same on both: its plugins, its settings, its repo, the people it
is shared with. What a provider *keeps* is that provider's, so do once with each what you did with the
first, naming the other: `sbx secret github --provider nitro` (and the other `sbx secret …`),
`sbx init --provider nitro`, and `sbx aws-setup --provider nitro`, which adds that provider's identity
to the role and keeps the other's, so the same `role_arn` works with both. `sbx doctor` checks each
provider and lists what one lacks under `with --provider NAME`, with the line to run; whether the
profile is ready is about the one new sandboxes go to (`sbx doctor --provider nitro` checks that one
alone).

Changing the `provider` line changes where new sandboxes go and moves none. A sandbox whose provider's
section was taken out of the profile is refused with a line that says so, and works again when the
section is back. Not on exe.dev: public tunnels, and volumes (so no `[cache]`).

### AWS Nitro Sandboxes

```toml
[profiles.work.nitro]
region = "us-west-2"             # where the setup is
# aws_profile = "acme"           # yours: a profile of your aws CLI for this profile only; without it, the one
                                 # you named for every profile (`sbx config aws-profile`), else its default credentials
```

A sandbox is a pod in a microVM of its own
([Nitro Sandboxes](https://docs.aws.amazon.com/eks/latest/userguide/sandboxing.html): `runtimeClassName: isolated-sandbox`)
on an EKS Auto Mode cluster. With Modal and exe.dev you sign in and run `sbx up`. On AWS something has
to be there first, and sbx keeps the two apart:

**The setup** is what stays when no sandbox runs: the cluster and, in it, a namespace, a custom EKS
Auto Mode `NodeClass` (`300 GiB` gp3 @ `500 MB/s` / `6000 IOPS`, or NVMe instance-store), a
`StorageClass` for opt-in EBS disks, service accounts for AWS edges and S3 snapshot sidecars (with
EKS Pod Identity), and the node pools sandboxes run on (Graviton nodes, one of them always on); in
the account, an ECR repository for images and a private encrypted S3 bucket for snapshots. It is made
once per account and region. The recommended one is [infra/nitro](infra/nitro), an
[Alchemy](https://alchemy.run) stack:

```sh
cd infra/nitro && bun install
SBX_USERS=arn:aws:iam::123456789012:role/dev bun alchemy deploy --stage sbx   # the people who use sbx, besides you
```

sbx never makes or changes any of it, and does not depend on Alchemy. The names the stack uses are the
provider's defaults, which is why `region` is the whole profile. A cluster set up another way works
the same once the profile names what differs:

```toml
[profiles.work.nitro]
region = "us-west-2"
# app = "sbx"                    # groups this profile's sandboxes and secrets; names the namespace
# cluster = "sbx"                # EKS Auto Mode, Kubernetes 1.36 or later
# namespace = "sbx"              # default: app
# runtime_class = "isolated-sandbox"
# disk = "ephemeral"             # or "ebs" for a dedicated gp3 EBS volume per boot
# storage_class = "sbx"          # EBS StorageClass when disk = "ebs" or waking legacy PVCs
# sidecar_service_account = "sbx-sidecar"
# snapshot_service_account = "sbx-snapshot"
# snapshot_bucket = "sbx-snapshots-<account>-<region>"
# ecr_repo = "sbx-images"
# disk_gib = 30                  # a new sandbox's disk
# platform = "linux/arm64"       # or "linux/amd64": what images are built for, and the nodes they run on
# kubeconfig = "~/.kube/config"  # to reach the cluster your own way; without it sbx signs in with the AWS credential
# kube_context = ""
```

`sbx doctor -p work` looks at each piece and says which is missing, and which key names another one.

**The provider** makes what belongs to one sandbox, and takes it away again. What you see:

| | On AWS Nitro |
| --- | --- |
| `sbx up` of a new sandbox | a pod on local ephemeral node storage (`emptyDir` + loopback `ext4` with no journal, or an ephemeral gp3 EBS volume with `disk = "ebs"`), in seconds on the warm node. Its image is built with Docker on this machine and pushed to ECR, once per image (or started from a prebuilt `sbx image build` / `bake` id). When that node is full, the next sandbox waits a minute or two for another, unless room was [held ahead of time](#aws-nitro-sandboxes) (`sbx reserve`) |
| `sbx sleep`, and a sandbox sleeping by itself | non-throwaway overlayfs `upper` changes and any modified Docker state are compressed with multi-threaded `zstd` and uploaded directly to S3 via short-lived presigned URLs (with the per-sandbox `Pod Identity` snapshot sidecar owning manifests, refs, proxy fallback, and async post-commit node blob-cache warming; zero AWS credentials inside the sandbox) as a depth-1 delta against the base (merging into a fresh base when the delta grows large). Of `/var/lib/docker` it sends only what changed since the last whole upload, and all of it again when more than a quarter or 256 MB did; then the pod is removed so a sleeping sandbox costs only its compressed S3 snapshot |
| `sbx up` of one that sleeps | a new pod on a fresh disk restoring base, single delta, and Docker state in parallel from the node-local blob cache (`internalTrafficPolicy: Local`) on same-node wakes or parallel byte-range presigned S3 GETs on cold wakes (the delta applied directly into writable `upper/` over read-only `base/`; legacy `nitro:disk:…` PVC snapshots migrate to S3 on their next sleep) |
| `sbx rm` | the pod and its S3 snapshots are removed (deferring shared ancestors with tombstones until their last child goes) |
| Lifetime | `timeout_hours`, as on Modal: the pod is ended then, leaves an exit snapshot in S3, and the sandbox is asleep |
| Snapshots | immutable S3 base + single-delta pairs pruned per `keep_snapshots` (and `sbx image bake` produces a base any number of new sandboxes can start from) |
| What a sleep keeps | the sandbox's installed tools, repos, config, and caches on top of its image (excluding `/run`, `/tmp`, `/var/tmp`, apt package caches, and systemd journal logs) |
| Runtime | always a VM of its own, so Docker works (`docker exec` too), and so do user namespaces (bubblewrap, rootless containers, as root or not): the sandbox's filesystem is the root of a mount namespace of its own, not a `chroot` |

Credentials stay outside the sandbox the same way as on Modal:

- **Header rules**: a proxy in a pod of its own, next to the sandbox's. It holds the rules' secrets and
  the key of a certificate authority made for that one boot; the sandbox gets the certificate.
- **AWS**: the edge runs in a pod of its own and signs in with the cluster's identity token for the
  setup's service account, which is what the role trusts (`sbx aws-setup`, as on Modal). The account is
  one for the whole profile, so the role trusts every sandbox of the profile alike.
- A network policy lets only the sandbox's own pod reach those pods, where the cluster enforces
  network policies (the recommended setup turns that on, and `sbx doctor` says if it can't tell).
- **Secrets** are kept in the account, in Secrets Manager (`sbx/secret/…`).
- **SSH**: a sandbox has no address on the internet, and the setup has no load balancer. `sbx ssh` and
  the forwarder go through `kubectl port-forward`, signed in to the cluster as you.

**Holding room ahead of time.** When the nodes that are up are full, a new sandbox waits about two
minutes: for a node to come, and for that node to pull the sandbox image. For a batch of sandboxes
that should not each wait, a profile can hold room first. It is off unless the profile says how
much may be held, in sandboxes:

```toml
[profiles.work.nitro]
region = "us-west-2"
reserve = 8                      # at most 8 sandboxes' worth of room held at once; 0, the default: none
```

```sh
sbx reserve --count 6 --ttl 1h --wait     # nodes that are up and have the profile's image; prints the reservation's id
sbx reserve ls                            # what is held, by whom, how much of it is ready, until when
sbx up job-1                              # takes one slot's place, in about the time it takes on a free node
sbx reserve rm ID                         # let it go before its time (--all: every one you made)
```

A slot is a pod that asks for what one sandbox and any pods of its own next to it ask for (custom
sidecars, the proxy of an `[egress] allow` list), runs the profile's image and does nothing, at a priority below every sandbox's. So the cluster ends a slot to make
room for a sandbox, whoever makes that sandbox, and `sbx up` does nothing different. Held room
costs what its nodes cost, which is why it always has an end (`--ttl`, 30 minutes unless said, 12
hours at most): the cluster ends a slot at its time whether or not your machine is still there.
`--no-image` holds the nodes without the image. The setup has to have the priority class for it
(the recommended one does, and `sbx doctor` says when a cluster lacks it). It is the nitro
provider's own: no other provider has `sbx reserve`.

The machine that runs sbx needs `aws`, `kubectl`, `docker` (to build images) and `openssl`. Images are
built for `linux/arm64`, which an Apple Silicon machine does without emulation; `platform =
"linux/amd64"` builds for Intel and AMD nodes instead, which Auto Mode starts when a sandbox needs one.

Not on AWS Nitro: public tunnels, volumes (so no `[cache]`), and confidential mode (`confidential-sandbox` denies the `exec` sbx
boots a sandbox with). ECS and plain EC2 can run Nitro Sandboxes too; this provider is for EKS only.

## Setup

Install it ([Install](#install)), or run it from a checkout, which needs [Bun](https://bun.sh):

```sh
bun install
bun link        # puts sbxctl and sbx on your PATH, in ~/.bun/bin
```

Also have a Modal profile in `~/.modal.toml` for each profile's Modal workspace
(`modal token new --profile NAME`).

### 1. Config
Copy [examples/config.toml](examples/config.toml) to `~/.config/sbx/config.toml`, or
[examples/sbxctl.config.ts](examples/sbxctl.config.ts) to `~/.config/sbx/sbxctl.config.ts`, and fill in
your tailnet, model proxy URL and profiles.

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
These commands come from the profile's plugins, so enable a plugin in the config before running its
commands (`[profiles.P.github] enabled = true`, `[profiles.P.aws] enabled = true`). `sbx doctor -p P` lists
what is missing, with the command that fixes it.
```sh
sbx secret github -p P < token                  # your GitHub token, on stdin
sbx init -p P                                   # AWS: the edge CA; its key lives only in P's Modal environment
sbx aws-setup -p P --aws-profile <aws-profile>  # AWS: OIDC provider + role; prints the role_arn to set
sbx secret openai -p P < key                    # only for [codex] auth = "api-key"
sbx secret anthropic -p P < key                 # only for [claude] auth = "api-key"
sbx doctor -p P                                 # repeat until it says ready
```
`sbx secret github -p P --from-profile Q` copies a token another profile already has.

`sbx aws-setup` needs the `aws` CLI and a local AWS profile that can change IAM in the target account.
It registers Modal's OIDC issuer there (once per account), creates or updates the role `sbx-P`
(`--role-name` for another name) and attaches the managed policies you name with `--policy-arn`
(repeatable). **Without `--policy-arn` it attaches `AdministratorAccess`**; attach only the permissions
agents need. Rerunning it brings the trust policy up to date and attaches, but never detaches.

The AWS role trusts only the `edge` sidecar of a sandbox's instance in that Modal workspace, environment
and app (the OIDC token's `sub` must match
`modal:workspace_id:<id>:environment_name:<env>:app_name:sbx:sandbox_name:sbx-*:container_name:edge:…`), and
the session name is `sbx-<sandbox>`, so CloudTrail shows which sandbox did what.
Fallback without OIDC: a dedicated IAM user's keys via `sbx secret aws -p P --aws-profile <that user>`, with no `role_arn`.

**A role per person.** With `{person}` in `role_arn` (and `{profile}` if you like), everyone acts on
AWS as a role of their own, and no provider identity is involved: the profile must be served by a
control plane, which is the OIDC issuer (`<control plane>/.well-known/openid-configuration`; its
AWS tokens are ES256). Make each role in IAM yourself (`sbx aws-setup` makes one role for a
profile, not these), trusting that issuer with `<issuer host>:aud` = `sts.amazonaws.com` and
`<issuer host>:sub` like `sbx:<person>:*` (or `sbx:<person>:<profile>/*`). A sandbox acts as its
maker, and only as its maker: everyone in a sandbox has sudo, so nothing there tells people apart,
and someone let in to another's sandbox gets an AWS error saying their own role is for sandboxes of
their own. The session name is `sbx-<person>-<sandbox>`; a maker with no role gets an AWS error
that says so.
```toml
[profiles.work.aws]
enabled = true
role_arn = "arn:aws:iam::123456789012:role/sbx-people/{person}-dev"
```

`sbx init` needs `openssl`. It writes the CA's certificate to `~/.config/sbx/profiles/P/edge-ca.crt`;
`--rotate-ca` replaces a CA the profile already has.

### 4. Model host
On the always-on machine running your model proxy (listening on 127.0.0.1, here port 8317). sbxctl
itself isn't needed there.

1. Add `sbx-placeholder` to the client keys the proxy accepts. That is the token every agent sends.
2. Publish the proxy on the tailnet: `tailscale serve --bg --https=8318 http://127.0.0.1:8317`.
3. Point `[defaults.models]` at `https://<model-host>.<tailnet>:8318` (see the examples).
4. `sbx doctor` asks the proxy for its models with that token, so it tells you if step 1 is missing.

Everyone the tailnet policy lets reach that port can use the proxy with the placeholder token, so grant
the port to the sandbox tags only (step 2 above), and make sure the proxy's management API is off or
needs its own secret.

## Testing

See [TESTING.md](TESTING.md): first without a cloud account, on local Docker, then end to end.

The unit tests need nothing but Bun; they run the lifecycle against an in-memory provider:

```sh
bun test
```

The edge sidecar's signer is Python, and is checked against botocore:

```sh
uv run --with pytest --with botocore --with aiohttp --with cryptography python -m pytest src/plugins/aws/edge/test_sigv4.py
```

## Development

Run from a checkout with `bun src/cli.ts …` in place of `sbx`; `bunx tsc --noEmit` type-checks.
`SBX_CONFIG_DIR` and `SBX_STATE_DIR` point it at another config and state directory than
`~/.config/sbx` and `~/.local/state/sbx`, to keep experiments away from your real sandboxes.

```
src/cli.ts              the command line;  cli-main.ts  the commands themselves
src/bridge.ts           persistent stdio JSON-RPC 2.0 server (`sbx bridge --stdio`)
src/commands.ts         every command, as data: the help, `sbx commands` and the tests come from it
sdk/python/             Python SDK (`Sandbox`, `SandboxInstance`, `AsyncSandbox`, `SandboxPool`, `@sbx.function`)
src/core/build.ts       what a release was built from (its commit), and whether this is one
scripts/build.ts        sbx as one file per platform, for a release
site/                   sbxctl.dev: index.html, install.sh (served at /install), llms.txt
src/skill/              what coding agents are told (guide.md, and the topics commands.md, profiles.md, schedules.md, webhooks.md, images.md, config.md) and `sbx skill` (install.ts)
src/index.ts            the public API: what sbxctl.config.ts and plugin packages import from "sbxctl"
src/core/plugin.ts      the plugin contract: hooks, the sandbox spec, guest steps, the registry
src/core/provider.ts    the provider contract
src/core/engine.ts      the lifecycle: up, sleep, rm, check, plan, doctor
src/core/config.ts      profiles and config as code;  toml.ts  config.toml as the same thing
src/core/settings.ts    what each setting is for, in a line;  check.ts  `sbx config check`
src/core/report.ts      sandboxes and profiles as `--json` prints them and the TUI lists them;  inspect.ts
src/core/state.ts       sandbox state (SQLite);  shared.ts  sharing it through a state provider
src/core/secrets.ts     the secret provider contract;  src/secrets/  aws, 1password
src/core/state-provider.ts  the state provider contract;  src/state/  aws (DynamoDB), cloudflare (D1)
src/core/wake.ts        scheduled wakes: a cron line, a single time, and when one is due
src/control/webhooks.ts webhooks: what arrives, and what is done about it (webhook-commands.ts: `sbx webhook`; src/plugins/webhooks: how each service is checked)
src/core/cron-provider.ts   the cron provider contract;  src/cron/  modal (a function on a schedule)
src/core/guest/         runner.sh and stop.sh: what runs the plugins' steps inside a sandbox
src/providers/          modal, exe, nitro, docker
src/plugins/<name>/     one directory per built-in plugin: index.ts and its guest/ scripts
src/plugins/aws/edge/   the edge sidecar and its signer test (test_sigv4.py, against botocore). It stays
                        in Python on purpose: it runs in its own container
src/tui/                the terminal UI (OpenTUI): state.ts (keys), view.ts (the screen), app.ts, actions.ts;
                        `bun src/tui/preview.ts` prints its screens from fixtures
test/                   bun tests, and fake-provider.ts, the in-memory provider they use
examples/               config in both forms, setup scripts, a plugin (plugin-dotfiles)
docs/plugins.md         writing plugins and providers
AGENTS.md               for whoever changes sbxctl, person or agent: what has to stay true
```

**A release** is made by every push to main ([.github/workflows/release.yml](.github/workflows/release.yml)):
when package.json's `version` is released already, the workflow raises its patch number, commits that
to main as `release v<version>` and releases it; set the version yourself for a minor or major release.
Pushes that change only the site or the docs make none. It builds sbx for each platform
(`bun scripts/build.ts`, which needs `bun install --os='*' --cpu='*'` first), and
the newest release is what the install script downloads. A tag `v<version>-<anything>`
(`v0.4.0-rc.1`) makes a prerelease, which only `SBX_VERSION` installs. [site/](site) is sbxctl.dev,
the page and the install script it serves at `/install`: Vercel deploys it from main.

`experiments/` holds throwaway probes of Modal behaviour. Test without Tailscale: `network.mode = "tunnel"`
plus `tunnel_allow_cidrs = ["<your ip>/32"]`.
