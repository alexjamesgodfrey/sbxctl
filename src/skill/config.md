# sbx: the configuration

How sbxctl's configuration is laid out, every setting, and how to change it safely. Read
`sbx skill show` first for the commands.

## Where it is

```sh
sbx config path --json
```

prints `configDir` (the person's configuration, `~/.config/sbx` unless `SBX_CONFIG_DIR` says
otherwise), `files` (the configuration files in effect here, each `whose`: `yours` or `repo`),
`configToml` (the file to write when there is none yet), `profilesDir` and `stateDir`.

There are two forms, and a machine uses one:

- **`config.toml`**: settings as data, plus external plugins loaded from source links (`[profiles.NAME.plugins.*]` or `sbx plugin add`). This is the form to write, and the one `sbx profile set`
  changes.
- **`sbxctl.config.ts`**: configuration as code, for custom providers, local Docker, or programmatic config. When it exists it is used and `config.toml` is ignored. `sbx profile
  set` refuses it: edit the code. It is a program the person wrote, so change it only as asked.

A configuration a teammate sent is added to the person's with `sbx config import FILE` (`sbx skill
show profiles`, "Set up a configuration someone gave the person"): not by hand.

A repo can carry a config of its own, `<repo>/.sbxctl/config.toml` (or `config.ts`), with
`.sbxctl/setup.sh` next to it. It is read only after the person ran `sbx trust` in that repo.
**Never run `sbx trust` yourself**, and say so when you changed a file under `.sbxctl/`: sbx may
ask the person to trust it again.

## The loop for any change

```sh
sbx config check --json     # before: what is there, and is it in order
# ... change it: `sbx profile set`, or edit the file
sbx config check --json     # after: exit 0 and "ok": true, or `problems` to fix
sbx doctor -p NAME --json   # then, for what only the provider can say: credentials, secrets
```

`config check` touches nothing and needs no network. It exits 1, with `"ok": false`, whenever
`problems` has anything in it, warnings included. It reports there:

- `level: "error"`: a file that is not valid TOML, a profile that does not resolve (`profile`
  says which, `message` says what is missing), a `default_profile` that names no profile.
- `level: "warning"`: a section or key sbx does not know (`setting` says which, and `message`
  often has `Did you mean ...?`). An unknown key is not an error for sbx itself, which ignores
  it, so a typo does nothing in silence. Treat every warning as something to fix: set the key
  that was meant, and take the mistyped one out with `sbx profile unset NAME SECTION.KEY`.

A repo's config that is not trusted on this machine is not a problem: `files` lists it with
`trust` (`new`, or `changed` since it was trusted), and its profiles are simply not read.

`doctor` does talk to the provider, and exits 1 while anything is to fix. A finding with
`level: "fix"` has a `fix` field: often a command for the person, such as
`sbx secret github -p work`. What it finds is about the profile's accounts, not about your
edit: when the same finding was there before your change, say so and leave it to the person.

## The layout of config.toml

```toml
default_profile = "work"              # the profile commands use without -p
aws_profile = "acme"                  # the person's AWS sign-in on this machine, for every profile

[defaults.ssh]                        # [defaults.SECTION]: shared by every profile
enabled = true

[profiles.work.modal]                 # [profiles.NAME.SECTION]: one profile's own; these win
profile = "acme"

[profiles.work.sandbox]
repo = "acme/app"                     # the main repo: /work/app, where sandboxes start
repos = ["acme/api", "acme/shared#dev"]  # next to it in every sandbox: /work/api, /work/shared (on dev)
memory = 16384
```

`repos` is for every sandbox of the profile. For one sandbox, the repos go on the command, not
into the configuration: `sbx up NAME --repo acme/app --repo acme/api`, or `sbx repos NAME --add
acme/api` (`sbx skill show`, "Several repos in one sandbox").

A setting's value is, in order: the built-in default, then `[defaults.SECTION]`, then
`[profiles.NAME.SECTION]`. `sbx profile settings NAME --json` shows each setting with the value
in effect and `from`: `default`, `your defaults`, `yours`, or for a repo's profile `repo`.

`aws_profile` is the one thing a person says once for all their profiles: the profile of the aws
CLI on their machine that sbx signs in to AWS with (`sbx config aws-profile NAME` writes it, and
without `NAME` reads it). It stands in wherever a profile names no sign-in of its own, which
`profile settings` shows as `from: "your aws_profile"` on `secrets.profile`, `nitro.aws_profile`
and `knowledge.aws_profile` (`state.profile` follows `secrets.profile`). It is read from the
person's own config only: in a repo's `.sbxctl/config.toml` it does nothing, and `config check`
says so. It gives no profile a provider: a profile is on AWS Nitro when its own `[nitro]` says
so.

A profile's name is lowercase letters, digits and dashes, starting with a letter, 63 at most;
`sbx profile rename NAME NEW_NAME` changes it while it has no sandboxes. A profile needs two
things, and `config check` says which is missing:

1. **A provider.** `[profiles.NAME.modal] profile = "..."` (a profile in `~/.modal.toml`),
   `[profiles.NAME.exe] ssh_key = "..."`, or `[profiles.NAME.nitro] region = "..."` (AWS Nitro
   Sandboxes, on a cluster that was set up for it: its other keys are that setup's names, to leave
   alone unless the person says theirs differ). A team keeps the provider's credentials in one place
   instead: `secret = "..."` in `[modal]` or `[exe]` names a secret of the profile's secret
   provider, `[profiles.NAME.secrets]` (`provider = "aws"`, the default, or `"1password"`), which
   each person reads with their own sign-in there. It is read by exactly that name, as JSON fields
   (Modal: `token_id` and `token_secret`; exe.dev: `ssh_key`), and a control plane reads it with its
   own credentials, so it must be allowed to read that name. `sbx profile show NAME` says where a
   profile's credentials come from. 1Password asks the person to approve a read, so what it gave
   is kept on their machine for `secrets.keep_hours` (12); do not set that to 0 for them, and a
   command that waits on 1Password is waiting for the person, not stuck. When a command says that
   1Password "asked for approval earlier and nobody gave it", do not retry: ask the person to run
   `sbx doctor -p NAME` in a terminal and approve there.

   A profile can have more than one of these sections, and a sandbox of it can then be made on
   any of them: for sandboxes on two providers (some on Modal, some on AWS), give the one profile
   both sections, not a second profile. `provider = "modal"`, `"exe"` or `"nitro"` at the
   profile's top level is then required, and says which a new sandbox is made on unless another
   is asked for: `sbx up NAME --provider nitro`, or the choice `sbx tui` offers. A sandbox stays
   on the provider it was made on; that is noted with the sandbox (for a shared profile, in its
   state provider, so every teammate's machine knows), and later commands need no `--provider`.
   Changing the `provider` line changes where new sandboxes go, and moves none. Everything else
   in the profile is the same on each provider. What is kept *with* a provider is not: its
   secrets, the edge's certificate authority and the AWS role's trust are set up once for each,
   by the person, with the lines `sbx doctor -p NAME` gives (`sbx init -p NAME --provider nitro`
   and the like).
2. **A network.** Exactly one of `[tailscale] enabled = true` (with `tailnet`) and
   `[ssh] enabled = true`.

A profile is **shared** when it has a state provider: `[profiles.NAME.state] provider = "aws"`
(a DynamoDB table, reached with each person's AWS sign-in; `region` and `profile` default to
`[secrets]`'s) or `"cloudflare"` (a D1 database: `account_id`, and `secret`, a secret of the
profile's secret provider holding the API token as `api_token`) or `"file"` (a SQLite file at
`path`, for the people of one machine, such as a control plane's own). Its sandboxes are then kept
there, and everyone who uses the profile sees and wakes the same ones. Someone allowed to makes
the store once, with `sbx state setup -p NAME`. Without `[state]`, a profile's sandboxes are
known only to the machine that made them. `shared = true`, which this was before, is refused
with what to write instead.

A shared profile can have a **cron provider**, which is what acts on its sandboxes' schedules
(`sbx wake NAME --cron ...`) with nobody's machine on: `[profiles.NAME.cron] provider = "modal"`
is a Modal function, in the workspace and environment of the profile's `[modal]`, that runs `sbx
wake --due` every minute. It signs in as itself: `role_arn` is an AWS role it takes with its
Modal identity, for a profile whose secrets or state are in AWS; `secret` is a Modal secret
whose keys it gets in its environment. Someone allowed to sets it up with `sbx cron setup -p
NAME`, once and again after the profile's config changed, and `sbx cron status` says whether it
runs. It needs the profile's Modal token in the secret provider (`[modal] secret`, not a
`profile` of one machine's `~/.modal.toml`). Add `[cron]` when the person asks for scheduled
wakes in a shared profile; never run `sbx cron setup` or `sbx cron rm` unasked. A shared profile
that is used through a control plane (`[auth]` on it, `[control] url` on people's machines) needs
none: the control plane acts on its schedules itself.

Everything else has a default. These are on unless turned off: Claude Code (`[claude]`),
Codex (`[codex]`), Google Antigravity (`[antigravity]`), Neovim with lazygit (`[editor] lazyvim`), T3 (`[t3]`), Rex (`[rex]`), idle
sleep (`[sleep]`). These are off unless turned on: a start command (`[start] command`), `[github]`, `[aws]`, `[browse]`, the Codex
desktop app (`[codex_app]`), co-author trailers (`[coauthors]`), Docker (`[sandbox] docker`), stored sessions (`[sessions]`),
a cross-agent message board (`[board]`), OpenCode (`[opencode]`), images built ahead of time (`[image]`), the cache (`[cache]`), telemetry (`[telemetry]`).
A profile made by `sbx profile add` says otherwise for some of these: it turns T3, Rex and
Antigravity off unless its `--plugins` names them (`sbx skill show profiles`).

The cache (`[cache] enabled = true`) mounts a persistent volume into every sandbox of the
profile, which keeps what package managers downloaded and bare mirrors of the repos from one sandbox
to the next. Each person's sandboxes use a part of it of their own. Only local Docker has volumes;
on Modal, exe.dev and Nitro a profile with `[cache]` is refused (`sbx plan NAME --json` shows the
mount under `.spec.volumes`; on Modal, use `sbx image bake` or `git.clone = "thin"` instead).

Some settings had another name before: `agents.codex` is `codex.enabled` now, `agents.claude` is
`claude.enabled`, `welcome.codex_model` and `welcome.claude_model` are `codex.model` and
`claude.model`, `models.codex_auth` and `models.openai_secret` are `codex.auth` and
`codex.secret`, and `aws_secret`, `aws_region` and `aws_profile` of `[modal]` and `[exe]` are
`secret` there and `region` and `profile` of `[secrets]`. A file that uses the old names still
works and `config check` passes it. Write today's names; `sbx profile set` given an old one
writes today's, takes the old one out of the file, and says so.

## Changing one setting

```sh
sbx profile set NAME SECTION.KEY VALUE
sbx profile unset NAME SECTION.KEY
```

- `SECTION.KEY` is a key from the tables below, such as `sandbox.memory`. At the profile's top
  level there is no section: `sbx profile set NAME provider modal`.
- With `--json` it prints `{ profile, setting, value, changed, file, copy }`: `changed` is false
  when the setting already had that value, and `copy` is where the old file was kept.
- `VALUE` is read as TOML when it is TOML: `true`, `16384`, `'["pane:dev"]'`,
  `'[{ name = "web", port = 3000 }]'`. Anything else is taken as text, so `sbx profile set work
  sandbox.repo acme/app` needs no quotes of its own. Quote a list or a table for the shell. A
  value that starts with a dash goes after `--`: `sbx profile set work sleep.load -- -1`.
- It writes `[profiles.NAME.SECTION]` in the person's `config.toml`, leaves the rest of the file
  as written (comments, order), and keeps the old file beside it as `config.toml.bak-<time>`.
- `set` refuses a key that is not a setting, so a typo fails here instead of passing. `unset`
  takes any key, which is how a mistyped one already in the file is removed.
- A repo's own table is set whole, under the repo's name:
  `sbx profile set NAME repo.app '{ panes = [{ label = "dev", command = "./dev.sh" }] }'`.
- Default sandbox tags are set by tag name: `sbx profile set NAME tags.KEY VALUE` (values are
  strings; quote a number like `'"123"'`, and pass `""` to clear an inherited `[defaults.tags]`
  value). Dotted tag names need quotes in `config.toml` (`"acme.team" = "infra"`).
- Anything deeper (`[profiles.NAME.mcp.servers.X]`, `[profiles.NAME.preview.repo.X]`) and
  anything outside one profile is not for `profile set`. `default_profile` is
  `sbx profile default NAME`, `aws_profile` is `sbx config aws-profile NAME`, a new profile is
  `sbx profile add`. For `[defaults.*]`, edit the file, then `sbx config check --json`. Keep a copy of the file beside
  it first, as `profile set` does, and keep its comments and order.

`sbx profile set` also works for a repo's profile: what it writes is the person's own layer for
that profile, in their own `config.toml`, never the repo's file. In a **shared** repo profile
only what touches the person's own machine, or only the sandboxes they make, can be set that way:
{{machine_only}}. The rest is
the repo's: change `.sbxctl/config.toml` in the repo, as a change to the repo like any other.

`mcp.servers` is one of those, and on a control plane it is the person's too: their own MCP
servers, set as one whole table, `sbx profile set NAME mcp.servers '{ notes = { url =
"https://mcp.example.com/mcp" } }'` (it replaces all of theirs; `profile unset` takes them out).
They go next to the team's and only into sandboxes that person made, never into a teammate's,
even one they wake. A server's address can work like a token: set one only when the person gave
it to you, never copy one from a teammate's settings, and never set it with `--team`, which would
hand it to everyone. One with a `secret` names a secret of the person's, `p.{person}.NAME`.

A profile's config (or `[defaults]`) can also lock settings with `locked = ["aws.bedrock", "models.*"]`
so personal settings cannot overwrite them, whether in a person's own `config.toml` or through a
control plane: `sbx profile settings NAME --json` marks those entries `locked: true` (and
`changeable: false` for a person). `"section.*"` locks every setting in `[section]`, and `"*"`
locks every setting. `[defaults]` and `[profiles.NAME]` add together: a profile can add locked
settings, never unlock what `[defaults]` locked.

## When a change takes effect

- On the next command: everything read on the broker host (which profile is the default, `rex.app`,
  `t3.app`, `browse.lend`).
- On a sandbox's next wake (`sbx sleep NAME`, then `sbx up NAME --no-open`): sizing, ports,
  panes, the sleep rule, agents, MCP servers, a plugin turned on or off, repos added to
  `sandbox.repos` (cloned then; one taken out stays where it is). A plugin turned on
  installs what it needs on that wake.
- For sandboxes made afterwards only: `sandbox.image`, `image.base`, `image.prebuilt` (`git.clone` affects new sandboxes and repos cloned on subsequent wakes).
- A profile with no sandboxes yet has nothing to wake: the next `sbx up` makes one as configured.
- `sbx setup NAME` runs the setup scripts again in an awake sandbox, without a restart.

## Things to write by hand

A first profile. Ask the person for the provider account and the network; do not guess them.

```toml
default_profile = "work"

[profiles.work.modal]
profile = "acme"                       # a profile in ~/.modal.toml
# or exe.dev:  [profiles.work.exe]    ssh_key = "~/.ssh/exe_dev_sbx"
# or AWS:      [profiles.work.nitro]  region = "us-west-2"   (signed in as aws_profile, at the top of the file)

[profiles.work.ssh]
enabled = true                         # or [profiles.work.tailscale] enabled = true, tailnet = "name.ts.net"

[profiles.work.sandbox]
repo = "acme/app"
```

Terminals a repo needs while it is worked on, started on every boot, each a shell in the repo's
directory with the command typed in. `app` is the repo's directory name under `/work`: the last
part of its name, so `acme/app` is `app`. (Also
`sbx profile set work repo.app '{ panes = [...] }'`.)

```toml
[profiles.work.repo.app]
panes = [{ label = "dev", command = "./dev.sh" }]
```

Ports people open from outside a sandbox (also `sbx profile set work sandbox.ports '[...]'`):

```toml
[profiles.work.sandbox]
ports = [{ name = "web", port = 3000 }, { name = "api", port = 8080 }]
```

Those ports in the browser, from the control plane, for everyone the profile lets in (only when the
person asks: it shares every sandbox's ports with all of the profile's people). The domain and its
wildcard point at the control plane, and the client is registered at the issuer with the redirect
address `https://<domain>/v1/auth/callback`. Apps read who opened them from `X-Sbx-User` (JSON person
and email); no app may publish port 9933, the gateway's in the sandbox. `enter` (optional) runs once
per browser, as root in the main repo, and sends the browser to the last address it printed. An upload
to an app may be up to 5 GB (128 MB on the nitro provider and on a public profile), and is refused with 413 above that:

```toml
[profiles.work.gateway]
enabled = true
domain = "sbx.example.com"
client_id = "sbx-control"

[profiles.work.sandbox]
ports = [{ name = "web", port = 3000, enter = "./print-login-link.sh" }]
```

A profile whose apps authenticate on their own (previews of a web app, say) may serve them to anyone
on the internet with no sign-in, at `https://<port>.<sandbox>.<domain>`; `wildcard` lets one more
label in front reach that port (`<team>--<page>.pages.pr-12.preview.example.com`). This exposes every
sandbox's ports in the profile to the internet: only an admin sets it, and only when asked. Give it a
domain of its own, with DNS and a certificate for `*.*.<domain>` (and `*.*.*.<domain>` for wildcard
ports). It needs no `client_id`, and no port may have `enter`:

```toml
[profiles.previews.gateway]
enabled = true
domain = "preview.example.com"
public = true
hosts = "subdomain"

[profiles.previews.sandbox]
ports = [{ name = "auth", port = 3000 }, { name = "pages", port = 3005, wildcard = true }]
```

MCP servers for the agents in sandboxes:

```toml
[profiles.work.mcp.servers.tools]      # a program the agent starts; it must be installed in the sandbox
command = "tools-mcp"
args = ["--stdio"]

[profiles.work.mcp.servers.linear]     # an HTTP server whose token stays outside the sandbox
url = "https://mcp.linear.example/mcp"
secret = "sbx-linear"                  # a provider secret; $LINEAR_TOKEN is one of its keys
headers = { Authorization = "Bearer $LINEAR_TOKEN" }
```

OpenCode with a model provider of the person's, here Morph, its key added outside the sandbox.
The provider table is OpenCode's own provider block (as in its `opencode.json`) with `secret` in
place of `apiKey`. Declared providers are the only ones OpenCode uses. `providers` and `model` are the person's: in a shared repo profile they go in
the person's own config, and only reach sandboxes that person made; `enabled` is the repo's.

```toml
[profiles.work.opencode]
enabled = true
model = "morph/morph-kimik3"

[profiles.work.opencode.providers.morph]
npm = "@ai-sdk/openai-compatible"
name = "Morph"
options = { baseURL = "https://api.morphllm.com/v1" }
secret = "sbx-morph"                   # then the person runs: sbx secret opencode morph < key-file
models = { morph-kimik3 = { name = "Kimi K3 (Morph)", tool_call = true, reasoning = true } }
```

```toml
[profiles.work.board]
enabled = true
can = "*=read,post,react,label"
channels = ["dev", "handoff"]
wake_on_inbox = true
```

External plugin packages from a source link (like Python packages, without switching to `sbxctl.config.ts` or editing sbxctl's code). Every external plugin package must ship an `sbx-plugin.toml` manifest (`id`, `version`, `description`, `entry`, optional `export`, `sbxctl`, `homepage`, `author`). Sources can be a git URL (`https://github.com/org/repo#v1`, `git+https://...@ref#subdirectory=sub`, `github:org/repo`, `org/repo#ref`, or a GitHub `/tree/` link), an npm package (`npm:sbxctl-plugin-foo@^1`, `@scope/pkg`), a `.tar.gz`/`.tgz` tarball URL, or a local directory (`./plugins/dotfiles`). Remote packages are cached under `<stateDir>/plugins` (`SBX_PLUGINS_DIR` overrides) and `import ... from "sbxctl"` resolves to the running sbxctl. Governed by lockable `[plugin_policy]` (`enabled`, `allow_domains`, `allow_plugins`). Also `sbx plugin add|ls|update|rm`:

```toml
[defaults]
locked = ["plugin_policy.*"]

[defaults.plugin_policy]
enabled = true                                  # false disables all external plugins
allow_domains = ["*"]                           # or e.g. ["github.com", "*.acme.com", "local", "npm"]; [] blocks all
allow_plugins = []                              # optional: [{ name = "dotfiles", source = "https://github.com/you/sbxctl-plugin-dotfiles#v1.0.0" }]

[profiles.work.plugins.dotfiles]
source = "https://github.com/you/sbxctl-plugin-dotfiles#v1.0.0"
# optional: enabled = false (turns off one from [defaults.plugins]), path = "subdir", export = "dotfiles"

[profiles.work.plugins.dotfiles.options]
repo = "you/dotfiles"
install = "install.sh"

# Shorthand when no options are needed:
[defaults.plugins]
motd = "https://github.com/acme/sbx-plugin-motd#v1"
```

To hold a profile's sandboxes to a list of destinations, for ones that run with nobody watching.
They then reach these, the hosts their credentials are for (GitHub, a model's key, each
`egress.header`), and nothing else, so list what the work needs (package registries too). A
domain is TLS on port 443 (`*.example.com`: its subdomains); a CIDR, any port. Only the profile's
file changes it. On Modal and Nitro:

```toml
[profiles.jobs.egress]
allow = ["registry.npmjs.org", "*.githubusercontent.com"]
```

A token for any other service, added to its requests outside the sandbox:

```toml
[[profiles.work.egress.header]]
domain = "api.example.com"
secret = "example-api"
headers = { Authorization = "Bearer $TOKEN" }
```

A command the sandbox runs by itself on every wake, which with a schedule (`sbx wake NAME --cron
...`) is a job (`sbx skill show schedules`, "A sandbox that does a job by itself"):

```toml
[profiles.jobs.start]
command = ".sbxctl/jobs/nightly.sh"    # in the main repo's directory, after the setup scripts
timeout_minutes = 45                   # ended after that, as exit 124; 0: no limit

[profiles.jobs.sandbox]
fresh = true                           # every wake from the profile's image, not from the last run's disk
```

While the command runs the sandbox counts as in use (`start` in `sbx activity`), so it needs no
`keep_awake` of its own.

Or a new sandbox for each run, made by the profile itself on a cron line, with no sandbox to make
or schedule by hand. Each is named `PROFILE-MMDDHHMM` and tagged `schedule=PROFILE`; once its run
has ended and it slept, it is removed if the command succeeded. A run is skipped while the last
one is still awake. It needs something that acts on schedules: a control plane, or `sbx cron
setup`.

```toml
[profiles.nightly.start]
command = ".sbxctl/jobs/nightly.sh"

[profiles.nightly.schedule]
cron = "0 6,14,22 * * *"               # five fields, as `sbx wake --cron`
tz = "UTC"
owner = "ana"                          # whose sandboxes they are: their settings and credentials
keep_failed = true                     # the newest failed run's sandbox stays, asleep, to look into
```

To keep a sandbox awake through a long job that nothing else notices:

```toml
[profiles.work.sleep]
keep_awake = [{ name = "training", command = "pgrep -f train.sh" }]   # awake while the command exits 0
# or: load = 1.5                                                       # awake while the load average is at least this
```

The sleep rule is given to a sandbox when it wakes, so set this first, then wake the sandbox,
then start the job.

What counts as use, for the sleep rule (`sleep.ignore` names these; `sbx activity NAME --json`
lists the ones a sandbox has): `claude`, `codex`, `antigravity` and `opencode` (the agent is working), `t3` (a thread is
running), `pane:<label>` (a repo pane, by the label it has in `[repo.<repo>] panes`), `tty:<N>`
(any other terminal), `port:<name>` (someone is connected to a published port), `load`, and the
names of your own `keep_awake` conditions. A trailing `*`
matches any ending: `"pane:*"`.

What a sandbox needs installed goes in a setup script, which sbx runs as root in the sandbox on
every boot. Write each step so that it is skipped once done:

- the person's own, for every sandbox of a profile: `<profilesDir>/NAME/setup.sh`
- the person's own, for one repo: `<profilesDir>/NAME/repos/<repo>/setup.sh`
- a repo's, for everyone who uses it: `<repo>/.sbxctl/setup.sh`

`sbx setup SANDBOX` runs them now and prints the log; its exit status is the scripts'. What is
slow and rarely changes goes in `sandbox.image` instead, as Dockerfile commands.

The first-boot welcome script (which builds the initial Rex layout, or runs any custom first-boot
commands) is customizable per person (`welcome.starter`, `welcome.script`, or locally
`<profilesDir>/NAME/welcome.sh`) or per trusted repo (`<repo>/.sbxctl/welcome.sh`). Run
`sbx welcome starters` to see built-in layouts, `sbx welcome show NAME` to copy one, `sbx welcome set`
to save it, and `sbx welcome run SANDBOX --reset` to test changes on a running sandbox. Inside the
script, `/run/sbx/welcome-lib.sh` (and plugin drop-ins in `/run/sbx/welcome.d/*.sh`) provide
`sbx_agents`, `sbx_agent_cmd`, `sbx_has_editor`, `sbx_rex_ready`, `sbx_pane_new`, `sbx_pane_split`,
`sbx_window_new`, `sbx_track_agents` and `sbx_t3_thread`.

`[image]`, off unless `enabled = true`, is for a profile that wants more say over its image:

- `base`: what the image is built on, in place of sbx's own `python:3.12-slim-trixie`. A
  registry reference (`"ubuntu:24.04"`, `"ghcr.io/acme/base:1"`), Debian or Ubuntu underneath,
  since the plugins' layers install with apt. It need not have Python. Node 24 is installed with
  apt as on sbx's own base; a base that has another Node earlier on the `PATH` keeps using that.
- `prebuilt`: an image made ahead of time, by `sbx image build` or `sbx image bake`, that new
  sandboxes start from. Its value is the id that command printed, whole: never write one by hand,
  and never shorten it to the provider's own part (`im-...`), which is refused. The id says which
  layers the image has, so a profile that has gained one since still works: it is added on top,
  and `sbx plan NAME` says which. It belongs to the provider that made it; on another of the
  profile's providers sandboxes are built from the base.

A repo's own config that sets anything in `[image]` is trusted only as it is, and asked about
again when it changes: what is in an image cannot be read in the config. Setting it for a repo's
profile in the person's own config (`sbx profile set NAME image.prebuilt ID`) needs no trust.

## What stays with the person

- `rebake`: when the control plane bakes that image anew and makes it `prebuilt`, a cron line in UTC
  (`sbx skill show images`).
- **Credentials.** `sbx secret github`, `sbx secret openai`, `sbx secret anthropic`, `sbx secret models`,
  `sbx secret opencode PROVIDER`, `sbx secret aws` and `sbx secret set NAME` read a secret from stdin and store it with the provider. Tell the person the
  command; do not ask for the token and do not put one in a file. `sbx secret set NAME` keeps
  one that is the person's own: a setting names it `p.{person}.NAME`, which is, in each
  sandbox, the secret of whoever made it (`sbx secret has NAME --json` says whether theirs is kept; `sbx secret rm NAME` takes it away, only when the person asks). `sbx secret set NAME --team` keeps
  one for everyone, which a setting names as it is: `secret = "NAME"`. Both work for whatever names
  a secret (an MCP server, an egress header, an OpenCode provider): the keys in it are the ones the
  headers use. When you were handed a token, do not write it anywhere, and do not give it to any
  command: name the secret in the config and give the person the command, with the value on stdin
  and never on the command line, where it would stay in their shell's history:
  `printf 'TOKEN=%s\n' "$(pbpaste)" | sbx secret set linear -p work`.
- **The sign-in to Antigravity.** sbx installs Google's Antigravity (`agy`) and gives it no
  credentials: the person signs in to it themselves, inside the sandbox, with their own Google
  account. Asked to sign them in, tell them where they do it: in T3 Code, in that sandbox's
  provider settings, under Antigravity; or in a terminal there, with `agy`. Either shows a Google
  link to open on their own machine and takes the code Google's page gives back. Do not
  start that sign-in, do not open its link, and do not copy a login into a sandbox from anywhere.
  The login then stays in that sandbox, so it is only for a sandbox the person alone uses: for a
  profile whose sandboxes are shared, say so, and offer `[antigravity] enabled = false`.
- **The cache volume.** `sbx rm` leaves it, and sbx has no command that empties or deletes it. Do
  not delete it yourself (`docker volume rm sbx-cache`): tell the person the command.
  It is also where one of their sandboxes leaves things for the next, so do not turn `[cache]` on
  for them unasked, and never in a repo's `.sbxctl/config.toml` without saying that the repo's
  config is then trusted only as it is.
- **Cloud accounts.** `sbx init` and `sbx aws-setup` create a certificate authority and an AWS
  role. A role per person (`aws.role_arn` with `{person}`) is made in IAM by the person, one role
  each, trusting the control plane's issuer: do not make or change those roles yourself. The tailnet's policy and OAuth client are set up in Tailscale's console.
- **A control plane and who may use it.** `[control] url` says that a profile's sandboxes are
  made by an `sbx` that runs elsewhere with the team's credentials; `[auth]` says how people sign in
  to it, and `access.people` who of its team may use the profile. They decide whose credentials are
  used and who gets in: change them only when the person asks, and never let anyone in on your own
  (`sbx team add`, `team email add`, `team domain`, `access.people`). The sign-in itself is the person's (`sbx login`): you never run it, and never handle a token. In a
  repo's config either section makes the config trusted only as it is, so say that.
- **A profile's settings on a control plane.** `sbx profile set` there changes the person's own
  setting, or, for one that is not theirs alone, the profile for everyone (its maker and the admins
  may): do that only when the person asks for it, and say that it is everyone's. `sbx profile
  history NAME` lists every such change. The provider's credentials, the names of provider secrets,
  `[secrets]`, `[knowledge]`, `[cron]` and `locked` are only an admin's to set, and `[state]`,
  `[control]` and `[plugin_policy]` are the control plane's own. The databases
  of telemetry and of a `"sql"` sessions store (`SBX_TELEMETRY_DATABASE_URL`,
  `SBX_SESSIONS_DATABASE_URL`, `_FILE`, `_SECRET`, or `sbx serve --telemetry-db` / `--sessions-db`) are set on the control plane host itself, never
  in `config.toml` or inside sandboxes.
- **Profiles and people made on a control plane.** `sbx profile add NAME --control` makes a
  profile for everyone who signs in there, kept by the control plane in its `[defaults]`' state
  provider: a profile like a `[profiles.NAME]` of its config file, with nothing deployed. Make one
  only when the person asks for it, with the name and repo they gave. `sbx team add EMAIL` lets
  someone in: only when the person asks, and only an admin can. A control plane's own config file
  says only `[defaults.state]` (where all of it is kept) and `[defaults.auth]` provider, issuer,
  client_id, audience and scopes, and names no person (`auth.also`, `auth.require` and
  `auth.delegators`, about programs and tokens, are there too): everything else is the team's settings, kept
  on the control plane (`sbx team settings`, `sbx team set`, an admin's, only when asked), and a
  control plane whose file says more does not start. A new one starts from that alone: whoever runs
  it signs in with the setup code in its log, and as its first admin puts the settings there (`sbx team set`).
- **Trust.** `sbx trust`, for a repo's config.
- **External plugins and `[plugin_policy]`.** `[plugins.*]` and `sbx plugin add` / `sbx plugin update` fetch and run third-party TypeScript/JavaScript plugin packages (each required to ship `sbx-plugin.toml`) on this machine: install, add, or update an external plugin only when the person asks, and never from a source they did not name. `[plugin_policy]` (`enabled`, `allow_domains`, `allow_plugins`) controls whether external plugins are allowed and which hosts or exact `{ name, source }` plugins are permitted — and can be locked with `locked = ["plugin_policy.*"]`; never loosen `[plugin_policy]` unless the person asks. In a repo's `.sbxctl/config.toml`, `[plugins.*]` and `[plugin_policy]` pin trust to the config (and any repo-local plugin files). On a control plane, `[plugin_policy]` is config-file-only and never changeable over a remote sign-in, while per-profile `[plugins.*]` can be changed on stored profiles (by the maker or an admin) or as team settings on file-defined profiles (by an admin), subject to `[plugin_policy]` and any `locked` rules (such as `locked = ["plugins.*"]`); `sbx plugin add`/`update`/`rm` remain local-only, while control-plane profiles use `sbx profile set`/`unset`/`add` and `sbx plugin ls`.
- **Their apps.** `t3.app`, `rex.app`, `browse.lend` decide what sbx does to the person's own
  machine: change them when asked.
- **Their welcome.** `welcome.enabled`, `welcome.prompt`, `welcome.threads`, `welcome.starter` and
  `welcome.script` are each person's own, for the sandboxes they make: `sbx profile set NAME
  welcome.threads true` or `sbx welcome set --starter editor-focus` (without `--team`) changes only
  theirs. Change them when asked.

## Every setting

At a profile's top level: `extends` (in a repo's config only: the profile of the person's own
that it builds on), `provider` (`"modal"`, `"exe"` or `"nitro"`), and `locked` (a list of
settings or `"section.*"` / `"*"` that personal settings cannot overwrite). `shared` is no
longer used: a profile is shared when it has a `[state]` provider.

{{settings}}
