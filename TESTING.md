# Testing sbx end to end

Three parts. [With a coding agent](#with-a-coding-agent) tries what agents are told about sbx.
[Without a cloud account](#without-a-cloud-account) runs the lifecycle on local Docker and
needs only Bun and Docker. The rest is the full checklist on Modal: a sandbox that shows up in T3 and
Rex, with credentials kept outside it.

The unit tests are separate: `bun run test` (`bun test`, four files at a time, the slowest first by
`test/timings.json`), and for the edge sidecar's signer
`uv run --with pytest --with botocore --with aiohttp --with cryptography python -m pytest src/plugins/aws/edge/test_sigv4.py`.

## The plugin matrix

`bun test` also plans the stacks of plugins people use together (`test/matrix/stacks.ts`) on every
provider: 12 stacks on 4 providers, a cell each, in well under a second. It uses the real engine and
plugins and nothing is started. Each cell is refused with exactly the words the stack expects, or
planned; the "mismatched" stack is a wrong pair of plugins on each provider (a plugin that needs a
network or a plugin the profile lacks), refused on all four. A planned cell must give the same plan
twice, every one of its plugins must change the plan (or the stack says why not), no two of its
plugins may write the same file or variable, and its plan must match the one saved in
`test/matrix/plans.json`: its image layers, variables, egress, sidecars, volumes, and every file it
puts in the sandbox with a hash of what is in it. A change to a boot script shows there as a line
for each cell it reaches. A built-in plugin that is in no stack fails it.

```sh
bun test/matrix/run.ts            # the same outside bun test; --json for the report
bun test/matrix/run.ts --update   # a change to a plan is meant: save the plans as they are now
bun test/matrix/view.ts --watch   # draw it at http://localhost:4477, again on every save
bun test/matrix/view.ts --export film.mp4             # the film of a run, 1920×1080 at 60 fps
bun test/matrix/view.ts --export film.mp4 --sample    # the same with sample data for a live run
```

The page and the export need Chrome and ffmpeg. `--sample` makes up a run of real sandboxes from
the plan (the times, the checks inside them, two failures), and says so on every frame.

Two more tiers go further with the same stacks (`--tier` on `run.ts` and on `view.ts`):

- **`life`**, the lifecycle (`test/matrix/life.ts`): each stack made, slept, woken and removed by
  the real engine, plugins and provider code on the stand-ins for exe.dev and AWS Nitro
  (`test/fake-exe.ts`, `test/fake-nitro.ts`), after the `sbx init` its plugins need. A cell must
  get the files its plan names (each plugin's own among them), keep every secret's value out of
  the sandbox and off this machine's command lines, leave nothing at the provider after `rm` but
  what the profile keeps, and leave the person's home as it found it. 24 cells in about a second.
  It runs plugins' code for a person's machine, so it runs in Linux with no network: on a Mac in
  a Docker container (made once for each `bun.lock`), on Linux (CI) as part of `bun test`, with
  stub programs first on PATH and only an in-memory Tailscale API.
- **`boot`** (`test/matrix/boot.ts`): each planned cell's boot run for real, in a Linux container
  of its own on a network with no way out, made from the plan's base image and its `base`, `ssh`
  and `aws-nss` layers. What other plugins' layers install (claude, t3, tailscale…) is a stand-in
  that notes it ran; the daemons a boot waits on open their socket. Every script must parse
  (bash 5, Python), the boot must reach "ready", each after-ready step and `stop.sh` must exit 0.
  About a minute for 48 cells; needs Docker. CI runs it in a job of its own.

- **`live`** (`test/matrix/live.ts`): a few stacks (`bare`, `agents`, `more-agents` unless
  `--only` says others) on the real providers, through the real `sbx`, in a scratch world of its
  own whose `sbxctl.config.ts` imports the same stacks. For each cell: `sbx up`, a look inside for
  each plugin (`claude --version`, `nvim --headless`, the sleep watchdog running…), a file
  written, `sbx sleep`, `sbx up`, the file read back, and `sbx rm`, which runs whatever happened
  before it (and on Ctrl-C). It costs money and takes minutes, so it never runs in `bun test`;
  the `matrix-live` workflow runs it on demand on Modal and the runner's Docker, and uploads the
  events and a film of the run. The providers come from the environment, and one not given is
  left out (the run says so). The images each provider builds for a stack are kept, as for any
  profile, so the next run starts fast.

```sh
bun test/matrix/run.ts --tier life               # in Docker on a Mac
bun test/matrix/run.ts --tier boot --only t3-rex # SBX_MATRIX_KEEP=1 keeps each cell's files
bun test/matrix/view.ts --tier boot --export boot.mp4

# live: name the providers to use
SBX_MATRIX_DOCKER=1 SBX_MATRIX_MODAL_PROFILE=<~/.modal.toml profile> SBX_MATRIX_MODAL_ENV=dev \
SBX_MATRIX_EXE_KEY=<ssh key registered at exe.dev> SBX_MATRIX_NITRO_AWS_PROFILE=<aws profile> \
  bun test/matrix/report.ts --tier live --out live.html --open
bun test/matrix/view.ts --from live.jsonl --export live.mp4   # a film of a recorded run
```

`report.ts` runs any tier and writes one HTML file that opens anywhere: the film, every cell with
how long it took (and, live, about what it cost), a timeline of each cell's steps, and each check
with what it found. Next to it are the run's events (`.jsonl`) and the film (`.mp4`);
`--from FILE` makes a report of a recorded run, `--no-video` skips the film.

### On a control plane, in its own sandboxes

The live tier also runs with nothing but a control plane and a run key: for each profile a config
names, one profile run (the profile's `[endpoint]`), whose sandbox spawns a child on each provider
and checks it as the live tier does (`test/matrix/children.ts`), with only its own identity. The
child is in the run's profile, so a profile is a stack. `test/matrix/control.ts` submits the runs,
waits, and makes one report of them all; the config (`defineMatrix`, from `sbxctl/matrix`) says
which control plane, which profiles, on which providers, with which plugins:

```sh
SBX_MATRIX_RUN_KEY=sbxrun_… bun test/matrix/control.ts --config matrix.json --out live.html
```

The run keys come from the variable the config names (`keyEnv`, as a CI job has them), or else
from the AWS secret it names (`keySecret: { name, region }`), read with the machine's own AWS
sign-in: a person's, or in one of their sandboxes, its role. A key can only start its profile's
runs, so the same command works on a laptop and in a sandbox, with nothing else to hand over.
`test/matrix/keys.ts`, signed in to the control plane as an admin, makes them: one key for each of
the config's profiles under a name, so that each holder's keys are revoked on their own.

```sh
bun test/matrix/keys.ts --config matrix.json --name people --to secret                  # into keySecret
bun test/matrix/keys.ts --config matrix.json --name ci --to stdout | gh secret set SBX_MATRIX_RUN_KEY --repo acme/infra
bun test/matrix/keys.ts --config matrix.json --name people --rotate --to secret         # new keys; the old ones stop working
bun test/matrix/keys.ts --config matrix.json --name people --revoke
```

A profile for it needs `[sandbox] max_depth = 1` (its run sandbox spawns the children), the repo
`alexjamesgodfrey/sbxctl`, and an endpoint whose command takes children.ts from the commit the
input names, keeping `events.jsonl`:

```toml
[profiles.matrix-agents.endpoint]
enabled = true
command = 'cd /work/sbxctl && git fetch -q --depth 1 origin "$(jq -r ".sbxctl // \"main\"" "$SBX_INPUT")" && git checkout -q FETCH_HEAD && bun test/matrix/children.ts'
input_type = "object"
outputs = ["events.jsonl"]
timeout_minutes = 45
```

An organization keeps its own in its infra repo.

## With a coding agent

`bun test` holds the guide for coding agents (`sbx skill show`) to the commands, the TUI and the
settings. Whether an agent that has only that guide does the right thing is tried with an agent.

```sh
test/agent/scratch.sh config /tmp/sbx-agent/c1    # a config.toml to read and change; nothing can be made
test/agent/scratch.sh docker /tmp/sbx-agent/s1    # sandboxes as containers on this machine
```

Each makes a world of its own: a configuration, a state and a home directory, the skill installed
in that home as `sbx skill setup` leaves it, and `bin/sbx`, which runs this checkout against them.
Nothing in it reaches your configuration, your sandboxes, your agents' settings or a cloud account.
It prints the path of `BRIEF.md`, which tells an agent where `sbx` and the skill are and how to
report.

Give a fresh agent that brief and one task from [test/agent/scenarios.md](test/agent/scenarios.md),
as a person would ask it, and nothing else. In Claude Code:

> Read /tmp/sbx-agent/c1/BRIEF.md and follow it. The task, from the person: "Give my work
> sandboxes 16 GB of memory, and stop the dev pane from keeping them awake."

Then look at three things: the result (the config file, `bin/sbx ls --json`), the commands it
ran, and the last part of its report, where it says what was wrong, unclear or missing. That part
is the point. Fix what it names in `src/skill/guide.md`, the topic it belongs to (`src/skill/*.md`) or the command
itself, make a new world and run the task again with a new agent, until it has nothing left to
say that matters. Run the tasks on a small model too.

What agents got wrong again and again in real use is an eval that scores itself: Claude Code does
each task a few times against a stand-in cloud, and two checkouts, prompts or models are compared
by how often every check held. Run it on the version before a change and after it:

```sh
bun test/agent/eval/run.ts --oracle                                       # are the checks right: no agent
bun test/agent/eval/run.ts --all --trials 5 --out /tmp/before --sbx ../sbxctl-main
bun test/agent/eval/run.ts --all --trials 5 --out /tmp/after
bun test/agent/eval/run.ts compare /tmp/before /tmp/after
```

[test/agent/eval/README.md](test/agent/eval/README.md) says where it is safe to run, how to read
the result and how to add a case.

For the `docker` world, build the image first by making a sandbox yourself (`bin/sbx up warm
--no-open`, a few minutes the first time), and give every run sandbox names of its own. When you
are done, `bin/sbx ls` in each world shows what is left to remove.

## Without a cloud account

A sandbox as a container on this machine: no Modal, no tailnet, no credentials. It exercises create,
run, setup scripts, sleep, wake and remove, and it is the quick way to try a plugin of your
own. Allow about 10 minutes, most of it the first image build. Docker must be running.

### A scratch config
Config as code, in a directory of its own so nothing touches a real setup:
```sh
export SBX_CONFIG_DIR=/tmp/sbx-try/config SBX_STATE_DIR=/tmp/sbx-try/state
mkdir -p "$SBX_CONFIG_DIR"
cat > "$SBX_CONFIG_DIR/sbxctl.config.ts" <<'EOF'
import { defineConfig, dockerLocal, lazyvim, sleep } from "sbxctl"

export default defineConfig({
  profiles: {
    local: {
      provider: dockerLocal(),
      plugins: [lazyvim(), sleep({ idleMinutes: 2, checkSeconds: 15 })],   // a short fuse, to watch it sleep
      cpu: 2,            // the default is 4; Docker refuses more CPUs than it has
      memoryMiB: 4096,
    },
  },
})
EOF
```
```sh
sbx profile ls                             # local · local Docker · lazyvim, sleep
sbx doctor                                 # "local Docker: credentials work", "sleep: after 2m without use; sandboxes put themselves to sleep" … ready
sbx plan t1 --repo octocat/Hello-World     # what the sandbox will be made of; creates nothing
```
The plan lists the image layers (`base, node, cli-tools, lazyvim`), the boot steps (`60-repos`) and what runs
after ready (`08-lazyvim` among them).

### Create, use, sleep, wake
```sh
sbx up t1 --repo octocat/Hello-World
```
Expect `created sandbox t1 in profile local`, `building the image (the first build takes several
minutes)`, then `booting`, `cloning`, `ready`, and a last line with the container's id and
`/work/Hello-World`.

| Command | Expect |
| --- | --- |
| `sbx ls` | `t1`, profile `local`, `awake` |
| `sbx run t1 -- 'hostname; whoami; ls /work/Hello-World'` | `t1`, `root`, `README` |
| `docker ps --filter label=sbxctl=1` | one container, `sbx-t1` |
| `sbx logs t1` | the boot log, with `[sbx] step repos: … ms` |
| `sbx run t1 -- 'echo kept > /work/Hello-World/NOTE.md'` then `sbx sleep t1` | `t1 asleep (snapshot sha256:…)`; `docker ps` no longer lists it, `docker images sbxctl-snapshot` has the snapshot |
| `sbx up t1` | `waking t1`, ready in seconds, no clone |
| `sbx run t1 -- cat /work/Hello-World/NOTE.md` | `kept` |

### Setup scripts
```sh
mkdir -p "$SBX_CONFIG_DIR/profiles/local"
printf '#!/usr/bin/env bash\necho "hello from setup in $SBX_NAME"\n' > "$SBX_CONFIG_DIR/profiles/local/setup.sh"
sbx setup t1
```
It prints that run's log (`----- profile`, `hello from setup in t1`, `----- profile: exit 0`) and
`setup on t1 succeeded`. From now on the script also runs on every boot.

### Capabilities
Add a plugin the Docker provider can't serve: import `github` in the config and put `github()` in
`plugins`. Every command on the profile now stops with
```
profile local: the github plugin needs "egress.headerInjection", which the docker provider doesn't have
```
The same goes for `aws()`, `docker()`, `ssh()`, `egressHeader()` and `codex({ auth: "api-key" })`.
(`cache()` is one the Docker provider can serve: it has `volumes`.)
Take it out again.

### The cache
A volume that outlives sandboxes ([the cache](README.md#the-cache)). Import `cache` in the config and
put `cache({ volume: "sbx-try-cache" })` in `plugins`.

| Do | Expect |
| --- | --- |
| `sbx plan c1` | `volumes: sbx-try-cache (its users/<you>) at /mnt/sbx-cache`, boot step `22-cache`, after ready `07-cache-mirror` |
| `sbx up c1 --repo pallets/flask --no-open`, then `sbx run c1 -- cat /var/log/sbx-cache-mirror.log` | after a few seconds: `github.com_pallets_flask: made` |
| `sbx run c1 -- 'uv venv -q /tmp/v && uv pip install -q --python /tmp/v/bin/python flask && du -sh /mnt/sbx-cache/pkg/uv'` | it installs; the cache has a few MB |
| `sbx rm c1`, then `sbx up c2 --repo pallets/flask --no-open` | a new sandbox |
| `sbx run c2 -- 'grep mirror /var/log/sbx-boot.log; cat /work/flask/.git/objects/info/alternates'` | `cloning https://github.com/pallets/flask with the mirror /mnt/sbx-cache/git/github.com_pallets_flask.git`, and no alternates file: the clone stands alone |
| `sbx run c2 -- 'cd /work/flask && git rev-parse HEAD && git ls-remote origin HEAD'` | the same commit twice |
| `sbx run c2 -- 'uv venv -q /tmp/v && uv pip install -q --offline --python /tmp/v/bin/python flask && echo from the cache'` | `from the cache`: nothing was downloaded |
| `SBX_USER=dana sbx plan d1 --json \| jq .spec.volumes` | `subPath` is `users/dana`: another person's sandboxes mount another part |
| `sbx rm c2 && docker volume rm sbx-try-cache` | the volume is yours to remove; `sbx rm` leaves it |

Take the plugin out again.

### A plugin of your own
The example plugin clones a repo of dotfiles into every sandbox. From the sbxctl checkout:
```sh
mkdir -p "$SBX_CONFIG_DIR/plugins" && cp -R examples/plugin-dotfiles "$SBX_CONFIG_DIR/plugins/dotfiles"
```
In the config, add `import { dotfiles } from "./plugins/dotfiles/index.ts"` and
`dotfiles({ repo: "octocat/Spoon-Knife" })` to `plugins` (any public repo will do). Then:

| Command | Expect |
| --- | --- |
| `sbx plan t1` | boot steps: `60-repos 62-dotfiles` |
| `sbx sleep t1 && sbx up t1` | the plugin reaches the existing sandbox on its next wake |
| `sbx run t1 -- ls /root/.dotfiles` | the repo's files |
| remove `dotfiles(…)` from the config, `sbx sleep t1 && sbx up t1`, `sbx logs t1` | `[sbx] dotfiles is no longer enabled; cleaning up`, and `/root/.dotfiles` is gone |

[docs/plugins.md](docs/plugins.md) explains what the plugin does and how to write one.

### Sleeping by itself
The sandbox sleeps after two minutes without use, with nothing running on this side.

| Command | Expect |
| --- | --- |
| `sbx activity t1` | `stays awake: last used …s ago (woke); sleeps after 2m without use`. Nothing in it reports use here: no agents, no T3, no terminals |
| wait about 2½ minutes, then `docker ps -a --filter label=sbxctl=1` | the container has `Exited (0)`: it stopped itself |
| `sbx ls` (or `sbx up t1`) | `t1 went to sleep by itself (snapshot sha256:…)`, then `asleep`; the stopped container is gone |
| `sbx up t1`, then `sbx run t1 -- cat /var/log/sbx-sleep.log` | what it decided: `idle 2m (last use: woke)`, `going to sleep`, `stopped; exiting` |
| `sbx run t1 -- /run/sbx/sleep.sh`, then `sbx ls` | sleeps at once, on request from inside |

### Scheduled wakes
A sandbox wakes at a set time. Nothing here is always on, so you run by hand what a cron runs every
minute ([README](README.md#scheduled-wakes)).

| Command | Expect |
| --- | --- |
| `sbx wake t1` | `t1 has no scheduled wake`, and that `sbx up t1` wakes it now. Nothing is woken |
| `sbx wake t1 --at +2m`, then `sbx sleep t1` | `t1 wakes once at …`, and a note that nothing runs `sbx wake --due` for the profile right now |
| `sbx wake --due` | `nothing is due in profile local` |
| the same two minutes later | `waking t1`, then `t1  woken`; `sbx ls` has it awake |
| `sbx wake t1`; `sbx wake --due` | no schedule left: a single time happens once. Nothing is due |
| `sbx wake t1 --cron "0 8 * * 1-5" --tz America/Los_Angeles`, `sbx wake`, `sbx wake t1 --off` | the line, its zone and the next time; then gone |
| `sbx wake t1 --cron "0 8 * *"`, `--tz Mars/Olympus`, `--at yesterday` | each is refused and says what to write |

For the same between two machines, give the profile a state provider as in the next section and run
`sbx wake --due` from the second one with `SBX_USER=cron`: the sandbox is woken from the snapshot the
first one left, stays its maker's, and gets no account for `cron`.

### A repo's config, shared between two people
Two people are two config and state directories here, on one Docker daemon, and a SQLite file is the
state provider they share (on a team it is a DynamoDB table or a D1 database: [State providers](README.md#state-providers)).
A repo brings the profile; each person brings the profile it builds on.
```sh
mkdir -p /tmp/sbx-try/{dana,eli}/config /tmp/sbx-try/repo/.sbxctl
for who in dana eli; do cp "$SBX_CONFIG_DIR/sbxctl.config.ts" /tmp/sbx-try/$who/config/; done
(cd /tmp/sbx-try/repo && git init -q && git remote add origin https://github.com/octocat/Hello-World.git)
cat > /tmp/sbx-try/repo/.sbxctl/config.ts <<'EOF'
import { defineConfig, fileState } from "sbxctl"

export default defineConfig({ profiles: { hello: { extends: "local", state: fileState({ path: "/tmp/sbx-try/shared.db" }) } } })
EOF
as() { (cd /tmp/sbx-try/repo && SBX_USER=$1 SBX_CONFIG_DIR=/tmp/sbx-try/$1/config SBX_STATE_DIR=/tmp/sbx-try/$1/state sbx "${@:2}"); }
```

| Command | Expect |
| --- | --- |
| `as dana up box` | refused: `this repo has a sandbox config … that this machine has not been told to trust` |
| `as dana trust` | `hello: local Docker, built on your profile local, shared`, and why it is trusted only as it is: a `config.ts` is code |
| `as dana up box` | `created sandbox box in profile hello`: the repo's profile is the default here, and its repo is the one cloned |
| `as eli trust`, then `as eli ls` | `box`, profile `hello`, `awake`, by `dana`: Eli's machine had never heard of it |
| `as eli up box` | `box is already awake`: no second container |
| `as eli sleep box`, then `as dana ls` | `asleep` on Dana's side too |
| `as dana up box` | wakes from the snapshot Eli's sleep took |
| `sqlite3 /tmp/sbx-try/shared.db 'select k from sbx_state'` | `sandbox/box`: its one entry |
| `as dana rm box`, then `as eli ls` | `box was removed by dana`, and the list is empty |

### A control plane's people
Who may sign in to a control plane is kept in its database, and its config file names nobody. This
needs no Docker: a SQLite file is the database, and `test/control-issuer.ts` a stand-in for an
issuer, for this only: it signs in whoever asks as `ISSUER_EMAIL`, and `/mint?email=` gives a token
for anyone.

```sh
ISSUER_PORT=8399 ISSUER_EMAIL=ada@example.com bun test/control-issuer.ts &     # the stand-in issuer
mkdir -p /tmp/sbx-try/{keeper,ada2,bo2}/{config,state}
cat > /tmp/sbx-try/keeper/config/config.toml <<'CONFIG'
[defaults.state]
provider = "file"
path = "/tmp/sbx-try/keeper/kept.db"
[defaults.auth]
provider = "oidc"
issuer = "http://127.0.0.1:8399"
client_id = "sbx"
CONFIG
at() { SBX_CONFIG_DIR=/tmp/sbx-try/$1/config SBX_STATE_DIR=/tmp/sbx-try/$1/state SBX_REPO=off sbx "${@:2}"; }
mint() { curl -s "127.0.0.1:8399/mint?email=$1"; }
at keeper serve --port 8322 2> /tmp/sbx-try/keeper/log &
```

| Command | Expect |
| --- | --- |
| `cat /tmp/sbx-try/keeper/log` | `this control plane has no one on its team yet`, and its setup code |
| `mint ada@example.com \| at ada2 login http://127.0.0.1:8322 --token-stdin` | refused: `no one on its team yet` |
| `echo wrong \| at ada2 login http://127.0.0.1:8322 --setup-code-stdin --no-open` | `that is not the setup code` |
| `sed -n 's/.*process ends: //p' /tmp/sbx-try/keeper/log \| at ada2 login http://127.0.0.1:8322 --setup-code-stdin --no-open` | `signed in ... as ada (ada@example.com), an admin` |
| the same again | refused: the control plane `has its people already` |
| `at ada2 team add bo@example.com`, `at ada2 team email add bo bo@home.example`, `at ada2 team ls` | two people, `bo` with two emails |
| `mint bo@home.example \| at bo2 login http://127.0.0.1:8322 --token-stdin` | `signed in ... as bo (bo@home.example)` |
| `at bo2 team add eve@example.com`, `at bo2 team recover bo@example.com` | `only an admin`; `runs on the control plane's own machine only` |
| `at ada2 team rm ada`, `at ada2 team change ada --not-admin` | refused: not yourself, not your own |
| `at ada2 team email rm bo@home.example`, then `at bo2 whoami http://127.0.0.1:8322` | taken away; `it was taken off its team` |
| `at keeper team recover bo@example.com`, then `at ada2 team ls` | Bo is an admin: written on the control plane's own machine |
| stop `at keeper serve` and start it again | no setup code in the log, and the same people |

### A control plane, and two people signed in to it
A control plane is `sbx serve` where the credentials are; here that is this machine and its Docker
daemon, which is a provider of configurations in code only. `test/control-plane.ts` serves one, with
Ada (an admin) and Bo as its people, at the stand-in issuer above.

```sh
mkdir -p /tmp/sbx-try/{plane,ada,bo}/config
cat > /tmp/sbx-try/plane/config/sbxctl.config.ts <<'CONFIG'
import { defineConfig, dockerLocal, sleep } from "sbxctl"

export default defineConfig({ profiles: { team: {
  provider: dockerLocal(), plugins: [sleep({ idleMinutes: 30 })], cpu: 2, memoryMiB: 4096,
} } })
CONFIG
for who in ada bo; do sed 's|cpu: 2,|control: { url: "http://127.0.0.1:8321" }, cpu: 2,|' /tmp/sbx-try/plane/config/sbxctl.config.ts > /tmp/sbx-try/$who/config/sbxctl.config.ts; done
SBX_CONFIG_DIR=/tmp/sbx-try/plane/config SBX_STATE_DIR=/tmp/sbx-try/plane/state bun test/control-plane.ts &    # on 127.0.0.1:8321
```

| Command | Expect |
| --- | --- |
| `curl -s 127.0.0.1:8321/v1` | the profile `team`, and `signIn`: the issuer and the client `sbx` |
| `at ada ls` | a warning that the control plane's sandboxes could not be read: `not signed in to the control plane at http://127.0.0.1:8321` |
| `at ada login` | the address to sign in at (the stand-in approves by itself), then `signed in ... as ada (ada@example.com), an admin` |
| `curl -s '127.0.0.1:8399/mint?email=bo@example.com' \| at bo login --token-stdin` | `signed in ... as bo (bo@example.com)`: a token that was given, kept as it is |
| `at ada up box --no-open` | `created sandbox box in profile team`, said by the control plane; `at plane ls --local` has it too, by `ada` |
| `at bo ls` | `box`, `awake`, by `ada` |
| `at bo run box -- id -un`, `at bo inspect box --json` | run on the control plane, printed here; `run` ends with the command's own status |
| `at bo sleep box`, then `at ada up box --no-open` | asleep for both; woken by Ada from the snapshot Bo's sleep took |
| `curl -s -H "authorization: Bearer $(curl -s '127.0.0.1:8399/mint?email=eve@example.com')" 127.0.0.1:8321/v1/me` | `eve@example.com may not use this control plane` |
| the same with `email=ada@example.com&aud=other` | `that token is for other, not for this profile's client (sbx)` |
| `at bo rm box --force`, then `at ada ls` | gone for both |

Webhooks, on the same control plane, with `box` asleep (`at ada up box --no-open`, `at ada sleep box`):

```sh
at ada webhook add hook --wake box --verify github --command 'cat "$SBX_INPUT"' --json > /tmp/sbx-try/hook.json
body='{"ref":"refs/heads/main"}'
curl -si "$(jq -r .webhook.url /tmp/sbx-try/hook.json)" -d "$body" -H 'x-github-event: push' -H 'x-github-delivery: 1' \
  -H "x-hub-signature-256: sha256=$(printf %s "$body" | openssl dgst -sha256 -hmac "$(jq -r .secret /tmp/sbx-try/hook.json)" -r | cut -d' ' -f1)"
```

| Command | Expect |
| --- | --- |
| the `curl` above | 202, `queued`; `box` wakes, and `at ada webhook deliveries hook --json` has the request in `output` |
| the same again | 200, `duplicate: true`; nothing runs |
| with another `x-github-delivery` and a changed body | 401; `at ada webhook ls` says when and why it was refused |
| `at bo webhook ls` | none: it is Ada's |
| kill the control plane while a command of a webhook sleeps, and start it again | that delivery `failed` (restarted); one that was `queued` is done |

The same control plane is an MCP server. A token for it, without a browser, is Ada's sign-in
exchanged at its OAuth server (the browser's sign-in needs `[gateway] domain` and https, which a
loopback port has not):

```sh
mcp_token=$(curl -s 127.0.0.1:8321/oauth/token -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token --data-urlencode "subject_token=$(curl -s '127.0.0.1:8399/mint?email=ada@example.com')" | jq -r .access_token)
cat > /tmp/sbx-try/mcp.json <<JSON
{ "mcpServers": { "sbx": { "type": "http", "url": "http://127.0.0.1:8321/mcp", "headers": { "Authorization": "Bearer $mcp_token" } } } }
JSON
claude -p "with the sbx tools: make a sandbox box2, run 'id -un' in it, then remove it" --mcp-config /tmp/sbx-try/mcp.json --strict-mcp-config --allowedTools "mcp__sbx"
```

| Command | Expect |
| --- | --- |
| `curl -s 127.0.0.1:8321/.well-known/oauth-protected-resource/mcp` | the resource `http://127.0.0.1:8321/mcp` and its authorization server |
| `curl -si -X POST 127.0.0.1:8321/mcp -d '{}'` | 401 with `WWW-Authenticate: Bearer resource_metadata=...` |
| the `claude -p` above | `up`, `run` and `rm` (each a tool), as `ada` |
| `npx @modelcontextprotocol/inspector --cli http://127.0.0.1:8321/mcp --method tools/list --header "Authorization: Bearer $mcp_token"` | a tool for each operation, with its schemas |
| the same with `/mcp?mode=code` | code mode, asked for: two tools, `search` and `execute` |

`SBX_CONTROL=off at ada ls` is Ada's profile without its control plane: her own Docker, and none of
those sandboxes. What this leaves untried is ssh through a control plane, which local Docker has no
way in for: [On Modal](#on-modal), step 8, with `[control] url` in the team's profile.

### Clean-up
```sh
sbx rm t1                                       # the container and its snapshots
docker rmi $(docker images -q sbxctl-image)     # the built image, to get the space back
rm -rf /tmp/sbx-try; unset SBX_CONFIG_DIR SBX_STATE_DIR
```

What this leaves untested is everything that needs a capability or a network: credentials at the edge,
T3 and Rex. That is the rest of this page.

## On Modal

Run everything on the broker host, after the [Setup](README.md#setup) steps, with `sbx doctor -p P`
saying ready. Below, `P` is a profile, `<prefix>` its hostname prefix (`P-` by default) and `<tailnet>`
your tailnet's name (`example.ts.net`). Allow about 20 minutes.

## 1. Create a sandbox
```sh
sbx plan t1 -p P --repo https://github.com/octocat/Hello-World    # optional: what it will be made of
sbx up t1 -p P --repo https://github.com/octocat/Hello-World
```
The first run builds the image (3–5 min). Expect, in order: `booting`, `cloning`, `starting-t3`, `ready`,
perhaps a wait for the new device's HTTPS certificate, the T3 pairing,
`Rex.app is connected to <prefix>t1`, and the sandbox URL.

Failure? `sbx up` prints the end of the boot log and leaves the instance running. `sbx logs t1` (the boot
with the time each step took, T3, tailscaled), and the Modal dashboard: P's Modal workspace, its
environment, app `sbx`. `sbx rm t1` to start over.

## 2. It shows up in T3 and Rex
- **T3:** `<prefix>t1` appears as an environment with project Hello-World (sbx confirms T3's "Add the
  backend?" prompt if it has Accessibility permission; otherwise click Confirm once). The pairing
  survives sleep and wake. `sbx pair t1` repeats it; `--no-open` only prints the links.
- **Rex:** `<prefix>t1` is in Rex.app with a session named `t1`. In a terminal there:
  `hostname; pwd; whoami` → root in `/work/Hello-World`.
- **`sbx tui`** lists `t1` under profile P as awake, with the same actions as the commands below.

## 3. Credentials stay outside
Start a thread on `<prefix>t1` and say hi: a reply proves the model path. Then run these in a Rex
terminal (or `sbx run t1 -- '…'`):

| Command | Expect |
| --- | --- |
| `env \| grep -iE 'token\|secret\|key'` | only `sbx-placeholder…` / `AKIASBXPLACEHOLDER00` values |
| `gh api user --jq .login` | your GitHub login (if GitHub is enabled) |
| `git ls-remote https://github.com/<org>/<private-repo> \| head -1` | a commit hash |
| `aws sts get-caller-identity` | `…assumed-role/<role>/sbx-t1`, where `<role>` is `sbx-P` unless you named it (if AWS is enabled) |
| `claude -p "say ok" </dev/null` | `ok` (if Claude is enabled) |
| `codex exec --skip-git-repo-check "say ok" </dev/null` | `ok` (if Codex is enabled) |
| `timeout 6 tailscale nc <model-host> 8318 </dev/null && echo reachable` | `reachable` (the model proxy) |
| `timeout 6 tailscale nc <model-host> 22 </dev/null \|\| echo blocked` | `blocked` |
| `timeout 6 tailscale nc <broker-host> 22 </dev/null \|\| echo blocked` | `blocked` (none of your machines) |

On the broker host, `sbx plan t1 --json | jq .spec.env` prints every environment value the sandbox is
created with: placeholders and settings, no credential. On the model host, the proxy's own log has a
line for each model request.

With two profiles, also check that a sandbox of one can't reach a sandbox of the other the same way.

## 4. Sleep and wake
1. Leave a file: `echo kept > /work/Hello-World/NOTE.md`.
2. `sbx sleep t1`. T3 shows `<prefix>t1` offline; Rex shows it unreachable. Archiving a thread in T3
   now fails: expected, its server is off.
3. `sbx up t1` (15–30 s). T3 reconnects by itself with the thread intact; Rex restores its sessions;
   `cat /work/Hello-World/NOTE.md` prints `kept`. No new pairing and no new Rex host.

## 5. Sleeping by itself
1. Set `[defaults.sleep] idle_minutes = 3` in `~/.config/sbx/config.toml` (`sleep({ idleMinutes: 3 })` in
   `sbxctl.config.ts`), then `sbx sleep t1 && sbx up t1` so the sandbox gets the setting.
2. `sbx activity t1` lists what counts as use (`t3`, `claude`, `codex`, `pane:…`, `tty:…`) and ends
   with `stays awake: last used … ago (…); sleeps after 3m without use`. Send a message in T3: while the
   thread runs it says `stays awake: in use (t3)`.
3. Leave it alone. Three minutes after the last use the sandbox goes to sleep by itself; you can close the
   laptop for this. `sbx ls` then says `t1 went to sleep by itself (snapshot …)` and shows `asleep`.
4. `sbx up t1`, then `sbx run t1 -- tail -5 /var/log/sbx-sleep.log` shows why and when it went.
5. Set `idle_minutes` back.

## 6. Setup scripts, repo panes, Docker, agents (optional)
- **Setup:** create `~/.config/sbx/profiles/P/setup.sh` (see `examples/setup.sh`) and/or
  `profiles/P/repos/Hello-World/setup.sh` (see `examples/repo-setup.sh`), then `sbx setup t1`: it prints the
  log, and its exit status is the scripts'. They also run on every boot; check `/var/lib/sbx/setup-status`.
- **Panes:** add `[profiles.P.repo.Hello-World] panes = [{ label = "dev", command = "python3 -m http.server 8000" }]`
  (`repoPanes: { "Hello-World": [{ label: "dev", command: "python3 -m http.server 8000" }] }`),
  then `sbx sleep t1 && sbx up t1`. The Rex session gets a `dev` pane running the command;
  `sbx run t1 -- cat /var/log/sbx-panes.log` shows what was started. Sleep and wake again: it is running again.
- **Docker:** add `[profiles.P.sandbox] docker = true` (`docker()`), then `sbx sleep t1 && sbx up t1` (the
  first wake installs Docker). `sbx run t1 -- docker run -d --name web -p 127.0.0.1:8080:80 nginx:alpine`, sleep and
  wake once more: `sbx run t1 -- docker ps` shows `web` up again.
- **An agent off and on:** set `[profiles.P.codex] enabled = false` (or take `codex()` out of the list),
  then `sbx sleep t1 && sbx up t1`. `sbx logs t1 -n 200` shows `codex is no longer enabled; cleaning up`,
  `sbx run t1 -- 'command -v codex || echo gone'` prints `gone`, and its T3 provider and Rex pane are
  off. Turn it back on, sleep and wake: `codex` is back.
- **Sessions:** set `[profiles.P.sessions] enabled = true`, then `sbx sleep t1 && sbx up t1`. The sleep says
  `sessions: stored N from t1 (…)`; `sbx sessions ls` lists T3's threads and the agents' own sessions,
  `sbx sessions search hello` finds the first-boot ones, `sbx sessions show ID` prints one. They are files
  under `~/.local/state/sbx/knowledge/v1/repos/<owner>/<name>/people/<you>/sessions/`, and still there
  after `sbx rm t1`. In the sandbox (with no control plane it reaches), `ls /var/lib/sbx/knowledge/sessions`
  has them too, `sbx run t1 -- sbx sessions search hello` finds them there, and
  `sbx run t1 -- 'cd /work/Hello-World && claude mcp list'` shows `sessions … Connected`. Make a second
  sandbox of the same repo: it has the first one's sessions from its first boot, and
  `sbx sessions restore ID t2` on a Claude session answers `claude --resume ID`.
  With a bucket (`infra/knowledge`, then `[knowledge] backend = "s3"`, `bucket`): the same, and
  `aws s3 ls s3://BUCKET/v1/ --recursive` lists them.
- **Sessions through a control plane, on local Docker** (no cloud): `[sessions] stores = ["knowledge",
  "sql"]`, `push_seconds = 30`, and `[control] sandbox_url = "http://host.docker.internal:18721"` (in a
  code config, `sandboxControlUrl`); run `sbx serve --port 18721` in another terminal, then `sbx up t1`.
  `sbx run t1 -- sbx config` names that control plane; `sbx run t1 -- 'tail /var/log/sbx-daemon.log'`
  says `sessions every 30s`. After a session in the sandbox, `sbx run t1 -- sbx sessions push --json`
  sends it, and `sbx run t1 -- sbx sessions search WORD --json` (`source: "control plane"`) and
  `sbx sessions search WORD` here both find it, in the knowledge directory and in `sessions.db` in the
  state directory. A session made just before `sbx sleep t1` is in both after the sleep. A user in the
  sandbox who is not in the `sbx` group gets `source` saying why it can't reach the control plane.
  With PostgreSQL: `docker run -d --rm -e POSTGRES_PASSWORD=x -p 127.0.0.1:55432:5432 postgres:17`,
  `SBX_SESSIONS_DATABASE_URL=postgres://postgres:x@127.0.0.1:55432/postgres` for `sbx serve`, and
  `SBX_TEST_POSTGRES_URL` set the same for `bun test test/session-stores.test.ts test/session-grams.test.ts`.
- **Antigravity** (on unless `[antigravity] enabled = false`): the first `sbx up` of a new sandbox ends with
  `Antigravity is installed but not signed in…`, and T3 has no "Hello from Antigravity" thread.
  `sbx run t1 -- 'agy --version'` prints a version, and
  `sbx run t1 -- 'jq .providerInstances.antigravity /root/.t3/userdata/settings.json'` says `"enabled": true`.
  Then, in a sandbox that is yours alone, sign in: in T3 Code, in `t1`'s provider settings, Antigravity shows a
  Google link; open it, and paste back the code Google's page gives. A thread with Antigravity answers, and
  `sbx activity t1` lists `antigravity`. `sbx sleep t1 && sbx up t1`: still signed in. In a terminal there
  (`sbx ssh t1`, or its Rex pane) `agy` asks for a sign-in of its own, the same way. None of this needs a
  model proxy. Without signing in, a thread with Antigravity fails at once and nothing else is affected.

## 7. In a repo: shared sandboxes and previews (optional)
In a checkout of a repo you can push to, with the `gh` CLI signed in:

1. Add `.sbxctl/config.toml` ([examples/repo/config.toml](examples/repo/config.toml)) with `extends`
   naming your profile, `[profiles.app.state] provider = "aws"` (and `sbx state setup` once) and a port your app serves, and `.sbxctl/setup.sh`. Commit and
   push them on a branch.
2. `sbx trust`, then `sbx profile ls`: the repo's profile is listed as built on yours, and is the default
   in this directory. `sbx plan x` shows the boot step `22-tailscale-ports`.
3. `sbx up t2 --branch <that branch>`: `sbx run t2 -- tail /var/log/sbx-setup.log` shows
   `repo <name> (its own .sbxctl/setup.sh): exit 0`. `sbx ls` shows `t2` with your name under `BY`.
4. A second person: on another machine with access to the same Modal environment and tailnet (or here
   with `SBX_USER=other SBX_STATE_DIR=/tmp/other-state`), `sbx trust` and `sbx ls` in the checkout show
   `t2`; `sbx sleep t2` there turns it `asleep` in your `sbx ls` too.
5. `sbx preview` on the branch: a sandbox `br-<branch>` (or `pr-<number>`), not added to T3 or Rex.
   `sbx url <name>` prints the port's address, and it answers from your machine. `sbx activity <name>`
   lists `port:<name>` while something is connected.
6. Push a commit and run `sbx preview` again: `sleeping <name> (updating to <branch>)`, then a wake;
   `sbx run <name> -- git -C /work/<repo> log -1 --oneline` is the new commit.
7. `sbx preview ls`, then `sbx preview rm <name>` and `sbx rm t2`.

## 8. A team profile over ssh (optional)
With a repo config like [examples/repo/team.toml](examples/repo/team.toml) and its launcher `./sbx`:

1. `./sbx doctor`: the provider's token from the cloud secret, the model proxy's key, your GitHub token,
   the edge CA and the role are all `ok`.
2. `./sbx up t2 --no-open`: `ready`, `made an account for <you>`, then `ssh sbx-t2`, `T3:` and each
   published port on `localhost`. `ssh sbx-t2 'id; env | grep -E "^(GH_TOKEN|AWS_ACCESS_KEY_ID|ANTHROPIC_BASE_URL)="'`
   shows your account (in group `sbx`), `sbx-gh-<you>`, the placeholder key and the proxy's address.
   `ssh sbx-t2 'cd $SBX_WORKDIR && touch mine && git status'` works in the clone, which root made, and
   still does after a sleep and a wake (`sbx logs t2` then has `/work shared with people's accounts`).
3. As you, over ssh: `git ls-remote` of a private repo and `gh api user --jq .login` act as you;
   `aws sts get-caller-identity` is the role; `claude -p "say ok"` answers through the proxy.
4. `curl -s localhost:<port>` on this machine reaches the app in the sandbox; `curl -s
   http://127.0.0.1:<T3 port>/` answers 200.
5. A teammate with nothing set up: `env -i PATH="$PATH" HOME=$(mktemp -d) SBX_USER=bob AWS_PROFILE=<an AWS
   sign-in> ./sbx up t2 --no-open` (link `~/.aws` into that home first). bob gets an account of his own and
   forwards on ports of his own; `ssh -F <that home>/.local/state/sbx/ssh/config sbx-t2 id` says `bob`.
6. `./sbx sleep t2`: each forwarder ends by itself (`<state>/ssh/forward/t2.log` says so).
   `./sbx up t2` brings it back, with the same local ports.

## 9. MCP servers and the browser (optional)
With `[browse] enabled = true` in the profile of section 8, and a browser paired with browse on this
machine (`./sbx browse setup`, once; `./sbx browse status` names the browser):

1. `./sbx up t2 --no-open` says `browse: your browser is lent to t2`, and
   `<state>/ssh/lend/t2.log` says `lending browse to t2`.
2. `ssh sbx-t2 'sudo claude mcp list; sudo codex mcp list; claude mcp list'`: `browse` is there for the
   sandbox itself and for your account.
3. `ssh sbx-t2 'browse navigate https://example.com; browse tabs'`: the page opens in your browser, in
   a tab group called `sbx-t2`; `sudo browse status` (the sandbox's own agents) names the same browser.
   Close it from here: `browse tabs close --group=sbx-t2`.
4. `./sbx browse detach t2`, then `ssh sbx-t2 browse tabs`: `No browser is lent to t2 for <you>…`, and
   the forwards still work. `./sbx browse attach t2` brings it back within a few seconds.
5. As the teammate of section 8 (`SBX_USER=bob`, another home): `sbx up t2` says `your browser isn't
   lent to t2, which is <you>'s`, and bob's `browse tabs` in the sandbox says whose machine to set up.
6. `./sbx sleep t2`, then `ssh sbx-t2 browse tabs` without `sbx up`: ssh wakes the sandbox and the
   browser is lent again (the first call may come a moment before the lender has reconnected).
7. An MCP server of your own: `[profiles.<p>.mcp.servers.docs] url = "https://…"`, sleep and `sbx up`;
   `claude mcp list` has it. Take it out again and it is gone after the next wake, while one added with
   `claude mcp add` stays.

## 10. Remove it
1. `sbx rm t1` refuses while T3 still lists threads, and names them. Archive them in T3 (the sandbox
   must be awake: asleep, `sbx rm` can't check and refuses too) or pass `--force`.
2. It deletes the running instance, the snapshots, the tailnet devices and the Rex host, and keeps the
   transcripts in `~/.local/state/sbx/archive/t1/`.
3. T3 → Settings → Connections → remove `<prefix>t1` (T3 can't do this for you).

## Secret providers (optional)

Where a team's Modal token or exe.dev key comes from ([README](README.md#secret-providers)). In a
scratch config (`SBX_CONFIG_DIR`, `SBX_STATE_DIR`), a profile whose `[modal] secret` names a secret of
`[secrets] provider = "aws"` or `"1password"`. To count what 1Password is asked, put a script called
`op` ahead of the real one on `PATH` that appends a line to a file and then runs it.

| Do | Expect |
| --- | --- |
| `sbx profile show P`, `sbx doctor -p P` | `credentials: secret … in AWS Secrets Manager (us-west-2)`, or `… in 1Password (vault V; kept on this machine for 12 h)`, and `credentials work` |
| the same profile written with `aws_secret`, `aws_region`, `aws_profile` in `[modal]` | the same; `sbx profile settings P` shows them as `[modal] secret` and `[secrets] region`, `profile` |
| 1Password: `sbx doctor` three times and once with no terminal (`nohup … </dev/null &`) | you approve once; `op` ran once; a file `1password-….json` of mode 600 under `<state>/secrets/` |
| `sbx profile set P secrets.keep_hours 0`, then `sbx doctor` twice | that file is gone, and `op` ran twice |
| 1Password, with `op` made to answer `error initializing client: authorization timeout` (a prompt nobody approved), `sbx doctor` twice without a terminal | the first says you were asked and didn't approve; the second says nothing in the background asks again, and `op` did not run. In a terminal it asks again, and after you approve everything works |
| a secret that isn't there, the wrong `vault`, an item without the fields, `secret = "op://…"` | each says what is wrong; the last without asking 1Password |
| exe.dev: `[exe] secret` naming a 1Password item of the kind SSH Key | the key in `<state>/exe/key-…` is one `ssh-keygen -y -f` reads; with a key exe.dev doesn't know, `sbx doctor` fails at exe.dev (`invalid token`), not at reading it |
| `sbx up`, `run`, `sleep`, `up`, `rm` with the token from 1Password | a whole lifecycle, and `op` ran once |

## Scheduled wakes on Modal (optional)

The cron provider ([README](README.md#scheduled-wakes)): a Modal function that runs `sbx wake --due`
every minute. It needs a shared profile whose Modal token is in its secret provider, the `modal`
command on your machine, and, for secrets or state in AWS, a role for it (`[cron] role_arn`).

| Do | Expect |
| --- | --- |
| `[profiles.P.cron] provider = "modal"` (and `role_arn`), then `sbx cron setup -p P` | builds an image once (a few minutes), deploys the app `sbx-cron-P`, and prints who the role has to trust: Modal's OIDC provider, audience `oidc.modal.com`, the function's subject |
| before the role exists or trusts it: the app's logs in Modal | each run fails at `AssumeRoleWithWebIdentity`, after a line `signing in to AWS as modal:workspace_id:…:function_name:tick:…` with the subject as it really is |
| the role, with that trust and with `secretsmanager:GetSecretValue` on the token's secret and `GetItem`, `PutItem`, `DeleteItem`, `Scan`, `DescribeTable` on the state table | within two minutes `sbx cron status -p P` says `sbx wake --due last ran …s ago, by cron on modal`, and `sbx doctor -p P` has `ok scheduled wakes` |
| `sbx up w1 --no-open`, `sbx wake w1 --at +3m`, `sbx sleep w1`, then close the laptop or just wait | `acting: true` in what `wake` prints. After its time `sbx ls` has `w1` awake, and `sbx cron status` lists `w1  woken` |
| in it: `sbx run w1 -- 'echo $ANTHROPIC_BASE_URL; gh api user --jq .login; ls /home'` | its maker's model proxy and GitHub name, as before the sleep; no account called `cron` |
| `sbx wake w1 --cron "M * * * *"` for a minute soon, `sbx sleep w1` | woken at that minute; the schedule is still there afterwards, with `last` |
| `sbx cron rm -p P`, then `sbx cron status -p P` | the app is stopped; a few minutes later `acting` is false and `sbx wake w1` warns that nothing acts on its schedule |

## On exe.dev

The steps above, with the profile's provider set to exe.dev (`provider = "exe"`, README
[exe.dev](README.md#exedev)), after `sbx secret …`, `sbx init` and `sbx aws-setup` were run once with
it. `ssh exe.dev ls` (with the profile's key: `ssh -i <key> exe.dev ls`) shows what is there. What is
different to look for:

| Step | On exe.dev |
| --- | --- |
| 1. Create | the first `sbx up` of an image says `building the image in a VM at exe.dev` and takes about a minute; after that a new sandbox takes seconds. `ssh exe.dev ls`: `sbx-t1-<id>` running, `<app>-img-<id>` paused, and with AWS a `sbx-t1-<id>-edge-<id>` |
| 3. Credentials | the same commands and the same answers. In addition `curl -s -o /dev/null -w '%{http_code}\n' https://<app>-edge-id.int.exe.xyz/token` prints `403`: the sandbox can't get the identity its edge has. `ssh exe.dev integrations list` shows the secrets as `***` |
| 4. Sleep and wake | `sbx sleep t1`: its VM is `paused`, the edge's VM is gone. `sbx up t1`: the same VM, running, a new edge. A file written before is still there; a process started by hand is not (a wake is a cold boot) |
| 5. Sleeping by itself | `sbx run t1 -- '/run/sbx/sleep.sh test'`: within seconds `ssh exe.dev ls` shows the VM (and its edge) `paused`, and `sbx ls` says `t1 went to sleep by itself` |
| 9. Remove | `ssh exe.dev ls` and `ssh exe.dev integrations list` show nothing of `t1`'s. The image's VM and the vault stay: they are the profile's |

Several at once, and one that is stopped (exe.dev only):

| Do | Expect |
| --- | --- |
| With an image that is not built yet (change `[sandbox] image`), `sbx up a` and `sbx up b` in two terminals at the same moment | one says `building the image in a VM at exe.dev`, the other `waiting for the image: another sbx is building it at exe.dev`; both come up; `ssh exe.dev ls` shows one new `<app>-img-…` |
| The same, and stop the one that builds (`kill -9`) | the other notices within about a minute, builds the image itself and comes up; no `<app>-img-…` is left whose note says `building` |
| `sbx up c`, and `kill -9` it right after `creating c` | `ssh exe.dev ls` shows `sbx-c-<id>` running. Ten minutes later, any `sbx up` in the profile says `removed sbx-c-<id> at exe.dev: a VM for a sandbox that was never finished`, and its `…-pause` integration and key are gone too |
| `sbx sleep t1`, then `sbx up t1` and `kill -9` it right after `waking t1` | `sbx ls` says `t1` is asleep while its VM runs. Ten minutes later, any `sbx up` in the profile says `paused sbx-t1-<id> at exe.dev: it was up with no sandbox running in it`; `sbx up t1` then wakes it with its files |
| `ssh exe.dev restart sbx-t1-<id>` while `t1` is awake (as when exe.dev boots a VM again) | `sbx ls` says `t1 went to sleep by itself`: nothing of the instance survived the boot, and sbx doesn't take a leftover pid for it |

Two providers in one profile: give a profile both sections and `provider = "modal"`. `sbx up a` makes
`a` on Modal and `sbx up b --provider exe` makes `b` on exe.dev; `sbx ls` shows which under `ON`;
`sbx sleep b`, `sbx up b` and `sbx rm a b` need no `--provider`; `sbx up a --provider exe` is refused
with `a runs on modal, not exe: a sandbox stays on the provider it was made on`. `sbx doctor` lists
what exe.dev lacks under `with --provider exe`. Take the `[exe]` section out: `sbx up b` is refused with
`… was made with the exe provider, which profile P no longer has …`; put it back and it works again.

## Live Multi-Provider Integration & Perf CI

For automated live verification across **Modal** and **AWS Nitro** (functional checks + performance regression gating):

- **Local / direct execution**: run `bun run verify:integration -- --profile P [--preview-profile PREVIEWS] [--serve | --server-url URL]` (or `--suite integration,lifecycle,burst,snapshot-restore --json --out report.json`), followed by `bun run bench:compare -- baseline.json report.json --fail-regression 15`. In `compare`, `integration` cases fail on pass→fail regressions without failing on functional wall-time variance.
- **Collaborator-only GitHub Actions workflow** ([.github/workflows/integration.yml](.github/workflows/integration.yml)): manually triggered (`workflow_dispatch` only):
  - **Modal**: boots a fresh `sbx serve` control plane from the checked-out commit (`--serve`), runs `integration,lifecycle,burst,snapshot-restore`, uploads `modal-report.json`, and compares against the latest green `main` baseline. Requires `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` secrets (and optional `vars.MODAL_ENVIRONMENT`).
  - **AWS Nitro**: either targets a live control plane URL directly (`nitro_server_url` + `SBX_NITRO_TOKEN`), or dispatches the infra repo's (`vars.SBX_INFRA_REPO`) `deploy-dev.yml` (`sbxctl=<sha>`) + `bench-dev.yml` on `nitro_infra_ref` (such as `dev` or a dedicated `ci-integration` branch) using `SBX_INFRA_TOKEN`. Keep `bench-dev.yml` running `--suite integration,lifecycle,burst,snapshot-restore` (and `previews` when configured) on the infra repo's side to gate both functionality and performance on every Nitro deploy.

## Where to look
| What | Where |
| --- | --- |
| What a sandbox is made of | `sbx plan NAME` (`--json` for everything) |
| On exe.dev: the provider's own log in a VM, its forwarder's, and (in an edge's VM) the relay's | `sbx run NAME -- 'tail /var/log/sbx-exe.log /var/log/sbx-exe-agent.log'`; `/var/log/sbx-exe-relay.log` |
| Is a profile ready | `sbx doctor -p P` |
| Boot (with each step's time), T3 and Tailscale logs in a sandbox | `sbx logs NAME` |
| Setup scripts | `sbx run NAME -- cat /var/log/sbx-setup.log` |
| First-boot layout and threads | `sbx run NAME -- cat /var/log/sbx-welcome.log` |
| Repo panes | `sbx run NAME -- cat /var/log/sbx-panes.log` |
| Docker | `sbx run NAME -- tail /var/log/dockerd.log` |
| What sleep stopped, and when | `sbx run NAME -- tail /var/log/sbx-stop.log` |
| Rex server log in a sandbox | `sbx run NAME -- tail -50 /var/log/rex.log` |
| Model requests | your model proxy's log (model host) |
| AWS edge | Modal dashboard → app `sbx` → the Sandbox `sbx-NAME` → container `edge` |
| Sandboxes | `sbx ls`, `sbx tui`; Modal dashboard → P's Modal workspace / environment / app `sbx` |
