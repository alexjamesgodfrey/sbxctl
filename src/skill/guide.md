# sbx

Create, wake, use, sleep and remove cloud dev sandboxes with the `sbx` command line (sbxctl), and
read or change its configuration.

## What you are working with

- **A sandbox** is a persistent cloud dev VM/container: a name, main repo in `/work/<repo>` (and extras in `/work/<name>`), and profile tools (agents, T3, Rex). It is **awake** (running, billed) or **asleep** (stopped, disk snapshotted). Processes do not survive sleep.
- **A profile** is a work context (provider: Modal, exe.dev, AWS Nitro, or local Docker; network: Tailscale or ssh; credentials and settings). Existing sandboxes use their recorded profile; new ones use `-p PROFILE` or the default.
- **A provider** runs a profile's sandboxes. A sandbox stays on the provider it was made on (`provider` in `sbx ls --json`), so pass `--provider NAME` only when creating a new one.
- **The broker host** is where `sbx` runs with config and credentials. Inside a sandbox, `/run/sbx/guest.json` exists and the smaller guest `sbx` manages that sandbox; read `sbx skill show commands`, "Inside a sandbox", before running commands there.
- **A control plane** is an `sbx` that runs where a team's credentials are (`sbx serve`), for a
  profile that names it (`control.url` in `sbx profile settings NAME --json`; its `provider` in
  `sbx profile ls --json` then ends with "through https://..."). Their machine has none
  of its credentials, only a sign-in to it (`sbx login`, the person's to run). The
  commands are the same: the control plane makes, wakes and removes them as whoever is
  signed in, and this machine keeps its half (ssh host entry, apps). What differs through one (no `sbx preview`; secrets and team settings an admin's):
  `sbx skill show profiles`, "A profile that has a control plane".
- **Credentials are never inside a sandbox.** Tokens are added to requests outside it. Do not copy
  a token into a sandbox, a config file or a command line. The one login that is ever inside is
  the person's own sign-in to Google Antigravity (`agy`), which they make there themselves and
  only in a sandbox that is theirs alone: never start it, finish it or copy it for them
  (`sbx skill show config`, "What stays with the person"). **A secret's value is never yours to
  handle**, even when the person pastes one: give them the command that keeps it (`sbx secret
  github -p work`, the value on stdin from their own terminal) and let them run it.

The command may be installed as `sbx` or `sbxctl`; they are the same. A repo can carry a launcher,
`./sbx`: use it when you are in that repo.

## Rules

1. **Read with `--json`.** A result prints on stdout as one JSON document. Progress prints on
   stderr as `sbx: ...` lines, so read stdout alone when you parse (`2>/dev/null`). Exit 0 is
   success. Exit 1 is a failure, and the last stderr line says why and often what to run instead.
   (`doctor`, `config check` and `skill setup` also exit 1 when what they report is not in order,
   and still print the report.) Exit 2 is a command or an option that does not exist: an option
   a command does not have is refused, not passed over. A command and each of its options are
   separate words: `sbx ls --json`.
2. **Nothing prompts.** No command you run waits for an answer. A few are for a person at a
   terminal, and you never run them: `sbx tui` and `sbx config setup` (the commands below do what
   they do), `sbx login` (rule 10), and `sbx ssh NAME` without a command, which opens a shell;
   always give `sbx ssh` a command after `--`. Commands that take a secret read it from stdin.
3. **Pass `--no-open` to `sbx up`, `sbx pair` and `sbx preview`** unless the person asked to have
   the sandbox in their apps. Without it sbx opens a pairing prompt in T3 Code on the person's
   machine, quits and relaunches Rex.app there, and, where `[codex_app]` is on, adds the sandbox
   to the Codex desktop app, and where `[t3_link]` is on, links T3 Code there to it.
4. **An awake sandbox costs money.** When you wake a sandbox for a task and nobody else is using
   it, put it back to sleep when you are done. A sandbox also sleeps by itself when it is idle (30
   minutes by default).
5. **Ask before `sbx rm`.** It deletes the sandbox and its snapshots, and nothing brings them
   back. Uncommitted work in it is gone. Never add `--force` unless the person said to. `sbx rm`
   also relaunches Rex.app on the person's machine when it is running.
6. **Ask before `sbx trust`.** It lets a repo's config decide what runs with the person's
   credentials. That is the person's decision, never yours. When a command stops because a repo's
   config is not trusted, say so and stop: do not get around it. (`SBX_REPO=off`, which the
   message names, runs a command as if the repo had no config. That is for a task that has
   nothing to do with the repo's own sandboxes, not a way to make one for it.)
7. **In a shared profile the sandboxes are everyone's.** A profile is shared when it has a state
   provider (`[state]`), the store its sandboxes are kept in for everyone; `sbx profile ls --json`
   gives a shared one's `state`. `sbx ls --json` shows who made each sandbox (`owner`). Do not
   sleep or remove someone else's sandbox unless asked. Add a profile's `[state]` when the person
   asks for its sandboxes to be shared (`sbx skill show profiles`, "Share a profile's sandboxes"), and do not
   change or remove one otherwise. `sbx state setup` makes a table or database in the team's
   account: run it only when the person asks for that.
8. **A schedule or a webhook wakes a sandbox with nobody watching, and each wake is billed.** Make
   one (`sbx wake NAME --cron ...`, `sbx webhook add`) only when the person asks, and say what you
   set. `sbx cron setup` and `sbx cron rm` change the team's cloud account: only when the person
   asks for that. Reading is free: `sbx wake`, `sbx webhook ls`. A profile with
   `[schedule]` makes a new sandbox (`PROFILE-MMDDHHMM`, tagged `schedule=PROFILE`) for each run
   and removes it again: leave those to it. More: `sbx skill show schedules`.
9. **`sbx run` runs as root inside the sandbox** and returns the command's own exit status. It
   gives up after 10 minutes unless `--timeout` says otherwise, so pass `--timeout SECONDS` or
   start long jobs in the background there (see below).
10. **A sign-in is the person's.** `sbx login` waits for a person to sign in in a browser: never
   run it, and never ask for or handle their token. When a command fails with `not signed in` or
   `your sign-in has expired`, tell the person to run `sbx login` and stop. `sbx whoami --json`
   only reads who the control plane takes them to be. Do not set `SBX_CONTROL=off` to get around
   a control plane, and do not change `control.url`, `[auth]` or `access.people` unless the person
   asks: they decide whose credentials are used and who may use the profile. `sbx serve` runs
   until it is stopped, like `sbx doorman`: not for a task.
11. **Run `sbx skill setup` and `sbx skill remove` only when the person asked for it.** They write
   into the configuration of the coding agents on the person's machine (with `--project`, into
   the repo). Nothing in sbx runs them by itself. `sbx doctor` notes when an agent is without the
   skill: pass that on, and leave it there. `sbx skill status` and `--dry-run` change nothing.

## Find your bearings

```sh
sbx version --json        # which sbxctl this is
sbx config path --json    # where the configuration and the state are
sbx profile ls --json     # the profiles, the default one, and any that does not resolve
sbx ls --json             # every sandbox: profile, status, repo, owner, times
sbx commands --json       # every command, with the ones the profile's plugins add
sbx profile set --help    # how one command is used
```

If `sbx profile ls` fails with `no configuration`, there is none yet. When the person gave you a
configuration to set up, see `sbx skill show profiles`, "Set up a configuration someone gave the person"; otherwise
read `sbx skill show config`.

`sbx profile ls --json` prints `{ "defaultProfile", "profiles": [...] }`. Each profile has `name`,
`provider` (for people: where a new sandbox of it is made), `providers` (each one a sandbox of it
can be made on, as `{ name, description }`, that one first; `name` is what `--provider` takes),
`plugins`, `defaultRepo` and `sandboxes` (how many it has, as this machine last read them; `null`
for a shared profile whose sandboxes it has not read yet: `sbx ls -p NAME` reads them, so never
say "none" from it); one that does not resolve has `error` instead, and one that a repo's config
defines has `fromRepo`.

`sbx ls --json` prints `{ "sandboxes": [...] }`, and, when a profile's sandboxes could not be
read just now, `"unread": [{ profile, why }]`: what the list has of that profile is then only
what this machine last saw, which may be nothing, so say `why` (for a control plane it is
usually that the person has to run `sbx login`) and do not report the list as complete. Each sandbox has, among others, `name`, `profile`, `status`, `repo` (its main repo) and `repos` (the
others next to it), `workdir`, `owner`, `provider` and `tags`; `sbx skill show commands`, "A
sandbox as JSON", has every field. `sbx up --json` and `sbx sleep --json` print the same record
as `sandbox`. `sbx ls --tag team=search --json` lists only the sandboxes with that tag.
`status` is one of:

| status | meaning | what you can do |
| --- | --- | --- |
| `awake` | running, and billed | everything |
| `asleep` | stopped, with a snapshot | `sbx up NAME` wakes it; `plan`, `rm` |
| `new` | made, and its first boot never finished | `sbx up NAME` boots it; `rm` |
| `crashed` | its instance stopped without leaving a snapshot | `sbx up NAME` makes it again from a fresh image: what was only in it is gone |

`sbx ls` first asks the providers which sandboxes went to sleep by themselves, so its statuses
are current. `sbx ls --local --json` skips that and is instant.

## Commands

`-p PROFILE` goes before or after the command. NAME is a sandbox's name: lowercase letters, digits
and dashes, 31 at most, unique across profiles. `--provider P` picks one of the profile's
providers, and only for something that is not an existing sandbox (a new one, `plan`, `doctor`).

Each command in a line. **`sbx skill show commands`** has every option of each and what its
`--json` prints; `sbx COMMAND --help` prints how one is used.

| sandboxes | |
| --- | --- |
| `sbx up NAME [--repo R]... [--branch B] [--clone full\|thin\|blobless] [--provider P] [--tag KEY=VALUE]... [--wait-setup] [--no-open]` | create it, or wake it ("Create a sandbox for a repo" below) |
| `sbx sleep NAME` | snapshot it and stop it |
| `sbx rm NAME [--tree]` | delete it for good (`--tree`: descendants first). Ask first (rule 5) |
| `sbx spawn [PARENT] [--name N] [--prompt TEXT] [--tag KEY=VALUE] [--harness NAME]` | spawn a depth-bounded child sandbox from PARENT (or calling sandbox) |
| `sbx children [PARENT]` | list direct child sandboxes spawned from PARENT |
| `sbx ls [--tag KEY[=VALUE]]` | every sandbox of every profile |
| `sbx inspect NAME`, `sbx activity NAME`, `sbx url NAME`, `sbx logs NAME` | boot state, usage/idle rule, URLs, and log tail |
| `sbx run NAME [--cwd DIR] [--timeout SECONDS] -- COMMAND...` | run a command in it, as root |
| `sbx plan NAME [--repo R]...` | what it would be made of. Creates nothing |
| `sbx repos NAME [--add REPO[#BRANCH]]... [--rm REPO]...` | its repos next to the main one: read them, add one, take one away. Wakes nothing |
| `sbx tag NAME [KEY=VALUE...] [--rm KEY]` | notes on it, as tags |
| `sbx setup NAME` | run the setup scripts again |
| `sbx welcome run NAME [--reset]` | upload and run the current welcome script on an awake sandbox (`--reset`: rebuild its Rex session) |
| `sbx pair NAME` | add it to the person's apps again, when they ask |
| `sbx t3-link ls`, `add NAME`, `rm NAME`; `sbx t3-link sandbox ls FROM`, `add FROM NAME`, `rm FROM NAME` | link person's T3 Code (`t3_link.enabled`) or sandbox FROM (`t3_link.sandboxes`; needs S3 Connect or tailnet). `sandbox add` only when asked |
| `sbx snapshot NAME`, `sbx restore NAME [SNAPSHOT]` | snapshot it while it runs; roll it back |
| `sbx resize NAME [--cpu N] [--memory M] [--reset]` | change its CPU or memory (stages, snapshots, sleeps and wakes) |
| `sbx preview [BRANCH]`, `sbx preview ls`, `sbx preview rm NAME` | a sandbox for one branch, to look at the app |
| `sbx wake NAME --cron "..."`, `sbx wake` | when it wakes by itself (`sbx skill show schedules`) |
| `sbx webhook add NAME`, `sbx webhook change NAME`, `sbx webhook rm NAME`, `sbx webhook ls`, `sbx webhook test NAME`, `sbx webhook deliveries NAME` | wake it by a service's request (`sbx skill show webhooks`) |

| profiles and configuration | |
| --- | --- |
| `sbx profile ls`, `sbx profile show NAME`, `sbx profile settings NAME` | the profiles; one, resolved; its settings, each with what it is for |
| `sbx profile set NAME SECTION.KEY VALUE`, `sbx profile unset NAME SECTION.KEY` | change one setting ("Change a setting" below) |
| `sbx profile add NAME [--control]`, `sbx profile default NAME`, `sbx profile rename NAME NEW_NAME`, `sbx profile rm NAME`, `sbx profile history NAME` | make (`--control`: on the control plane), set default, rename (when asked), remove, history (`sbx skill show profiles`) |
| `sbx plugin add SOURCE`, `sbx plugin ls`, `sbx plugin update`, `sbx plugin rm NAME` | external plugins; add/update runs host code: only when asked |
| `sbx welcome starters`, `sbx welcome show [STARTER]`, `sbx welcome set`, `sbx welcome unset` | welcome starters; show, set (`--starter`, `--file`, `--stdin`) or clear the script |
| `sbx config check`, `sbx config path`, `sbx config import FILE`, `sbx config aws-profile [NAME]` | check; paths; import (`sbx skill show profiles`); AWS profile |
| `sbx doctor` | is the profile ready: credentials, and what each plugin needs |
| `sbx secret set NAME`, `sbx secret has NAME`, `sbx secret rm NAME`, `sbx secret migrate` | a secret of the person's own, for sandboxes (`sbx skill show profiles`) |
| `sbx team ls`, `sbx team add`, `sbx team change`, `sbx team rm`, `sbx team email add`, `sbx team email rm`, `sbx team merge`, `sbx team domain`, `sbx team settings`, `sbx team set`, `sbx team unset`, `sbx team history` | a control plane's people and settings: an admin's |
| `sbx team recover` | on its machine: never yours |
| `sbx state setup`, `sbx cron setup`, `sbx cron status`, `sbx cron rm` | a shared profile's setup in the team's account. Only `cron status` is yours unasked |
| `sbx whoami`, `sbx login`, `sbx logout` | the sign-in to a control plane. `login` is the person's (rule 10) |
| `sbx trust` | use a repo's own config. The person's decision, never yours (rule 6) |

| for agents, and the rest | |
| --- | --- |
| `sbx commands`, `sbx version`, `sbx skill show [TOPIC]` | every command (with the plugins'); which sbxctl this is; this guide and its topics |
| `sbx external` | external plugins' commands, run only as `sbx external NAME ...` |
| `sbx skill status`, `sbx skill setup`, `sbx skill remove` | the skill in the person's coding agents. Only when asked (rule 11) |
| `sbx bridge` | JSON-RPC over stdin and stdout, for programs. Not for a task |
| `sbx tui`, `sbx config setup` | screens for a person. Never run them |
| `sbx serve`, `sbx doorman` | servers that run until stopped. Not for a task |
| `sbx completion SHELL`, `sbx completion setup`, `sbx completion remove` | shell tab completion (`zsh`/`bash`/`fish`/`pwsh`/`nu`/`elvish`); `setup`/`remove` only when asked |
| `sbx update`, `sbx uninstall` | update or remove sbx itself. Only when the person asks |

A profile's plugins add more, there only while the plugin is on (`pluginCommands` in `sbx commands
--json`): `sbx ssh NAME -- COMMAND`, `sbx secret github` and other credentials, `sbx github token`,
`sbx sessions search QUERY` (what agents said in earlier sandboxes), `sbx runs ls`, `sbx board`,
`sbx browse`, `sbx telemetry`, `sbx init`; and `sbx image bake` and `sbx reserve`, which cost
money: the person's decision (`sbx skill show images`). Each is in `sbx skill show
commands`.

## Common tasks

### Run something in a sandbox

```sh
sbx ls --json                                              # is it there, and awake?
sbx up api --no-open --json                                # wake it (or create it); a no-op when it is awake
sbx run api --cwd /work/app -- 'npm test'                  # one quoted argument is a shell command line
sbx run api --stdin -- 'cat > /tmp/data.json' < data.json  # forward stdin; stdout streams as it runs
sbx sleep api --json                                       # when you woke it and are done
```

Leave a sandbox as you found it: asleep again when you woke it, still awake when it was awake.

`sbx run NAME [--cwd DIR] [--timeout SECONDS] [--stdin] -- CMD ARG...` with several words runs
that program with those arguments, quoted as given. One quoted word is run by `bash -c`, so
pipes, `&&` and `cd` work in it. Without `--cwd`, the command does not start in the repo: pass
`--cwd` (or `cd` to the sandbox's `workdir` from `sbx ls --json`). Standard output streams as the
command runs. `--timeout` replaces the default 10-minute limit, and `--stdin` passes standard input
through to the command.

For something longer than 10 minutes, start it detached and read its log later:

```sh
sbx run api -- 'cd /work/app && nohup ./train.sh > /tmp/train.log 2>&1 < /dev/null & echo $! > /tmp/train.pid'
sbx run api -- 'tail -n 20 /tmp/train.log; kill -0 "$(cat /tmp/train.pid)" && echo running || echo ended'
```

**A job does not keep a sandbox awake.** Neither the job nor `sbx run` counts as use (a profile's
start command does: `sbx skill show schedules`), so a
sandbox with nothing else going on sleeps after its idle time (`verdict.idleSeconds` in
`sbx activity NAME --json`; 30 minutes by default), and the job is cut off. Files it wrote are
kept, and it does not resume on wake. For a job that takes longer, tell the person, or give the
profile a rule that covers it before the sandbox is next woken: `sleep.keep_awake` or
`sleep.load` in `sbx skill show config`.

### Create a sandbox for a repo

```sh
sbx profile ls --json                          # pick the profile; its defaultRepo is used without --repo
sbx plan web -p work --repo acme/web --json    # optional: what it would be made of, creating nothing
sbx up web -p work --repo acme/web --branch fix/login --no-open
sbx url web --json                             # where it is reached
```

The first `sbx up` of a profile builds its image, which can take several minutes; later ones
take seconds. `--branch` checks the branch out, creating it when the repo does not have it.
`sbx up` ends when the sandbox is ready. The setup scripts run after that, in the background,
unless `--wait-setup` asks `sbx up` to wait for them (and fail with the end of
`/var/log/sbx-setup.log` if one exits non-zero):
`sbx inspect NAME --json` shows `setup`: `exitCode` and `at` once they have run, null before
that and when the profile has no setup script (`/var/log/sbx-setup.log` in the sandbox says).

**Where it runs.** When the person says where ("on AWS", "on nitro"), pass the matching `name`
from the profile's `providers` (`sbx profile ls --json`): `sbx up web -p work --provider nitro
--no-open`. When they do not say, pass nothing. Setup that reaches a cloud account (`sbx init`,
`sbx aws-setup`, `sbx secret ...`) is the person's to run; `sbx doctor -p work --provider nitro
--json` says before the first sandbox there whether it would get that far.

**In a repo that has a sandbox config of its own** (`.sbxctl/config.toml`), run `sbx` from inside
the repo: the repo's profile is then the default, and `sbx up NAME --no-open` makes a sandbox of
that profile with the repo cloned into it, without `-p` or `--repo`. `sbx profile ls --json`
shows such a profile with `fromRepo`. While the config is not trusted on this machine,
`sbx profile ls --json` has `untrusted` (the file) and every command but `ls`, `profile ls`,
`config`, `commands`, `version` and `skill` stops and says so. Then it is the person's turn
(rule 6).

**Slow or many new sandboxes**: `--clone thin` (`git.clone`) clones HEAD only; `sbx skill show images` says where the time goes, and what a prebuilt image, a cache or AWS room costs (the person's decision).

### Several repos in one sandbox

One `--repo` per repo, the main one first. Given `--repo`, the profile's `defaultRepo` is not
used: name it first when it should be the main one.

```sh
sbx up dev1 -p work --repo acme/web --repo acme/api --repo acme/shared#fix/login --no-open
sbx repos dev1 --json   # { sandbox, repo, own, repos }
```

The main repo is in `/work/web`, the sandbox's `workdir`, where its agents and terminals start
(`sbx run` only with `--cwd /work/web`). The others are in `/work/api` and `/work/shared`, each a
project of its own in T3 Code. `--branch` is the main repo's branch; `REPO#BRANCH` gives another
repo one (made when the repo lacks it), checked out when it is cloned. The sandbox keeps its
repos: `sbx up dev1` wakes it with all of them.

**Add or take away**, waking nothing:

```sh
sbx repos dev1 --add acme/docs --json   # awake: cloned now (`cloned`); asleep: when it wakes
sbx repos dev1 --rm api --json          # the repo, its URL or its directory name
```

A repo taken away is no longer cloned or listed; its checkout stays in `/work` as it was, with
whatever is in it. A repo added while the sandbox is awake is in T3 Code from its next boot. In
the JSON, `own` is the sandbox's own repos (not the main one) and `repos` those and the
profile's. Two repos in one directory (`acme/api`, `other/api`) are refused, for `up` and `--add`.
A sandbox's main repo never changes.

**One sandbox or all of them.** For one sandbox: `sbx up` or `sbx repos`. For every sandbox of a
profile: `sandbox.repos` (`sbx profile set work sandbox.repos '["acme/api"]'`), when the person
asks for that. A sandbox has its own repos first, then the profile's, which are not its to take
away.

### When `sbx up` fails

Look at its `status` in `sbx ls --json`. Do not make another under a new name.

- `new`: it failed before anything ran (a sign-in, a provider not set up); sbx said it is kept
  as new. Once what the error names is fixed (often the person's to fix), `sbx up NAME
  --no-open` boots it, with the repos it was given.
- `awake`: its boot failed and the instance was left running for you to look into (`boot
  failed; ... left running`), and it is billed. `sbx up` again does not boot it anew. Read
  `sbx logs NAME`, then `sbx sleep NAME` and, once the cause is fixed, `sbx up NAME --no-open`;
  or tell the person, who may rather `sbx rm` it.

### See what is going on in one

```sh
sbx inspect api --json     # boot: "ready", "failed: why", or the step it is at; setup; threads; containers
sbx activity api --json    # sources in use, and verdict.state: busy | idle | sleep | lifetime
sbx logs api -n 200        # boot log (each step and how long it took), T3, network, sleep
sbx doctor -p work --json  # is the profile itself in order: findings with level ok | info | fix
```

In `inspect`, a part is null when it was not there to read: `threads` null means T3 did not
answer or the profile has none, `containers` null means the sandbox has no Docker. In
`activity`, `sources` lists what counts as use, each `{ name, use }` with `use` either `"busy"`
or the time it was last used; an empty list means nothing in it counts as use right now.
`verdict` is the sleep rule applied to them: `state`, the `source` that decided it (`woke`:
nothing has been used since it woke), `seconds` unused so far and `idleSeconds`, how long unused
before it sleeps. While `state` is `idle` it sleeps in `idleSeconds - seconds` seconds unless
something uses it. In `doctor`, a finding with level `fix` has a `fix` field saying what to run. Inside a sandbox, `/var/log/sbx-boot.log`,
`/var/log/sbx-setup.log` and `/var/log/sbx-sleep.log` have the whole story.

When a command says a sandbox `is asleep`, wake it with `sbx up NAME --no-open` and run the
command again.

### Too many sandboxes

```sh
sbx ls --json               # name, profile, status, owner, repo, sleptAt
sbx preview rm --closed     # previews whose pull request was merged or closed: safe to run when asked to tidy
```

What a sandbox costs is being awake. An asleep one keeps a snapshot and nothing else, so
"tidying" is mostly a question of which to remove, and that is the person's to answer (rule 5):
show them the list with how long each has been asleep, and ask. Do not wake sandboxes to look
inside them unless asked: a wake is billed, and the list no longer says when each was last used.

### Show the person a running app

The profile names the ports a sandbox publishes (`sandbox.ports`). `sbx url NAME --json` prints
`{ "sandbox", "urls": [{ "name", "url" }] }`: the first is the sandbox itself, the rest are its
published ports; the list is empty for a profile without a network (local Docker). On a tailnet
a port is at the sandbox's tailnet name, and inside the sandbox the same addresses are in
`SBX_URL` and `SBX_URL_<NAME>`. Over ssh a port is forwarded to the person's own `localhost`,
which is not an address inside the sandbox; there `url` is null, with a `note`, while the port
is not forwarded to this machine yet, and `sbx up NAME --no-open` brings the forwards back.

A profile with the gateway on (`gateway.enabled`) also has each port at an address of its control
plane's, listed under `gateway` in `sbx url NAME --json`: on any device, and while the sandbox
sleeps. Never turn it on, or add `enter` to a port, unless the person asks: it shares every
sandbox's ports with all of the profile's people (`gateway.public`: with everyone; only if an
admin asks). More: `sbx skill show commands`, "The gateway".

### A preview of a branch

```sh
sbx preview feat/search --no-open       # the branch as it is pushed; named pr-<number> or br-<branch>
sbx preview ls --json
sbx preview rm --closed                 # those whose pull request was merged or closed
```

A preview is made from what is on the remote, so push first. Running `sbx preview` again brings
it to the branch's new head. `--comment` writes its address on the branch's pull request: only
when asked, since everyone on the pull request sees it.

### Change a setting

```sh
sbx profile settings work --json                 # every setting: `setting`, `value`, `from`, `changeable`, `about`
sbx profile set work sandbox.memory 16384
sbx profile set work sleep.ignore '["pane:dev"]' # VALUE is TOML: a list, a table, true, a number; anything else is text
sbx profile set work repo.app '{ panes = [{ label = "dev", command = "./dev.sh" }] }'   # a repo's panes
sbx profile unset work sandbox.memory            # back to what it was
sbx config check --json                          # after any change: is everything still in order
```

`profile settings --json` lists each setting in `sections[].entries`: `setting` (what `profile
set` takes), `value`, `from`, `changeable`, `locked` and `about` (what it is for, in which unit).
`profile set` changes the person's `config.toml` and keeps the rest of it, with a dated copy of
the old file beside it. A profile defined in code (`sbxctl.config.ts`) refuses both: `sbx profile
show NAME` reads it, and its code is the person's to change. What no command writes (`[defaults.*]`,
an MCP server) is edited in the file: `sbx skill show config` has every setting and the layout.

A setting that seems to have no effect is usually a mistyped key, which sbx ignores without a
word: `sbx config check --json` names it.

A changed setting reaches a sandbox on its next wake (`sbx sleep NAME`, then `sbx up NAME`).
Image settings (`sandbox.image`, `image.base`, `image.prebuilt`) only reach sandboxes made
afterwards. New `sandbox.repos` are cloned into a sandbox that exists on its next boot too.

## Topics

Read one when a task is about it. Each is `sbx skill show TOPIC`:

| topic | what is in it |
| --- | --- |
| `commands` | every command, options, and `--json`; plugin commands; guest `sbx`; TUI keys |
| `profiles` | set up a configuration someone gave the person; make a profile; another provider; a control plane; secrets; a shared profile |
| `schedules` | scheduled wakes, one new sandbox per request, unattended jobs |
| `webhooks` | wake a sandbox on a pull request, issue |
| `images` | faster new sandboxes: thin clones, a prebuilt image, a cache, room held ahead on AWS |
| `config` | the configuration: its layout, every setting, how to change it safely |

## Report what you did

Say what changed in the person's terms: which sandbox, in which profile, whether it is awake
now, and where it is reached. Say when you left a sandbox awake, since it is billed. Pass on a
failure's last `sbx:` line as it is: it names the fix.
