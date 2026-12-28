# sbx

Create, wake, use, sleep and remove cloud dev sandboxes with the `sbx` command line (sbxctl), and
read or change its configuration.

## What you are working with

- **A sandbox** is a persistent cloud dev VM/container: a name, main repo in `/work/<repo>` (and extras in `/work/<name>`), and profile tools (agents, T3, Rex). It is **awake** (running, billed) or **asleep** (stopped, disk snapshotted). Processes do not survive sleep.
- **A profile** is a work context (provider: Modal, exe.dev, AWS Nitro, or local Docker; network: Tailscale or ssh; credentials and settings). Existing sandboxes use their recorded profile; new ones use `-p PROFILE` or the default.
- **A provider** runs a profile's sandboxes. A sandbox stays on the provider it was made on (`provider` in `sbx ls --json`), so pass `--provider NAME` only when creating a new one.
- **The broker host** is where `sbx` runs with config and credentials. Inside a sandbox, `/run/sbx/guest.json` exists and the smaller guest `sbx` manages that sandbox; read `sbx skill show commands`, "Inside a sandbox", before running commands there.
- **A control plane** is an `sbx` that runs where a team's credentials are, for a profile that names
  it (its `provider` in `sbx profile ls --json` ends with "through https://..."). The commands are
  the same; this machine has only a sign-in to it, which is the person's to make (rule 10). What
  differs: `sbx skill show profiles`, "A profile that has a control plane".
- **Credentials are never inside a sandbox.** Tokens are added to requests outside it. Do not copy
  one into a sandbox, a config file or a command line. **A secret's value is never yours to
  handle**, even when the person pastes one: give them the command that keeps it (`sbx secret
  github -p work`, `sbx secret set NAME -p work`), with the value on stdin from their own terminal.
  The one login ever inside is their own sign-in to Google Antigravity (`agy`): never start it,
  finish it or copy it for them.

The command may be installed as `sbx` or `sbxctl`; they are the same. A repo can carry a launcher,
`./sbx`: use it when you are in that repo.

## Rules

1. **Read with `--json`, and never `2>&1` into a parser.** The result is one JSON document on
   stdout; progress, warnings and the reason of a failure are `sbx: ...` lines on stderr. Exit 0 is
   success. Exit 1 is a failure: the last stderr line says why and often what to run instead.
   (`doctor` and `config check` also exit 1 when what they report is not in order.) Exit 2 is a
   command or an option that does not exist. Do not guess either, or a field: `sbx COMMAND --help`
   prints the options and the fields of its `--json`. The two read most:

   ```sh
   sbx ls --json | jq -r '.sandboxes[] | [.name, .profile, .status] | @tsv'
   sbx profile settings work --json | jq -c '.sections[].entries[] | select(.from != "default") | [.setting, .value]'
   ```

   A pipe hides a failure: after `sbx ... | tail` the exit status is `tail`'s. When it matters
   whether a command worked (`sbx run NAME -- npm test`), write its output to a file, look at
   `$?`, then read the file.
2. **Nothing prompts.** No command you run waits for an answer. A few are for a person at a
   terminal, and you never run them: `sbx tui` and `sbx config setup` (the commands below do what
   they do), `sbx login` (rule 10), and `sbx ssh NAME` without a command, which opens a shell;
   always give `sbx ssh` a command after `--`. Commands that take a secret read it from stdin.
3. **Pass `--no-open` to `sbx up`, `sbx pair` and `sbx preview`** unless the person asked to have
   the sandbox in their apps. Without it sbx opens a pairing prompt in T3 Code on their machine,
   and quits and relaunches Rex.app there.
4. **An awake sandbox costs money.** When you wake a sandbox for a task and nobody else is using
   it, put it back to sleep when you are done. A sandbox also sleeps by itself when it is idle (30
   minutes by default).
5. **Ask before `sbx rm`.** It deletes the sandbox and its snapshots, and nothing brings them
   back. Uncommitted work in it is gone. Never add `--force` or `--forget` unless the person said that
   word: "yes, delete it" is not it. Without `--force` it stops when a sandbox still has open threads,
   which is for the person to hear. It also relaunches Rex.app on their machine when it is running.
6. **Ask before `sbx trust`.** It lets a repo's config decide what runs with the person's
   credentials. That is the person's decision, never yours. When a command stops because a repo's
   config is not trusted, say so and stop: no other profile, no `--repo` from another directory,
   and not `SBX_REPO=off`, which runs a command as if the repo had no config and is only for a task
   that has nothing to do with that repo.
7. **In a shared profile the sandboxes are everyone's** (it has a `state` in `sbx profile ls --json`).
   `owner` in `sbx ls --json` is who made one: do not sleep or remove someone else's unless asked.
   Add, change or remove a profile's `[state]`, or run `sbx state setup`, only when the person asks
   (`sbx skill show profiles`, "Share a profile's sandboxes").
8. **A schedule or a webhook wakes a sandbox with nobody watching, and each wake is billed.** Make
   one (`sbx wake NAME --cron ...`, `sbx webhook add`) only when the person asks, and say what you
   set. `sbx cron setup` and `sbx cron rm` change the team's cloud account: the same. A profile with
   `[schedule]` makes a sandbox for each run and removes it again: leave those to it.
9. **`sbx run` runs as root inside the sandbox** and returns the command's own exit status. It
   gives up after 10 minutes unless `--timeout` says otherwise, so pass `--timeout SECONDS` or
   start long jobs in the background there (see below).
10. **A sign-in is the person's.** Never run `sbx login`, and never ask for or handle their token.
   When a command fails with `not signed in` or `your sign-in has expired`, tell them to run
   `sbx login` and stop. Do not set `SBX_CONTROL=off` to get around a control plane, and do not
   change `control.url`, `[auth]` or `access.people` unless they ask.
11. **Run `sbx skill setup` and `sbx skill remove` only when the person asked for it.** They write
   into their coding agents' configuration. Suggest it, once, when they ask how an agent gets to
   know sbx, or when `sbx doctor` says one is without the skill or has an old one.

## Find your bearings

```sh
sbx version --json        # which sbxctl this is
sbx config path --json    # where the configuration and the state are
sbx profile ls --json     # the profiles, the default one, and any that does not resolve
sbx ls --json             # every sandbox: profile, status, repo, owner, times
sbx commands --json       # every command, with the ones the profile's plugins add
sbx profile set --help    # how one command is used
```

If `sbx profile ls` fails with `no configuration`, there is none yet: `sbx skill show profiles`,
"Set up a configuration someone gave the person" or "Make a profile of the person's own".

`sbx profile ls --json` prints `{ "defaultProfile", "profiles": [...] }`, each with `name`, `provider`
(for people), `providers` (`name` in it is what `--provider` takes), `plugins`, `defaultRepo` and
`sandboxes`, how many it has (`null`: not read yet, so never say "none" from it). One that does not
resolve has `error` instead, and one that a repo's config defines has `fromRepo`.

`sbx ls --json` prints `{ "sandboxes": [...] }`, each with, among others, `name`, `profile`, `status`,
`repo` (its main repo) and `repos` (the others next to it), `workdir`, `owner`, `provider` and `tags`
(`sbx skill show commands`, "A sandbox as JSON", has every field; `sbx up --json` and `sbx sleep
--json` print the same record as `sandbox`). With `"unread": [{ profile, why }]` the list is not
complete: say `why`, which for a control plane is usually that the person has to run `sbx login`.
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

`sbx COMMAND --help` has a command's options and the fields of its `--json`; `sbx skill show commands
WORDS` more about it.

| sandboxes | |
| --- | --- |
| `sbx up NAME --no-open` | create it, or wake it (`--repo R`..., `--branch B`, `--tag KEY=VALUE`..., `--wait-setup`) |
| `sbx sleep NAME`; `sbx rm NAME...` | snapshot and stop it; delete it for good: ask first (rule 5) |
| `sbx ls`; `sbx inspect NAME`; `sbx activity NAME` | all of them; what runs in one; what is in use in it, and when it sleeps |
| `sbx run NAME [--cwd DIR] -- COMMAND` | run a command in it, as root |
| `sbx logs NAME`, `sbx url NAME`, `sbx plan NAME` | its logs; where it is reached; what it would be made of (creates nothing) |
| `sbx repos NAME`, `sbx tag NAME` | its repos next to the main one; notes on it: read, add, take away. Wakes nothing |
| `sbx snapshot NAME`, `sbx restore NAME`, `sbx resize NAME` | snapshot it while it runs; roll it back; change its CPU or memory |
| `sbx spawn PARENT`, `sbx children PARENT` | a child sandbox of one; its children |
| `sbx setup NAME`, `sbx welcome run NAME` | run its setup scripts, or its welcome script, again |
| `sbx preview [BRANCH]`, `sbx preview ls`, `sbx preview rm NAME` | a sandbox for one branch, to look at the app |
| `sbx wake NAME --cron "..."`, `sbx wake` | when it wakes by itself (`sbx skill show schedules`) |
| `sbx webhook add NAME`, `sbx webhook change`, `sbx webhook rm`, `sbx webhook ls`, `sbx webhook test`, `sbx webhook deliveries` | wake it by a service's request (`sbx skill show webhooks`) |
| `sbx pair NAME`, `sbx t3-link` | put it in the person's apps, link T3 Codes: only when they ask |

| profiles and configuration | |
| --- | --- |
| `sbx profile ls`, `sbx profile show NAME`, `sbx profile settings NAME` | the profiles; one, resolved; its settings, each with what it is for |
| `sbx profile set NAME SECTION.KEY VALUE`, `sbx profile unset NAME SECTION.KEY` | change one setting ("Change a setting" below) |
| `sbx profile add NAME`, `sbx profile default`, `sbx profile rename`, `sbx profile rm`, `sbx profile history` | make one, and the rest (`sbx skill show profiles`) |
| `sbx config check`, `sbx config path`, `sbx config import FILE`, `sbx config aws-profile [NAME]` | is it in order; where it is; add someone's; the AWS sign-in |
| `sbx doctor` | is the profile ready: credentials, and what each plugin needs |
| `sbx secret set NAME`, `sbx secret has NAME`, `sbx secret rm NAME`, `sbx secret migrate` | a secret of the person's own. `has` is yours to run, the others theirs |
| `sbx plugin ls`, `sbx plugin add SOURCE`, `sbx plugin update`, `sbx plugin rm NAME` | external plugins, which run code on this machine: only when asked |
| `sbx welcome starters`, `sbx welcome show`, `sbx welcome set`, `sbx welcome unset` | the script a new sandbox opens with. A pane for a repo is a setting: `repo.REPO` (below) |
| `sbx team ls`, `sbx team add`, `sbx team change`, `sbx team rm`, `sbx team email add`, `sbx team email rm`, `sbx team merge`, `sbx team domain`, `sbx team settings`, `sbx team set`, `sbx team unset`, `sbx team history` | a control plane's people and settings: an admin's |
| `sbx whoami`; `sbx login`, `sbx logout`, `sbx team recover`, `sbx trust` | who a control plane takes them to be; the person's own, never yours (rules 6 and 10) |
| `sbx cron status`; `sbx state setup`, `sbx cron setup`, `sbx cron rm` | a shared profile's setup in the team's account: only `status` is yours unasked |

| the rest | |
| --- | --- |
| `sbx commands`, `sbx version`, `sbx skill show [TOPIC]`, `sbx external` | every command, with the plugins'; which sbxctl; this guide; external plugins' commands |
| `sbx skill status`; `sbx skill setup`, `sbx skill remove`, `sbx completion`, `sbx completion setup`, `sbx completion remove`, `sbx update`, `sbx uninstall` | on the person's machine: only `status` is yours unasked (rule 11) |
| `sbx tui`, `sbx config setup`, `sbx serve`, `sbx doorman`, `sbx bridge` | screens for a person, and servers: never for a task |

A profile's plugins add more, there only while the plugin is on (`pluginCommands` in `sbx commands
--json`): `sbx ssh NAME -- COMMAND`, `sbx secret github` and other credentials, `sbx sessions search
QUERY` (what agents said in earlier sandboxes), `sbx runs ls`, `sbx board`, `sbx browse`, `sbx
telemetry`, `sbx init`; and `sbx image bake` and `sbx reserve`, which cost money: the person's
decision (`sbx skill show images`). One that is unknown may be another profile's: `-p PROFILE`.

## Common tasks

### Run something in a sandbox

```sh
sbx ls --json                                              # is it there, and awake?
sbx up api --no-open --json                                # wake it (or create it); a no-op when it is awake
sbx run api --cwd /work/app -- 'npm test'                  # one quoted argument is a shell command line
sbx run api --stdin -- 'cat > /tmp/data.json' < data.json  # forward stdin; stdout streams as it runs
sbx sleep api --json                                       # when you woke it and are done
```

Leave a sandbox as you found it: asleep again when you woke it, still awake when it was awake. To
look into an asleep one, wake it (`sbx run` and `sbx inspect` refuse until then), look, and put it
back: that is part of the question, not something to ask about first.

One quoted word after `--` is run by `bash -c`, so pipes, `&&` and `cd` work in it; several words are
a program and its arguments, quoted as given. **It does not start in the repo**: pass `--cwd` with
the sandbox's `workdir`. `--timeout` replaces the 10-minute limit.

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
the repo: `sbx up NAME --no-open` then makes a sandbox of the repo's profile with the repo in it.
While that config is not trusted on this machine (`untrusted` in `sbx profile ls --json`), commands
stop and say so: then it is the person's turn (rule 6).

**Slow or many new sandboxes**: `--clone thin` clones HEAD only; more in `sbx skill show images`.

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
sbx repos dev1 --rm api --json          # no longer cloned or listed; its checkout stays in /work
```

A sandbox's main repo never changes.

For every sandbox of a profile, when the person asks for that: `sandbox.repos` (`sbx profile set
work sandbox.repos '["acme/api"]'`).

### When `sbx up` fails

Look at its `status` in `sbx ls --json`. Do not make another under a new name.

- `new`: it failed before anything ran (a sign-in, a provider not set up); sbx said it is kept
  as new. Once what the error names is fixed (often the person's to fix), `sbx up NAME
  --no-open` boots it, with the repos it was given.
- `awake`: its boot failed and the instance was left running for you to look into (`boot
  failed; ... left running`), and it is billed. `sbx up` again does not boot it anew. Read
  `sbx logs NAME`, then `sbx sleep NAME` and, once the cause is fixed, `sbx up NAME --no-open`;
  or tell the person, who may rather `sbx rm` it.

Then say what failed, in the words of the `sbx:` line, that NAME is still there, and the one
command that goes on from there.

### See what is going on in one

```sh
sbx inspect api --json     # boot: "ready", "failed: why", or the step it is at; setup; threads; containers
sbx activity api --json    # sources in use, and verdict.state: busy | idle | sleep | lifetime
sbx logs api -n 200        # boot log (each step and how long it took), T3, network, sleep
sbx doctor -p work --json  # is the profile itself in order: findings with level ok | info | fix
```

In `inspect`, a part is null when it was not there to read (`setup` null: not run yet, or the profile
has no setup script). In `activity`, `sources` is what counts as use, and `verdict` the sleep rule
applied to it: while `state` is `idle` it sleeps in `idleSeconds - seconds` seconds unless something
uses it. In `doctor`, a finding with level `fix` has a `fix` field saying what to run. Inside a
sandbox, `/var/log/sbx-boot.log`, `sbx-setup.log` and `sbx-sleep.log` there have the whole story.

### Too many sandboxes

```sh
sbx ls --json               # name, profile, status, owner, repo, sleptAt
sbx preview rm --closed     # previews whose pull request was merged or closed: safe to run when asked to tidy
```

An asleep sandbox costs next to nothing, so "tidying" is a question of which to remove, and that is
the person's to answer (rule 5): show them the list with how long each has been asleep, and ask.
Do not wake them all for that; when the person asks what is in one, do ("Run something", above).

### Show the person a running app

The profile names the ports a sandbox publishes (`sandbox.ports`). `sbx url NAME --json` prints
`{ "sandbox", "urls": [{ "name", "url" }] }`: the first is the sandbox itself, the rest are its
published ports; the list is empty for a profile without a network (local Docker). On a tailnet
a port is at the sandbox's tailnet name, and inside the sandbox the same addresses are in
`SBX_URL` and `SBX_URL_<NAME>`. Over ssh a port is forwarded to the person's own `localhost`,
which is not an address inside the sandbox; there `url` is null, with a `note`, while the port
is not forwarded to this machine yet, and `sbx up NAME --no-open` brings the forwards back.

Never turn the gateway on (`gateway.enabled`, `gateway.public`), or add `enter` to a port, unless
the person asks: it shares every sandbox's ports with others (`sbx skill show commands gateway`).

### A preview of a branch

```sh
sbx preview feat/search --no-open       # the branch as it is pushed; named pr-<number> or br-<branch>
sbx preview ls --json
sbx preview rm --closed                 # those whose pull request was merged or closed
```

Made from what is on the remote; running it again brings it to the branch's new head. `--comment`
writes its address on the branch's pull request: only when asked, since everyone there sees it.

### Change a setting

```sh
sbx profile settings work --json                 # every setting: `setting`, `value`, `from`, `changeable`, `about`
sbx profile set work sandbox.memory 16384
sbx profile set work sleep.ignore '["pane:dev"]' # VALUE is TOML: a list, a table, true, a number; anything else is text
sbx profile set work repo.app '{ panes = [{ label = "dev", command = "./dev.sh" }] }'   # a repo's panes
sbx profile unset work sandbox.memory            # back to what it was
sbx config check --json                          # after any change: is everything still in order
```

`profile settings --json` has them in `sections[].entries`; `about` says what each is for, in which
unit. `profile set` changes the person's `config.toml` and keeps the rest of it, with a dated copy of
the old file beside it. A profile defined in code (`sbxctl.config.ts`) refuses both: `sbx profile
show NAME` reads it, and its code is the person's to change. What no command writes (`[defaults.*]`)
is edited in the file. `sbx skill show config WORDS` has what a setting is for and its forms.

A list or a table is one argument, in TOML or JSON, and replaces the whole of it: read what is
there first. A nested one is set as its table: `sbx profile set work mcp.servers '{ docs = { url =
"https://docs.example.com/mcp" } }'`. A setting that seems to have no effect is usually a mistyped
key in the file, which sbx ignores without a word: `sbx config check --json` names it.

A changed setting reaches a sandbox on its next wake (`sbx sleep NAME`, then `sbx up NAME`).
Image settings (`sandbox.image`, `image.base`, `image.prebuilt`) only reach sandboxes made
afterwards. New `sandbox.repos` are cloned into a sandbox that exists on its next boot too.

## Topics

Read one when a task is about it: `sbx skill show TOPIC`, by itself, since a tool that shows only
so much of an output cuts what is chained. `commands` and `config` are long and print what is in
them: **`sbx skill show TOPIC WORDS` prints the parts about something** (`sbx skill show config
sleep`, `sbx skill show commands webhook add`).

| topic | what is in it |
| --- | --- |
| `commands` | every command, options, and `--json`; plugin commands; guest `sbx`; TUI keys |
| `profiles` | set up a configuration someone gave the person; make a profile; another provider; a control plane; secrets; a shared profile |
| `schedules` | scheduled wakes, one new sandbox per request, unattended jobs |
| `webhooks` | wake a sandbox on a pull request |
| `images` | faster new sandboxes: thin clones, a prebuilt image, a cache, room held ahead on AWS |
| `config` | the configuration: its layout, every setting, how to change it safely |

## Report what you did

Say what changed in the person's terms: which sandbox, in which profile, whether it is awake
now, and where it is reached. Say when you left a sandbox awake, since it is billed. Pass on a
failure's last `sbx:` line as it is: it names the fix.
