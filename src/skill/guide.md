# sbx

Create, wake, use, sleep and remove cloud dev sandboxes with the `sbx` command line (sbxctl), and
read or change its configuration.

## What you are working with

- **A sandbox** is a dev machine in the cloud that lasts: a name, its main repo cloned into
  `/work/<repo>` (and any others it has, each in `/work/<name>` beside it), and whatever the profile puts in it (coding agents, a T3 server, a Rex server).
  It is **awake** (running, and billed) or **asleep** (stopped, its disk kept as a snapshot, which
  costs next to nothing). Waking takes seconds and brings back everything on disk. Processes do
  not survive a sleep.
- **A profile** is one work context: the account sandboxes run in (Modal, exe.dev or AWS Nitro Sandboxes; or local
  Docker, where a sandbox is a container on this machine and nothing is billed), how they are
  reached (Tailscale or ssh), credentials and settings. Every sandbox belongs
  to one profile. A command on an existing sandbox uses that sandbox's profile; a new sandbox goes
  into `-p PROFILE`, else the default profile.
- **A provider** is where a profile's sandboxes run. Most profiles have one. One that has several
  (`providers` in `sbx profile ls --json`) makes a new sandbox on its own, the first, unless
  `--provider NAME` names another: `sbx up api --provider nitro`. A sandbox stays on the provider
  it was made on (`provider` in `sbx ls --json`), and every later command on it finds that by
  itself: never pass `--provider` for a sandbox that exists.
- **The broker host** is the machine `sbx` runs on, usually the person's own computer. It holds the
  configuration, the list of sandboxes and the provider's credentials. Inside a sandbox there is
  another, smaller `sbx`, the sandbox's own: it searches stored sessions, says what the sandbox
  is doing, and can set when that one sandbox wakes and put it to sleep; it can't make, wake or
  remove anything (see "Inside a sandbox").
- **A control plane** is an `sbx` that runs where a team's credentials are (`sbx serve`), for a
  profile that names it (`control.url` in `sbx profile settings NAME --json`; its `provider` in
  `sbx profile ls --json` then ends with "through https://..."). The person's machine holds none
  of the provider's credentials, only a sign-in to the control plane (`sbx login`, which is the
  person's to run). You use such a profile with the same commands: the control plane makes, wakes
  and removes the sandboxes as the person who is signed in, and this machine keeps its own half
  (its ssh host entry, its apps). Its sandboxes are everyone's who may use it, as in a shared
  profile.
- **Credentials are never inside a sandbox.** Tokens are added to requests outside it. Do not copy
  a token into a sandbox, a config file or a command line. The one login that is ever inside is
  the person's own sign-in to Google Antigravity (`agy`), which they make there themselves and
  only in a sandbox that is theirs alone: never start it, finish it or copy it for them
  (`sbx skill show config`, "What stays with the person").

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
   to the Codex desktop app.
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
   asks for its sandboxes to be shared (see "Share a profile's sandboxes" below), and do not
   change or remove one otherwise. `sbx state setup` makes a table or database in the team's
   account: run it only when the person asks for that.
8. **A schedule wakes a sandbox with nobody watching, and each wake is billed.** Give a sandbox
   one (`sbx wake NAME --cron ...`) only when the person asks, and say what you set. `sbx cron
   setup` and `sbx cron rm` deploy into the team's cloud account, or take away what wakes
   everyone's sandboxes: run them only when the person asks for that. Reading is free: `sbx wake`,
   `sbx wake NAME`, `sbx cron status`. A profile with `[schedule]` makes a new sandbox (named
   `PROFILE-MMDDHHMM`, tagged `schedule=PROFILE`) for each run of its start command and removes it
   again: leave those to it, and set or change `[schedule]` only when the person asks.
9. **`sbx run` runs as root inside the sandbox** and returns the command's own exit status. It
   gives up after 10 minutes unless `--timeout` says otherwise, so pass `--timeout SECONDS` or
   start long jobs in the background there (see below).
10. **A sign-in is the person's.** `sbx login` waits for a person to sign in in a browser: never
   run it, and never ask for or handle their token. When a command fails with `not signed in` or
   `your sign-in has expired`, tell the person to run `sbx login` and stop. `sbx whoami --json`
   only reads who the control plane takes them to be. Do not set `SBX_CONTROL=off` to get around
   a control plane, and do not change a profile's `control.url` or `[auth]` unless the person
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
configuration to set up, see "Set up a configuration someone gave the person" below; otherwise
read `sbx skill show config`.

`sbx profile ls --json` prints `{ "defaultProfile", "profiles": [...] }`. Each profile has `name`,
`provider` (for people: where a new sandbox of it is made), `providers` (each one a sandbox of it
can be made on, as `{ name, description }`, that one first; `name` is what `--provider` takes),
`plugins`, `defaultRepo` and `sandboxes` (how many it has); one that does not resolve has `error`
instead, and one that a repo's config defines has `fromRepo`.

`sbx ls --json` prints `{ "sandboxes": [...] }`, and, when a profile's sandboxes could not be
read just now, `"unread": [{ profile, why }]`: what the list has of that profile is then only
what this machine last saw, which may be nothing, so say `why` (for a control plane it is
usually that the person has to run `sbx login`) and do not report the list as complete. Each sandbox has `name`, `profile`, `status`, `kind`
(`dev` or `preview`), `repo` (its main repo, as a URL), `repos` (the other repos cloned next to
it, each in `/work/<name>`, as URLs: the ones its `sbx up` was given after the main one, then the
profile's `sandbox.repos`; `[]` for none), `branch` (the one asked for with `--branch`; null means the repo's
default), `workdir` (where its repo is, inside it), `owner`, `provider` (the name of the one it
was made on and stays on; null for an old sandbox, which is on its profile's own), `createdAt`,
`wokeAt` and `sleptAt` (ISO 8601, or null), `wake`: null, or when it wakes by itself (`sbx
wake`), as `{ cron, tz, at, next, last, error, by }`, and `tags`: what was noted on it with `sbx
tag`, as `{ key: value }` (`{}` when nothing was), and `s3EnvironmentId`: the sandbox's environment
in its maker's S3 Connect account, once it is linked (`[s3]`), else null, `gateway` (optional,
omitted when empty): published port URLs served by the profile's gateway (`[gateway]`), as
`[{ name, url }]`, and `lastRun`: how the
profile's start command ended the last time it ran in it (`[start]`), as `{ run, exit, startedAt,
endedAt, timedOut, unattended, stored }`, else null. `sbx up --json` and `sbx sleep --json` print
the same record as `sandbox`. `sbx ls --tag team=search --json` lists only the sandboxes with that
tag, and `--tag team` those that have the key at all.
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
and dashes, 31 at most, unique across profiles. `--provider P` goes the same way, and only where a
row or the text below says so: it picks one of the profile's providers for something that is not
an existing sandbox. Where the profile has no such provider, or the sandbox is on another one, the
command fails and says which there are.

| command | what it does | JSON |
| --- | --- | --- |
| `sbx up NAME [--repo R]... [--branch B] [--snapshot ID] [--provider P] [--tag KEY=VALUE]... [--wait-setup] [--no-start] [--pair] [--no-open]` | create it, or wake it. `R` is `owner/name` on GitHub or a git URL; without it the profile's own repo, or none. More than one `--repo`: the first is the main one, each after it is cloned next to it (see "Several repos in one sandbox"). `P`, for a new one only: which of the profile's providers it is made on, when the person said; without it the profile's own. `--snapshot` boots a brand-new sandbox from an existing snapshot (where snapshots are separate images). Each `--tag` is set on it as `sbx tag` does, new or not. `--wait-setup` waits for the setup scripts to finish and fails if one exits non-zero. `--no-start`: in a profile with a start command (`[start]`), do not run it on this boot. Safe to run on one that is already awake | `--json`: `{ sandbox, urls }` once it is ready |
| `sbx sleep NAME [--until TIME] [--tz ZONE]` | snapshot it and stop it. `--until`: it wakes again by itself at `TIME` (as `sbx wake --at` takes it), once; a cron line it has stays. Only when the person asks for the wake: it is billed | `--json`: `{ sandbox }` |
| `sbx rm NAME [MORE...] [--force] [--keep-snapshot]` | delete it for good. Refuses while T3 lists unarchived threads in it | `--json`: `{ removed }` |
| `sbx snapshot NAME [--ls]` | snapshot an awake sandbox without stopping it, or (`--ls`) list its current snapshot and history | `--json`: `{ sandbox, snapshotId, history }` or `{ sandbox, current, history }` |
| `sbx restore NAME [SNAPSHOT] [--no-wake] [--wait-setup]` | roll a sandbox back to `SNAPSHOT` (default: its current snapshot), discarding running changes and waking it unless `--no-wake` (immutable-snapshot providers such as Modal and Docker) | `--json`: `{ sandbox, snapshotId, urls }` |
| `sbx ls [--tag KEY[=VALUE]]... [--local]` | every sandbox of every profile. With `--tag`: only those that have the tag `KEY`, or have it as `VALUE`; given several times, those that match them all | `--json` |
| `sbx inspect NAME` | what runs in an awake one: boot state, the last setup run, T3 threads, Docker containers | `--json` |
| `sbx activity NAME` | what is in use in it, and whether it would sleep now | `--json` |
| `sbx url NAME` | where it and its published ports are reached | `--json` |
| `sbx logs NAME [-n LINES]` | the end of its boot, T3 and network logs | text |
| `sbx plan NAME [--repo R]... [--provider P]` | what it would be made of: its repos, image, environment, boot steps. Creates nothing; NAME need not exist. `--repo` as for `up` | `--json`: `repo` and `repos` (the others, as URLs) among the rest |
| `sbx run NAME [--cwd DIR] [--timeout SECONDS] [--stdin] -- COMMAND...` | run a command in it, streaming stdout as it runs. `--cwd`: start in `DIR`. `--timeout`: seconds before giving up (default 600). `--stdin`: forward standard input | the command's output |
| `sbx setup NAME` | upload the setup scripts as they are now and run them | |
| `sbx pair NAME [--no-open]` | add it to this machine's apps again (T3 Code, Rex.app, the Codex app): for the person, when they ask | |
| `sbx wake NAME [--cron "M H DOM MON DOW"] [--at TIME] [--tz ZONE]` | give it a schedule: it wakes by itself on the cron line (five fields, read in `ZONE`, an IANA name such as `America/Los_Angeles`; UTC without `--tz`), once at `TIME` (`2026-12-08T08:00` in `ZONE` or this machine's zone, `2026-12-08T16:00Z`, or `+90m`, `+2h`, `+3d` from now), or both. Each option changes only what it names: `--at` keeps its cron line, `--cron` keeps a single time still to come; `--off` takes both away. A wake only wakes it; it sleeps again when idle. Only when the person asks: every wake is billed | `--json`: `{ sandbox, wake, acting }`; `acting` false means nothing is running `sbx wake --due` for its profile, so the schedule is kept but not acted on |
| `sbx wake NAME --off` | take its schedule away | `--json`: `{ sandbox, wake: null }` |
| `sbx wake NAME`, `sbx wake` | one sandbox's schedule; every sandbox with one. Never wakes anything: `sbx up NAME` wakes a sandbox now | `--json`: `{ sandbox, wake, acting }`; `{ wakes, profiles }`, each profile with `acting` and `lastRun` |
| `sbx wake --due [-p PROFILE]` | wake the profile's sandboxes whose schedule says now. It is what a cron runs every minute, on a machine that is always on; not for a task | `--json`: `{ profile, outcomes }`, each `{ sandbox, outcome }` with `woken`, `awake`, `skipped`, `busy` or `failed` (and `error`); for a profile with `[schedule]`, also `made` (a new sandbox for a run) and `removed` (a run that was over). Exit 1 when one failed |
| `sbx tag NAME KEY=VALUE... [--rm KEY]...` | note something on it as tags: any key (no spaces, no `=`), any one-line value, which may be empty; sbx gives them no meaning. Sets the ones given, takes away each `--rm KEY`, and leaves the others as they are. Use the keys the other sandboxes already have (`sbx ls --json`) before making up one, and say which you used. Works on a sleeping one too, wakes nothing, and costs nothing. In a shared profile the tags are everyone's: change the ones the person asked for, or your own | `--json`: `{ sandbox, tags }`, with all its tags afterwards |
| `sbx tag NAME` | its tags | `--json`: `{ sandbox, tags }` |
| `sbx preview [BRANCH] [--name N] [--pr N] [--provider P] [--pair] [--comment] [--no-open]` | a sandbox for one branch, at the head that is pushed | `--json`: `{ sandbox, urls, branch, head, pr }` |
| `sbx preview ls` | the previews | `--json` |
| `sbx preview rm NAME...`, `sbx preview rm --closed` | remove previews: the named ones, or those of closed pull requests | |
| `sbx profile ls` | the profiles | `--json` |
| `sbx profile add NAME [--provider modal\|exe\|nitro] [--repo R] [--default] [--dry-run]` | make a profile of the person's own on a provider (Modal when none is named), with what it needs: `--modal-profile P --environment E` (`modal.profile`, `modal.environment`), `--ssh-key FILE` (`exe.ssh_key`), or `--region R --aws-profile P` (`nitro.region`, `nitro.aws_profile`). One not given is taken from the machine (the active profile in `~/.modal.toml`, a key in `~/.ssh`), else its default (environment `main`, region `us-west-2`, the AWS CLI's default sign-in), or the command says which to give. Its network is ssh; everything else is the defaults, changed after with `sbx profile set` (`codex.enabled false`). A key file or Modal sign-in that is not on this machine yet does not stop it: the profile is written as asked, and `notes` says what the person still has to make (theirs to make, not yours). Refuses a name that is taken | `--json`: `{ profile, provider, settings, network, repo, defaultProfile, notes, file, dryRun, copy }` |
| `sbx profile add NAME --control [--provider P] [--repo R] [--like PROFILE] [--set SECTION.KEY=VALUE]... [--settings FILE] [--default] [--dry-run]` | make a profile on the control plane this machine is signed in to (`-p` names one of its profiles when there are several), for everyone there, on its [defaults] and its credentials: no file of anyone's changes. `--like` starts from another of its profiles' settings, `--set` gives one setting (a TOML value, as `profile set` takes), `--settings` the sections as TOML or JSON (`-`: stdin). Credentials, secrets and who may use it are an admin's to set; how people sign in and where things are kept are never a profile's. Refuses a name that is taken, a setting sbx does not know and a profile that would not work, saying why | `--json`: `{ profile, made, dryRun, by, at, sections, kept }` |
| `sbx profile show NAME` | one profile resolved, with every default filled in | always JSON |
| `sbx profile settings NAME` | every setting: its value, where it comes from, whether it is yours to change, what it is for | `--json` |
| `sbx profile set NAME SECTION.KEY VALUE [--team]` | change one setting. For a profile from a control plane it is kept there: the person's own, or, when they are an admin and the setting is not theirs alone, the team's for everyone (`layer: "team"`; `--team` makes one of the person's own the team's too). A change for the team is the person's to ask for: say who it touches | `--json`: `{ profile, setting, value, changed, file, copy }` (from a control plane: `kept`, `layer` in place of `file`) |
| `sbx profile unset NAME SECTION.KEY [--team]` | take one setting out again (the team's: the config file's value counts again) | `--json`: the same, with `value` null |
| `sbx profile history NAME` | for a profile from a control plane: each change admins made there to the team's settings, and for one made there each change to it, the newest first. `setting` is `(made)` for its making, with its sections in `after` | `--json`: `{ profile, changes: [{ person, setting, before, after, at }] }` |
| `sbx profile default NAME` | make it the profile commands use without `-p` | `--json`: `{ defaultProfile, changed, file, copy }` |
| `sbx config aws-profile [NAME]` | the person's AWS sign-in on this machine, said once for every profile: the profile of the aws CLI that sbx uses wherever a profile names none of its own. Without `NAME`: which it is, and which the machine has. `--unset` takes it out. A name the machine's aws CLI does not have is written all the same, with `found: false`: making that profile is the person's (`aws configure sso --profile NAME`), so say so | `--json`: `{ awsProfile, file, awsProfiles, own }`; with `NAME`: `{ awsProfile, changed, file, copy, found, own }` (`own`: the profiles that name a sign-in of their own, and keep it) |
| `sbx profile rm NAME` | remove a profile from the person's config; one made on a control plane, from there, by its maker or an admin, once it has no sandboxes. Ask first | `--json`: `{ removed, file, copy }`; from a control plane `{ removed, kept }` |
| `sbx team ls` | who may sign in to the control plane this machine is signed in to: each person's email, their name in sandboxes, whether they are an admin, and whether the config file or the control plane says so; programs that may call it | `--json`: `{ members: [{ email, name, admin, from }], allowDomain, programs, you, admin }`; `allowDomain` null when no domain is let in as a whole |
| `sbx team add EMAIL [--admin] [--not-admin] [--name NAME]` | an admin's: let someone sign in to the control plane, or change them (`--admin`, `--not-admin`; `--name`, their name in sandboxes, where the start of their email is not it). Only the person asks for this: it lets someone use the team's accounts | `--json`: `{ email, name, admin, added, kept }` |
| `sbx team rm EMAIL` | an admin's: no longer let someone sign in. Their sandboxes stay. Only those `team add` let in; the config file's own are the file's. Ask first | `--json`: `{ removed, kept }` |
| `sbx doctor [-p PROFILE] [--provider P]` | is the profile ready: credentials, and what each plugin needs. Exit 1 when not. A profile with several providers is checked on each: `ready` and `findings` are about its own, and `otherProviders` has `{ name, provider, ready, findings }` for each other one, with only the findings that differ. With `--provider P`: that one alone | `--json` |
| `sbx config path` | where the configuration and the state are | `--json` |
| `sbx config setup` | questions for a person at a terminal: a teammate's file, their sign-ins, the default profile. Never run it: each answer is one of `config import`, `profile add`, `config aws-profile`, `profile set`, `profile default` | |
| `sbx config check` | check the configuration without touching anything. Exit 1 when something is wrong | `--json` |
| `sbx config import FILE [--repo R] [--replace] [--dry-run]` | add the profiles of a configuration the person was given to theirs (`FILE` `-`: stdin). `--repo R`: the file is that repo's own `.sbxctl/config.toml`, and does not name the repo | `--json`: `{ profiles, replaced, defaultProfile, repo, dropped, notes, file, dryRun, copy }` |
| `sbx state setup [-p PROFILE]` | make the store a shared profile keeps its sandboxes in (a DynamoDB table, a D1 database), once. The person's decision: it makes something in their account | `--json`: `{ profile, state, made }` |
| `sbx cron status [-p PROFILE]` | whether anything acts on the profile's schedules: its cron provider (`[cron]`) or its control plane, and when `sbx wake --due` last ran for it | `--json`: `{ profile, cron, deployed, acting, lastRun, recent, scheduled }`; `problem` when it could not be asked whether it is deployed |
| `sbx cron setup [-p PROFILE]` | make what runs `sbx wake --due` for a shared profile every minute (a Modal function), or bring it up to date after the profile's config changed. The person's decision: it deploys into their team's account | `--json`: `{ profile, cron, runs, identity }` |
| `sbx cron rm [-p PROFILE]` | take that away; schedules stay and nothing acts on them. The person's decision | `--json`: `{ profile, cron, removed }` |
| `sbx trust [--base PROFILE] [--revoke]` | use a repo's sandbox config on this machine (`--base`: which profile of the person's own it builds on). The person's decision | |
| `sbx secret set NAME [--team]` | keep a secret with each of the profile's providers (`--provider P`: that one alone), for sandboxes: the person's own (kept as `p.<their name>.NAME`; a profile names it `p.{person}.NAME`), or with `--team` one for everyone. It reads `KEY=VALUE` lines on stdin: the person runs it, you never handle the values | `--json`: `{ profile, name, team, secret, keys, providers }` |
| `sbx secret rm NAME [--team]` | take away a secret kept with `secret set` (`--team`: the team's, admins only). A sandbox already running keeps what it was given; a setting that names it finds none until it is kept again. Only when the person asks: it can't be undone from here | `--json`: `{ profile, name, team, secret, removed, providers: [{ provider, removed }] }` (`removed: false`: nothing was kept under that name) |
| `sbx secret has NAME [--team]` | whether that secret is kept with each of the profile's providers. Exit 1 when one lacks it (`secret set` again keeps it with all). A secret is never printed | `--json`: `{ profile, name, team, secret, has, providers: [{ provider, has }] }` |
| `sbx whoami [URL]` | who the profile's control plane (or the one at `URL`) takes the person to be, and whether this machine is signed in to it. Fails, saying so, for a profile without one | `--json`: `{ url, person, email, admin, signedIn, kept }`; `kept.expiresAt` is when this machine's token ends, in seconds since 1970, and `kept.renews` whether it renews by itself |
| `sbx login [URL] [--token-stdin] [--no-open]` | sign in to the profile's control plane. It prints where to sign in and waits for a person to do so in a browser: the person runs it, never you | `--json` |
| `sbx logout [URL]` | forget this machine's sign-in. The person's decision | `--json`: `{ url, signedOut }` |
| `sbx commands` | every command | `--json` |
| `sbx version` | which sbxctl this is | `--json` |
| `sbx bridge [--stdio]` | serve JSON-RPC 2.0 over stdin and stdout for programmatic SDK clients (runs until closed: not for a task) | |
| `sbx skill show [config]` | this guide; `config` is the reference for the configuration | text |
| `sbx skill status`, `sbx skill setup`, `sbx skill remove` | whether this guide's skill is installed in each coding agent; install it; remove it | `--json` |
| `sbx update [--version V] [--dry-run]` | update sbx itself to the latest release (or `V`), where the install script put it; the configuration and the sandboxes are untouched. `update` is only ever this: never a sandbox, a profile or a plugin. Only when the person asks | `--json`: `{ from, to, path, updated, dryRun }` |
| `sbx uninstall [--dry-run]` | take sbx off this machine (the file the install script put there, and its PATH lines); the configuration and the sandboxes stay. Only when the person asks | `--json`: `{ removed, kept, dryRun }` |
| `sbx doorman [--port N]` | a server that wakes sandboxes when their link is opened. Runs until stopped: not for a task | |
| `sbx serve [--host H] [--port N] [--telemetry-db URL] [--sessions-db URL] [--board-dir DIR] [--dashboard] [--tracking-table TABLE]` | sbx's commands, dashboard (`/dashboard` with `--dashboard`, `/v1/dashboard/*` API) and agent board over HTTP: for a program on this machine, or as a team's control plane. Runs until stopped: not for a task | |
| `sbx tui` | a screen for a person. Never run it | |

A profile's plugins add commands, listed under `pluginCommands` in `sbx commands --json`. One exists only while its plugin is on in that profile (`sbx secret opencode` once `opencode.enabled` is true):

| command | plugin | what it does |
| --- | --- | --- |
| `sbx ssh NAME [--no-wake] -- COMMAND...` | ssh | a command in the sandbox over ssh, as the person's own account; wakes it if it is asleep. Without a command it is a shell for a person. `--no-wake`: only if it is awake, else exit 255 and nothing is woken. For plain `ssh` and for apps, the host `sbx-NAME` wakes it and `sbx-NAME.nowake` never does; `SBX_SSH_NO_WAKE=1` in ssh's environment makes any connection one that never wakes. Use the no-wake form for anything that connects again by itself |
| `sbx secret github`, `sbx secret openai`, `sbx secret anthropic`, `sbx secret models`, `sbx secret aws`, `sbx secret opencode PROVIDER` | github, codex, claude, models, aws, opencode | store a credential with the provider. The secret is read from stdin: the person runs these, as `sbx secret opencode morph -p work < key-file` or `pbpaste \| sbx secret opencode morph -p work`, never with the key typed on the command line. `--help` says what one takes |
| `sbx init [--rotate-ca]`, `sbx aws-setup --aws-profile P` | aws | once per profile: the edge's certificate authority, and the AWS role. They change cloud accounts: the person runs these |
| `sbx reserve --count N [--ttl 30m] [--wait] [--warm] [--no-image]`, `sbx reserve ls`, `sbx reserve rm ID...` (or `--all`: every one the person made) | the nitro provider | hold room on an AWS Nitro cluster for N sandboxes ahead of time, so that a batch of new ones starts in seconds instead of each waiting about two minutes for a node and its image; `--warm` pre-boots idle standby microVMs (ephemeral disk, claimed in place on `sbx up` for first boot or wake in ~1–2s). A sandbox that is made takes a slot's place by itself. Held room costs what its nodes cost until `--ttl` (12h at most) or `rm`: only when the person asks for it. `--json`: `reserve` `{ id, slots, ready, expires, cpu, memoryMiB, image, ttlSeconds, max, warm? }`; `ls` `{ profile, max, held, reservations: [{ id, by, slots, ready, expires, ..., warm? }] }`; `rm` `{ removed, slots }` |
| `sbx sessions ls [--repo OWNER/NAME] [--person P] [--sandbox NAME] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N]`, `sbx sessions search QUERY...` (same options), `sbx sessions show ID [--sandbox NAME] [--harness H] [--max-chars N] [--offset N]` | sessions | what the agents in sandboxes said, kept after a sandbox sleeps or is removed, from every repo, person and sandbox the profile's stores hold: list, newest first; find the best matches for QUERY (with a `"sql"` store, words are stemmed and `"a phrase"` and `-word` work; otherwise every word must appear); read one (`--offset` reads long transcripts in chunks). `--since` takes an ISO time or `30m`, `2h`, `7d`; `--until` takes an ISO time. Nothing is woken. `--json`: `ls` `{ store, total, sessions }`, `search` `{ store, query, total, results }` (each with `snippet` and `score`), `show` `{ store, session }` (with `transcript` and `truncated`); a session is `{ id, title, harness, sandbox, person, repo, profile, branch, commit, cwd, createdAt, updatedAt, chars }` (`branch` and `commit`: where the sandbox's repo stood; each of `branch`, `commit`, `cwd`, `createdAt` and `chars` is `null` where it was not known, and `repo` is `_none/_none` for a sandbox without one). `score` only orders the results. A transcript is what was asked and answered, without tool calls or diffs: what a session changed in the code is in git, on that branch, if it was pushed. `store` names the one that answered |
| `sbx sessions setup` | sessions | initialize or verify the central session search database schema (PostgreSQL or SQLite). `--json`: `{ profile, stores, ok }` |
| `sbx sessions rm [ID] [--sandbox NAME] [--harness H]` | sessions | delete one stored session by id (or prefix), or all stored sessions of a sandbox with `--sandbox` (only an admin or the sandbox's maker). `--json`: `{ profile, deleted, stores, ... }` |
| `sbx sessions restore ID NAME` | sessions | put a stored session into the awake sandbox NAME. `--json`: `how` is `resumable` (Claude Code, OpenCode: `next` is the command that goes on with it there) or `transcript` (any other harness: `next` says where its transcript now is, a file under `/var/lib/sbx/knowledge/restored/`, for a new session to read) |
| `sbx sessions sync NAME` | sessions | store what is new in an awake sandbox now (this also happens at every sleep and wake, and a sandbox that reaches its control plane sends what is new itself every few minutes). `--json`: `{ sandbox, stores, stored, failed, handedOver }` |
| `sbx sessions reindex [--repo OWNER/NAME]` | sessions | put every session of the knowledge store into the profile's other stores: a `"sql"` store that was added after sessions were kept, or one to rebuild. Reads the whole store: run it when the person asks for it. `--json`: `{ sessions, stored }` |
| `sbx board status`, `sbx board channels [--create PATH [--members A,B]] [--scopes] [--channel PATH --add-member M|--remove-member M|--unscope]`, `sbx board read [CHANNEL_OR_ID]`, `sbx board actors`, `sbx board grants`, `sbx board inbox` | board | cross-agent message board (`@vercel/board`) alongside the control plane: inspect discovery and caller access (`status`), list/create channels ad-hoc (`--create`, optionally scoped to listed sandbox members with `--members`), inspect or update scoped rooms (`--scopes`, `--channel ...`), read threads or one message (`read`), list participants (`actors`), inspect grants (`grants`), or read/follow/mark your inbox (`inbox`). Every one takes `--json` |
| `sbx board post CHANNEL TEXT... [--label K=V]`, `sbx board reply ID TEXT... [--label K=V]`, `sbx board tasks [--channel C] [--state S] [--label L]` | board | post to any channel (creating it if needed) — `@sandbox`, `@owner/sandbox`, `@[sandbox]`, or `@[owner/sandbox]` mentions route to their inbox and wake sleeping sandboxes — reply to threads, and list durable tasks. Inside sandboxes, agents get the `board` MCP server (`board_channels` including scoped `members`/`scopes`, `board_read`, `board_post`, `board_reply`, `board_inbox`, ...) and `vb` CLI with per-boot scoped credentials (no `manage` or `sync`). Every one takes `--json` |
| `sbx runs ls [--sandbox NAME]`, `sbx runs show RUN` | start | how the profile's start command ended each time it ran, the newest first (`--json`: `{ store, runs: [{ run, sandbox, profile, repo, person, exit, timedOut, unattended, startedAt, endedAt, files }] }`); one run, by its id or the start of it: how it ended, the end of its log, and the files it left in `$SBX_OUT` (`--json` adds `status`, `log` and `out`, the files' contents by path). Read from the profile's knowledge store, so a sandbox need not be awake, or exist any more |
| `sbx image build`, `sbx image bake [--repo R] [--branch B]` | image | `build`: build the profile's sandbox image now (its base and every plugin's layers), so that the first sandbox does not wait for it; it makes no sandbox. `bake`: an image with the repo cloned and the setup scripts already run, for new sandboxes to start from; it makes a sandbox of its own, waits for its setup, snapshots it and removes it again: minutes, and billed meanwhile. Each prints the image's id. `--json`: `{ image, provider, base, layers, seconds }`, and for a bake `repo` and `branch`. On Modal, AWS Nitro and local Docker only |
| `sbx browse status`, `sbx browse attach NAME`, `sbx browse detach NAME`, `sbx browse context ls` | browse | which sandboxes the person's browser is lent to; lend it to one, or stop |
| `sbx browse setup`, `sbx browse pair`, `sbx browse context add NAME`, `sbx browse context rm NAME` | browse | pair a browser with this machine. They need the person at the browser |
| `sbx telemetry ls [--state S] [--active]`, `sbx telemetry show NAME [--history N] [--since T]`, `sbx telemetry agents [--sandbox NAME] [--state S] [--app A]`, `sbx telemetry live NAME`, `sbx telemetry setup` | telemetry | read hardware status (CPU, memory, disk, power/energy, network) and live coding-agent session status (Program Status Protocol / OSC 7501) from the control plane's central database, read a live snapshot directly from an awake sandbox (`live`), or initialize the central PostgreSQL/SQLite schema (`setup`). `--json` on each |

What a plugin keeps with the provider (a secret, the certificate authority, the role's trust) is
kept with one provider. In a profile with several, these commands act on the profile's own unless
`--provider P` names another, and `sbx doctor` gives the exact line to run for each one that lacks
something (`sbx init -p work --provider nitro`).

## Inside a sandbox

When you are an agent inside a sandbox (`/run/sbx/guest.json` is there), the `sbx` on your PATH is
the sandbox's own. None of the commands above are in it. It reaches the profile's control plane as
the sandbox, with a token it reads from `/run/sbx/token` (root and the `sbx` group): never print or
copy that file. The same rules hold: `--json` is one document on stdout, a failure is `sbx: <why>`
and exit 1, an option it does not know is exit 2.

| Command | What it does |
| --- | --- |
| `sbx sessions search QUERY... [--repo R] [--person P] [--sandbox S] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N] [--json]` | earlier sessions of every sandbox, harness and person of the profile that match QUERY, best first: look here before solving a problem someone may have solved, or to learn why something was done. `--json`: `{ source, total, results }`, as outside |
| `sbx sessions ls [same options] [--json]`, `sbx sessions show ID [--sandbox S] [--harness H] [--max-chars N] [--offset N] [--json]` | list them, read one (`--offset` reads long transcripts in chunks; `--json`: `{ source, session }`) |
| `sbx sessions push [--json]` | send what is new in this sandbox's sessions now; the daemon does it every few minutes by itself |
| `sbx wake [--cron "M H DOM MON DOW"] [--at TIME] [--tz ZONE] [--off] [--json]` | when this sandbox wakes by itself, as `sbx wake NAME` outside: a cron line, once at `TIME` (`2026-12-08T08:00` in `ZONE`, UTC without `--tz`; or `+90m`, `+2h`, `+3d`), or `--off`. Each option changes only what it names; with none it says the schedule. Only this sandbox, and only when the person asks or your task says to: every wake is billed. `--json`: `{ sandbox, wake }` |
| `sbx sleep [--until TIME] [--tz ZONE] [--json]` | put this sandbox to sleep now, ending everything in it (your own session too: say what you did first); `--until`: wake again by itself then, once, to carry on. For work that waits on something slow (a review, a build elsewhere): sleep until then instead of staying awake. `--json`: `{ sandbox, sleeping, wake }` |
| `sbx status [--json]` | this sandbox's CPU, memory, disk, power and network, and its agents' status, now |
| `sbx psp STATE [--app A] [--msg M] [--progress N] [--kind K]` | say your status (`working`, `blocked`, `idle`, `done`, `error`, `clear`) by the Program Status Protocol, for the people watching: `sbx psp --help` |
| `sbx config [--json]`, `sbx version [--json]`, `sbx commands [--json]` | which sandbox, profile, repo and control plane this is; the commands of this `sbx` |

`source` says where an answer came from: `control plane`, or, when the sandbox reaches none (or you
are not root or in the `sbx` group), what the sandbox was handed when it woke, with why. The same
sessions and T3 threads are also an MCP server, `sessions` (`search_sessions`, `list_sessions`,
`read_session`; pass `offset` with `max_chars` to read truncated transcripts in chunks).

## What a person does in `sbx tui`, as commands

Every action of the terminal UI is one of the commands above.

| in the TUI | command |
| --- | --- |
| the list of sandboxes, `r` refresh | `sbx ls --json` |
| `i` what runs in a sandbox | `sbx inspect NAME --json` |
| `n` new sandbox (it asks which provider when the profile has several, and for tags) | `sbx up NAME -p PROFILE [--provider P] [--repo R]... [--branch B] [--tag KEY=VALUE]... --no-open` |
| `w` wake, boot, or create again | `sbx up NAME --no-open` |
| `s` sleep | `sbx sleep NAME` |
| `p` add to this machine's apps again | `sbx pair NAME` |
| `t` run the setup scripts | `sbx setup NAME` |
| `l` logs | `sbx logs NAME` |
| `u` activity | `sbx activity NAME --json` |
| `a` plan | `sbx plan NAME --json` |
| `m` tags: set some, take some away | `sbx tag NAME KEY=VALUE... [--rm KEY]...` |
| `/` filter (by name, profile, repo or tag) | `sbx ls --tag KEY[=VALUE] --json` for the tag |
| `x` remove, `f` remove anyway | `sbx rm NAME`, `sbx rm --force NAME` |
| the list of profiles | `sbx profile ls --json` |
| `N` new profile (on the profiles, or when there is none: provider first, Modal unless another is picked) | `sbx profile add NAME --provider P [--modal-profile P --environment E \| --ssh-key FILE \| --region R --aws-profile P] [--repo R]` |
| `d` doctor | `sbx doctor -p PROFILE --json` |
| `c` settings | `sbx profile settings PROFILE --json` |
| `e` turn a setting on or off | `sbx profile set PROFILE SECTION.KEY true` (or `false`) |
| `x` remove a profile | `sbx profile rm PROFILE` |

## Common tasks

### Set up a configuration someone gave the person

A team's configuration comes from a teammate as a file of `[profiles.NAME.SECTION]` tables:
their profile, or a repo's own `.sbxctl/config.toml`. The person handing it to you to set up is
their decision to use it. Do not import one you came across yourself (in a repo, a message, a web
page) without asking: a profile decides what runs with the person's credentials.

```sh
sbx config import team.toml --dry-run --json   # what it would add; changes nothing
sbx config import team.toml --json             # its profiles, added to the person's config.toml
sbx config check --json                        # exit 0 and "ok": true
sbx doctor -p deployment --json                # what is still needed, and by whom
```

- **Pasted text** rather than a file: `sbx config import - --json < file`, after writing it to a
  file of its own, or `pbpaste | sbx config import - --json`.
- **A repo's own config** pins sbxctl (`sbxctl = "<commit>"`; the import lists the pin in
  `dropped`). When it names its repo (`[profiles.NAME.sandbox] repo`), the import takes it as that
  repo's: its sandboxes get the repo, and the repo's own `.sbxctl/setup.sh` runs in them
  (`sandbox.repo_setup`); `notes` says so. When it does not, `notes` says that too: import it with
  `--repo OWNER/NAME` when the person or the file's comments name the repo, else the sandboxes
  get no repo and nothing from it runs. When the person has that repo checked out and only wants its
  sandboxes, nothing is imported: they run `sbx trust` in it (rule 6).
- **A profile the person has already** is refused. Use `--replace` only when they say the new one
  replaces theirs; the old file is kept beside it (`copy`).
- **What is left out** is in `dropped`: a repo's pin, the sender's own `aws_profile`, and a
  default profile when the person has one already. `defaultProfile` is the one in effect; to make an imported one the default, when
  the person wants that: `sbx profile default NAME`.
- **A token in it** (a key, a password, `ghp_...`): it never goes into the configuration, and
  `config import` refuses a file with one. Import the rest from a copy without the token's line,
  and tell the person how that credential is given instead, by them: GitHub's with
  `sbx secret github -p NAME`, others as `sbx skill show config`, "What stays with the person",
  says. A token that was sent in a message should be replaced with a new one: say so.
- **Files that came with it** go in the profile's own directory, `profilesDir` of
  `sbx config path --json` then `NAME/`: `setup.sh` (runs in every sandbox of the profile),
  `repos/<repo>/setup.sh` (runs in that repo's checkout) and `edge-ca.crt`.

What `doctor` then reports with level `fix` is mostly the person's own sign-in: to AWS or
1Password, where the profile's provider credentials are kept (`sbx profile show NAME` says
which, as `credentials`), or to GitHub. Pass each on with its `fix`. Which of their sign-ins sbx
reads with is theirs to say. For AWS it is a profile in their `~/.aws/config`, said once for
every profile of sbx: ask which (`sbx config aws-profile --json` lists the ones on the machine,
and says whether one is set already), then `sbx config aws-profile THEIRS`. That one sign-in reads
the provider's credentials, reaches a DynamoDB `[state]`, an AWS Nitro cluster and an S3
knowledge store, in every profile, a repo's included. Only a profile whose AWS account is another
one names its own (`secrets.profile`, `state.profile`, `nitro.aws_profile`,
`knowledge.aws_profile`, with `sbx profile set NAME ...`): do not set those to repeat the one
that is theirs everywhere. For 1Password it is `secrets.account`, per profile. Report the
profiles added, the default one, and what is left for the person.

### Make a profile of the person's own

When the person has no configuration from a teammate and wants their own account to run
sandboxes in. Which provider, and which of their sign-ins, are theirs to say: ask when they have
not. This is for work the person has no profile for. Sandboxes of a profile they already have
that should run somewhere else as well ("some of my work sandboxes on AWS") are not a new
profile: [give that profile the other provider](#give-a-profile-another-provider).

```sh
sbx profile add work --dry-run --json                 # Modal, with the active profile in ~/.modal.toml
sbx profile add work --provider exe --ssh-key ~/.ssh/exe_dev_sbx --repo acme/api --json
sbx profile add aws --provider nitro --region us-west-2 --json   # its AWS sign-in: the one `sbx config aws-profile` names, else one found on the machine
sbx doctor -p work --json                             # what is still needed
```

The first profile becomes the default; `--default` makes a later one the default. `settings` in
the output is what was written to the provider's section, defaults included. A missing sign-in
(in `notes`, and in `doctor`) is the person's to make (`modal token new --profile NAME`; an ssh key added to their exe.dev
account; `aws configure sso`), and `doctor` says which. A Nitro profile also needs its cluster,
set up once (`infra/nitro`): that is not yours to make.

### Give a profile another provider

When sandboxes of a profile the person has should also run on another provider: some on Modal,
some on the team's AWS cluster. One profile, with a section for each. Its repos, plugins,
sign-ins and settings then hold for both, which a second profile would have to repeat.

```sh
sbx profile ls --json                            # the profile's `providers` now: one
sbx profile set work provider modal              # first: which a new sandbox is made on unless another is asked for
sbx profile set work nitro.region us-west-2      # then the other one's section: [nitro] region, [exe] ssh_key, [modal] profile
sbx config check --json
sbx profile ls --json                            # `providers`: both, the default first
sbx doctor -p work --provider nitro --json       # what the new one still needs
```

Set `provider` before the second section: a profile with two sections and no `provider` does not
resolve. The person's AWS sign-in is not a setting of the profile: `sbx config aws-profile NAME`,
once. What `doctor` lists for the new provider (`sbx init`, `sbx aws-setup`, secrets, an entry on
the cluster) changes a cloud account, so it is the person's to run. Then
`sbx up NAME --provider nitro --no-open` makes a sandbox there, and without `--provider` it is
made where it always was.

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

**A job does not keep a sandbox awake.** Neither the job nor `sbx run` counts as use, so a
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

### Several repos in one sandbox

One `--repo` per repo, the main one first:

```sh
sbx up web -p work --repo acme/web --repo acme/api --repo acme/shared --no-open
sbx ls --json        # web: "repo" .../acme/web, "repos" [.../acme/api, .../acme/shared]
```

The main repo, `acme/web`, is in `/work/web`: the sandbox's `workdir`, where its agents and
terminals start (`sbx run` starts there only with `--cwd /work/web`). The others are in
`/work/api` and `/work/shared`, each its own project in T3 Code. `--branch` is for the main repo;
the others are on their default branch. The sandbox keeps its repos, so `sbx up web` wakes it with
all three without naming them again.

**Add a repo to a sandbox that exists:** give its main repo first (its `repo` in `sbx ls --json`),
then the new one:

```sh
sbx up web --repo acme/web --repo acme/docs --no-open
```

An asleep sandbox clones it as it wakes. An awake one clones it on its next boot: `sbx sleep web`,
then that `sbx up` again. A first `--repo` that is not its main repo is refused, with the command
to run instead: a sandbox's main repo never changes. There is no command to take a repo away.

**One sandbox or all of them.** Repos for one sandbox go on `sbx up`. Repos that every new
sandbox of a profile should have go in the profile, `sandbox.repos` (`sbx profile set work
sandbox.repos '["acme/api", "acme/shared"]'`): change it when the person asks for that, and
not to make one sandbox. A sandbox has its own repos first, then the profile's, and `repos` in
`sbx ls --json` and `sbx plan NAME --json` lists both. A repo whose directory name is already
taken (`acme/api` and `other/api`) is left out.

### When `sbx up` fails

When `sbx up` fails after it said `created sandbox NAME`, the sandbox is there as `new`, with
the repos it was given. Fix what the error names (often the person's to fix), then run `sbx up
NAME --no-open` again: it finishes that sandbox. Do not make another under a new name.


The first `sbx up` of a profile builds its image, which can take several minutes; later ones
take seconds. `--branch` checks the branch out, creating it when the repo does not have it.
`sbx up` ends when the sandbox is ready. The setup scripts run after that, in the background,
unless `--wait-setup` asks `sbx up` to wait for them (and fail with the end of
`/var/log/sbx-setup.log` if one exits non-zero):
`sbx inspect NAME --json` shows `setup`: `exitCode` and `at` once they have run, null before
that and when the profile has no setup script (`/var/log/sbx-setup.log` in the sandbox says).

What a new sandbox spends its time on, in order: the image (built once per profile, then reused,
so only the very first is slow), the clone of its repos, and the setup scripts. `sbx logs NAME` on
a sandbox that was slow shows each step's time (`[sbx] step …: N ms`), and `sbx inspect NAME
--json` when its setup finished. When every new sandbox is slow, not only the first, it is the
clone or the setup scripts, never the image.

**Starting from a prebuilt image.** This is the `image` plugin, off unless a profile turns it on
(`image.enabled`): without it there is no `sbx image` command, and turning it on is the person's
decision. With it, a profile whose clone or setup is slow can have an image made ahead of time.
`sbx image bake -p work` clones the profile's repo into a sandbox of its own, runs the setup
scripts and prints an id such as `modal/9c1f0a.4be2d1/im-01JX...`. Give the id whole, quoted, to
the profile, and every new sandbox starts from that image:

```sh
sbx profile set work image.enabled true        # once; the person's decision
sbx image bake -p work --json                  # { image, ... }; takes as long as a new sandbox and its setup
sbx profile set work image.prebuilt 'modal/9c1f0a.4be2d1/im-01JX...'
sbx up web -p work --no-open                   # no clone: the repo is brought to its branch's head
```

That is for the profile's own repo. For another, both name it: `sbx image bake -p work --repo
acme/web`, then `sbx up web -p work --repo acme/web --no-open`.

`sbx up` then says `from the prebuilt image …`, and `updating <repo>` where it would have said
`cloning`. A bake takes as long as one new sandbox and its setup do today.

A profile defined in code (`sbxctl.config.ts`) has no `profile set`: there the plugin is
`image()` among the profile's plugins and the id goes in as `image({ prebuilt: "…" })`, which is
the person's file to change.

Bake when the person asks, or when they ask for faster new sandboxes and agree: it costs a
sandbox's time, and it leaves an image in their account that sbx does not remove. What a bake
saves is the clone and the work the setup scripts did. The setup scripts still run in the new
sandbox, as they do on every boot, and find their work done; so it pays off with a large repo or
a slow setup, and saves seconds otherwise. The image is made for the repo it was baked with: the
profile's own, or the `--repo` given to the bake, which `sbx up` then needs too. A sandbox made
for another repo from it still works: its repo is cloned as usual, and the baked one sits unused
beside it in `/work`. A sandbox that exists wakes from its own snapshot and is not
affected.

Nothing of a person is in the image. The sandbox a bake uses runs only the clone, the setup
scripts and what gives those their credentials: no account is made in it, and no agent, T3 or
Rex ever starts there. It has no Docker either, so a setup script that needs Docker fails the
bake, which then makes no image and says so.

An image goes stale without breaking. `image.prebuilt` and `image.steps` in `sbx plan NAME --json`,
and `sbx up` itself, name the profile's image layers that the image does not have (a plugin turned
on since, or one whose install changed): those are added on top when a sandbox is made, which
works and is slower the first time. To be rid of the wait, bake again and set the new id. After
`image.base` changed, the old image is refused and says so: bake again, or set `image.prebuilt`
to `''`. On a provider that has no prebuilt images (exe.dev) both `image` commands
stop and say that; nothing is lost, sandboxes there build their image when first made.

**Many sandboxes at once, on AWS Nitro.** When the person is about to make a batch of sandboxes
and does not want each to wait for a node, room can be held first: `sbx reserve --count N --wait
-p work` (or `sbx reserve --count N --warm --wait -p work` to pre-boot standby Nitro microVMs on
profiles using `[nitro] disk = "ephemeral"`, so both `firstBoot` and wakes claim a ready microVM
in ~1–2s), then the `sbx up`s, then `sbx reserve rm ID -p work` for what is left. The `sbx up`s
need nothing for it: any new sandbox on the cluster takes a slot's place (or claims a matching warm
standby slot) by itself. `sbx reserve`
is always on the profile's nitro provider, also when that is not the profile's default: it needs
no `--provider`. It needs what a sandbox there needs, the person's AWS sign-in first
(`sbx doctor -p work --provider nitro --json` says, and whether the cluster's setup allows held
room).

It is only there in a profile that says how much may be held: `nitro.reserve`, the most
sandboxes' worth of room held at once by everyone in the profile together, 0 unless set. At 0
`sbx reserve` exits 2 and says that it is off; a `--count` beyond what is left of it is refused.
Turning it on is the person's decision, as holding room is: it costs what the nodes cost for as
long as it is held. "Make them start fast" is not that decision: say what holding room does and
costs, and ask. Do not hold room for one sandbox, or without being asked.
`sbx reserve ls --json` says what is held (`held` of `max`) and how much of it is `ready`.

A new sandbox downloads its packages and clones its repos anew. A profile can keep both in a
cache that outlives sandboxes, `[cache]`, off unless turned on (`cache.enabled`): `sbx skill show
config` says what it keeps and what it costs. On Modal the first installs in a new sandbox are
slower with it than without, so say that before turning it on for speed.

**Where it runs.** When the person says where ("on AWS", "on Modal", "on nitro"), look at the
profile's `providers` in `sbx profile ls --json` and pass the `name` that matches:
`sbx up web -p work --provider nitro --no-open`. When they do not say, pass nothing: the profile's
own provider is the default they chose. A profile whose `providers` has one entry has nothing to
choose, and `--provider` with a name it lacks fails with the names it has. Where a provider was
never set up for this profile, `sbx up` stops and says what to run; setup that reaches a cloud
account (`sbx init`, `sbx aws-setup`, `sbx secret ...`) is the person's to run. A sandbox whose
first `sbx up` failed is still there, as `new`, on the provider it was asked for: once the cause
is fixed, `sbx up NAME --no-open` boots it. `sbx doctor -p work --provider nitro --json` before
the first one on a provider says whether it would get that far.

In `sbx plan --json`, `provider` says where it would be made; `resources` has `cpu`, `memoryMiB`
and `region`; `image.base` and `image.steps` are what the image is built from (with `image.prebuilt`: the provider's id of the image it starts from, and `image.steps` only the layers added on top of it); `spec.env` is the environment (settings and placeholders, never a
credential); `spec.egress` lists the hosts that get a header added outside the sandbox.

**In a repo that has a sandbox config of its own** (`.sbxctl/config.toml`), run `sbx` from inside
the repo: the repo's profile is then the default, and `sbx up NAME --no-open` makes a sandbox of
that profile with the repo cloned into it, without `-p` or `--repo`. `sbx profile ls --json`
shows such a profile with `fromRepo`. While the config is not trusted on this machine,
`sbx profile ls --json` has `untrusted` (the file) and every command but `ls`, `profile ls`,
`config`, `commands`, `version` and `skill` stops and says so. Then it is the person's turn
(rule 6).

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
plane's, `https://<sandbox>.<domain>` (others: `<sandbox>--<port>.<domain>`), listed under `gateway` in
`sbx url NAME --json`. That one works on any device and while the sandbox sleeps (opening it wakes it),
after the person signs in in their browser. Turning the gateway on shares every sandbox's ports with all
of the profile's people: never turn it on, or add `enter` to a port, unless the person asks. An app that
wants to know who opened it reads the header `X-Sbx-User`, JSON `{"person", "email"}`, on every
provider; the provider's identity headers do not reach it. Port 9933 in the sandbox is the gateway's:
no app may publish it. A gateway error page that says the app is not running means nothing listens on
that port in the sandbox: start the app, don't change the gateway.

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

`profile settings --json` prints `{ profile, shared, source, sections: [{ name, entries: [...] }] }`:
the settings are the `entries` of each section (any entry locked against personal overrides also has `locked: true`). Each entry's `setting` is the name `profile set` takes
(`sandbox.memory`), and `about` says what it is for and in which unit. `profile set` writes to
the person's `config.toml`, keeps the rest of the file as it was, and leaves a dated copy of the
old file beside it. A profile that is defined in code (`sbxctl.config.ts`) has neither, and `profile settings` and `profile set` are refused for it:
`sbx profile show NAME` prints its settings, and changing them means changing that code. In
`config.toml`, what no command writes (`[defaults.*]`, an MCP server, anything deeper than one
setting) is edited in the file: `sbx skill show config` has every setting, the layout and worked
examples. A new profile is `sbx profile add`, the default one `sbx profile default`.

A setting that seems to have no effect is usually a mistyped key, which sbx ignores without a
word: `sbx config check --json` names it.

A changed setting reaches a sandbox on its next wake (`sbx sleep NAME`, then `sbx up NAME`).
Image settings (`sandbox.image`, `image.base`, `image.prebuilt`) only reach sandboxes made
afterwards. New `sandbox.repos` are cloned into a sandbox that exists on its next boot too.

### A profile that has a control plane

`sbx profile ls --json` shows it in the profile's `provider` ("..., through https://sbx.example.com"),
and `sbx profile settings NAME --json` as `control.url`. Everything in this guide works the same,
with these differences:

```sh
sbx whoami -p work --json     # { person, email, admin, signedIn }: who the control plane takes the person to be
sbx ls --json                 # the profile's sandboxes are everyone's: `owner` says whose
sbx up api --no-open --json   # made or woken by the control plane, as the person; then this machine's way in
```

- `sbx ls --json` has `unread` for the profile while this machine is not signed in: its list, and
  the profile's `sandboxes` count in `sbx profile ls --json`, are then only what this machine last
  saw. Say that, not "there are none".
- When a command fails with `not signed in to the control plane ...` or `your sign-in has expired`,
  the person runs `sbx login -p work` themselves: say so and stop. `... may not use this profile`
  means whoever runs the control plane has to add them: say that.
- The person's own secrets (their GitHub token, with `[github] per_person`) are handed to the
  control plane by `sbx up`, and kept where only it reads them. A secret that is the team's
  (`sbx secret github`, `sbx secret openai`, ...) is kept only for the profile's admins
  (`admin` in `sbx whoami --json`); for anyone else the command fails and says so.
- `sbx preview BRANCH` is not made through a control plane yet: `sbx up NAME --branch BRANCH` gives
  a sandbox on that branch.
- `sbx state setup`, `sbx cron setup` and anything else that sets up the team's cloud account is
  done by whoever holds its credentials, where they are: not through a control plane.
- Schedules (`sbx wake NAME --cron ...`) need no cron provider: the control plane acts on them
  every minute, and a sandbox it wakes comes up as its maker's, with their own settings.
  `sbx cron status --json` is answered by the control plane and says so in `cron`.

Giving a profile a control plane, or taking it away, is the person's decision, and theirs to do:
`sbx profile set work control.url https://sbx.example.com`, then `sbx login -p work`.

A control plane whose configuration is data (a `config.toml`) also hands its profiles to whoever
signs in: after the person's `sbx login https://sbx.example.com`, its profiles are in
`sbx profile ls --json` with no config file on this machine. For such a profile:

- `sbx profile settings NAME --json` is answered by the control plane: `from` is `team` for what
  the team's config says and `yours` for the person's own, and `changeable` is true only for what
  is theirs to change (their model proxy, their apps, `git.name`, `git.email`, when not `locked`).
- `sbx profile set NAME SECTION.KEY VALUE` and `unset` change the person's own setting on the
  control plane (`--json`: `{ profile, setting, value, changed, kept: "control plane" }`), so it
  follows them to every machine and app. Anything else (including any setting in `locked`) is
  refused, except in a profile made on the control plane by the person, which is theirs to change
  (`layer: "profile"`, for everyone who uses it; only an admin changes `locked` or locked fields).

### Make a profile on a control plane

"Make a profile for acme/api" on a machine that is signed in to a control plane (`sbx whoami
--json` says so) is made there, for the whole team, with nothing written to a file and nothing
deployed: it uses the control plane's [defaults] (its provider, its credentials, its plugins) with
what you give over them. It is everyone's from that moment, so its name and repo are the
person's to say.

```sh
sbx profile ls --json                                           # what is there: a profile for that repo may exist
sbx profile add api --control --repo acme/api --dry-run --json  # what it would be; nothing is kept
sbx profile add api --control --repo acme/api --set sandbox.cpu=8 --json
sbx profile add api-gpu --control --like api --set sandbox.memory=32768 --json
sbx profile add web --control --settings web.toml --json        # [sandbox] repo = "acme/web", ports = [...], [repo.web] panes = [...]
sbx up api-1 -p api --no-open --json
```

- `sections` in the output is what the profile has over the control plane's [defaults];
  `sbx profile settings NAME --json` has every setting with where it comes from. The names
  `--set` takes are the ones `sbx profile settings` lists (`sbx skill show config` says what
  each does).
- `--like P` copies everything `P` has over [defaults] (its repo, plugins turned on or off, its
  AWS role, its secrets' names); what you give goes over that. Read `--dry-run`'s `sections`.
- A setting that names credentials or a secret, or where one is sent (`github.secret`,
  `aws.role_arn`, `models.*`, `egress.*`, ...), and `[auth]` (who may use it) are only an admin's
  to give: for anyone else the command fails and says which. Say that to the person; do not look
  for another way to get it in. `admin` in `sbx whoami --json` says whether the person is one. A
  secret it names is not looked for when the profile is made: `sbx secret has NAME --team -p
  PROFILE` says whether it is there.
- Its maker and the admins change it later with `sbx profile set` and `unset` (`layer:
  "profile"`), and remove it with `sbx profile rm`; `sbx profile history NAME --json` has who
  made and changed it.

Who may sign in is kept there too: `sbx team ls --json`. Letting someone in (`sbx team add
EMAIL`), making them an admin (`--admin`) or taking them out (`sbx team rm EMAIL`) is only ever
what the person asked for, and only an admin's.

A program that has a sign-in reaches the same as HTTP: `GET /v1/profiles`, `POST /v1/profiles`
(`{ name, provider, repo, like, settings, dryRun }`), `GET`, `PATCH` (`{ set: { "section.key":
value }, unset: [...] }`) and `DELETE /v1/profiles/NAME`, `GET /v1/profiles/NAME/history`,
`GET /v1/team`, `POST /v1/team` (`{ email, admin, name }`), `PUT` and `DELETE /v1/team/EMAIL`.
Each answers with the document the command prints, or `{ error }`.

### Keep a secret of the person's own

"Keep my Linear key for my sandboxes" is a secret of the person's own, kept with the profile's
provider and added to requests outside the sandbox. You never handle the value: when the person
sent it to you, do not use it, and tell them it should be replaced since it was sent in a
message. Give them the command to run, and say what you chose:

```sh
printf 'LINEAR_API_KEY=%s\n' "$(pbpaste)" | sbx secret set linear -p work    # the person runs this, with the key on their clipboard
sbx secret has linear -p work --json                                         # you may: { ..., "secret": "p.<their name>.linear", "has": true }
```

- `linear` is the secret's name, yours to choose with them. It is kept as `p.<their name>.linear`,
  theirs alone. `--team` keeps one for everyone under the name as it is, which through a control
  plane only an admin may.
- `LINEAR_API_KEY` is a key inside the secret, also yours to choose: it is what a setting's
  header names as `$LINEAR_API_KEY`. The two have to agree.
- A secret does nothing until a setting names it, and a setting names a person's own as
  `p.{person}.NAME`: in each sandbox that is the secret of whoever made it. For a token in a
  header (`sbx skill show config`, "Things to write by hand", has the forms):

  ```toml
  [[profiles.work.egress.header]]
  domain = "api.linear.app"
  headers = { Authorization = "Bearer $LINEAR_API_KEY" }
  secret = "p.{person}.linear"
  ```

  Which host the key is for is the person's to say; ask when it is not plain. Changing the
  profile's configuration is a change like any other (`sbx config check --json` after it), and
  reaches sandboxes when they next wake.

### Share a profile's sandboxes

"My team should see and wake each other's sandboxes" is a state provider: the store the profile's
sandboxes are kept in. It is apart from where they run, so the profile keeps its sandbox provider.
"We're on AWS" or "we use Cloudflare" says which store, not that the sandboxes move.

```sh
sbx profile set work state.provider aws          # a DynamoDB table, reached with each person's AWS sign-in
sbx config check --json
sbx profile show work                            # "state": which table, in which region
```

With `aws`, the table is `sbx-state` in `[secrets] region` (or `us-west-2`), reached with the
person's AWS sign-in (`sbx config aws-profile`, or the aws CLI's default); `state.table`, `state.region` and
`state.profile` say otherwise when the person gives them. With `cloudflare` it needs
`state.account_id` and `state.secret` (a secret of the profile's secret provider holding the API
token as `api_token`): ask the person for both. Then tell the person what is left, which is theirs:
someone allowed to runs `sbx state setup -p work` once to make the table; every teammate needs the
same profile (a repo's `.sbxctl/config.toml` is how a team shares one) and a sign-in that can use
the table; `sbx doctor -p work` says whether this machine reaches it.

### Wake a sandbox on a schedule

"Have api up every weekday morning" or "wake it at six tonight" is a schedule on the sandbox:

```sh
sbx wake api --cron "0 8 * * 1-5" --tz America/Los_Angeles --json   # weekdays at 08:00 there
sbx wake api --at +3h --json                                        # once, three hours from now
sbx wake api --json                                                 # what it is now, and `next`
sbx wake api --off --json                                           # never by itself again
```

Ask which time zone when the person gave a time without one and it matters; without `--tz` a
cron line is in UTC. Each of the first two replaces the schedule that was there: for a cron line
and a single time together, give both in one command.

A sandbox that is asleep cannot wake itself, so something that is always on has to act on the
schedules: it runs `sbx wake --due` every minute. Look at `acting` in what `sbx wake` printed.
When it is false the schedule is kept and nothing will happen: tell the person, and say what
is missing, from `sbx cron status --json`:

- `cron` is `"control plane (sbx serve)"`: the profile is used through a control plane, which acts
  on its schedules itself every minute. `acting` false means it has not lately: whoever runs the
  control plane looks at its log. There is nothing to set up.
- `cron` is null: the profile has no cron provider. For a shared profile see "Scheduled wakes for
  a shared profile" below. A profile that is not shared (`state` missing in `sbx profile ls
  --json`) keeps its sandboxes on one machine, so only that machine's own cron can act: a line
  there that runs `sbx wake --due -p PROFILE` every minute. Say so, and leave the person's crontab
  to the person unless they ask you to write it.
- `cron` is there and `deployed` is false: nobody ran `sbx cron setup -p PROFILE` yet.
- `deployed` is null with a `problem`: this machine could not ask (its sign-in, most often).
- `deployed` is true and `acting` false: it runs and fails. `sbx doctor -p PROFILE` says the same;
  the person looks at its logs where it runs.

A wake does nothing but wake: the sandbox boots as on `sbx up`, with its panes and what its
boot starts, as its maker's sandbox (their GitHub sign-in, their model proxy), and goes back to
sleep when it is idle. To have something run then, give the profile a start command (next
section). One that is awake at its time is left as it is. A wake that fails is tried once:
`wake.error` says why, until the next one.

### A sandbox that does a job by itself

"Run the nightly check in a sandbox every night" is a profile with a start command and a
sandbox of it with a schedule:

```sh
sbx profile set jobs start.command '.sbxctl/jobs/nightly.sh'   # in the main repo's directory, on every wake
sbx profile set jobs start.timeout_minutes 45                  # ended after that, as exit 124; 0: no limit
sbx profile set jobs sandbox.fresh true                        # every wake from the image: nothing left over from the last run
sbx config check --json
sbx up nightly -p jobs --no-open --json                        # the first boot runs it too; --no-start: not this time
sbx wake nightly --cron "0 3 * * *" --tz America/Los_Angeles --json
```

Or let the profile make a new sandbox for every run, so there is no sandbox to keep: set its
schedule instead of giving a sandbox one. Each run's sandbox (`jobs-MMDDHHMM`, tagged
`schedule=jobs`) is made from the profile's image on the cron line and removed once its run
succeeded and it slept; the newest failed one stays asleep to look into (`schedule.keep_failed`):

```sh
sbx profile set jobs schedule.cron "0 3 * * *"
sbx profile set jobs schedule.tz America/Los_Angeles
sbx profile set jobs schedule.owner ana                        # whose credentials the runs use: an `owner` as `sbx ls --json` shows it
```

The command is a shell command line, run as root after the setup scripts, with the output going
to `/var/log/sbx-start.log` in the sandbox. What it wants kept it writes as text files under
`$SBX_OUT`. It needs no end of its own: after a scheduled wake the sandbox goes to sleep when
the command has ended, unless something else in it is in use by then. After `sbx up NAME` it
stays up until it is idle, as any sandbox does, since someone asked for it.

To tell a run something (a commit, a pull request), note it on the sandbox as tags before it
wakes: `sbx tag nightly ref=4f2a91c --json`. Every boot finds the tags, as they were when it
began, in `/run/sbx/tags.json`, and `$SBX_PROFILE` and `$SBX_NAME` say which profile and sandbox
it is.

How a run ended:

```sh
sbx ls --json                # lastRun of each sandbox: exit, timedOut, startedAt, endedAt
sbx runs ls --json           # every run that was kept, newest first
sbx runs show RUN --json     # one: status, the end of its log, and `out`, the files it left
sbx inspect nightly --json   # while it is awake: boot, setup
```

`exit` 0 is success; 124 with `timedOut` means it ran into `start.timeout_minutes`. A result is
read out of the sandbox by whatever acts on the profile's schedules (the same `sbx wake --due`
that wakes it), within a minute of the command ending, and by `sbx sleep NAME`. Where nothing
acts on schedules, only `sbx sleep NAME` keeps it. The log and files are kept where the profile
keeps what outlasts its sandboxes, `[knowledge]` (a directory on this machine unless the profile
says a bucket), up to 200 text files of 1 MiB each; what was left out is listed in `status`.

To look at what a run left on disk: `sbx restore NAME` wakes the sandbox from its last
snapshot without running the command again, also in a profile with `sandbox.fresh`. To run it
now: `sbx up NAME --no-open`, or, for a run that sleeps again by itself, a single scheduled
time: `sbx wake NAME --at +1m` (which replaces its schedule: give the cron line again with it).

Say what a start command is before you set one: it runs with nobody watching, with everything
the profile's sandboxes may reach. In a profile with a baked image (`image.prebuilt`), the
command is not part of the bake: a bake runs the setup scripts only.

### Scheduled wakes for a shared profile

"Our sandboxes should wake on a schedule without anyone's laptop on" is a cron provider for the
profile: a Modal function that runs `sbx wake --due` every minute. When the person asks for it,
add it; it changes nothing until someone sets it up.

```sh
sbx profile ls --json                        # is it shared? `state` is there
sbx profile show work                        # "credentials": where its Modal token comes from
sbx profile set work cron.provider modal
sbx config check --json
```

Then say what is left, which is the person's:

- **The Modal token has to be where the function can read it**: in the profile's secret provider.
  `credentials` in `sbx profile show` says `secret ... in ...` for that; `profile ... in
  ~/.modal.toml` is one machine's file, and `sbx cron setup` refuses it. Moving the token is the
  person's (`modal.secret`, `sbx skill show config`).
- **With secrets or state in AWS (`state.provider` is `aws`, or `secrets.provider` is), the
  function needs a role**: `sbx profile set work cron.role_arn ARN`, once the person gives the
  ARN. The role reads the secret with the Modal token and reads and writes the state table,
  nothing else, and trusts the function's identity, which `sbx cron setup` prints. Someone with
  the AWS account makes it. For anything else it must sign in with, `cron.secret` names a Modal
  secret whose keys it gets in its environment.
- **`sbx cron setup -p work`** deploys it into the team's Modal account: run it only when the
  person says to. Afterwards `sbx cron status -p work --json` has `deployed` and, within a minute
  or two, `acting`. It is run again after the profile's config changed.

A repo's shared profile takes `[cron]` from the repo's own `.sbxctl/config.toml`, not from the
person's: `sbx profile set` refuses it there, and the change is a commit to the repo.

### Install this guide for other agents

Only when the person asked for it (rule 11).

```sh
sbx skill status --json     # per agent: detected, path, state
sbx skill setup --json      # into the agents found on this machine; --dry-run only says what it would do
sbx skill setup --project   # into the repo you are in (.claude/skills, .agents/skills), to commit
sbx skill remove
```

What is installed is a few lines that point at `sbx skill show`, so it never goes stale with the
guide. An agent is found by its configuration directory or its command, and its files go where
its own environment variable says (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`), else its usual
directory: a person who runs an agent with more than one such directory runs `setup` once in
each. Claude Code has a skills
directory of its own; Codex, OpenCode and Pi read one they share, written once, which is why an
agent that was not found can still show as `current`. `state` is `current`, `outdated`
(installed by another sbxctl: `setup` updates it), `missing`, or `foreign`: a skill of the same
name that sbx did not install, which `setup` leaves alone and reports as a `conflict` (exit 1).
Only replace one with `--force` when the person says so. `setup --json` prints `steps`, each
with the `agents` it serves, `path` and `change` (`created`, `updated`, `unchanged`,
`conflict`). An agent that is already running picks a new skill up in its next session.

## Report what you did

Say what changed in the person's terms: which sandbox, in which profile, whether it is awake
now, and where it is reached. Say when you left a sandbox awake, since it is billed. Pass on a
failure's last `sbx:` line as it is: it names the fix.
