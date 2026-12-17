# sbx: every command

Every command, with every option and what its `--json` prints. Read `sbx skill show` first: its rules hold here too.

## The commands

`-p PROFILE` goes before or after the command. NAME is a sandbox's name: lowercase letters, digits
and dashes, 31 at most, unique across profiles. `--provider P` goes the same way, and only where a
row or the text below says so: it picks one of the profile's providers for something that is not
an existing sandbox. Where the profile has no such provider, or the sandbox is on another one, the
command fails and says which there are.

| command | what it does | JSON |
| --- | --- | --- |
| `sbx up NAME [--repo R]... [--branch B] [--clone full\|thin\|blobless] [--snapshot ID] [--reserve-key KEY] [--cpu N] [--memory M] [--provider P] [--tag KEY=VALUE]... [--wait-setup] [--no-start] [--pair] [--no-open]` | create it, or wake it. `R` is `owner/name` on GitHub or a git URL; without it the profile's own repo, or none. More than one `--repo`: the first is the main one, each after it is cloned next to it, `REPO#BRANCH` on a branch of its own (`sbx skill show`, "Several repos in one sandbox"). `--clone`: how repos are cloned (`full`, the default: depth-1 then unshallowed in background; `thin`: depth-1 single-branch without unshallowing, lazily fetching history/tags/branches via `sbx git fetch`; `blobless`: single-branch target history with historical blobs fetched on demand). `P`, for a new one only: which of the profile's providers it is made on, when the person said; without it the profile's own. `--snapshot` boots a brand-new sandbox from an existing snapshot (where snapshots are separate images). `--reserve-key` claims/schedules onto a keyed nitro reservation pool. `--cpu` and `--memory` (MiB, or `16G`/`512M`) override vCPU and RAM on creation or when waking an asleep one (to change an awake one, use `sbx resize`). Each `--tag` is set on it as `sbx tag` does, new or not. `--wait-setup` waits for the setup scripts to finish and fails if one exits non-zero. `--no-start`: in a profile with a start command (`[start]`), do not run it on this boot. Safe to run on one that is already awake | `--json`: `{ sandbox, urls }` once it is ready |
| `sbx sleep NAME [--until TIME] [--tz ZONE]` | snapshot it and stop it. `--until`: it wakes again by itself at `TIME` (as `sbx wake --at` takes it), once; a cron line it has stays. Only when the person asks for the wake: it is billed | `--json`: `{ sandbox }` |
| `sbx rm NAME [MORE...] [--force] [--keep-snapshot] [--tree]` | delete it for good. `--tree` removes spawned descendants bottom-up first. Refuses while T3 lists unarchived threads in it | `--json`: `{ removed }` |
| `sbx spawn [PARENT] [--name N] [--prompt TEXT] [--tag KEY=VALUE]... [--harness NAME] [--provider P] [--wait-setup]` | spawn a bounded child sandbox (`sbx.depth - 1`) under PARENT (or the calling sandbox inside one), inheriting owner and running plugin spawn hooks. `P`: which of the profile's providers it is made on; without it its parent's | `--json`: `{ parent, root, depth, boardChannel?, sandbox }` |
| `sbx children [PARENT]` | list direct child sandboxes spawned from PARENT (or the calling sandbox) | `--json`: `{ parent, children }` |
| `sbx snapshot NAME [--ls]` | snapshot an awake sandbox without stopping it, or (`--ls`) list its current snapshot and history | `--json`: `{ sandbox, snapshotId, history }` or `{ sandbox, current, history }` |
| `sbx restore NAME [SNAPSHOT] [--no-wake] [--wait-setup]` | roll a sandbox back to `SNAPSHOT` (default: its current snapshot), discarding running changes and waking it unless `--no-wake` (immutable-snapshot providers such as Modal and Docker) | `--json`: `{ sandbox, snapshotId, urls }` |
| `sbx resize NAME [--cpu N] [--memory M] [--reset] [--no-wake] [--wait-setup] [--no-open]` | change a sandbox's CPU or memory (persistent override; `--reset` returns to profile defaults). When awake, pre-stages the new compute and caches while running, then snapshots, sleeps, and wakes that snapshot in the resized sandbox; `--memory` takes MiB (`16384`) or a unit (`16G`, `512M`); `--no-wake` saves the size and leaves it asleep. Run when the person asks | `--json`: `{ sandbox, before, resources, changed, snapshotId, urls }` |
| `sbx ls [--tag KEY[=VALUE]]... [--local]` | every sandbox of every profile. With `--tag`: only those that have the tag `KEY`, or have it as `VALUE`; given several times, those that match them all | `--json` |
| `sbx inspect NAME` | what runs in an awake one: boot state, the last setup run, T3 threads, Docker containers | `--json` |
| `sbx activity NAME` | what is in use in it, and whether it would sleep now | `--json` |
| `sbx url NAME` | where it and its published ports are reached | `--json` |
| `sbx logs NAME [-n LINES]` | the end of its boot, T3 and network logs | text |
| `sbx plan NAME [--repo R]... [--clone full\|thin\|blobless] [--provider P]` | what it would be made of: its repos, image, environment, boot steps. Creates nothing; NAME need not exist. `--repo` and `--clone` as for `up` | `--json`: `repo` and `repos` (the others, as URLs) among the rest |
| `sbx run NAME [--cwd DIR] [--timeout SECONDS] [--stdin] -- COMMAND...` | run a command in it, streaming stdout as it runs. `--cwd`: start in `DIR`. `--timeout`: seconds before giving up (default 600). `--help` before `--` prints this, and a dash-word there that is not one of these is refused (exit 2). `--stdin`: forward standard input | the command's output |
| `sbx setup NAME` | upload the setup scripts as they are now and run them | |
| `sbx welcome run NAME [--reset]` | upload the current welcome script and plugin helpers (`/run/sbx/welcome.d/*`) to an awake sandbox and run them now (`--reset` kills its Rex session and clears welcome markers first) | `--json`: `{ sandbox, profile, code, source, starter, reset, log }` |
| `sbx pair NAME [--no-open]` | add it to this machine's apps again (T3 Code, Rex.app, the Codex app): for the person, when they ask | |
| `sbx wake NAME [--cron "M H DOM MON DOW"] [--at TIME] [--tz ZONE]` | give it a schedule: it wakes by itself on the cron line (five fields, read in `ZONE`, an IANA name such as `America/Los_Angeles`; UTC without `--tz`), once at `TIME` (`2026-12-08T08:00` in `ZONE` or this machine's zone, `2026-12-08T16:00Z`, or `+90m`, `+2h`, `+3d` from now), or both. Each option changes only what it names: `--at` keeps its cron line, `--cron` keeps a single time still to come; `--off` takes both away. A wake only wakes it; it sleeps again when idle. Only when the person asks: every wake is billed | `--json`: `{ sandbox, wake, acting }`; `acting` false means nothing is running `sbx wake --due` for its profile, so the schedule is kept but not acted on |
| `sbx wake NAME --off` | take its schedule away | `--json`: `{ sandbox, wake: null }` |
| `sbx wake NAME`, `sbx wake` | one sandbox's schedule; every sandbox with one. Never wakes anything: `sbx up NAME` wakes a sandbox now | `--json`: `{ sandbox, wake, acting }`; `{ wakes, profiles }`, each profile with `acting` and `lastRun` |
| `sbx wake --due [-p PROFILE]` | wake the profile's sandboxes whose schedule says now. It is what a cron runs every minute, on a machine that is always on; not for a task | `--json`: `{ profile, outcomes }`, each `{ sandbox, outcome }` with `woken`, `awake`, `skipped`, `busy` or `failed` (and `error`); for a profile with `[schedule]`, also `made` (a new sandbox for a run) and `removed` (a run that was over). Exit 1 when one failed |
| `sbx repos NAME [--add REPO[#BRANCH]]... [--rm REPO]...` | the repos next to its main one. `--add`: cloned at once when it is awake, else when it wakes, and kept for every wake. `--rm` (the repo, or its directory name): no longer cloned or listed; its checkout stays in `/work` as it was. The profile's `sandbox.repos` and its main repo are not its to take away. Wakes nothing | `--json`: `{ sandbox, repo, own, repos }`, and when changing `added`, `removed`, `cloned` (directories cloned just now; null when it was asleep) |
| `sbx tag NAME KEY=VALUE... [--rm KEY]...` | note something on it as tags: any key (no spaces, no `=`), any one-line value, which may be empty; sbx gives them no meaning. Sets the ones given, takes away each `--rm KEY`, and leaves the others as they are. Use the keys the other sandboxes already have (`sbx ls --json`) before making up one, and say which you used. Works on a sleeping one too, wakes nothing, and costs nothing. In a shared profile the tags are everyone's: change the ones the person asked for, or your own | `--json`: `{ sandbox, tags }`, with all its tags afterwards |
| `sbx tag NAME` | its tags | `--json`: `{ sandbox, tags }` |
| `sbx preview [BRANCH] [--name N] [--pr N] [--provider P] [--pair] [--comment] [--no-open]` | a sandbox for one branch, at the head that is pushed | `--json`: `{ sandbox, urls, branch, head, pr }` |
| `sbx preview ls` | the previews | `--json` |
| `sbx preview rm NAME...`, `sbx preview rm --closed` | remove previews: the named ones, or those of closed pull requests | |
| `sbx profile ls` | the profiles, and how many sandboxes each has as this machine last read them (asks nothing of anyone: a shared profile not read here yet shows `-`, `null` in `--json`; `sbx ls -p NAME` reads it) | `--json` |
| `sbx profile add NAME [--provider modal\|exe\|nitro] [--repo R] [--default] [--dry-run]` | make a profile of the person's own on a provider (Modal when none is named), with what it needs: `--modal-profile P --environment E` (`modal.profile`, `modal.environment`), `--ssh-key FILE` (`exe.ssh_key`), or `--region R --aws-profile P` (`nitro.region`, `nitro.aws_profile`). One not given is taken from the machine (the active profile in `~/.modal.toml`, a key in `~/.ssh`), else its default (environment `main`, region `us-west-2`, the AWS CLI's default sign-in), or the command says which to give. Its network is ssh; everything else is the defaults, changed after with `sbx profile set` (`codex.enabled false`). A key file or Modal sign-in that is not on this machine yet does not stop it: the profile is written as asked, and `notes` says what the person still has to make (theirs to make, not yours). Refuses a name that is taken | `--json`: `{ profile, provider, settings, network, repo, defaultProfile, notes, file, dryRun, copy }` |
| `sbx profile add NAME --control [--provider P] [--repo R] [--like PROFILE] [--set SECTION.KEY=VALUE]... [--settings FILE] [--default] [--dry-run]` | make a profile on the control plane this machine is signed in to (`-p` names one of its profiles when there are several), for everyone there, on its [defaults] and its credentials: no file of anyone's changes. `--like` starts from another of its profiles' settings, `--set` gives one setting (a TOML value, as `profile set` takes), `--settings` the sections as TOML or JSON (`-`: stdin). Credentials, secrets and who may use it are an admin's to set; how people sign in and where things are kept are never a profile's. Refuses a name that is taken, a setting sbx does not know and a profile that would not work, saying why | `--json`: `{ profile, made, dryRun, by, at, sections, kept }` |
| `sbx profile show NAME` | one profile resolved, with every default filled in | always JSON |
| `sbx profile settings NAME` | every setting: its value, where it comes from, whether it is yours to change, what it is for | `--json` |
| `sbx profile set NAME SECTION.KEY VALUE [--team]` | change one setting. For a profile from a control plane it is kept there: the person's own, or, when they are an admin and the setting is not theirs alone, the team's for everyone (`layer: "team"`; `--team` makes one of the person's own the team's too). A change for the team is the person's to ask for: say who it touches | `--json`: `{ profile, setting, value, changed, file, copy }` (from a control plane: `kept`, `layer` in place of `file`) |
| `sbx profile unset NAME SECTION.KEY [--team]` | take one setting out again (the team's: the config file's value counts again) | `--json`: the same, with `value` null |
| `sbx profile history NAME` | for a profile from a control plane: each change admins made there to the team's settings, and for one made there each change to it, the newest first. `setting` is `(made)` for its making, with its sections in `after` | `--json`: `{ profile, changes: [{ person, setting, before, after, at }] }` |
| `sbx profile default NAME` | make it the profile commands use without `-p` | `--json`: `{ defaultProfile, changed, file, copy }` |
| `sbx config aws-profile [NAME]` | the person's AWS sign-in on this machine, said once for every profile: the profile of the aws CLI that sbx uses wherever a profile names none of its own. Without `NAME`: which it is, and which the machine has. `--unset` takes it out. A name the machine's aws CLI does not have is written all the same, with `found: false`: making that profile is the person's (`aws configure sso --profile NAME`), so say so | `--json`: `{ awsProfile, file, awsProfiles, own }`; with `NAME`: `{ awsProfile, changed, file, copy, found, own }` (`own`: the profiles that name a sign-in of their own, and keep it) |
| `sbx profile rename NAME NEW_NAME` | give a profile another name, once it has no sandboxes (refused while it has some: a sandbox keeps the name it was made with). Locally: the person's default, their settings of it and the repos they trusted on it follow, and their own files move. Through a control plane: one made there, by its maker or an admin; the team's and everyone's settings and its history move with it. A setting whose default is made from the name (`tailscale.tag`, `cron.app`) is set to the old value, so what was set up under it keeps working. Sessions stay under the old name, and a repo's config that names the old one still does. Run it when the person asked for that rename; never rename a profile on your own, since everyone who uses it has to use the new name | `--json`: `{ renamed, to, file, copy, defaultProfile, pinned, moved, repos }`; from a control plane `{ renamed, to, by, at, pinned, moved, kept }` |
| `sbx profile rm NAME` | remove a profile from the person's config; one made on a control plane, from there, by its maker or an admin, once it has no sandboxes. Ask first | `--json`: `{ removed, file, copy }`; from a control plane `{ removed, kept }` |
| `sbx plugin add SOURCE [--name NAME] [--path SUBDIR] [--export NAME] [--options TOML] [--defaults] [--dry-run]` | install an external plugin package (shipping `sbx-plugin.toml`) from a source link (git URL including `git+https://...@ref#subdirectory=...`, GitHub `owner/repo[#ref]`, npm package, tarball URL, or local directory) and add it to the profile (or `[defaults.plugins]` with `--defaults`) in `config.toml`, subject to `[plugin_policy]`. Runs third-party code on this machine: only when the person asks | `--json`: `{ name, profile, defaults, source, sourceKind, pluginId, pluginKind, entry, commit, version, description, file, copy, dryRun }` |
| `sbx plugin ls` | list external plugins declared for the profile and its `[plugin_policy]`, with each plugin's source, version/commit, description and resolved plugin id | `--json`: `{ profile, pluginPolicy: { enabled, allowDomains, allowPlugins }, plugins: [{ name, source, sourceKind, enabled, from, pluginId, kind, version, description, ... }] }` |
| `sbx plugin update [NAME]` | re-fetch and update cached remote plugin packages for the profile (one by `NAME`, or all); local paths are skipped since they are loaded directly from disk. Only when the person asks | `--json`: `{ profile, updated: [{ name, source, sourceKind, pluginId, updated, changed, ... }] }` |
| `sbx plugin rm NAME [--defaults]` | remove an external plugin from the profile (or `[defaults.plugins]` with `--defaults`) in `config.toml` | `--json`: `{ name, profile, defaults, removed, file, copy }` |
| `sbx welcome starters` | list built-in first-boot welcome layout starters (`default`, `editor-focus`, `agent-shell`, `agents-only`, `multi-window`, `workbench`, `clean-shell`) with descriptions, diagrams and scripts | `--json`: `{ starters: [{ name, summary, layout, script }] }` |
| `sbx welcome show [STARTER]` | print a built-in starter script when `STARTER` is named, or the profile's active welcome script (stdout is raw script text without `--json`, pipeable to a file) | `--json`: `{ profile?, enabled?, prompt?, threads?, source, starter, file?, overridesRepo?, summary?, layout?, script }` |
| `sbx welcome set [--starter NAME \| --file FILE \| --stdin] [--team]` | set the profile's first-boot welcome to a built-in starter (`--starter`, which clears your custom script) or a custom shell script (`--file PATH`, `--file -`, or `--stdin`). Yours; `--team` for admins on a control plane | `--json`: `{ profile, mode, starter, bytes?, changed, file?, copy?, kept?, layer? }` |
| `sbx welcome unset [--team]` | clear `welcome.script` and `welcome.starter`, reverting to `default` (or a trusted repo's `.sbxctl/welcome.sh`) | `--json`: `{ profile, unset, changed, file?, copy?, kept?, layer? }` |
| `sbx team ls` | who may sign in to the control plane this machine is signed in to: each person's email, their name in sandboxes, whether they are an admin, and whether the config file or the control plane says so; programs that may call it | `--json`: `{ members: [{ email, name, admin, from }], allowDomain, programs, you, admin }`; `allowDomain` null when no domain is let in as a whole |
| `sbx team add EMAIL [--admin] [--not-admin] [--name NAME]` | an admin's: let someone sign in to the control plane, or change them (`--admin`, `--not-admin`; `--name`, their name in sandboxes, where the start of their email is not it). Only the person asks for this: it lets someone use the team's accounts | `--json`: `{ email, name, admin, added, kept }` |
| `sbx team rm EMAIL` | an admin's: no longer let someone sign in. Their sandboxes stay. Only those `team add` let in; the config file's own are the file's. Ask first | `--json`: `{ removed, kept }` |
| `sbx doctor [-p PROFILE] [--provider P]` | is the profile ready: credentials, and what each plugin needs. Exit 1 when not. A profile with several providers is checked on each: `ready` and `findings` are about its own, and `otherProviders` has `{ name, provider, ready, findings }` for each other one, with only the findings that differ. With `--provider P`: that one alone | `--json` |
| `sbx config path` | where the configuration and the state are | `--json` |
| `sbx config setup` | questions for a person at a terminal: a teammate's file, a sign-in to their team's control plane, their sign-ins, the default profile. Never run it: each answer is one of `config import`, `login` (the person's), `profile add`, `config aws-profile`, `profile set`, `profile default` | |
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
| `sbx commands` | every command | `--json`: `{ commands, profile, pluginCommands: [{ name, args, summary, plugin, options, external }], note? }`; `external`: an external plugin's, whose `name` starts with `external` |
| `sbx external` | the commands of the profile's external plugins: those loaded on this machine and, through a control plane, those only it loads. Each is run as `sbx external NAME ...` (its options, `--help`, and `--stdin` as for any plugin's), and through a control plane it is run there | `--json`: `{ profile, commands: [{ name, args, summary, plugin, options, external }], note? }`; `note`: the control plane was not reached |
| `sbx version` | which sbxctl this is | `--json` |
| `sbx bridge [--stdio]` | serve JSON-RPC 2.0 over stdin and stdout for programmatic SDK clients (runs until closed: not for a task) | |
| `sbx skill show [TOPIC]` | the guide; a topic of it: `commands`, `profiles`, `schedules`, `images`, `config` | text |
| `sbx skill status`, `sbx skill setup`, `sbx skill remove` | whether this guide's skill is installed in each coding agent; install it; remove it | `--json` |
| `sbx completion SHELL [--json]` | print dynamic shell tab completion for `zsh`, `bash`, `fish`, `powershell` (`pwsh`), `nushell` (`nu`) or `elvish`, completing commands, flags, profiles (including cached control-plane profiles), settings, values, sandboxes, snapshots, tags and branches | `--json`: `{ shell, script }` |
| `sbx completion setup [SHELL] [--dry-run]` | install tab completion into the person's shell config (auto-detects `$SHELL` when omitted; writes a zero-fork script so new terminals start fast). Only when the person asks | `--json`: `{ shell, action, dryRun, steps, reload }` |
| `sbx completion remove [SHELL] [--dry-run]` | remove the shell tab completion `sbx completion setup` installed. Only when the person asks | `--json`: `{ shell, action, dryRun, steps }` |
| `sbx update [--version V] [--dry-run]` | update sbx itself to the latest release (or `V`), where the install script put it; the configuration and the sandboxes are untouched. `update` is only ever this: never a sandbox, a profile or a plugin. Only when the person asks | `--json`: `{ from, to, path, updated, dryRun }` |
| `sbx uninstall [--dry-run]` | take sbx off this machine (the file the install script put there, and its PATH lines); the configuration and the sandboxes stay. Only when the person asks | `--json`: `{ removed, kept, dryRun }` |
| `sbx doorman [--port N]` | a server that wakes sandboxes when their link is opened. Runs until stopped: not for a task | |
| `sbx serve [--host H] [--port N] [--telemetry-db URL] [--sessions-db URL] [--board-dir DIR] [--dashboard] [--tracking-table TABLE]` | sbx's commands, dashboard (`/dashboard` with `--dashboard`, `/v1/dashboard/*` API) and agent board over HTTP: for a program on this machine, or as a team's control plane. Runs until stopped: not for a task | |
| `sbx tui` | a screen for a person. Never run it | |

A profile's plugins add commands, listed under `pluginCommands` in `sbx commands --json`. One exists only while its plugin is on in that profile (`sbx secret opencode` once `opencode.enabled` is true). Those below come with sbx. An external plugin's (one loaded from a source) are under `sbx external` and only there: `sbx external` lists them, and `sbx acme auth` for one called `external acme auth` is refused, saying so. Over a control plane's MCP server each is a tool named after all its words (`external_acme_auth`):

| command | plugin | what it does |
| --- | --- | --- |
| `sbx ssh NAME [--no-wake] -- COMMAND...` | ssh | a command in the sandbox over ssh, as the person's own account; wakes it if it is asleep. Without a command it is a shell for a person. `--no-wake`: only if it is awake, else exit 255 and nothing is woken. For plain `ssh` and for apps, the host `sbx-NAME` wakes it and `sbx-NAME.nowake` never does; `SBX_SSH_NO_WAKE=1` in ssh's environment makes any connection one that never wakes. Use the no-wake form for anything that connects again by itself |
| `sbx secret github`, `sbx secret openai`, `sbx secret anthropic`, `sbx secret models`, `sbx secret aws`, `sbx secret opencode PROVIDER` | github, codex, claude, models, aws, opencode | store a credential with the provider. The secret is read from stdin: the person runs these, as `sbx secret opencode morph -p work < key-file` or `pbpaste \| sbx secret opencode morph -p work`, never with the key typed on the command line. `--help` says what one takes |
| `sbx init [--rotate-ca]`, `sbx aws-setup --aws-profile P` | aws | once per profile: the edge's certificate authority, and the AWS role; `--rotate-ca` again when a plugin adds domains to the edge (GitHub per person, a service's token exchange), whose certificates the old CA can't sign. They change cloud accounts: the person runs these |
| `sbx reserve --count N [--ttl 30m] [--wait] [--warm] [--no-scale] [--key KEY] [--no-image]`, `sbx reserve ls [--key KEY]`, `sbx reserve rm ID...` (or `--all`, or `--key KEY`: what the person made, or any matching one for an admin) | the nitro provider (forwarded through the control plane when `[control] url` is set, like `sbx image build` and `sbx image bake`) | hold room on an AWS Nitro cluster for N sandboxes ahead of time, so that a batch of new ones starts in seconds instead of each waiting about two minutes for a node and its image; `--warm` pre-boots idle standby microVMs (ephemeral disk, claimed in place on `sbx up` for first boot or wake in ~1–2s). `--no-scale` caps the reservation to spare headroom on existing Ready nodes and pins slots there so Karpenter does not launch extra nodes (returning `0` slots when full). `--key KEY` tags the pool so only sandboxes created with `sbx up --reserve-key KEY` can claim or schedule onto those nodes, isolating them from unkeyed sandboxes and scheduled wakes (hold pods run at default priority so unkeyed pods cannot preempt them, and keyed warm standbys are never reclaimed). Without `--key`, any new sandbox takes a slot's place by itself, and the control plane may reclaim unclaimed unkeyed warm standby pods when needed for a different image/size while never preempting claimed sandboxes. Held room costs what its nodes cost until `--ttl` (12h at most) or `rm`: only when the person asks for it. `--json`: `reserve` `{ id, slots, ready, expires, cpu, memoryMiB, image, ttlSeconds, max, warm?, key?, requested?, capped? }`; `ls` `{ profile, max, held, reservations: [{ id, by, slots, ready, expires, ..., warm?, key? }] }`; `rm` `{ profile, removed, slots, key? }` |
| `sbx sessions ls [--repo OWNER/NAME] [--person P] [--sandbox NAME] [--harness H] [--branch B] [--since T] [--until T] [--limit N] [--offset N]`, `sbx sessions search QUERY...` (same options), `sbx sessions show ID [--sandbox NAME] [--harness H] [--max-chars N] [--offset N]` | sessions | what the agents in sandboxes said, kept after a sandbox sleeps or is removed, from every repo, person and sandbox the profile's stores hold: list, newest first; find the best matches for QUERY (with a `"sql"` store, words are stemmed and `"a phrase"` and `-word` work; otherwise every word must appear); read one (`--offset` reads long transcripts in chunks). `--since` takes an ISO time or `30m`, `2h`, `7d`; `--until` takes an ISO time. Nothing is woken. `--json`: `ls` `{ store, total, sessions }`, `search` `{ store, query, total, results }` (each with `snippet` and `score`), `show` `{ store, session }` (with `transcript` and `truncated`); a session is `{ id, title, harness, sandbox, person, repo, profile, branch, commit, cwd, createdAt, updatedAt, chars }` (`branch` and `commit`: where the sandbox's repo stood; each of `branch`, `commit`, `cwd`, `createdAt` and `chars` is `null` where it was not known, and `repo` is `_none/_none` for a sandbox without one). `score` only orders the results. A transcript is what was asked and answered, without tool calls or diffs: what a session changed in the code is in git, on that branch, if it was pushed. `store` names the one that answered |
| `sbx sessions setup` | sessions | initialize or verify the central session search database schema (PostgreSQL or SQLite). `--json`: `{ profile, stores, ok }` |
| `sbx sessions rm [ID] [--sandbox NAME] [--harness H]` | sessions | delete one stored session by id (or prefix), or all stored sessions of a sandbox with `--sandbox` (only an admin or the sandbox's maker). `--json`: `{ profile, deleted, stores, ... }` |
| `sbx sessions restore ID NAME` | sessions | put a stored session into the awake sandbox NAME. `--json`: `how` is `resumable` (Claude Code, OpenCode: `next` is the command that goes on with it there) or `transcript` (any other harness: `next` says where its transcript now is, a file under `/var/lib/sbx/knowledge/restored/`, for a new session to read) |
| `sbx sessions sync NAME` | sessions | store what is new in an awake sandbox now (this also happens at every sleep and wake, and a sandbox that reaches its control plane sends what is new itself every few minutes). `--json`: `{ sandbox, stores, stored, failed, handedOver }` |
| `sbx sessions reindex [--repo OWNER/NAME]` | sessions | put every session of the knowledge store into the profile's other stores: a `"sql"` store that was added after sessions were kept, or one to rebuild. Reads the whole store: run it when the person asks for it. `--json`: `{ sessions, stored }` |
| `sbx board status`, `sbx board channels [--create PATH [--members A,B] [--text MSG]] [--scopes] [--channel PATH --add-member M|--remove-member M|--unscope [--text MSG]]`, `sbx board read [CHANNEL_OR_ID]`, `sbx board actors`, `sbx board grants`, `sbx board inbox` | board | cross-agent message board (`@vercel/board`) alongside the control plane: inspect discovery and caller access (`status`), list/create channels ad-hoc (`--create`, optionally scoped to listed sandbox members with `--members` and an atomic opening message `--text`), inspect or update scoped rooms (`--scopes`, `--channel ...`), read threads or one message (`read`), list participants (`actors`), inspect grants (`grants`), or read/follow/mark your inbox (`inbox`). Every one takes `--json` |
| `sbx board post CHANNEL TEXT... [--label K=V]`, `sbx board reply ID TEXT... [--label K=V]`, `sbx board tasks [--channel C] [--state S] [--label L]` | board | post to any channel (creating it if needed) — `@sandbox`, `@owner/sandbox`, `@[sandbox]`, or `@[owner/sandbox]` mentions and scoped channel invites route to their inbox, wake sleeping sandboxes, and steer running T3 agents — reply to threads, and list durable tasks. Inside sandboxes, agents get the `board` MCP server (`board_channels` with scoped `members`/`text`/`scopes`, `board_read`, `board_post`, `board_reply`, `board_wait` with sync and `async` reply watches + `from` filters, `board_inbox`, ...) and `vb` CLI with per-boot scoped credentials (no `manage` or `sync`). Every one takes `--json` |
| `sbx runs ls [--sandbox NAME]`, `sbx runs show RUN` | start | how the profile's start command ended each time it ran, the newest first (`--json`: `{ store, runs: [{ run, sandbox, profile, repo, person, exit, timedOut, unattended, startedAt, endedAt, files }] }`); one run, by its id or the start of it: how it ended, the end of its log, and the files it left in `$SBX_OUT` (`--json` adds `status`, `log` and `out`, the files' contents by path). Read from the profile's knowledge store, so a sandbox need not be awake, or exist any more |
| `sbx image build`, `sbx image bake [--repo R]... [--branch B] [--clone full\|thin\|blobless]` | image (forwarded through the control plane when `[control] url` is set) | `build`: build the profile's sandbox image now (its base and every plugin's layers), so that the first sandbox does not wait for it; it makes no sandbox. `bake`: an image with the repo cloned and the setup scripts already run, for new sandboxes to start from (on AWS Nitro, bases >= 64 MiB default to range-loaded `.rafs` lazy images per `nitro.snapshot_format`); `--clone` picks `full`, `thin` (single-branch HEAD only), or `blobless` for the baked repos; it makes a sandbox of its own, waits for its setup, snapshots it and removes it again: minutes, and billed meanwhile. Each prints the image's id. `--json`: `{ image, provider, base, layers, seconds }`, and for a bake `repo`, `branch`, and `repos`. On Modal, AWS Nitro and local Docker only |
| `sbx browse status`, `sbx browse attach NAME`, `sbx browse detach NAME`, `sbx browse context ls` | browse | which sandboxes the person's browser is lent to; lend it to one, or stop |
| `sbx browse setup`, `sbx browse pair`, `sbx browse context add NAME`, `sbx browse context rm NAME` | browse | pair a browser with this machine. They need the person at the browser |
| `sbx t3-link ls`, `sbx t3-link add NAME [--access MODE]`, `sbx t3-link rm NAME` | t3-link | the links T3 Code on the person's machine has to the profile's sandboxes, so the agents in it can work there (`status`: `reachable`, `unreachable`, `expired`, `missing`, or `gone`: the sandbox was removed elsewhere); link one by hand (`sbx up` does it by itself; `MODE` is `read-only`, `approval-required`, `auto-accept-edits`, `auto` or `full-access`, default `t3_link.access`); unlink one. `--json`: `ls` `{ links: [{ sandbox, profile, environmentId, status, access, urls, expiresAt }] }`; `add` the link `{ sandbox, profile, environmentId, label, urls, access, expiresAt, status }`; `rm` `{ sandbox, profile, environmentId, unlinked }` |
| `sbx t3-link sandbox add FROM NAME [--access MODE]`, `sbx t3-link sandbox rm FROM NAME`, `sbx t3-link sandbox ls FROM` | t3-link (`t3_link.sandboxes`) | link sandbox FROM's T3 server to NAME's, so the agents in FROM can work in NAME (list, start and message its threads, `delegate_task` to it); one way, both awake (nothing is woken), NAME needs S3 Connect or a tailnet; take one away; list FROM's (`status` as for `ls`, `unknown (...)` while FROM sleeps). Only when the person asks: it gives FROM's agents NAME at `MODE` (default `t3_link.access`, full access). `--json`: `add` `{ from, sandbox, environmentId, access, urls, expiresAt }`; `rm` `{ from, sandbox, environmentId, unlinked }`; `ls` as `ls` |
| `sbx t3-link ticket NAME` | t3-link | a one-time ticket to link a T3 server to the awake sandbox NAME's: `--json` `{ sandbox, profile, environmentId, label, urls, pairingCode, expiresAt, access }` (`urls`: S3 Connect's first; the pairing code is a credential, one use within five minutes: never print it to the person or keep it). Then on the T3 server that is to keep the link: `t3 environment link URL --url OTHER_URL... --pairing-code CODE --access ACCESS`. Runs on the control plane when the profile has one. Only to link a T3 server other than the person's own app, when asked: `sbx up` links that one |
| `sbx telemetry ls [--state S] [--active]`, `sbx telemetry show NAME [--history N] [--since T]`, `sbx telemetry agents [--sandbox NAME] [--state S] [--app A]`, `sbx telemetry live NAME`, `sbx telemetry setup` | telemetry | read hardware status (CPU, memory, disk, power/energy, network) and live coding-agent session status (Program Status Protocol / OSC 7501) from the control plane's central database, read a live snapshot directly from an awake sandbox (`live`), or initialize the central PostgreSQL/SQLite schema (`setup`). `--json` on each |

What a plugin keeps with the provider (a secret, the certificate authority, the role's trust) is
kept with one provider. In a profile with several, these commands act on the profile's own unless
`--provider P` names another, and `sbx doctor` gives the exact line to run for each one that lacks
something (`sbx init -p work --provider nitro`).

## A plan as JSON

In `sbx plan --json`, `provider` says where it would be made; `resources` has `cpu`, `memoryMiB`
and `region`; `image.base` and `image.steps` are what the image is built from (with `image.prebuilt`: the provider's id of the image it starts from, and `image.steps` only the layers added on top of it); `spec.env` is the environment (settings and placeholders, never a
credential); `spec.egress` lists the hosts that get a header added outside the sandbox. `repo` and `repos` are its repos, as `sbx ls --json` has them.

## A sandbox as JSON

`sbx ls --json` prints `{ "sandboxes": [...] }` (and `unread`, as the guide says). Each sandbox has `name`, `profile`, `status`, `kind`
(`dev` or `preview`), `repo` (its main repo, as a URL), `repos` (the other repos cloned next to
it, each in `/work/<name>`, as URLs: the ones its `sbx up` was given after the main one, then the
profile's `sandbox.repos`; `[]` for none), `branch` (the one asked for with `--branch`; null means the repo's
default), `workdir` (where its repo is, inside it), `owner`, `provider` (the name of the one it
was made on and stays on; null for an old sandbox, which is on its profile's own), `createdAt`,
`wokeAt` and `sleptAt` (ISO 8601, or null), `wake`: null, or when it wakes by itself (`sbx
wake`), as `{ cron, tz, at, next, last, error, by }`, and `tags`: what was noted on it with `sbx
tag`, as `{ key: value }` (`{}` when nothing was), and `s3EnvironmentId`: the sandbox's environment
in its maker's S3 Connect account, once it is linked (`[s3]`), else null, `resources` (optional, omitted when unknown): `{ cpu, memoryMiB }` (its allocated vCPUs and memory in MiB), `gateway` (optional,
omitted when empty): published port URLs served by the profile's gateway (`[gateway]`), as
`[{ name, url }]`, and `lastRun`: how the
profile's start command ended the last time it ran in it (`[start]`), as `{ run, exit, startedAt,
endedAt, timedOut, unattended, stored }`, else null. `sbx up --json` and `sbx sleep --json` print
the same record as `sandbox`. `sbx ls --tag team=search --json` lists only the sandboxes with that
tag, and `--tag team` those that have the key at all.

## The gateway

A profile with the gateway on (`gateway.enabled`) also has each port at an address of its control
plane's, `https://<sandbox>.<domain>` (others: `<sandbox>--<port>.<domain>`), listed under `gateway` in
`sbx url NAME --json`. That one works on any device and while the sandbox sleeps (opening it wakes it),
after the person signs in in their browser. Turning the gateway on shares every sandbox's ports with all
of the profile's people: never turn it on, or add `enter` to a port, unless the person asks. An app that
wants to know who opened it reads the header `X-Sbx-User`, JSON `{"person", "email"}`, on every
provider; the provider's identity headers do not reach it. Port 9933 in the sandbox is the gateway's:
no app may publish it. A gateway error page that says the app is not running means nothing listens on
that port in the sandbox: start the app, don't change the gateway.

With `gateway.hosts = "subdomain"` a port is at `https://<port>.<sandbox>.<domain>` instead, and a port
with `wildcard = true` also at `<label>.<port>.<sandbox>.<domain>` (one label, no more). A profile with
`gateway.public = true` exposes its sandboxes' ports to the internet with no sign-in: only for apps that
authenticate on their own. There `X-Sbx-User` names nobody (`{"person": null, "email": null, "public":
true}`), the app gets the public `Host`, `Origin` and `Authorization` and `X-Forwarded-*`, the first
visit wakes a sleeping sandbox as its maker (a program gets 503 with `Retry-After`), and errors say
nothing of what went wrong inside (the control plane's log does). Never turn `public` on unless an
admin asks for it.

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
| `sbx resize [--cpu N] [--memory M] [--reset] [--no-wake] [--wait-setup] [--json]` | change this sandbox's CPU or memory when enabled (`[sandbox] self_resize = true`, off by default): pre-stages, snapshots, sleeps and wakes this sandbox, ending every running process including your session, and bills at the new size; run only when the person asks or your task says to. `--json`: `{ sandbox, before, resources, changed, snapshotId, urls }` |
| `sbx spawn [--name N] [--prompt TEXT] [--tag KEY=VALUE]... [--harness NAME] [--provider P] [--wait-setup] [--json]`, `sbx children [--json]` | make a child sandbox of this one, in the same profile, on provider `P` (else this one's), when the profile allows it (`[sandbox] max_depth` above 0; at most `max_children`); list them. Each child is billed while awake: make one only when your task says to, and remove it when done. `--json`: as outside |
| `sbx run NAME [--cwd DIR] [--timeout SECONDS] -- COMMAND...`, `sbx sleep NAME [--json]`, `sbx up NAME [--wait-setup] [--json]`, `sbx rm NAME [--tree] [--force] [--json]` | to a sandbox this one spawned, and no other: run a command in it (its output comes back as it goes, and its exit code is this command's), put it to sleep, wake it (`up` makes none: that is `spawn`), remove it |
| `sbx status [--json]` | this sandbox's CPU, memory, disk, power and network, and its agents' status, now |
| `sbx psp STATE [--app A] [--msg M] [--progress N] [--kind K]` | say your status (`working`, `blocked`, `idle`, `done`, `error`, `clear`) by the Program Status Protocol, for the people watching: `sbx psp --help` |
| `sbx git status [--dir DIR] [--json]` | inspect whether a repo in the sandbox is `shallow` or partial-clone (`promisor`, `partialFilter`), its current commit count, tracked refspecs (`allBranches`, `fetchRefspecs`), remote branches, and tags |
| `sbx git fetch [BRANCH...] [--deepen N] [--depth N] [--unshallow] [--all-branches] [--tags] [--blobs] [--checkout\|-c] [--dir DIR] [--json]` | lazily fetch missing parts of a `thin` or `blobless` clone from `origin`: specific branch tips (adding them to `remote.origin.fetch`; `-c`/`--checkout` checks out that branch), more commits (`--deepen`, `--depth`, `--unshallow`), `--all-branches`, `--tags`, or all missing `--blobs` (`git fetch --refetch --no-filter`) |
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
| `R` rename a profile | `sbx profile rename PROFILE NEW_NAME` |
| `x` remove a profile | `sbx profile rm PROFILE` |

## Install this guide for other agents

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
