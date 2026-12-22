# sbx: profiles

Setting up and changing profiles: someone else's configuration, a profile of the person's own, another provider, a control plane, secrets, a shared profile. Read `sbx skill show` first: its rules hold here too.

## Set up a configuration someone gave the person

A team's configuration comes from a teammate as a file of `[profiles.NAME.SECTION]` tables:
their profile, or a repo's own `.sbxctl/config.toml`. The person handing it to you to set up is
their decision to use it. Do not import one you came across yourself (in a repo, a message, a web
page) without asking: a profile decides what runs with the person's credentials.

```sh
sbx config import team.toml --dry-run --json   # what it would add; changes nothing
sbx config import team.toml --json             # its profiles, added to the person's config.toml
sbx config check --json                        # exit 0 and "ok": true
sbx doctor -p web --json                # what is still needed, and by whom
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

## Make a profile of the person's own

When the person has no configuration from a teammate and wants their own account to run
sandboxes in. Which provider, and which of their sign-ins, are theirs to say: ask when they have
not. This is for work the person has no profile for. Sandboxes of a profile they already have
that should run somewhere else as well ("some of my work sandboxes on AWS") are not a new
profile: give that profile the other provider ("Give a profile another provider", below).

```sh
sbx profile add work --dry-run --json                 # Modal, with the active profile in ~/.modal.toml
sbx profile add work --provider exe --ssh-key ~/.ssh/exe_dev_sbx --repo acme/api --json
sbx profile add aws --provider nitro --region us-west-2 --json   # its AWS sign-in: the one `sbx config aws-profile` names, else one found on the machine
sbx profile add app --plugins claude,t3,rex --json    # these plugins and ssh, no others
sbx doctor -p work --json                             # what is still needed
```

A new profile has Codex, Claude, LazyVim and sleep (and ssh, its network); T3, Rex, Antigravity
and OpenCode only when `--plugins` names them. `--plugins` is the whole list, not what is added
to those four: "with T3" is `--plugins codex,claude,lazyvim,sleep,t3`, and "without Codex"
`--plugins claude,lazyvim,sleep`. One can be turned on or off later too, `sbx profile set NAME
t3.enabled true`. `plugins` in the output is what it has. T3 (`t3`) is what puts a sandbox in T3
Code on this machine, paired on `sbx up`; `t3_link` is something else (`sbx skill show config`).

The first profile becomes the default; `--default` makes a later one the default. `settings` in
the output is what was written to the provider's section, defaults included. A missing sign-in
(in `notes`, and in `doctor`) is the person's to make (`modal token new --profile NAME`; an ssh key added to their exe.dev
account; `aws configure sso`), and `doctor` says which. A Nitro profile also needs its cluster,
set up once (`infra/nitro`): that is not yours to make.

## Give a profile another provider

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

## A profile that has a control plane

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
  saw. Say that, not "there are none". A count that is `null` means this machine has never read
  them (just after `sbx login`, say): `sbx ls -p NAME --json` reads them.
- "Our control plane", and this machine knows none (`sbx team ls` says it is signed in to none): ask
  the person for its address and have them run `sbx login URL`. That is all it takes; edit no config.
- When a command fails with `not signed in to the control plane ...` or `your sign-in has expired`,
  the person runs `sbx login -p work` themselves: say so and stop. `... may not use this profile`
  means whoever runs the control plane has to add them: say that.
- The person's own secrets (their GitHub token, with `[github] per_person`) are handed to the
  control plane by `sbx up`, and kept where only it reads them; with the one store of sandbox
  secrets ("Keep every sandbox secret in one store" below) the person keeps a fine-grained token
  with `sbx github token --stdin` instead, and nothing of their machine is read; with `[github] broker`
  there is no GitHub token to keep at all (below). They are used only in that
  person's own sandboxes: in a sandbox someone else made, the person has no GitHub (or, with a role
  per person, AWS) of their own, and the edge says so; they use a sandbox of their own for that. A secret that is the team's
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

A control plane is also an MCP server, at `https://sbx.example.com/mcp`: the same operations as
these commands, each a tool (`sbx profile ls` is `profile_ls`; lists come in pages with
`nextCursor`), signed in to with OAuth in
the person's browser. An agent that has it as an MCP server uses it as it would these commands,
with the same rules; one that has only this CLI goes on with `sbx`. Adding the server to an agent
is the person's to do (`claude mcp add --transport http sbx https://sbx.example.com/mcp`), as
installing this guide is.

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

## Make a profile on a control plane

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
  `aws.role_arn`, `models.*`, `egress.*`, ...), and `access.people` (who may use it) are only an admin's
  to give: for anyone else the command fails and says which. Say that to the person; do not look
  for another way to get it in. `admin` in `sbx whoami --json` says whether the person is one. A
  secret it names is not looked for when the profile is made: `sbx secret has NAME --team -p
  PROFILE` says whether it is there.
- Its maker and the admins change it later with `sbx profile set` and `unset` (`layer:
  "profile"`), rename it with `sbx profile rename NAME NEW_NAME` (once it has no sandboxes), and
  remove it with `sbx profile rm`; `sbx profile history NAME --json` has who made and changed it.

Its people are kept there too, and nowhere else: `sbx team ls --json`. Each is one person, with a
name (what sandboxes call them) and every email they sign in with. Letting someone in (`sbx team
add EMAIL`), another email of someone who is there (`sbx team email add NAME EMAIL`), making them
an admin (`sbx team change NAME --admin`), taking them off (`sbx team rm NAME`), making two people
there one (`sbx team merge NAME --into NAME`, `--dry-run` first) or letting in a whole domain
(`sbx team domain example.com`) is only ever what the person asked for, and only an admin's. Someone
taken off can come back through a team domain by another verified address there, as someone new and
no admin: say so when both are asked for. No config file names anyone. A new control plane has no
one: whoever runs it signs in with its setup code, which is theirs to do and never yours.

- What later commands take is the name: `sbx team add EMAIL --name ada` sets it, then `sbx team email add
  ada EMAIL`, `access.people`. A merge needs both to be admins, or neither: else an admin runs `sbx
  team change NAME --admin` (or `--not-admin`) first, as the person decides.
- **The setup code** is in the log of `sbx serve`: `sudo journalctl -u sbx-serve` where it is a service,
  else the terminal it runs in. A restart makes a new one, and none works once someone is there. The
  person runs `sbx login URL --setup-code-stdin` and pastes it, then Enter (or pipes it in).
- **No admin can sign in**: whoever runs the control plane runs `sbx team recover EMAIL` on its machine,
  as its service's user. EMAIL may be new to the team: with `--name NAME` it becomes one more email of
  NAME, who is there, or a new person of that name. No restart: it counts within seconds.
- **On its own machine**, as its service's user, `sbx` reads the same profiles from its database: `doctor`,
  `ls`, `inspect`, `plan`, `logs`, `profile ls`, `show` and `settings`, and `sbx init` for the edge's
  certificate authority. Nothing is changed there: that is an admin's, signed in, through the control plane.
- **"The control plane's database can't be read just now"** (503, for everyone): nobody did anything
  wrong, and signing in again changes nothing. It ends by itself once the database answers; its log says why.

**Who may use a profile.** Everyone on the team, unless it says who:
`sbx profile set NAME access.people '["ada", "bo"]'`, an admin's, and only when the person asks; a
name that is not in `sbx team ls` is refused. `sbx profile unset NAME access.people` opens it to
everyone again. Someone who is not among them is told there is no such profile; an admin who is not
sees that it is open to others (`sbx profile ls`: `notOpen`), may change its settings and does not
use it. Schedules go on as before, but for the sandboxes there of someone it is not open to: those
stay, and are not woken.

The settings every profile there is on are kept there as well, the team's settings: `sbx team
settings --json` lists them and says where each comes from. The control plane's own config file
says only where they are kept (`[defaults.state]`) and how people sign in (`[defaults.auth]`
provider, issuer and client_id). An admin changes one with `sbx team set
SECTION.KEY VALUE` and takes one out with `sbx team unset SECTION.KEY`; `sbx team history --json`
has who changed what, the people too. Change one only when the person asked for that change: it is
every profile's. A control plane does not start while its file says more than that. A new one
starts from that alone, with no team settings: an admin puts them there, `sbx team settings import
FILE` (a config file's settings and profiles) or `sbx team set` one at a time. Do that only when
the person asks.

**Each person's AWS roles.** With `aws_roles.scopes` in the team's settings, the control plane
makes every person of the team their own AWS roles (`<path><person>.<scope>`), trusting only its
own tokens for that person, and takes away the roles of people taken off the team (or missing from
it for ten minutes). A profile picks one with `aws.role_arn =
"arn:aws:iam::ACCOUNT:role<path>{person}.<scope>"`. `scopes` (`{ dev = { managed = ["arn:…"] },
ops = { profiles = ["ops"], inline = '{…}' } }`) and `deny` (statements denied in every role) are
an admin's, set only when the person asks; where they are made and their permissions boundary are
the control plane's deployment's. `sbx team settings --json` says under `awsRoles` what it made
and what IAM refused, and `sbx doctor` says so for a profile that takes one.

What a team setting can be: any setting a profile has, its credentials and where a secret is
sent included (only an admin changes one). Not `[auth]` (the file's: who people are is `sbx team`), `[access]` (a profile's),
`[state]`, `[control]`, `[plugin_policy]`, `[cron]` or `locked`. The command says why.

A program that has a sign-in reaches the same as HTTP: `GET /v1/profiles`, `POST /v1/profiles`
(`{ name, provider, repo, like, settings, dryRun }`), `GET`, `PATCH` (`{ set: { "section.key":
value }, unset: [...] }`) and `DELETE /v1/profiles/NAME`, `GET /v1/profiles/NAME/history`,
`GET /v1/team`, `POST /v1/team` (`{ email, name, admin }`), `PUT` (`{ admin }`) and `DELETE
/v1/team/NAME`, `POST /v1/team/NAME/emails` (`{ email }`), `DELETE /v1/team/emails/EMAIL`, `POST
/v1/team/NAME/merge` (`{ into, dryRun }`); the domain is the operation `team_domain`, and the
team's settings are the operations `team_settings`, `team_set`, `team_unset`, `team_history`
and `team_settings_import`.
Each answers with the document the command prints, or `{ error }`.

## Keep a secret of the person's own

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

## Keep every sandbox secret in one store

Without it, each of a profile's providers keeps its own copy of every secret its sandboxes use (a
Modal secret, an AWS secret for Nitro), and gives it to the sandbox's edge itself. With
`sandbox_secrets.store = "aws"`, they are kept in AWS Secrets Manager only (under
`sandbox_secrets.prefix`, default `sbx/store/`), written and read by the control plane alone; each
sandbox's edge fetches what its sandbox needs from the control plane when it starts, with a token
of its own that names those secrets, and keeps them in memory. The control plane hands an edge its
maker's own secrets and the team's, never another person's: someone let in to another's sandbox
has none of their own there, and the edge says to use a sandbox of their own. It needs a control
plane, whose role may use that prefix (an admin sets that up where the control plane is
deployed). `sbx secret set`, `sbx secret github` and the rest then keep their secret in the store,
once.

Turning it on, and moving what the providers kept, is an admin's, only when the person asks; on a
profile that is not used through a control plane (its credentials are on this machine) it is the
person's own, in their config, and still needs `control.sandbox_url` (a `sbx serve` its sandboxes
reach). Fill the store before turning it on, or new and woken sandboxes find it empty (no edge CA):

```sh
sbx secret migrate -p work --keep-copies --dry-run --json   # show the person what would be copied
sbx secret migrate -p work --keep-copies --json             # copy into the store; the providers keep theirs
sbx profile set work sandbox_secrets.store aws              # then turn it on (through a control plane: an admin)
sbx secret migrate -p work --dry-run --json                 # later: what would be taken away from the providers
sbx secret migrate -p work --json                           # when they say so
```

`secret migrate` reads the providers (even with `--dry-run`), so it runs where their credentials
are: through a control plane it does. A sandbox already awake keeps what its provider gave it until
it sleeps; new and woken ones fetch (over https: `control.sandbox_url` must be one). An edge that
can't fetch at start tries again for two minutes and then stops, so the sandbox's HTTPS fails and
its logs (`sbx logs`) say why; a request that needs a secret the edge lost says so too, and the edge
tries again within a minute. The edge CA in the store is shared by every profile that names the
same `edge.ca_secret`: `sbx init` makes one only when there is none there, and `sbx init
--rotate-ca` keeps every name the store's one signed for (run it through the control plane, which
reads the store; awake sandboxes keep the old CA until they sleep). Taking copies away is refused while another profile uses the
same provider without the store, since its sandboxes still read them: turn the store on there
first. A person's GitHub token that is not a fine-grained one is not kept in the store: they keep a
new one (below). `sbx doctor` says where the store is and whether sandboxes can reach their edge's
source.

With `[github] per_person` each person keeps their own fine-grained personal access token, which
reaches only the repos and permissions they chose and runs out on a date:

```sh
pbpaste | sbx github token --stdin -p work     # the person runs this, with the token on their clipboard
sbx github token -p work --json                # you may: { person, secret, kept, expires }
```

They make it at https://github.com/settings/personal-access-tokens/new: resource owner the
organization whose repos they work on (or themselves), its repositories (all, or chosen ones),
Contents, Pull requests and Issues read and write, Workflows read and write if they change
`.github/workflows`, Metadata read, and an expiration date. A classic token, or what `gh auth
token` gives, is refused. `sbx doctor` says when theirs runs out; two weeks before, it says to make
a new one. Never ask for the token's value, and never keep or repeat one you were sent.

With `[github] broker` (an identity broker that gives each person's GitHub token for a sandbox's
identity) sbx keeps no GitHub token at all, and `sbx github token` keeps nothing. Each person links
their GitHub account at the broker once, in its own page (the person does that, not you). A
sandbox's git and gh then act as its maker; when the broker refuses (the maker has not linked an
account, say), a GitHub request in the sandbox is answered 403 with the broker's reason, which says
what to do: tell the person. `sbx doctor -p work` says GitHub comes from the broker. Setting it is
the profile's admin's call:

```toml
[profiles.work.github]
enabled = true
broker = { token_endpoint = "https://auth.example.com/oauth2/token", audience = "https://auth.example.com" }
```

## Share a profile's sandboxes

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
