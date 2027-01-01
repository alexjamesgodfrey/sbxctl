/**
 * Static metadata for `config.toml` settings: descriptions (`ABOUT`, `PROFILE_KEYS`, `FILE_KEYS`),
 * the settable keys (`SETTABLE`), and value hints for shell completion (`BOOLEAN_SETTINGS`,
 * `ENUM_SETTINGS`).
 *
 * Kept free of provider/plugin imports so fast CLI paths (such as shell tab completion) can read
 * setting names, descriptions and value choices in ~1ms without pulling in the full config loader.
 * `core/settings.ts` re-exports these alongside the helpers that depend on `DEFAULTS`.
 */

/** By "section.key". */
export const ABOUT: Readonly<Record<string, string>> = {
  "secrets.provider": "where the sandbox provider's own credentials are kept when they are not on each person's machine: \"aws\" (Secrets Manager, read with the aws CLI) or \"1password\" (an item, read with the op CLI). [modal] secret and [exe] secret name a secret in it",
  "secrets.region": "for \"aws\": the region the secret is in",
  "secrets.profile": "for \"aws\": the local AWS profile that reads it, for this profile only; \"\" is your aws_profile, the one you name once for every profile (`sbx config aws-profile NAME`), else the aws CLI's default sign-in (yours, per machine)",
  "secrets.vault": "for \"1password\": the vault the item is in",
  "secrets.account": "for \"1password\": which of your accounts, when you have several (yours, per machine)",
  "secrets.keep_hours": "for \"1password\", which asks you to approve each time it is read: how many hours what was read is kept on your machine, in a file only you can read, before it is asked again. 0: never kept, and asked every time (yours, per machine)",

  "state.provider": "where the profile's sandboxes are kept for everyone who uses it: \"aws\" (a DynamoDB table), \"cloudflare\" (a D1 database) or \"file\" (a SQLite file, for the people of one machine, such as a control plane). A profile with one is shared; \"\" keeps its sandboxes on each machine. Made once with `sbx state setup`",
  "state.table": "for \"aws\": the DynamoDB table",
  "state.region": "for \"aws\": the table's region; \"\" is [secrets] region when the secret provider is AWS, else us-west-2",
  "state.profile": "for \"aws\": the local AWS profile that reaches it, for this profile only; \"\" is [secrets] profile when the secret provider is AWS, else your aws_profile (`sbx config aws-profile NAME`), else the aws CLI's default sign-in (yours, per machine)",
  "state.account_id": "for \"cloudflare\": the Cloudflare account's id",
  "state.database": "for \"cloudflare\": the D1 database, by name",
  "state.pinned": "set by a control plane, never by hand: its database was found from its config file alone, so the region and AWS sign-in here are all there is (no [secrets] fallback)",
  "state.path": "for \"file\": the SQLite file, made when it is first used. Not on a network share: its locks don't hold there",
  "state.secret": "for \"cloudflare\": the API token, a secret of the profile's secret provider ([secrets]) with the field api_token; it needs \"D1: Edit\"",

  "cron.provider": "what wakes the profile's sandboxes on their schedules (`sbx wake`) with nobody's machine on: \"modal\" (a Modal function that runs `sbx wake --due` every minute, in the workspace of [modal]). \"\": nothing does, unless a machine's own cron runs that command. Made once with `sbx cron setup`; needs [state]",
  "cron.app": "for \"modal\": the Modal app it is deployed as; \"\" is sbx-cron-<profile>",
  "cron.role_arn": "an AWS role the cron signs in as, with its own identity at its provider (Modal's OIDC token), for a profile whose secrets or state are in AWS. It needs to read the provider's secret and to read and write the state table, nothing more; `sbx cron setup` says who the role has to trust",
  "cron.region": "the AWS region it signs in to; \"\" is [secrets] region when the secret provider is AWS",
  "cron.secret": "a secret at the cron's own provider (a Modal secret) whose keys it gets in its environment, for whatever else it needs to sign in with",

  "sandbox_secrets.store": "where every secret its sandboxes use is kept (a person's GitHub token, `sbx secret set`, a header rule's secret, the edge's CA): \"aws\", AWS Secrets Manager, and nowhere else: no sandbox provider is given a copy, and each sandbox's edge fetches what its sandbox needs from the control plane when it starts, keeping it in memory. Needs a control plane (control.sandbox_url on it). Through a control plane, an admin turns it on for a profile (`sbx profile set`) and where the store is (region, prefix) is the file's; a profile used with its own credentials on this machine is the person's, in their config. Fill it first: `sbx secret migrate --keep-copies`. \"\": each provider keeps its own copy, as before; `sbx secret migrate` moves those copies into the store",
  "sandbox_secrets.region": "for \"aws\": the region of the store; \"\" is secrets.region, else us-west-2",
  "sandbox_secrets.prefix": "for \"aws\": what each secret's name in Secrets Manager starts with (sbx/store/sbx-github-ada); the control plane's role must be let read and write it, and nothing else need be",
  "control.url": "where the profile's control plane is: an `sbx serve` that runs where the profile's credentials are (https://..., or http://127.0.0.1:PORT on this machine). With it a person's machine needs none of those credentials, only a sign-in there (`sbx login`): the control plane makes, wakes and removes sandboxes, and this machine keeps its own half. \"\": none, and each machine uses the provider itself. Not used on the control plane itself, or with SBX_CONTROL=off",
  "control.sandbox_url": "where a sandbox's own sbx reaches the control plane, to store and search sessions and report telemetry with its own token: \"\" is control.url. Set it on the control plane itself (which has no control.url), to its address as sandboxes reach it; SBX_SANDBOX_CONTROL_URL on that machine does the same for every profile",

  "auth.provider": "how people sign in to use the profile through a control plane: \"oidc\" (any OpenID Connect issuer). Who may is the control plane's team (`sbx team ls`), and nothing a config says. \"\": nobody but whoever runs `sbx serve`, on that machine",
  "auth.issuer": "for \"oidc\": the issuer's address, as its tokens name it; its configuration is read from <issuer>/.well-known/openid-configuration",
  "auth.client_id": "for \"oidc\": the public client people sign in to with a device code. Their tokens are made out to it, and no other client's are taken",
  "auth.audience": "for \"oidc\": also take an access token that is for this audience; \"\": only the ID token of client_id",
  "auth.scopes": "for \"oidc\": the scopes a sign-in asks for; [] is openid, email, profile and offline_access",
  "auth.also": "other issuers whose tokens are taken for the same people, [[auth.also]] issuer = \"https://...\" with client_id or audience (what its tokens are made out to) and an optional [auth.also.require]. With person = \"NAME\" it is an issuer of programs, not people (GitHub Actions: issuer https://token.actions.githubusercontent.com): a token that carries every [auth.also.require] claim (repository, ref or job_workflow_ref) is that one name in sbx, with no email and never an admin; require must then name a claim, since such an issuer signs for anyone's programs: an app that signs its people in elsewhere. `sbx login` signs in at the first issuer",
  "auth.require": "claims a sign-in must carry, [auth.require] NAME = \"VALUE\": the token has that value there, or a list with it",
  "auth.delegators": "config-file-only Ed25519 service callers allowed to submit delegated requests (`[auth.delegators.<name>]` with `public_key`, optional `profiles` and `issuer`)",

  "access.people": "for a profile of a control plane: who of its team may use it, by the names `sbx team ls` says ([\"ada\", \"bo\"]). Unset: everyone on the team. An admin who is not among them still changes its settings, and does not use it; anyone else is not told of it. Only an admin's to set",

  "modal.profile": "Modal credentials: a profile in ~/.modal.toml. This or secret makes Modal a provider of the profile: the one its sandboxes run on, or with a section for another as well, one of those a sandbox can be made on (see provider)",
  "modal.secret": "Modal credentials for a team: a secret of the profile's secret provider ([secrets]) with the fields token_id and token_secret, read with each person's own sign-in there",
  "modal.workspace": "the Modal workspace's name, for people; nothing is looked up with it",
  "modal.environment": "the Modal environment the sandboxes and secrets live in",
  "modal.app": "the Modal app instances are created in. The AWS role's trust policy names it: change with care",
  "modal.cpu_reserved": "how many of a sandbox's CPUs (sandbox.cpu) Modal keeps for it and bills all the time it is awake: 1, say, for sandboxes that mostly wait. It still uses more when it needs it and the host has it, and that use is billed. 0: all of them. Not with sandbox.runtime \"vm\"",

  "exe.ssh_key": "exe.dev credentials: a private key file whose public half is registered with the account. This or secret makes exe.dev a provider of the profile (see modal.profile)",
  "exe.secret": "exe.dev credentials for a team: the name of a secret of the profile's secret provider ([secrets]), read by exactly that name, holding JSON {\"ssh_key\": \"<a private key registered with the account>\"}. A control plane reads it with its own credentials, so it must be allowed to",
  "exe.app": "what the profile's VMs are grouped under (their tag)",
  "exe.placement": "\"standalone\" (a sandbox's VM is billed while it is awake) or \"pool\"",
  "exe.pool": "the pool for placement \"pool\" and for sbx's own small VMs",
  "exe.disk": "disk size of a sandbox's VM, e.g. \"50GB\"; \"\" is the account's default",
  "exe.llm": "exe.dev's model gateway: false takes it off every VM of the account, true gives it to each sandbox, \"\" leaves the account as it is",

  "nitro.region": "the AWS region of the cluster sandboxes run on. This (or aws_profile) makes AWS Nitro Sandboxes a provider of the profile (see modal.profile). Everything else in [nitro] is a name the setup (infra/nitro) uses, to change only for a cluster set up another way",
  "nitro.aws_profile": "AWS credentials, for this profile only: a profile of the aws CLI on this machine; \"\" is your aws_profile, the one you name once for every profile (`sbx config aws-profile NAME`), else the CLI's default credentials",
  "nitro.app": "groups the profile's sandboxes and secrets; names the namespace",
  "nitro.cluster": "the EKS cluster: Auto Mode, Kubernetes 1.36 or later",
  "nitro.namespace": "the Kubernetes namespace everything of the profile is made in; \"\" is app",
  "nitro.runtime_class": "the RuntimeClass that puts a pod in a Nitro Sandbox",
  "nitro.disk": "\"ephemeral\" (local node disk via emptyDir, no EBS attach wait) or \"ebs\" (per-boot gp3 EBS volume from storage_class)",
  "nitro.storage_class": "the StorageClass of a running sandbox's EBS disk when nitro.disk = \"ebs\" (or for legacy disks); \"\" is the setup's (app, with sbx- before it if it has none)",
  "nitro.sidecar_service_account": "the service account a sidecar signs in to AWS as; \"\" is the setup's (<prefix>-sidecar). The AWS role's trust policy names it: change with care",
  "nitro.snapshot_service_account": "the service account the snapshot sidecar signs in to AWS as to reach S3; \"\" is the setup's (<prefix>-snapshot)",
  "nitro.snapshot_bucket": "the S3 bucket where sleeping sandboxes' snapshots are kept; \"\" is the setup's (<prefix>-snapshots-<account>-<region>)",
  "nitro.ecr_repo": "the ECR repository sandbox images are pushed to; \"\" is the setup's (<prefix>-images)",
  "nitro.disk_gib": "the size of a new sandbox's disk, in GiB",
  "nitro.platform": "what images are built for and the nodes they run on: \"linux/arm64\" (the setup's nodes) or \"linux/amd64\"",
  "nitro.kubeconfig": "a kubeconfig file to reach the cluster with, as it is; \"\" lets sbx sign in with the AWS credential",
  "nitro.kube_context": "the context of that kubeconfig to use; \"\" is its current one",
  "nitro.reserve": "`sbx reserve`: how many sandboxes' worth of room on the cluster the profile's people may hold ahead of time, in all, so that a batch of new sandboxes starts in seconds instead of each waiting two minutes for a node and its image. Held room costs what its nodes cost until it ends. 0, the default: none, and the profile has no `sbx reserve`",
  "nitro.snapshot_format": "format for new Nitro base snapshots: \"auto\" (default: .rafs lazy range-loaded image at >=64 MiB, .tar.zst below), \"rafs\" (always lazy .rafs), or \"tar\" (always eager .tar.zst)",

  "sandbox.t3_version": "the T3 server in sandboxes: \"auto\" matches the T3 desktop app on this machine (the latest release when that app's version is not one of T3 Code's releases, such as a fork's), or an exact release version of t3",
  "sandbox.cpu": "CPUs of a sandbox. On Modal these are physical cores, billed while it is awake whether used or not (see modal.cpu_reserved) and not a ceiling; on Nitro they are a ceiling, and room on a node",
  "sandbox.memory": "memory of a sandbox, in MiB. On Modal it is billed while awake whether used or not; on Nitro it is a ceiling, and what needs more is killed",
  "sandbox.timeout_hours": "the provider's lifetime limit: how long a sandbox stays awake at a stretch (Modal; exe.dev has none)",
  "sandbox.idle_minutes": "minutes without use before a sandbox sleeps; [sleep] idle_minutes wins when it is set",
  "sandbox.keep_snapshots": "snapshots kept per sandbox",
  "sandbox.region": "where sandboxes run; \"\" is the provider's choice (refused on exe.dev)",
  "sandbox.gpu": "GPU accelerator requested for sandboxes (e.g. \"T4\", \"L4\", \"A10G\", \"L40S\", \"A100\", \"A100-80GB\", \"H100\", \"H200\", \"B200\", \"any\", optional :1..:8 count); \"\" or \"none\" for CPU only. Requires a provider with capability \"gpu\" (Modal, Docker)",
  "sandbox.runtime": "\"\" is the provider's default (gVisor on Modal); \"vm\" is a full virtual machine with its own kernel",
  "sandbox.visibility": "who sees sandboxes through a shared control plane: \"profile\" (default, every admitted user) or \"owner\" (only each sandbox's owner and admins)",
  "sandbox.max_depth": "maximum nesting depth allowed for `sbx spawn` sub-agents (0 to 5, default 0 disables sub-agent spawning)",
  "sandbox.max_children": "maximum direct child sandboxes a single parent sandbox may spawn (0 to 32, default 4)",
  "sandbox.docker": "Docker Engine in every sandbox. Needs, and selects, runtime \"vm\"",
  "sandbox.repo": "the main repo for `sbx up NAME` without --repo: \"owner/name\" on GitHub or a git URL",
  "sandbox.repo_setup": "true: the main repo's own .sbxctl/setup.sh runs on every boot, as it does where that repo's config is trusted. For a repo's config imported without a checkout (`sbx config import FILE --repo R`); it runs as root with the profile's credentials, so only for a repo the person trusts",
  "sandbox.fresh": "true: every wake starts from the profile's image (or its prebuilt one), as a new sandbox does, and not from the snapshot the last one left: nothing one run wrote is there for the next. For sandboxes that wake to run [start] command. `sbx restore NAME` still wakes one from its last snapshot, to look at what a run left",
  "sandbox.self_resize": "true: let a sandbox resize itself from inside with its own `sbx resize` (through the control plane; stops running processes during the swap and bills at the new size). Default false",
  "sandbox.repos": "repos cloned next to the main one into /work/<name> in every sandbox of the profile, each its own T3 project: [\"acme/api\", \"acme/shared#dev\"] (#BRANCH: cloned on that branch, made when the repo lacks it). For one sandbox only, `sbx up NAME --repo MAIN --repo OTHER` or `sbx repos NAME --add OTHER` instead",
  "sandbox.ports": "what people open from outside a sandbox: [{ name = \"web\", port = 3000 }]. serve = false: the app publishes the port itself; local = N: the app listens on another loopback port; enter = \"COMMAND\": with [gateway], run as root in the main repo the first time a browser opens the port through the gateway, and the browser is sent to the last address it prints (a pairing link, say); wildcard = true: with [gateway] hosts = \"subdomain\", any one label more in front of the port's host (<label>.<port>.<sandbox>.<domain>) reaches the port too",
  "sandbox.image": "Dockerfile commands (RUN, ENV, WORKDIR, ARG, SHELL, USER) added to the sandbox image: slow installs, done once. Only new sandboxes get them",

  "tags.<key>": "default tag applied to new sandboxes of this profile and shown on the dashboard (e.g. [defaults.tags] or [profiles.NAME.tags] with team = \"infra\", project = \"web\"); a sandbox's own tag (`sbx tag NAME KEY=VALUE`) wins, and \"\" clears an inherited default",

  "tailscale.enabled": "the network is Tailscale: each sandbox joins your tailnet. A profile has exactly one of [tailscale] and [ssh]",
  "tailscale.tailnet": "your tailnet's MagicDNS suffix, \"<name>.ts.net\"",
  "tailscale.tag": "the tag sandboxes join with; \"\" is tag:<profile>-sandbox",
  "tailscale.hostname_prefix": "what goes before a sandbox's name on the tailnet; unset is \"<profile>-\"",
  "tailscale.oauth_file": "the Tailscale OAuth client that mints keys; \"\" is <config dir>/tailscale-oauth.json",

  "ssh.enabled": "the network is plain ssh through the provider's proxy: nothing to install, nothing public (what a team needs)",
  "ssh.relay_port": "the port of the ssh relay inside a sandbox",
  "ssh.reuse_connections": "true: later ssh, rsync and git commands to a sandbox go over the first one's connection, kept for a minute after the last (scp uses one that is there), so each starts several times sooner from far away. Default false, because ssh then behaves differently: a forward (`ssh -L`) stays after its command ends, unless given `-S none`; `ssh -A` may find no agent; a failed connection doesn't say why; and after the network changed, a command can wait 40 seconds",

  "codex.enabled": "Codex in sandboxes",
  "codex.model": "the model Codex starts with, in its first-boot pane and thread",
  "codex.auth": "\"proxy\" (Codex through the model proxy, see [models]) or \"api-key\" (straight to OpenAI, the key added at the egress)",
  "codex.secret": "the provider secret holding the OpenAI key for auth \"api-key\" (`sbx secret openai`)",

  "claude.enabled": "Claude Code in sandboxes",
  "claude.auth": "\"proxy\" (Claude Code through the model proxy, see [models]) or \"api-key\" (straight to Anthropic, the key added at the egress)",
  "claude.secret": "the provider secret holding the Anthropic key for auth \"api-key\" (`sbx secret anthropic`)",
  "claude.model": "the model Claude starts with, in its first-boot pane and thread",

  "antigravity.enabled": "Google Antigravity in sandboxes: T3 runs it, a terminal has it as `agy`. A person signs in to it themselves, inside the sandbox, and only in a sandbox that is theirs alone",

  "opencode.enabled": "OpenCode in sandboxes",
  "opencode.version": "the OpenCode release sandboxes get (latest or a version such as 2.4.4)",
  "opencode.model": "OpenCode's default model, \"provider/model\", also for its first-boot pane and thread (yours: only in sandboxes you made)",
  "opencode.providers": "model providers for OpenCode, one table each, [profiles.P.opencode.providers.NAME]: OpenCode's own provider block (npm, name, options.baseURL, models), and secret, the provider secret whose key is added at the egress (`sbx secret opencode NAME`). Yours on a control plane too, each naming a secret of yours, secret = \"p.{person}.NAME\" (only in sandboxes you made)",

  "extra_tailnet.name": "a second tailnet, only for Tailscale SSH to hosts there; setting the name turns it on",
  "extra_tailnet.tag": "the tag sandboxes join that tailnet with",
  "extra_tailnet.oauth_file": "that tailnet's OAuth client",
  "extra_tailnet.ssh": "hosts to reach: [{ alias, host, user }], each a Host in the sandbox's ~/.ssh/config",

  "models.anthropic_base_url": "your model proxy, as Claude reaches it",
  "models.openai_base_url": "your model proxy, as Codex reaches it",
  "models.tailnet_forwards": "\"host:port\" of a proxy on the tailnet, to make reachable inside sandboxes (needs [tailscale])",
  "models.key_secret": "for a proxy at a public address: the provider secret whose key is added to requests at the egress (`sbx secret models`)",

  "editor.lazyvim": "Neovim in sandboxes with lazygit next to it (`lg`), and the editor pane of the first-boot layout; LazyVim's starter when this machine has no nvim config",
  "editor.nvim_version": "the Neovim release installed",
  "editor.lazygit_version": "the lazygit release installed",
  "editor.nvim_config": "your Neovim config on this machine, copied in on every boot",

  "s3.enabled": "S3 Connect: each sandbox's T3 server is linked to its maker's S3 Code account, so that it shows up on their phone and other devices with nothing paired; needs [t3]. It links where the profile's credentials are: on its control plane",
  "s3.relay_url": "the S3 Connect relay's https address",
  "s3.secret": "the provider secret with the relay's link secret, as the field S3_LINK_SECRET (a team secret: `sbx secret set NAME --team`)",
  "s3.account": "your S3 Code account, the email you are signed in to S3 Connect with, where it is not the one you signed in to the control plane with (yours; S3 Code keeps it for you when you are signed in to both)",
  "s3.accounts": "a person's S3 Code account by their name in sandboxes, [s3.accounts] ada = \"ada@example.com\", where it is not the email they signed in to the control plane with",
  "t3.enabled": "a T3 server in sandboxes",
  "t3.app": "false: leave T3 Code on this machine alone (no pairing); sandboxes keep their T3 server (yours, per machine)",
  "t3.auto_pair": "open the pairing link in T3 Code when a sandbox is made; false only prints it (yours, per machine)",
  "t3.auto_confirm": "click Confirm in T3 Code's pairing prompt through macOS accessibility (yours, per machine)",
  "t3.strip_client": "drop T3's bundled web UI assets from the sandbox image (~163 MB smaller, for T3 Desktop only; browser access to T3 stops working)",

  "repo.<repo>.panes": "per repo (its directory name under /work): terminals started on every boot, [{ label = \"dev\", command = \"./dev.sh\" }]",

  "preview.idle_minutes": "minutes without use before a preview sleeps; 0 is the profile's",
  "preview.ports": "the ports a preview publishes, in place of [sandbox] ports",

  "gateway.enabled": "the control plane serves each sandbox's published ports in the browser, at https://<sandbox>.<domain> (other ports: <sandbox>--<port>.<domain>), to everyone who signs in there and may use the profile: turning it on shares the profile's sandboxes' ports with all of the profile's people. A sleeping sandbox is woken by opening its address. An app learns who opened it from the header X-Sbx-User, JSON {\"person\", \"email\"}, on every provider. Published ports may not use 9933, the gateway's own port in the sandbox. Needs domain and client_id, and [auth], on the control plane; a profile without a control plane takes it and does nothing with it",
  "gateway.domain": "the control plane's own name, such as \"sbx.example.com\", with *.<domain> pointing at it too (DNS and a certificate for both)",
  "gateway.client_id": "the OpenID client at [auth] issuer that a browser signs in with: a public client (PKCE, no secret) whose one redirect address is https://<domain>/v1/auth/callback. Its tokens let in the same people as [auth]. Not needed with public = true",
  "gateway.public": "true: the profile's sandboxes' published ports are anyone's on the internet, with no sign-in, for apps that authenticate on their own (each app's own sign-in, bearer tokens). The app is sent the request as it was opened: the public Host, Origin, Referer and Authorization, and X-Forwarded-Host, -Proto (https), -Port (443) and -For; X-Sbx-User is {\"person\": null, \"email\": null, \"public\": true}; its redirects go back as they are, and Set-Cookie never keeps a Domain. A sleeping sandbox is woken by the first visit, as its maker; one nobody made is not served. No port may have enter, and uploads to an app are then limited to 128 MB. Only an admin turns it on, and only when the profile is for such apps: give the profile a domain of its own",
  "gateway.hosts": "how a port's host is made: \"flat\" (https://<sandbox>.<domain> for the first port, <sandbox>--<port>.<domain> for the others) or \"subdomain\" (https://<port>.<sandbox>.<domain>, and <label>.<port>.<sandbox>.<domain> for a port with wildcard = true); the certificate and DNS must then cover *.*.<domain> (and *.*.*.<domain> for wildcard ports)",
  "preview.wake_url": "where `sbx doorman` runs, for links that wake a sleeping preview",
  "preview.repo.<repo>.panes": "panes of a preview, in place of the repo's own",

  "welcome.enabled": "the first-boot welcome: run the welcome script on first boot (a Rex layout starter, a trusted repo's .sbxctl/welcome.sh, or your custom welcome.script)",
  "welcome.prompt": "what each agent is sent on first boot",
  "welcome.threads": "a first T3 thread per agent, titled \"Hello from <agent>\" (off by default)",
  "welcome.starter": "built-in first-boot welcome layout starter: \"default\", \"editor-focus\", \"agent-shell\", \"agents-only\", \"multi-window\", \"workbench\" or \"clean-shell\" (`sbx welcome starters` lists them; yours)",
  "welcome.script": "a custom first-boot welcome shell script (overrides welcome.starter and a repo's .sbxctl/welcome.sh; set cleanly from a file or stdin with `sbx welcome set`; yours). To add a pane of your own for a repo, set `repo.<repo>.panes` instead",

  "github.enabled": "GitHub access: a token added to requests outside the sandbox (`sbx secret github`)",
  "github.secret": "the provider secret holding the token",
  "github.per_person": "each person's sandboxes act on GitHub as them (their `gh auth token`; with sandbox_secrets.store, a fine-grained token they keep with `sbx github token --stdin`), swapped in at the edge; a sandbox acts as its maker only, so someone let in to another's has no GitHub there (everyone in a sandbox has sudo); needs [aws], or a broker",
  "github.broker": "an identity broker that gives each person's GitHub token for a sandbox's identity, so that sbx keeps no GitHub token at all: broker = { token_endpoint (its RFC 8693 token endpoint, https), audience (the `aud` it expects of the sandbox's identity token), resource (default \"github\") }. Each person links their GitHub account at the broker once; the edge trades the sandbox's identity from the control plane there for its maker's token, holds it in memory and gets it again before it runs out, and tells the sandbox the broker's reason when it refuses (not linked, say). Each person acts as themselves (per_person), a sandbox as its maker only; one made for a delegator gets none. Needs a control plane and a provider with an edge (Modal, Nitro), not [aws]; `sbx github token` keeps nothing then",

  "git.name": "commit author in sandboxes; \"auto\" is this machine's git config --global (yours, per machine)",
  "git.email": "commit author's email; \"auto\" is this machine's git config --global (yours, per machine)",
  "git.clone": "how repos are cloned into sandboxes: \"full\" (default: shallow on boot, then full history across all branches and tags in the background), \"thin\" (--depth=1 --single-branch --no-tags, never unshallowed; history, tags and other branches are fetched lazily via git or `sbx git fetch`), or \"blobless\" (commit and tree history of the target branch only, --single-branch --no-tags --filter=blob:none, with historical blobs fetched lazily by git)",

  "aws.enabled": "AWS access: an edge sidecar re-signs requests with a role's credentials, so no key is in the sandbox",
  "aws.role_arn": "the role sandboxes act with; `sbx aws-setup` creates it and prints this. With {person} in it (and optionally {profile}), a role per person: each person's sandboxes act as their role, assumed with the control plane's identity of the sandbox (it must be served by one); a sandbox acts as its maker only, so someone let in to another's has no AWS there; each role trusts the control plane's issuer for sub sbx:<person>:*",
  "aws.identity": "whose identity aws.role_arn is assumed with: \"provider\" (the default: the edge's identity from the provider, as `sbx aws-setup` makes the role trust) or \"control-plane\" (the control plane's identity of the sandbox's maker, sub sbx:<person>:<profile>/<sandbox>, aud sts.amazonaws.com): one role the profile's sandboxes share, trusting only that profile, with each person named in its sessions. A role with {person} always uses the control plane's",
  "aws.secret": "the provider secret for static keys, when there is no role (`sbx secret aws`)",
  "aws.region": "the default AWS region in sandboxes",
  "aws.bedrock": "Amazon Bedrock with the profile's AWS credentials; false (the default): the edge refuses Bedrock, so an agent not signed in can't run models on the team's account unasked. Yours too",
  "aws.intercept": "the domains routed through the edge",

  "edge.ca_secret": "the provider secret holding the edge's certificate authority (`sbx init`)",
  "edge.memory": "memory of the edge sidecar, in MiB",
  "edge.exchanges": "other services' tokens by token exchange (RFC 8693), with no secret kept: the edge trades the sandbox's identity token from the control plane for the service's own token and adds it to requests to the service's domains. One table each, [profiles.P.edge.exchanges.NAME]: domains, token_endpoint (https), audience (the `aud` the service expects), optional header (default \"Authorization\") and format (default \"Bearer {token}\"), resource (sent as RFC 8693's `resource`, for a service that gives several kinds of token) and basic_user (a request with Basic auth leaves as Basic <basic_user>:<token>, one with `token ...` as `token <token>`: for git over HTTPS). The service must trust the control plane as an OIDC issuer. Needs a control plane and a provider with sidecars (Modal, or Nitro's node proxy); not [aws]: without it the edge has no AWS access, only exchanges",

  "rex.enabled": "a Rex server in sandboxes",
  "rex.cli": "the rex CLI on this machine (yours, per machine)",
  "rex.port": "the port Rex is published on, on a sandbox's tailnet name",
  "rex.icon": "the icon sandboxes get in Rex.app (yours, per machine)",
  "rex.channel": "the release channel of the Rex server installed in sandboxes",
  "rex.app_relaunch": "quit and relaunch Rex.app when its host list changes, which is how it learns of a sandbox (yours, per machine)",
  "rex.app": "false: leave Rex.app on this machine alone; sandboxes keep their Rex server (yours, per machine)",

  "t3_link.enabled": "linked environments: T3 Code on this machine (S3 Code) is linked to each sandbox's T3 server at `sbx up`, so its agents can list, start and message threads there and delegate tasks to it; S3 Code links the sandboxes it opens through a control plane itself. Needs [t3] (yours, per machine)",
  "t3_link.sandboxes": "links between two of the profile's sandboxes, made when asked: `sbx t3-link sandbox add FROM NAME` lets the agents in FROM work in NAME (list, start and message its threads, delegate tasks to it), at t3_link.access; needs [s3] or a tailnet, and [t3]. The team's; off by default",
  "t3_link.access": "what this machine's agents may do in a linked sandbox: \"read-only\" (read its threads, start and change nothing), or the most a thread they start there may do, T3's modes \"approval-required\", \"auto-accept-edits\", \"auto\" and \"full-access\" (the default). A sandbox linked before a change is linked again at its next `sbx up` (yours, per machine)",

  "codex_app.enabled": "the Codex desktop app on this machine gets each sandbox as a remote connection, its repos as project folders; needs [ssh] and [codex] (yours, per machine)",

  "knowledge.backend": "where the profile keeps what should outlast its sandboxes, by repo and by person: \"local\" (a directory on this machine), \"s3\" (a bucket a team shares) or \"modal\" (a Modal Volume v2 in the profile's Modal workspace)",
  "knowledge.path": "for \"local\": the directory; \"\" is knowledge in sbx's state directory (yours, per machine)",
  "knowledge.bucket": "for \"s3\": the bucket (made once by infra/knowledge)",
  "knowledge.region": "for \"s3\": the bucket's region",
  "knowledge.aws_profile": "for \"s3\": the AWS sign-in to reach it with, for this profile only; \"\" is your aws_profile (`sbx config aws-profile NAME`), else the aws CLI's default sign-in (yours, per machine)",
  "knowledge.volume": "for \"modal\": the Modal Volume's name (created as a Volume v2 on first use, in the workspace and environment of [modal])",
  "knowledge.person": "who you are in the knowledge store; \"\" is the GitHub name `gh` is signed in with, else this machine's account (yours, per machine)",

  "sessions.enabled": "the agents' sessions (T3's threads, Claude Code's, Codex's, OpenCode's, Antigravity's) are kept when a sandbox sleeps and wakes, and sent by the sandbox itself every few minutes, to list, search, read and restore: `sbx sessions ls`, and inside a sandbox its own `sbx sessions search`",
  "sessions.stores": "where they are kept, every one of these: \"knowledge\" (the profile's [knowledge] store, with what a harness needs to take a session back) and \"sql\" (a database with a full-text index: PostgreSQL at SBX_SESSIONS_DATABASE_URL on the machine that stores them, the control plane for a shared profile, else a SQLite file in its state directory). The first with an index answers searches; `sbx sessions reindex` fills a new \"sql\" from \"knowledge\"",
  "sessions.push_seconds": "how often a sandbox's own sbx sends what is new in its sessions, through the control plane (at least 30); 0: only when it sleeps and wakes. Needs a control plane the sandbox reaches",
  "sessions.in_sandbox": "a sandbox's agents can search the stored sessions with its own `sbx sessions search|ls|show` (and an MCP server, `sessions`), through the control plane, or without one in what it is handed when it wakes; false: nothing of this is in sandboxes, and they send nothing themselves",

  "board.enabled": "cross-agent message board (`@vercel/board`) alongside the control plane: threaded channels, reactions, labels, and durable task queues across sandboxes via `vb`, an MCP server `board`, and `sbx board ...`",
  "board.url": "external https:// board URL instead of the profile's own control-plane board (`/v1/board/<profile>`)",
  "board.secret": "provider secret holding the bearer token (`BOARD_TOKEN`) for an external https:// board, added at the egress",
  "board.can": "per-boot permission scope (`x-board-can`, e.g. \"*=read,post,react,label\"); sandboxes may never be given manage, sync, or all",
  "board.channels": "shared public channel names (or trailing-`/` prefixes) visible to all sandboxes and advertised via SBX_BOARD_CHANNELS; other ad-hoc channels are private by default",
  "board.mcp": "register the `board` stdio MCP server inside sandboxes",
  "board.cli": "install `@vercel/board` (`vb`) into sandbox images",
  "board.wake_on_inbox": "automatically wake a sleeping sandbox in this profile when a new message or mention lands in its board inbox (true by default)",
  "board.steer_on_inbox": "automatically steer the sandbox's agent (via T3) on direct @mentions, scoped channel invites, and async `board_wait` matches (true by default)",
  "board.steer_target": "which T3 thread receives an unsolicited board @mention or channel invite when no thread is bound to that board thread yet: \"latest\" (default, most recent project thread) or \"new\" (start a fresh thread)",

  "image.enabled": "turns on images made ahead of time: the commands `sbx image build` and `sbx image bake` (Modal, AWS Nitro and local Docker), and the two settings below. Off: every new sandbox is built from sbxctl's base, cloned and set up",
  "image.base": "the image the sandbox image is built on, in place of python:3.12-slim-trixie: a registry reference such as \"ubuntu:24.04\" (Debian or Ubuntu underneath). The plugins' layers still go on top. Only new sandboxes get it",
  "image.prebuilt": "an image built ahead of time that new sandboxes start from: the id `sbx image build` or `sbx image bake` printed, as it is. Layers the profile has gained since are added on top; after a change to image.base, make it again",
  "image.rebake": "when the control plane bakes the profile's image anew and gives it to new sandboxes as image.prebuilt, as a cron line in UTC such as \"0 10 * * *\": a new sandbox brings its repo to the branch's head, which takes longer the older the image is. The tools in it (the agents, T3, apt's packages) are installed anew, once a day at most. The image it replaces is deleted at the next bake. \"\": only when someone runs `sbx image bake`",
  "image.ad_hoc": "true (default): allow per-task custom images built via the SDK/bridge (`image.build`, `Image.from_registry(...)`) using safe Dockerfile instructions (RUN, ENV, WORKDIR, ARG, SHELL, USER). Set false to allow only prebuilt profile images",

  "mounts.s3_allow": "S3 bucket names or bucket/prefix entries (e.g. [\"my-datasets/evals\"]) allowed for per-sandbox S3 mounts (`--s3-mount`, `Mount.from_s3`). Required when served through a control plane",

  "coauthors.enabled": "a commit made by the sandbox's shared account (T3, Rex, an agent) names the people connected at that moment, each in a Co-authored-by trailer; needs [ssh]",

  "cache.enabled": "a cache that outlives sandboxes: a local Docker volume mounted into every sandbox, so a new one installs and clones from what an earlier one fetched. Each person's sandboxes use a part of it of their own (users/<account>). Supported on local Docker only; Modal, exe.dev and Nitro refuse it (on Modal use `sbx image bake` instead)",
  "cache.volume": "the volume's name at the provider; made the first time a sandbox asks for it, and left there by `sbx rm`",
  "cache.mount_path": "where the volume is mounted in a sandbox",
  "cache.git_mirrors": "keep a bare mirror of each of the sandbox's repos in it, refreshed after a boot; a new sandbox's clone borrows from it and still asks the real remote what is current",
  "cache.pkg_caches": "point uv, pip, npm, pnpm, bun and Go's module cache at it",

  "egress.allow": "hold sandboxes to a list of destinations, enforced outside them: [\"api.example.com\", \"*.example.com\", \"203.0.113.0/24\"]. A domain is reached as TLS on port 443 (*.: its subdomains, not the domain itself), a CIDR on any port. With a list, sandboxes reach these, the hosts their credentials are for (GitHub, a model's key, egress headers), and nothing else: no package registry, no other site, unless listed. [] is only those hosts; false (the default): no list, anywhere. On Modal and Nitro",
  "egress.header": "tokens for other services, added outside the sandbox: [[profiles.P.egress.header]] with domain, secret and headers = { Authorization = \"Bearer $TOKEN\" }",

  "mcp.servers": "MCP servers for every agent, one table each, [profiles.P.mcp.servers.NAME]: command (with args, env), or url (with headers, and secret to add them outside the sandbox). Yours on a control plane too, as a whole table (`sbx profile set P mcp.servers '{ NAME = { url = \"...\" } }'`), next to the team's and only in sandboxes you made, never in a teammate's, even one you wake; one with a secret names a secret of yours, secret = \"p.{person}.NAME\"",

  "browse.enabled": "the agents use a person's real browser, lent from that person's machine over ssh; needs [ssh]",
  "browse.version": "the release of browse that sandboxes get; \"\" is the one current when their image was built",
  "browse.lend": "which sandboxes this machine's browser is lent to: \"own\" (the ones you made), \"all\" or \"off\" (yours, per machine)",
  "browse.context": "which relay of yours is lent, see `sbx browse context add`; \"\" is the machine's own (yours, per machine)",

  "start.command": "what a sandbox does by itself on every wake: a shell command line, run in the main repo's directory after the setup scripts, as root, with $SBX_OUT naming a directory for what it wants kept. \"\": nothing. With a wake schedule (`sbx wake NAME --cron ...`) it is a job: after a scheduled wake the sandbox sleeps again when the command has ended. How it ended is noted on the sandbox (`sbx ls --json`, lastRun), and its log and the text files in $SBX_OUT are kept in the knowledge store (`sbx runs ls`, `sbx runs show RUN`). `sbx up NAME --no-start` wakes a sandbox without running it",
  "start.timeout_minutes": "the start command is ended after this many minutes, and its run counts as failed (exit 124); 0: no limit",
  "endpoint.daily_limit": "maximum runs in a rolling day across this profile, 1 to 10000, default 100",
  "endpoint.input_type": "what the submitted JSON may be: json (any value), object or string",
  "endpoint.max_input_bytes": "maximum bytes of submitted JSON, 1 to 262144, default 32768 (a webhook for GitHub pull requests needs about 65536)",
  "endpoint.enabled": "accept authenticated runs at POST /v1/profiles/{profile}/runs on the control plane, one fresh sandbox per submission",
  "endpoint.command": "fixed shell command in each new sandbox. Reads the submitted JSON from $SBX_INPUT and writes selected text files into $SBX_OUT",
  "endpoint.concurrency": "maximum simultaneous endpoint runs for this profile, 1 to 16",
  "endpoint.timeout_minutes": "maximum minutes an endpoint command can run, 1 to 60",
  "endpoint.retention_days": "days to keep completed endpoint runs and their selected output files, 1 to 30",
  "endpoint.outputs": "names of text files to keep from $SBX_OUT and share with authorized run readers, up to 16 files and 96 KiB total",
  "endpoint.mcp_outputs": "subset of outputs shared over MCP, [] for status only, false to share all retained files",
  "endpoint.submitters": "account names allowed to submit runs. Empty admits every signed-in profile member. Only admins can inspect other accounts' runs",
  "schedule.cron": "a new sandbox for each run of [start] command, on this cron line (five fields, as `sbx wake --cron`): it is named after the profile and the time (PROFILE-MMDDHHMM), made from the profile's image, and removed once its run succeeded and it slept. \"\": none. A run is skipped while the last one is still awake. Needs [start] command, and something that acts on schedules (a control plane, or `sbx cron setup`)",
  "schedule.tz": "the time zone the cron line is read in (IANA, \"America/Los_Angeles\"); default UTC",
  "schedule.owner": "through a control plane, a member sets this to themselves alone, and an admin to anyone (then only an admin changes what the profile runs). Whose sandboxes the runs are: an account name, as `owner` in `sbx ls --json` shows it, whose own settings and credentials they get (the model proxy key, say). \"\": whoever acts on the schedules",
  "schedule.keep_failed": "keep the newest failed run's sandbox, asleep, to look into (`sbx restore NAME`); older failed ones are removed. false: every run's sandbox is removed",

  "sleep.enabled": "sandboxes put themselves to sleep when idle; false: only `sbx sleep` and the provider's lifetime limit",
  "sleep.idle_minutes": "minutes without use before a sandbox sleeps; 0 takes [sandbox] idle_minutes (30)",
  "sleep.ignore": "sources that don't count as use, by the names `sbx activity` shows: [\"pane:dev\", \"tty:*\"]",
  "sleep.load": "stay awake while the 5-minute load average is at least this; 0 is off",
  "sleep.keep_awake": "conditions of your own: [{ name, command }], awake while the command exits 0",
  "sleep.check_seconds": "how often the watchdog in a sandbox checks",

  "telemetry.enabled": "run a telemetry daemon inside each sandbox that reports hardware usage (CPU, memory, disk, power, network) and live agent session status (Program Status Protocol / OSC 7501) to the control plane",
  "telemetry.interval_seconds": "how often the in-sandbox telemetry daemon samples and reports (minimum 5)",
  "telemetry.retention_hours": "hours to retain historical telemetry samples in the control plane database (0 keeps forever)",

  "webhooks.enabled": "take webhooks at the control plane (`sbx webhook`): a service's signed request wakes a sandbox, or starts a run of [endpoint], as whoever made the webhook. Off: none can be made, and what arrives for one made before is refused",

  "plugins.<name>": "an external plugin package loaded from a source link (git URL, GitHub owner/repo, npm package, tarball URL, or local directory shipping sbx-plugin.toml): [profiles.P.plugins.NAME] with source (and optional enabled, path, export, options), or shorthand NAME = \"SOURCE\" / false. Manage with `sbx plugin add|ls|update|rm`",

  "plugin_policy.enabled": "whether external plugins ([plugins.*]) are enabled for this profile; false disables every external plugin without fetching or running them. Lockable via `locked = [\"plugin_policy.enabled\"]` or `locked = [\"plugin_policy.*\"]`",
  "plugin_policy.allow_domains": "which sources external plugins may be loaded from: [\"*\"] (the default) allows everything; otherwise host patterns (\"github.com\", \"*.acme.com\", matching git and tarball hosts), \"local\" (local directories), and \"npm\" (npm packages). [] blocks all external plugins. Lockable via `locked = [\"plugin_policy.allow_domains\"]`",
  "plugin_policy.allow_plugins": "optional exact allowlist of specific external plugins: [{ name = \"dotfiles\", source = \"https://github.com/org/repo#v1\" }] (with optional path). Empty [] imposes no per-plugin restriction; non-empty allows ONLY the listed name + exact source entries (in addition to allow_domains). Lockable via `locked = [\"plugin_policy.allow_plugins\"]`",
}

/** At a profile's top level, next to its sections. */
export const PROFILE_KEYS: Readonly<Record<string, string>> = {
  shared: "no longer used: a profile is shared when it has a state provider, [state] provider. true without one is refused, with what to write instead",
  extends: "in a repo's config only: the profile of your own that it builds on, which holds the accounts",
  provider: "\"modal\", \"exe\" or \"nitro\", for a profile that has settings for more than one: which a new sandbox is made on unless another is asked for (`sbx up NAME --provider nitro`). A sandbox stays on the one it was made on",
  locked: 'settings that personal settings may not overwrite: ["section.key", "section.*", "*"]. Additive from [defaults] to [profiles.NAME]; on a control plane only the config file changes it (or an admin, for a profile made there)',
}

/** At the top of the file. */
export const FILE_KEYS: Readonly<Record<string, string>> = {
  default_profile: "the profile commands use without -p",
  aws_profile: "in your own config only: the profile of the aws CLI on this machine that sbx signs in to AWS with, for every profile, wherever a profile names none of its own (`sbx config aws-profile NAME`). Without it, the aws CLI's default sign-in",
  defaults: "[defaults.SECTION]: settings shared by every profile; a profile's own win",
  profiles: "[profiles.NAME.SECTION]: one profile's settings",
  sbxctl: "in a repo's config only: the commit of sbxctl everyone runs the repo with",
}

/**
 * Settings that exist without a default in DEFAULTS: tables keyed by a name of your choosing, and
 * one that is only read when it is there.
 */
export const BEYOND_DEFAULTS: ReadonlyArray<string> = ["tags.<key>", "repo.<repo>.panes", "preview.repo.<repo>.panes", "preview.ports", "plugins.<name>"]

/** The settings `sbx profile set` can name: "section.key", or a key of the profile's top level. */
export const SETTABLE: ReadonlyArray<string> = [...Object.keys(ABOUT).filter((key) => !key.includes("<")), ...Object.keys(PROFILE_KEYS)]

/** Every setting in DEFAULTS whose value is a boolean (checked against DEFAULTS in tests). */
export const BOOLEAN_SETTINGS: ReadonlySet<string> = new Set([
  "state.pinned",
  "sandbox.docker",
  "sandbox.repo_setup",
  "sandbox.fresh",
  "sandbox.self_resize",
  "tailscale.enabled",
  "ssh.enabled",
  "ssh.reuse_connections",
  "codex.enabled",
  "claude.enabled",
  "antigravity.enabled",
  "opencode.enabled",
  "editor.lazyvim",
  "s3.enabled",
  "t3.enabled",
  "t3.app",
  "t3.auto_pair",
  "t3.auto_confirm",
  "t3.strip_client",
  "gateway.enabled",
  "gateway.public",
  "welcome.enabled",
  "welcome.threads",
  "github.enabled",
  "github.per_person",
  "aws.enabled",
  "aws.bedrock",
  "rex.enabled",
  "rex.app_relaunch",
  "rex.app",
  "t3_link.enabled",
  "t3_link.sandboxes",
  "codex_app.enabled",
  "egress.allow",
  "browse.enabled",
  "coauthors.enabled",
  "board.enabled",
  "board.mcp",
  "board.cli",
  "board.wake_on_inbox",
  "board.steer_on_inbox",
  "sessions.enabled",
  "sessions.in_sandbox",
  "image.enabled",
  "image.ad_hoc",
  "cache.enabled",
  "cache.git_mirrors",
  "cache.pkg_caches",
  "endpoint.enabled",
  "endpoint.mcp_outputs",
  "schedule.keep_failed",
  "sleep.enabled",
  "telemetry.enabled",
  "webhooks.enabled",
  "plugin_policy.enabled",
])

/** Settings with a fixed set of well-known values, for shell completion. */
export const ENUM_SETTINGS: Readonly<Record<string, ReadonlyArray<string>>> = {
  provider: ["modal", "exe", "nitro"],
  "secrets.provider": ["aws", "1password"],
  "sandbox_secrets.store": ["aws"],
  "state.provider": ["aws", "cloudflare", "file"],
  "cron.provider": ["modal"],
  "auth.provider": ["oidc"],
  "exe.placement": ["standalone", "pool"],
  "exe.llm": ["true", "false"],
  "nitro.disk": ["ephemeral", "ebs"],
  "nitro.platform": ["linux/arm64", "linux/amd64"],
  "nitro.snapshot_format": ["auto", "rafs", "tar"],
  "sandbox.t3_version": ["auto"],
  "sandbox.runtime": ["vm"],
  "sandbox.visibility": ["profile", "owner"],
  "codex.auth": ["proxy", "api-key"],
  "claude.auth": ["proxy", "api-key"],
  "gateway.hosts": ["flat", "subdomain"],
  "welcome.starter": ["default", "editor-focus", "agent-shell", "agents-only", "multi-window", "workbench", "clean-shell"],
  "git.name": ["auto"],
  "git.email": ["auto"],
  "git.clone": ["full", "thin", "blobless"],
  "rex.channel": ["preview", "stable"],
  "t3_link.access": ["full-access", "auto", "auto-accept-edits", "approval-required", "read-only"],
  "knowledge.backend": ["local", "s3", "modal"],
  "board.steer_target": ["latest", "new"],
  "browse.lend": ["own", "all", "off"],
  "endpoint.input_type": ["json", "object", "string"],
}
