/**
 * Every command sbxctl has itself, as data. The help text is made from this list, `sbx commands
 * --json` prints it, and the tests hold the guide for coding agents (src/skill) and the TUI's
 * actions to it. A command that is not here does not exist for people or for agents, so adding
 * one starts here (see AGENTS.md).
 *
 * Plugins add commands of their own, per profile (`commands` in core/plugin.ts); `sbx commands`
 * lists those too. An external plugin's are under `sbx external` (EXTERNAL in core/plugin.ts).
 */

export type Group = "sandboxes" | "profiles" | "agents" | "elsewhere"

export interface CommandInfo {
  /** As typed after `sbx`: "up", "profile set", "preview rm". */
  readonly name: string
  /** Its arguments, as the help shows them. */
  readonly args: string
  readonly summary: string
  readonly group: Group
  /**
   * What running it does. `read`: changes nothing, anywhere. `change`: changes a sandbox, the
   * configuration or this machine. `interactive`: a screen for a person. `serve`: runs until it
   * is stopped.
   */
  readonly effect: "read" | "change" | "interactive" | "serve"
  /** `flag`: prints its result as JSON with --json. `always`: prints JSON whatever it is given. */
  readonly json: "flag" | "always" | "no"
  /**
   * Where it runs for a profile that has a control plane (`[control] url`, core/served.ts), which
   * is also what a control plane takes from someone who signed in to it. `forward`: on the
   * control plane, which has the profile's credentials; what it prints is shown here. `both`: the
   * control plane does what needs those credentials, and this machine its own half. `local`: on
   * the machine it is typed on, which is all it is about.
   */
  readonly control: "forward" | "both" | "local"
  /** Its options, as the usage line has them: `value` is what one takes ("URL"), null for a switch. */
  readonly options: ReadonlyArray<{ readonly name: string; readonly value: string | null }>
}

/** Where each command runs for a profile with a control plane; one that is not here is `local`. */
const CONTROL: Readonly<Record<string, CommandInfo["control"]>> = {
  up: "both", sleep: "both", rm: "both", ls: "both", restore: "both", resize: "both", "preview ls": "both", "preview rm": "both",
  spawn: "forward", children: "forward",
  // The control plane lists the external commands of the plugins it loads; this machine adds those it loads.
  external: "both",
  "profile ls": "forward", "profile add": "forward", "profile rm": "forward", "profile rename": "forward", "team ls": "forward", "team add": "forward", "team change": "forward", "team rm": "forward", "team email add": "forward", "team email rm": "forward", "team merge": "forward", "team domain": "forward", "team settings": "forward", "team set": "forward", "team unset": "forward", "team history": "forward", "profile settings": "forward", "profile set": "forward", "profile unset": "forward", "profile history": "forward", "plugin ls": "forward",
  "welcome show": "forward", "welcome set": "forward", "welcome unset": "forward", "welcome run": "forward",
  "secret migrate": "forward",
  inspect: "forward", activity: "forward", logs: "forward", plan: "forward", run: "forward", setup: "forward", wake: "forward", tag: "forward", repos: "forward", doctor: "forward", "cron status": "forward", snapshot: "forward",
  "webhook ls": "forward", "webhook add": "forward", "webhook change": "forward", "webhook rm": "forward", "webhook test": "forward", "webhook deliveries": "forward",
}

/** The options a usage line names: `[--repo URL]` takes a value, `[--pair]` is a switch. */
const optionsOf = (args: string): CommandInfo["options"] => [
  ...[...args.matchAll(/\[(--?[A-Za-z][A-Za-z0-9-]*)(?: ("[^"]*"|[^\]\s[]+(?:\[[^\]]*\])?))?\]/g)].map((found) => ({ name: found[1]!, value: found[2] ?? null })),
  // One that must be given, out of brackets: `--into NAME`.
  ...[...args.matchAll(/(?:^|\s)(--[a-z][a-z0-9-]*) ([A-Z][A-Z_]*)(?=\s|$)/g)].map((found) => ({ name: found[1]!, value: found[2]! })),
]

const GROUPS: ReadonlyArray<{ readonly id: Group; readonly title: string }> = [
  { id: "sandboxes", title: "sandboxes" },
  { id: "profiles", title: "profiles and configuration" },
  { id: "agents", title: "for coding agents and scripts" },
  { id: "elsewhere", title: "elsewhere" },
]

const command = (group: Group, effect: CommandInfo["effect"], json: CommandInfo["json"], usage: string, summary: string): CommandInfo => {
  // The name is the words before the first argument: one in capitals, in brackets, or an option.
  const words = usage.split(" ")
  const at = words.findIndex((word) => /^[[A-Z-]/.test(word))
  const name = words.slice(0, at < 0 ? words.length : at).join(" ")
  const args = at < 0 ? "" : words.slice(at).join(" ")
  return { name, args, summary, group, effect, json, control: CONTROL[name] ?? "local", options: optionsOf(args) }
}

export const COMMANDS: ReadonlyArray<CommandInfo> = [
  command("sandboxes", "change", "flag", "up NAME [--no-open] [--repo URL] [--branch B] [--clone full|thin|blobless] [--snapshot ID] [--image-id ID] [--volume SPEC] [--s3-mount SPEC] [--reserve-key KEY] [--cpu N] [--memory M] [--gpu SPEC] [--timeout DURATION] [--idle-minutes N] [--workdir DIR] [--block-network] [--egress-allow DEST] [--ephemeral] [--no-snapshot] [--ttl DURATION] [--provider P] [--tag KEY=VALUE] [--wait-setup] [--no-start] [--pair] [--json]", "create a sandbox, or wake it. It then opens T3 Code and Rex on this machine for the person: with --no-open it opens nothing, which is what a script or a coding agent wants. (Created in PROFILE, on its provider or on P; --clone picks full, thin, or blobless repo cloning; --snapshot forks from an existing snapshot; --image-id boots from a prebuilt image; --volume and --s3-mount attach named volumes and S3/.rafs datasets; --reserve-key targets a keyed nitro reservation; --cpu/--memory/--gpu set resources on creation or wake; --timeout/--idle-minutes override timeouts unless locked; --workdir sets workdir on creation; --block-network/--egress-allow tighten outbound egress unless locked; --ephemeral skips exit snapshots, hides from default ls, and auto-reaps on exit; --no-snapshot disables exit snapshotting; --ttl sets max lifetime) or wake; the first --repo is its main repo, each one after it (REPO#BRANCH for a branch of its own) is cloned next to it and kept for every wake; each --tag is set on it as `tag` does; --wait-setup waits for setup scripts to finish"),
  command("sandboxes", "change", "flag", "sleep NAME [--until TIME] [--tz ZONE] [--json]", "snapshot and stop; --until: wake again by itself then, once (as `wake --at`; a cron line it has stays)"),
  command("sandboxes", "change", "flag", "rm NAME [MORE...] [--force] [--forget] [--keep-snapshot] [--tree] [--json]", "delete sandboxes and what they registered"),
  command("sandboxes", "change", "flag", "spawn [PARENT] [--name NAME] [--prompt TEXT] [--tag KEY=VALUE] [--harness NAME] [--provider P] [--wait-setup] [--json]", "spawn a child sandbox bounded by max_depth and max_children, inheriting owner and running plugin spawn hooks; --provider: on which of the profile's providers (else its parent's)"),
  command("sandboxes", "read", "flag", "children [PARENT] [--json]", "list direct child sandboxes spawned from PARENT (or the calling sandbox)"),
  command("sandboxes", "change", "flag", "snapshot NAME [--ls] [--json]", "snapshot a running sandbox without stopping it, or (--ls) list its snapshots"),
  command("sandboxes", "change", "flag", "restore NAME [SNAPSHOT] [--no-wake] [--wait-setup] [--json]", "restore a sandbox to a snapshot (default: its current snapshot) and wake it unless --no-wake"),
  command("sandboxes", "change", "flag", "resize NAME [--cpu N] [--memory M] [--gpu SPEC] [--reset] [--no-wake] [--wait-setup] [--no-open] [--json]", "change a sandbox's CPU, memory, or GPU (stages, snapshots, sleeps and wakes)"),
  command("sandboxes", "read", "flag", "ls [--tag KEY[=VALUE]] [--local] [--ephemeral] [--all] [--json]", "all sandboxes, every profile (shared ones: everyone's); hides ephemeral ones unless --ephemeral (only ephemeral) or --all (both); with --tag only those that have the tag KEY, or have it as VALUE (several: all of them)"),
  command("sandboxes", "read", "flag", "inspect NAME [--json]", "what runs in it: boot state, last setup run, T3 threads, containers"),
  command("sandboxes", "read", "flag", "activity NAME [--json]", "what is in use in it, and whether it would sleep"),
  command("sandboxes", "read", "flag", "url NAME [--json]", "where it and its published ports are reached"),
  command("sandboxes", "read", "no", "logs NAME [-n LINES]", "boot, T3 and network logs"),
  command("sandboxes", "read", "flag", "plan NAME [--repo URL] [--clone full|thin|blobless] [--image-id ID] [--volume SPEC] [--s3-mount SPEC] [--gpu SPEC] [--timeout DURATION] [--idle-minutes N] [--workdir DIR] [--block-network] [--egress-allow DEST] [--tag KEY=VALUE] [--provider P] [--json]", "what it would be made of, creating nothing (options as for up)"),
  command("sandboxes", "change", "flag", "dataset push LOCAL_DIR TARGET [--format rafs|raw] [--json]", "upload a local directory to s3://BUCKET[/PREFIX] (raw or .rafs) or modal-volume://NAME[/PREFIX]"),
  command("sandboxes", "change", "no", "run NAME [--cwd DIR] [--timeout SECONDS] [--env K=V] [--user USER] [--stdin] -- COMMAND...", "run a command in a sandbox (stdout streams as it runs; --env sets environment variables, --user runs as USER, --stdin forwards standard input)"),
  command("sandboxes", "change", "no", "setup NAME", "re-run the setup scripts now"),
  command("sandboxes", "change", "no", "pair NAME [--no-open]", "add it to this machine's apps again (T3, Rex)"),
  command("sandboxes", "change", "flag", "preview [BRANCH] [--name N] [--pr N] [--provider P] [--pair] [--comment] [--no-open] [--json]", "a sandbox for one branch, at that branch's head"),
  command("sandboxes", "read", "flag", "preview ls [--json]", "the previews"),
  command("sandboxes", "change", "no", "preview rm NAME... | --closed", "remove previews: the named ones, or those of closed PRs"),
  command("sandboxes", "change", "flag", "wake [NAME] [--cron \"M H DOM MON DOW\"] [--at TIME] [--tz ZONE] [--off] [--due] [--run] [--json]", "when NAME wakes by itself: on a cron line, once at a time, or (--off) never; --cron and --at each change only what they name. With no option: its schedule, or without NAME every schedule. --due wakes what is due now and makes the runs of a profile's [schedule] (what a cron runs every minute); --run: one run of the profile's [schedule] now, beside its cron line"),
  command("sandboxes", "read", "flag", "webhook ls [--services] [--json]", "the profile's webhooks on its control plane: yours, or for an admin everyone's. --services: the services it takes them from, what to do at each, and their events"),
  command("sandboxes", "change", "flag", "webhook add NAME [--wake SANDBOX] [--run] [--schedule] [--command COMMAND] [--timeout-minutes N] [--per-hour N] [--verify SERVICE] [--header HEADER] [--event EVENT]... [--secret-stdin] [--json]", "an address on the control plane that, when a service sends to it, wakes SANDBOX (and runs COMMAND in it, with the request in $SBX_INPUT), with --run starts a run of the profile's [endpoint] in a new sandbox, or with --schedule one of its [schedule]. Prints the address, and the secret once"),
  command("sandboxes", "change", "flag", "webhook change NAME [--wake SANDBOX] [--run] [--schedule] [--command COMMAND] [--no-command] [--timeout-minutes N] [--per-hour N] [--verify SERVICE] [--header HEADER] [--event EVENT]... [--any-event] [--pause] [--resume] [--new-secret] [--secret-stdin] [--json]", "change what is given of it; its address stays, and --event is the whole new list. --pause: refuse what arrives until --resume"),
  command("sandboxes", "change", "flag", "webhook rm NAME [--json]", "take a webhook away: its address stops working for good"),
  command("sandboxes", "change", "flag", "webhook test NAME [--event EVENT] [--stdin] [--wait] [--json]", "do what the webhook does now, for real, with {\"test\": true} or the JSON on stdin. --event: send it as the service would, signed, through its check and its --event list. --wait: until it is over (50 s at most), and say how it ended"),
  command("sandboxes", "read", "flag", "webhook deliveries NAME [--wait] [--json]", "what arrived for a webhook and what came of it, the newest first, and the last request it refused. --wait: until nothing is under way (50 s at most)"),
  command("sandboxes", "change", "flag", "repos NAME [--add REPO] [--rm REPO] [--json]", "the repos next to NAME's main one; --add REPO (REPO#BRANCH for a branch of its own) adds one, cloned at once when it is awake, else when it wakes; --rm REPO takes one of its own away (its checkout stays in /work); each as often as needed; with neither: its repos. Wakes nothing"),
  command("sandboxes", "change", "flag", "tag NAME [KEY=VALUE...] [--rm KEY] [--json]", "note something on NAME as tags: any keys, any values (team=search). Sets the ones given, takes away each --rm KEY, leaves the rest; shared profiles: for everyone. With neither: its tags"),
  command("sandboxes", "interactive", "no", "tui", "sandboxes, profiles and their actions, in the terminal"),
  command("profiles", "change", "flag", "secret set NAME [--team] [--json]", "keep a secret of your own with each of PROFILE's providers (or the one --provider names), for the sandboxes you make (stdin: KEY=VALUE lines); a profile names it \"p.{person}.NAME\". --team: one for everyone, under NAME as it is (through a control plane: admins only)"),
  command("profiles", "change", "flag", "secret rm NAME [--team] [--json]", "take away a secret kept with `secret set`, from each of PROFILE's providers (--team: the team's, admins only); a sandbox already running keeps what it was given. Not kept is not an error: \"removed\": false"),
  command("profiles", "change", "flag", "secret migrate [--dry-run] [--keep-copies] [--json]", "move the sandbox secrets each of PROFILE's providers kept a copy of (people's own, and the team's it uses) into its one store ([sandbox_secrets] store), then take the copies away; anything else a provider keeps is left alone. The store's value wins where it has one; a person's GitHub token that is not a fine-grained one is not kept. --keep-copies: copy them and leave the providers' (while another profile on the same provider still reads them). Admins only; run it again and it finds nothing to move"),
  command("profiles", "read", "flag", "secret has NAME [--team] [--json]", "whether that secret is kept with each of PROFILE's providers (exit 1 when one lacks it); a secret is never printed"),

  command("profiles", "read", "flag", "profile ls [--json]", "the profiles, and which is the default"),
  command("profiles", "change", "flag", "profile add NAME [--provider modal|exe|nitro] [--modal-profile P] [--environment E] [--ssh-key FILE] [--region R] [--aws-profile P] [--repo R] [--plugins LIST] [--control] [--like PROFILE] [--set SECTION.KEY=VALUE] [--settings FILE] [--default] [--dry-run] [--json]", "make a profile of your own on a provider (modal when none is given); what it needs is taken from this machine when not given. --plugins: which of codex, claude, antigravity, opencode, lazyvim, t3, rex and sleep it has, comma-separated (without it: codex, claude, lazyvim, sleep; ssh always). --control: make it on the control plane you are signed in to, for everyone there, on its credentials: --like copies another of its profiles, --set and --settings (TOML or JSON sections, - reads stdin) give its settings"),
  command("profiles", "read", "always", "profile show NAME", "one profile resolved, as JSON"),
  command("profiles", "read", "flag", "profile settings NAME [--json]", "every setting, where it comes from, and which are yours to change"),
  command("profiles", "change", "flag", "profile default NAME [--json]", "make NAME the profile commands use without -p (written to your config.toml)"),
  command("profiles", "change", "flag", "profile set NAME SECTION.KEY VALUE [--team] [--json]", "change a setting of yours (written to your config.toml). VALUE is one argument, TOML or JSON: 16384, true, '[\"a\", \"b\"]', '[{ name = \"web\", port = 3000 }]'; anything else is text; a list or a table replaces the whole of it. `skill show config KEY` says what a setting takes. Through a control plane: kept there for you, or, for a setting that is not each person's own, in the profile for everyone, by its maker or an admin (--team: also one that is otherwise each person's own)"),
  command("profiles", "change", "flag", "profile unset NAME SECTION.KEY [--team] [--json]", "take a setting of yours out again (through a control plane, the profile's: the team's value counts again)"),
  command("profiles", "read", "flag", "profile history NAME [--json]", "through a control plane: every change to the profile, the newest first, with who made it"),
  command("profiles", "change", "flag", "profile rename NAME NEW_NAME [--json]", "give one of your profiles another name, once it has no sandboxes: your default, your settings of it and the repos you trusted on it follow (through a control plane: one made there, by whoever made it or an admin, with its team's and everyone's settings and its history)"),
  command("profiles", "change", "flag", "profile rm NAME [--json]", "remove one of your profiles (through a control plane: one made there, by whoever made it or an admin)"),
  command("profiles", "change", "flag", "plugin add SOURCE [--name NAME] [--path SUBDIR] [--export NAME] [--options TOML] [--defaults] [--dry-run] [--json]", "install an external plugin package (shipping sbx-plugin.toml) from a source link (git URL, GitHub owner/repo, npm package, tarball URL, or local directory) and add it to PROFILE (or [defaults] with --defaults) in your config.toml"),
  command("profiles", "read", "flag", "plugin ls [--json]", "list external plugins declared for PROFILE, with their source, version/commit and resolved plugin id"),
  command("profiles", "change", "flag", "plugin update [NAME] [--json]", "re-fetch and update cached external plugin packages for PROFILE (one by NAME, or all)"),
  command("profiles", "change", "flag", "plugin rm NAME [--defaults] [--json]", "remove an external plugin from PROFILE (or [defaults] with --defaults) in your config.toml"),
  command("profiles", "read", "flag", "welcome starters [--json]", "list built-in first-boot welcome layout starters, with descriptions and diagrams"),
  command("profiles", "read", "flag", "welcome show [STARTER] [--json]", "print a built-in starter script (when STARTER is named), or the profile's active welcome script"),
  command("profiles", "change", "flag", "welcome set [--starter NAME] [--file FILE] [--stdin] [--team] [--json]", "set the profile's first-boot welcome script to a built-in starter, a file, or stdin (yours; --team for admins on a control plane)"),
  command("profiles", "change", "flag", "welcome unset [--team] [--json]", "clear your custom welcome script and starter, reverting to default (or a trusted repo's .sbxctl/welcome.sh)"),
  command("sandboxes", "change", "flag", "welcome run NAME [--reset] [--json]", "upload and run the current welcome script on a running sandbox (--reset kills its Rex session first)"),
  command("profiles", "read", "flag", "team ls [--json]", "through a control plane: its people, each with their name in sandboxes, the emails they sign in with and whether they are an admin; who was taken off, and the programs that may call it"),
  command("profiles", "change", "flag", "team add EMAIL [--name NAME] [--admin] [--json]", "through a control plane, as an admin: let someone sign in to it, as a person of their own (--name is what they are called in sandboxes), or let someone who was taken off in again"),
  command("profiles", "change", "flag", "team change NAME [--admin] [--not-admin] [--json]", "through a control plane, as an admin: make someone an admin, or no longer one"),
  command("profiles", "change", "flag", "team rm NAME [--json]", "through a control plane, as an admin: take someone off its team: none of their emails signs in any more, and their sandboxes stay (the last admin can't be, nor yourself)"),
  command("profiles", "change", "flag", "team email add NAME EMAIL [--json]", "through a control plane, as an admin: another email someone signs in with, as the same person"),
  command("profiles", "change", "flag", "team email rm EMAIL [--json]", "through a control plane, as an admin: an email someone no longer signs in with (not their only one)"),
  command("profiles", "change", "flag", "team merge NAME --into NAME [--dry-run] [--json]", "through a control plane, as an admin: two people there who are one: each email of the first signs in as the second, and their sandboxes (asleep; each renames its account on its next boot), own settings, secrets, sessions and board are the second's. Refused while one of their sandboxes is awake; run it again to finish one that stopped half way"),
  command("profiles", "change", "flag", "team domain [DOMAIN] [--off] [--json]", "through a control plane: the domain whose people join the team when they first sign in, as no admin; as an admin, set it, or (--off) let in only those who are added"),
  command("profiles", "change", "flag", "team recover EMAIL [--name NAME] [--json]", "on a control plane's own machine, as its service's user: when no admin can sign in, make the person with EMAIL one, straight in its database (never through the control plane)"),
  command("profiles", "read", "flag", "team settings [--json]", "through a control plane: the team's settings, which every profile made there is on (kept on the control plane; its config file says only where that is and how people sign in), where each comes from, and how its AWS roles for each person stand"),
  command("profiles", "change", "flag", "team set SECTION.KEY VALUE [--json]", "through a control plane, as an admin: change one of the team's settings, for every profile made there (VALUE as TOML: 8, \"x\", true, [\"a\"], { a = 1 }); where the database is and how people sign in stay in its config file, people are `team add`"),
  command("profiles", "change", "flag", "team unset SECTION.KEY [--json]", "through a control plane, as an admin: take one of the team's settings out (sbx's own default counts again)"),
  command("profiles", "read", "flag", "team history [--json]", "through a control plane: every change to the team's settings, the newest first, with who made it"),
  command("profiles", "read", "flag", "doctor [--provider P] [--json]", "check that a profile is ready: on each of its providers, or on P alone"),
  command("profiles", "read", "flag", "config path [--json]", "where the configuration and the state are"),
  command("profiles", "read", "flag", "config check [--json]", "check the configuration without touching anything: settings sbx does not know, profiles that do not resolve"),
  command("profiles", "change", "flag", "config aws-profile [NAME] [--unset] [--json]", "your AWS sign-in for every profile: the profile of the aws CLI on this machine that sbx uses wherever a profile names none of its own (written to your config.toml). Without NAME: which it is"),
  command("profiles", "interactive", "no", "config setup", "set up your configuration by answering questions: a teammate's file, a sign-in to your team's control plane, your sign-ins, the default profile (for a person at a terminal)"),
  command("profiles", "change", "flag", "config import FILE [--repo R] [--replace] [--dry-run] [--json]", "add the profiles of a configuration someone gave you to yours (FILE - reads stdin; --repo R: it is that repo's own config)"),
  command("profiles", "change", "flag", "state setup [--json]", "make the store a shared profile keeps its sandboxes in ([state]): once, by someone allowed to"),
  command("profiles", "change", "flag", "cron setup [--json]", "make what wakes a shared profile's sandboxes on their schedules ([cron]), or bring it up to date: once, and after the profile's config changes"),
  command("profiles", "read", "flag", "cron status [--json]", "whether it is set up, and when `wake --due` last ran for the profile"),
  command("profiles", "change", "flag", "cron rm [--json]", "take it away; schedules stay, and nothing acts on them"),
  command("profiles", "change", "no", "trust [--base PROFILE] [--revoke]", "use this repo's sandbox config (.sbxctl/) on this machine"),
  command("profiles", "change", "flag", "login [URL] [--token-stdin] [--setup-code-stdin] [--name NAME] [--no-open] [--json]", "sign in to PROFILE's control plane ([control] url), or to the one at URL: prints where to sign in and waits until you have; --token-stdin takes a token instead; --setup-code-stdin takes the setup code of a new control plane (in its log), which makes you its first admin, called NAME in sandboxes"),
  command("profiles", "change", "flag", "logout [URL] [--json]", "forget this machine's sign-in to it"),
  command("profiles", "read", "flag", "whoami [URL] [--json]", "who the control plane takes you to be, and whether this machine is signed in to it"),

  command("agents", "read", "no", "skill show [TOPIC] [WORD...] [--all]", "the guide for coding agents: how to drive sbx; with a TOPIC, more on that (commands, profiles, config ...), and with words after it, the parts of the topic about them: `skill show config sleep`"),
  command("agents", "read", "flag", "skill status [--project] [--json]", "whether the skill is installed in each agent"),
  command("agents", "change", "flag", "skill setup [--agent A] [--project] [--dry-run] [--force] [--json]", "install the skill into the agents on this machine"),
  command("agents", "change", "flag", "skill remove [--agent A] [--project] [--dry-run] [--json]", "take the skill out again"),
  command("agents", "read", "flag", "commands [--json]", "every command, with those of the profile's plugins"),
  command("agents", "read", "flag", "external [--json]", "the commands of the profile's external plugins (those loaded from a source, not shipped with sbx), its control plane's too: each is run as `external NAME ...`"),
  command("agents", "read", "flag", "version [--json]", "which sbxctl this is"),
  command("agents", "serve", "no", "bridge [--stdio]", "serve JSON-RPC 2.0 over stdin and stdout for programmatic SDK clients"),

  command("elsewhere", "read", "flag", "completion SHELL [--json]", "print shell tab completion for zsh, bash, fish, powershell, nushell or elvish (or `completion setup` to install it)"),
  command("elsewhere", "change", "flag", "completion setup [SHELL] [--dry-run] [--json]", "install shell tab completion into your shell's startup file (auto-detects $SHELL when omitted)"),
  command("elsewhere", "change", "flag", "completion remove [SHELL] [--dry-run] [--json]", "take out the shell tab completion `completion setup` installed"),
  command("elsewhere", "change", "flag", "update [--version V] [--dry-run] [--json]", "update sbx itself to the latest release (or V), where the install script put it"),
  command("elsewhere", "change", "flag", "uninstall [--dry-run] [--json]", "take sbx off this machine, as the install script put it there; your configuration and sandboxes stay"),
  command("elsewhere", "serve", "no", "doorman [--port N]", "serve links that wake a sandbox when opened (on an always-on host)"),
  command("elsewhere", "serve", "no", "serve [--host H] [--port N] [--telemetry-db URL] [--sessions-db URL] [--board-dir DIR] [--dashboard] [--tracking-table TABLE]", "sbx's commands, dashboard (/dashboard with --dashboard) and agent board over HTTP: for programs on this machine, or (for profiles with [auth], on a host that has their credentials) as a team's control plane"),
]

const COLUMN = 64

/** One command a line, as the help and `sbx commands` show it. */
export const commandLine = (c: { readonly name: string; readonly args?: string; readonly summary: string }) => {
  const usage = `${c.name}${c.args ? ` ${c.args}` : ""}`
  return usage.length < COLUMN ? `  ${usage.padEnd(COLUMN)} ${c.summary}` : `  ${usage}\n  ${"".padEnd(COLUMN)} ${c.summary}`
}

export const helpText = (prog: string) =>
  `usage: ${prog} [-p PROFILE] COMMAND ...\n\nSleepable cloud dev sandboxes for T3 Code and Rex\n\n` +
  `A coding agent: run \`${prog} skill show\` first, as a command by itself (with another's output it is cut\noff). It is the guide to all of this, and has the rules (what is the person's to decide).\n\`${prog} COMMAND --help\` says how one command is used and what its --json prints.\n` +
  `\nFor your coding agents to know sbx by themselves: \`${prog} skill setup\`, once per machine, puts a small\nskill into those found on it. An agent suggests it, and runs it only when you ask.\n` +
  GROUPS.map(({ id, title }) => `\n${title}\n${COMMANDS.filter((c) => c.group === id).map(commandLine).join("\n")}\n`).join("") +
  `\nA profile's plugins add commands of their own (secret github, ssh, browse ...): \`${prog} commands\` lists them.\n` +
  `An external plugin's (one loaded from a source) are run under \`${prog} external\`: \`${prog} external acme auth\`.\n` +
  `A profile with several sandbox providers makes a sandbox on its own, or on the one --provider names; a sandbox stays where it was made.\n`

/** The rows for a command as it was typed: the one it names, else every one that starts with its first word. */
export const rowsFor = (words: ReadonlyArray<string>): ReadonlyArray<CommandInfo> => {
  // `sbx external acme auth` is an external plugin's command, not a row of this table.
  if (words[0] === "external" && words.length > 1) return []
  const exact = COMMANDS.filter((c) => c.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.name.length - a.name.length)
  if (exact.length) return [exact[0]!]
  // Else those that begin with as many of the words as any does: `team email` is its two, not all of `team`.
  for (let many = words.length; many > 1; many--) {
    const found = COMMANDS.filter((c) => words.slice(0, many).every((word, i) => c.name.split(" ")[i] === word))
    if (found.length) return found
  }
  return COMMANDS.filter((c) => c.name.split(" ")[0] === words[0])
}

/** The words all of these begin with: "team email " for its two. */
const sharedWords = (rows: ReadonlyArray<CommandInfo>): string => {
  const [first = [], ...others] = rows.map((one) => one.name.split(" "))
  const differ = first.findIndex((word, i) => others.some((other) => other[i] !== word))
  return first.slice(0, differ < 0 ? first.length : differ).map((word) => `${word} `).join("")
}

/** How a command is used, as its own help and as what follows an option it does not have. */
export const usageText = (prog: string, words: ReadonlyArray<string>): string => {
  const rows = rowsFor(words)
  return rows.length === 0 ? "" : rows.length === 1 ? `usage: ${prog} ${rows[0]!.name}${rows[0]!.args ? ` ${rows[0]!.args}` : ""}\n  ${rows[0]!.summary}\n` : `usage: ${prog} ${sharedWords(rows)}...\n${rows.map(commandLine).join("\n")}\n`
}
