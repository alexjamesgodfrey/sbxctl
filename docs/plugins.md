# Writing plugins

Everything sbxctl does for a sandbox beyond its lifecycle comes from plugins: the network, the
credentials, the agents, T3 and Rex are all built on the interface described here, and so is anything you
add. The contract is one file, [src/core/plugin.ts](../src/core/plugin.ts). This guide explains it.

- [Six kinds of extension](#six-kinds-of-extension)
- [A plugin is an object](#a-plugin-is-an-object)
- [What hooks receive](#what-hooks-receive)
- [The hooks](#the-hooks) and [when they run](#when-they-run)
- [Contributing to the sandbox](#contributing-to-the-sandbox): image steps, the sandbox spec, guest files and steps
- [Guest steps](#guest-steps)
- [The registry](#the-registry)
- [Capabilities and `requires`](#capabilities-and-requires)
- [Plugin state](#plugin-state)
- [Plugin commands](#plugin-commands)
- [Checking a service's webhooks](#checking-a-services-webhooks)
- [Walk-through: the dotfiles plugin](#walk-through-the-dotfiles-plugin)
- [Using a plugin](#using-a-plugin)
- [Testing a plugin](#testing-a-plugin)
- [Writing a provider](#writing-a-provider)
- [Writing a secret provider](#writing-a-secret-provider)
- [Writing a state provider](#writing-a-state-provider)
- [Writing a cron provider](#writing-a-cron-provider)

## Six kinds of extension

| | Sandbox provider | Secret provider | State provider | Cron provider | Auth provider | Sandbox plugin |
| --- | --- | --- | --- | --- | --- | --- |
| How many per profile | one | one, or none | one, or none | one, or none | one, or none | any number |
| What it owns | compute: images, instances, running commands in them, snapshots, secrets | where the sandbox provider's own credentials are kept: a store a team already signs in to | where a shared profile keeps its sandboxes, for everyone who uses it: a profile with one is shared | what runs `sbx wake --due` every minute with nobody's machine on, so that sandboxes wake on their schedules | who may use the profile through a [control plane](../README.md#a-control-plane) (`sbx serve`), and how they say who they are | one integration: what it adds to a sandbox, and what it does on the broker host around the sandbox's lifecycle |
| Built in | Modal, exe.dev, AWS Nitro Sandboxes, local Docker | AWS Secrets Manager, 1Password | AWS DynamoDB, Cloudflare D1, a SQLite file (one machine) | a Modal function on a schedule | any OpenID Connect issuer | base, tailscale, ssh, tailscale-ssh, models, github, egress headers, aws, codex, claude, antigravity, opencode, cache, docker, lazyvim, t3, rex, sleep |
| Written with | Effect (a service) | a plain object with one function | a plain object with five functions | a plain object with three functions | a plain object with two functions | plain objects; no Effect needed |
| Declares | the [capabilities](#capabilities-and-requires) it has | nothing | nothing | nothing | nothing | the capabilities it `requires`, and what it `needs` from the network |

Most extensions are sandbox plugins, and most of this guide is about them. Plugins never import each
other: what one offers another goes through the [registry](#the-registry).

Two words to keep apart. A **sandbox** is the lasting, named thing a person makes with `sbx up NAME`: it
has a repo, snapshots and an owner, and it sleeps and wakes. While it is awake it has a running
**instance** at the provider (a Modal Sandbox, a Docker container), and every wake starts a new one from
the latest snapshot. Providers deal in instances; hooks that run while a sandbox is up are handed the
current one.

## A plugin is an object

A plugin is a plain object with an `id`, a `kind` and optional hooks. By convention you export a function
that takes options and returns it:

```ts
import type { SandboxPlugin } from "sbxctl"

export const motd = (options: { text: string }): SandboxPlugin => ({
  id: "motd",
  kind: "tool",
  guest: () => ({
    files: [{ path: "/run/sbx/motd/text", content: `${options.text}\n` }],
    steps: [{ kind: "boot", order: 61, name: "motd", script: "cp /run/sbx/motd/text /etc/motd\n" }],
  }),
})
```

| Field | |
| --- | --- |
| `id` | Unique within a profile (two plugins with one id are refused). Also the key of the plugin's [state](#plugin-state), and by convention the name of its guest steps. |
| `kind` | Which question about a sandbox the plugin answers: `"network"` (how people reach it), `"credential"` (what it may use without the secret going inside), `"harness"` (which coding agent runs in it), `"client"` (which app on a person's machine it is added to), `"tool"` (what is in it for people or agents to use) or `"core"` (sbxctl's own behaviour, written as plugins). Shown by `sbx profile show`; only `"network"` changes what sbxctl does (a sandbox kept off people's apps, like a preview, still gets its network). |
| `requires` | The provider [capabilities](#capabilities-and-requires) the plugin can't work without. |
| `needs` | What the plugin can't work without from the profile's network: [`"ssh"`, `"lends"` or `"forwards"`](#what-a-plugin-needs-from-the-network). |

`definePlugin(plugin)` returns its argument; use it when you want the object checked against the type
without annotating a return type.

## What hooks receive

Every hook gets a context. Hooks about one sandbox get a `SandboxContext`, the others a
`ProfileContext`.

| `ProfileContext` | |
| --- | --- |
| `profile` | `{ name, base, dir, providerDir, flags }`. `base` is the profile whose accounts and credentials this one uses: itself, or the profile it extends (a repo's profile built on one of the user's own). Name tags, roles and secrets after `base`, never after `name`. `dir` is the base profile's directory on the broker host (`~/.config/sbx/profiles/<base>`): setup scripts, anything of the user's that is per profile. `providerDir` is where to keep what was read back from the provider (a certificate whose key is a provider secret): `dir` for the profile's own provider, a folder of its own for [another one](#a-profile-with-several-providers). `flags` is how a command names this profile and provider, for a line that tells a person what to run: `` `sbx secret acme ${ctx.profile.flags}` ``. |
| `settings` | The profile's settings: `cpu`, `memoryMiB`, `timeoutHours`, `idleMinutes`, `keepSnapshots`, `region`, `runtime`, `git`, `welcome`, `repo`, `repos`, `repoPanes`, `image`, `ports`, `preview`. |
| `provider` | `name`, `description`, `app`, `capabilities`, and the provider's secrets: `hasSecret(name)`, `putSecret(name, values)`, `readSecret(name)`. Also `identity(sidecar)`: the OIDC issuer, audience and subject patterns of a sidecar's identity token. |
| `registry` | What plugins offer each other. See [The registry](#the-registry). |
| `say(message)` | A progress line on stderr (`sbx: …`). Print results with `console.log`. |

| `SandboxContext` adds | |
| --- | --- |
| `sandbox` | `name`, `repo`, `branch`, `workdir` (the main repo, `/work/<repo>`), `repos` (directory names under `/work`: its own first, then the profile's), `firstBoot` (true while the sandbox has no snapshot yet), `kind` (`"dev"`, or `"preview"` for one made by `sbx preview`) and `owner` (who created it). |
| `state` | The plugin's own data about this sandbox: `get()`, `set(patch)`. In a shared profile everyone sees it. See [Plugin state](#plugin-state). |
| `local` | The same, for what is only true of this machine (is my desktop app paired with it?). Never shared. |
| `planning` | True when the hook is asked what it *would* do. Describe it, but mint and change nothing. |

Hooks that run while the sandbox is up also get its running instance, an `Instance`:

- `instance.exec(command, { timeoutSeconds, stdin })` runs a shell command (`bash -c`) as root and resolves
  to `{ code, stdout, stderr }`. It does not throw on a non-zero exit. The default timeout is 120 seconds.
- `instance.tunnelUrl(port)` is the public URL of a port the provider publishes (capability `tunnels`).
- `instance.connectToken(port, metadata)` mints a token that lets one client through the provider's proxy to `port`, and the URL to use it at (capability `connectTokens`); `metadata` reaches the server inside as a header the client can't forge (named by `SBX_CONNECT_METADATA_HEADER` in the instance's environment; `X-Verified-User-Data` when that isn't set). The client sends the token as `Bearer <token>` in the result's `header`, or in `Authorization` when it has none.
- `instance.sidecarExec(sidecar, command, { stdin })` runs a command in one of the instance's sidecars.

A plugin's `commands` get a `CommandContext`: the profile, and `open(name, { wake })`, which gives the sandbox and its running instance (waking it first if asked). A command marked `internal` is left out of the list `sbx` prints; sbx runs it itself (the ssh plugin's ProxyCommand is one).

In a profile with the ssh network, each person has an account in the sandbox. A plugin that sets something up per person puts a script at `/run/sbx/person.d/<plugin>.sh`: it is sourced as root with `$person` and `$home`, when the account is made and on every boot, and can add environment lines for that person to `/run/sbx/ssh/people/$person.env`.
- `instance.id` is the provider's id for it.

## The hooks

All hooks are optional. Except for `register` and `image`, which are synchronous, a hook may return a
plain value, a Promise or an Effect (`Effect<A, unknown, never>`): sbxctl runs whichever it gets.

| Hook | Receives | Returns | What it is for |
| --- | --- | --- | --- |
| `register` | `ProfileContext` | nothing | Announce what other plugins may use, in the registry. Runs for every plugin before any other hook. |
| `preflight` | `ProfileContext` | nothing | Before a new sandbox is created: throw if the plugin can't do its part (missing credentials, say), so nothing is left half-made. |
| `doctor` | `ProfileContext` | `Finding[]` | `sbx doctor`: is everything this plugin needs in place? A finding is `{ level: "ok" \| "fix" \| "info", label, fix? }`; any `fix` makes the profile not ready, and its `fix` text says what to do. |
| `commands` | | `PluginCommand[]` (a field, not a hook) | Subcommands added to the CLI. See [Plugin commands](#plugin-commands). |
| `webhookVerifiers` | | `WebhookVerifier[]` (a field, not a hook) | Services whose [webhooks](../README.md#webhooks) the profile can take. See [Checking a service's webhooks](#checking-a-services-webhooks). |
| `image` | `ProfileContext` | `ImageStep[]` | Layers for the sandbox image. |
| `startFrom` | `ProfileContext`, `ImageSpec` | `ImageSpec` | Change what a new sandbox starts from. It is given the profile's image (sbxctl's base and every plugin's layers) and returns it with another `base`, or with `prebuilt`, an image the provider already has, and only the steps that image lacks. Asked for every new sandbox and by `sbx plan`: it changes nothing. The `image` plugin is the one that has it. |
| `sandbox` | `SandboxContext` | `Partial<SandboxSpec>` | Environment, egress rules, sidecars and runtime of the sandbox. |
| `guest` | `SandboxContext` | `GuestContribution` | Just before a boot: files to put in the sandbox, steps to run there and their settings. May mint one-shot values. |
| `afterBoot` | context, instance | nothing | After every boot attempt, successful or not: record what the boot registered. |
| `bring` | `ProfileContext` | what to tell of the person (`{ key?, gitName?, gitEmail? }`), or nothing | Only for a profile with a [control plane](../README.md#a-control-plane), on the person's machine, before the control plane makes or wakes a sandbox for them: what of theirs it needs from here. Return what it is to be told (their public key); keep what later wakes need as a provider secret (their GitHub token), through `ctx.provider.putSecret`. |
| `admit` | context, instance | nothing | A person is let in to a sandbox that runs: what they need inside it, done with the profile's credentials (their account, say). Never their own credentials at the edge: a sandbox acts as its maker only (everyone in it has sudo). Runs where those credentials are: on the person's own machine before `ready`, or on a control plane, as the person it acts for. |
| `ready` | context, instance, `{ pair, open }` | nothing | The sandbox is up: this machine's half. Never called on a control plane. `pair` says whether to introduce it to clients (a first boot, `--pair`, `sbx pair`); `open` is false with `--no-open`: print links instead of opening apps. |
| `info` | context, instance | `string[]` | Lines for `sbx up` to print. The network plugin's first line (the sandbox's URL) becomes the headline. |
| `watch` | context, instance | nothing | A look at a sandbox that is awake, with nobody asking: called for each running sandbox of the profile by whatever acts on its schedules (`sbx wake --due`, every minute), as the sandbox's maker where a control plane runs it. For what has to be read out of a sandbox before it sleeps by itself (the start plugin reads how its command ended). One cheap command when nothing has changed; what it notes in `ctx.state` is published with the sandbox. |
| `beforeSleep` | context, instance | nothing | Before the stop steps and the snapshot. Also before `sbx rm` of a sandbox that is awake. |
| `beforeRemove` | context, instance or `null` | a reason, or `null` | Return text to refuse `sbx rm` with (`--force` skips the question). `instance` is `null` when the sandbox is asleep. |
| `removed` | `SandboxContext` | nothing | The sandbox is gone, with its instance and its snapshots: delete what the plugin registered elsewhere. |
| `finish` | `ProfileContext` | nothing | Once per command, after its last lifecycle operation, even when it failed: flush anything batched. |

When a hook throws, rejects or fails, the message becomes `<plugin id>: <first line of the message>`,
and what happens next depends on the hook:

| Hooks | A failure |
| --- | --- |
| `sandbox`, `guest`, `beforeRemove` | stops the command with that message |
| `afterBoot`, `bring`, `admit`, `ready`, `watch`, `beforeSleep`, `removed`, `finish` | is printed as a warning; the command goes on |
| `doctor` | becomes a `fix` finding, `<plugin id>: check failed` |
| `info` | prints no lines for that plugin |
| `activity` | counts as `null` |
| a command's `run` | ends the command with the message as thrown, and exit status 1 |

### When they run

For every command that works on a profile (all but `ls` and `profile`), sbxctl first checks
that plugin ids are unique and that the provider has what each plugin `requires`, then calls `register`
on every plugin, in list order. Then:

```
sbx up NAME (new)        guest (planning)    a pre-flight on every plugin: fail here, before anything exists
                         sandbox, guest      the sandbox spec and the files and steps for this boot
                         image               the image is built and the instance created
                           … inside the sandbox: cleanups of plugins that are gone, boot steps, "ready", post steps
                         afterBoot           also when the boot failed
                         admit, ready        pair is true
                         info
sbx up NAME (asleep)     the same without the pre-flight and without image: the instance starts from the snapshot.
                         ready gets pair: false unless --pair
sbx up NAME (awake)      admit, ready (only with --pair), info
sbx pair NAME            admit, ready, with pair: true
sbx wake --due           (each sandbox whose time has come: as sbx up)  … watch, for each that is awake
sbx sleep NAME           beforeSleep  … stop steps, snapshot, stop
sbx rm NAME              beforeRemove (not with --force), beforeSleep (if awake)  … instance and snapshots deleted …  removed
sbx plan NAME            sandbox, guest (planning), image
sbx doctor               doctor
<a plugin's command>     its run
every one of these       finish, last
```

Hooks of one kind run in list order, the always-present `base` plugin first. Two things to know:

- **`guest` runs more than once.** For a new sandbox it is called with `planning: true` before the
  sandbox is recorded, and again for the real boot. `sbx plan` calls it too. So check `ctx.planning`
  before minting a key, calling an API that changes something, or writing state. During the pre-flight
  `ctx.state.get()` is `{}` and `set` does nothing.
- **`image` only reaches new sandboxes.** The image is built for a sandbox's first boot; later it wakes
  from its own snapshot. See [Image steps](#image-steps).

**A half on each person's machine.** A plugin of any kind may set something up on the machine of
whoever connects: T3's pairing, Rex.app's host list, browse's lending of a browser. That half is
`ready` (set it up), with what this machine has done in `ctx.local` (never shared), and `removed`
(take it away). `ready` runs on every `sbx up` and `sbx pair`, on the machine that runs it, also
for a sandbox someone else woke. So in a shared profile a teammate gets a sandbox into their own
apps with `sbx up NAME` or `sbx pair NAME`; nothing of it lives in the sandbox.

**With a control plane, the two halves run in two places.** A profile that is used through a
[control plane](../README.md#a-control-plane) is made, woken and removed by an `sbx` that runs where
its credentials are, as the person who signed in; their own machine has none of those credentials.
So a hook has to know which half it is:

```
on the person's machine          bring                what they bring: told to the control plane, or kept as a secret
on the control plane             everything `sbx up` does as far as afterBoot, then admit. Never ready, bootEvent or info
on the person's machine          ready, info          with an instance that reaches the sandbox through the control plane
```

There, `instance.exec` and `instance.connectToken` go through the control plane, a sidecar is not
reachable (`sidecarExec` is refused: it holds the credentials themselves), and
`ctx.provider.putSecret` keeps a secret only when it is the person's own: a name the plugin
declared in `registry.personSecrets` (a function from the person's account name to the secret's
name), or one under `p.<account>.`. With the one store of sandbox secrets
(`[sandbox_secrets] store`, [README](../README.md#sandbox-secrets-in-one-store)) the same calls
keep, look for and read the secret in the store, and the provider keeps none: write a plugin the
same way either way. `ctx.profile.secretStore` says that the profile has one, and
`ctx.provider.describeSecret(name)` whether one is kept and when it runs out (an `EXPIRES_AT` key in
it, an ISO time, which is not itself secret). On the control plane a hook finds out about the person it acts
for from `servedPerson()` (their key and git name, as their machine sent them) and `account()`,
never from the machine it runs on: `served()` says that it is a control plane's own. So: what
needs the profile's credentials goes in `admit`, what is this machine's goes in `ready`, and a
plugin that does both in `ready` works only without a control plane.

To say "my part of the sandbox is in use", write an [activity probe](#activity-probes): it runs inside
the sandbox, where the `sleep` plugin's watchdog reads it without the broker.

## Contributing to the sandbox

### Image steps

```ts
image: () => [{ id: "just", order: 55, commands: ["RUN curl -fsSL https://just.systems/install.sh | bash -s -- --to /usr/local/bin"] }],
```

An `ImageStep` is `{ id, order, commands }`, where `commands` are Dockerfile commands. All plugins' steps
are applied on top of the base image (`python:3.12-slim-trixie`) in ascending `order`, then by `id`, so
the build cache doesn't depend on the order of the plugin list. The built-in steps:

| order | id | what it adds |
| --- | --- | --- |
| 10 | base | git, curl, wget, jq, ripgrep, fd, build-essential, openssh-client, socat, sqlite3, tmux, and more |
| 12 | node | Node.js 24 |
| 14 | cli-tools | `gh`, the AWS CLI, `uv`, `bun` |
| 30 | tailscale | Tailscale |
| 40, 42, 44 | t3, codex, claude | the T3 server and the agents' CLIs (`npm i -g`) |
| 46 | opencode | OpenCode, from its GitHub release |
| 48 | antigravity | Google's Antigravity CLI, `agy`, by Google's install script |
| 50, 52 | lazyvim, rex | Neovim and lazygit, the Rex server |
| 60, 62 | aws-nss, docker | the AWS name-service module, Docker Engine |
| 90 | aws-edge-ca | the profile's edge CA certificate |

Providers build from a Dockerfile with no build context, so there is no `COPY`. For small text files,
`fileStep(id, order, files, then)` makes a step that writes them, followed by the commands in `then`:

```ts
import { fileStep } from "sbxctl"

image: () => [fileStep("mytool", 55, [{ path: "/opt/mytool/run.sh", content: script, mode: "755" }], ["RUN /opt/mytool/run.sh install"])],
```

**A sandbox's image is built once.** A sandbox that already exists when your plugin is enabled wakes
from a snapshot that doesn't have your layer. If the plugin should work there too, pair the image step
with a boot step that installs what is missing:

```ts
guest: () => ({
  steps: [{
    kind: "boot", order: 55, name: "just",
    script: `command -v just >/dev/null || { state "installing just"; curl -fsSL https://just.systems/install.sh | bash -s -- --to /usr/local/bin || echo "[sbx] warning: just did not install"; }\n`,
  }],
}),
```

The image layer then only makes first boots faster. Every built-in plugin that installs something works
this way, except Tailscale.

### The sandbox spec

`sandbox` returns part of the spec an instance is created with, on every wake. The parts are merged:

| Field | Merged how | Needs capability |
| --- | --- | --- |
| `env` | one object; on a clash the later plugin wins | |
| `egress` | appended. A rule is `{ domain, headers, secret? }`: set `headers` on HTTPS requests to `domain`. `$NAME` in a header value is a key of the provider secret `secret`. With the one store of sandbox secrets a rule with a secret is the edge's, which adds its headers itself. | `egress.headerInjection` (and `secrets`) |
| `sidecars` | appended. A sidecar is `{ name, image, command, env?, secrets?, identityToken?, memoryMiB, ports? }`: a container next to the sandbox, reachable from it by `name`, with an image of its own (`{ base, steps }`) and secrets only it sees (with the one store of sandbox secrets, only the edge is given any: it fetches them from the control plane, and another sidecar that names one is refused). Name the TCP `ports` the sandbox reaches it on: on exe.dev a sidecar is a VM of its own, and the provider carries the connections to those ports (it refuses a sidecar that names none). | `sidecars`; `sidecars.identity` for `identityToken` |
| `runtime` | `"vm"` wins over anything else | `runtime.vm` |
| `volumes` | appended. A mount is `{ name, mountPath, readOnly?, subPath? }`: a persistent volume of the provider's, by name, at an absolute path in the sandbox, optionally only one directory of it (`subPath: "users/ada"`). Two volumes at one path are refused, with both plugins named. | `volumes` |
| `ports`, `inboundCidrs` | appended: ports the provider publishes, and who may connect | `tunnels` |
| `outbound` | `{ only?, allow }`: `allow` lists are joined. With `only` from any plugin (the profile's `[egress] allow`), the sandbox reaches the `egress` rules' domains and the joined list, nothing else. A plugin whose own part needs a destination (a relay, a tunnel's addresses) lists it in `allow` without `only`: it counts only where something holds the sandbox to a list | `egress.allowlist` |

The spec never holds a credential. It is printed by `sbx plan --json`, values included, so `env` is for
settings and placeholders (`GH_TOKEN: "sbx-placeholder"`); the real value is added outside the sandbox by
an egress rule or a sidecar. sbxctl itself sets `GIT_TERMINAL_PROMPT=0`, `NODE_USE_SYSTEM_CA=1` and
`NODE_EXTRA_CA_CERTS`.

Nothing checks that a plugin returning egress rules declared the capability: without `requires`, the
profile is accepted and the provider fails later, when it creates the instance. Declare it.

A volume is kept at the provider under its name, outside every sandbox: it is in no snapshot, `sbx rm`
leaves it, and the next sandbox that asks for the same name finds what the last one wrote. The provider
makes it the first time it is asked for, and which kind of volume that is belongs to the provider (a
Modal Volume, a named Docker volume). What is in it is as trustworthy as everything that could write it,
which in a shared profile is every sandbox that mounts the same part: give each person a `subPath` of
their own (`account(ctx.sandbox.owner)`, as the cache plugin does), and never run anything from it.
`sbx plan` lists the mounts.

### Guest files and steps

`guest` returns what to put and run inside the sandbox for this boot:

| Field | |
| --- | --- |
| `env` | Settings for your steps. Name them `SBX_<PLUGIN>_<SETTING>`: all plugins share one namespace, and names starting with `SBX_` are also kept for scripts run later. |
| `secretEnv` | One-shot values for this boot only, such as an auth key. Must *not* be named `SBX_*`. |
| `files` | `{ path, content, mode? }`, written before the boot. The mode defaults to `"600"`. |
| `steps` | `{ kind, order?, name, script }`. See [Guest steps](#guest-steps). |

Two plugins providing the same path is an error, and so is providing one of sbxctl's own
(`/run/sbx/boot.sh`, `/run/sbx/stop.sh`, `/run/sbx/env`). Put your files under `/run/sbx/<plugin>/`.
Everything in `/run/sbx` is replaced on every boot and removed before the snapshot, so a step that needs
something to survive sleep writes it to `/var/lib/sbx` (or anywhere else on the filesystem).

## Guest steps

On every wake the broker uploads a small runner ([src/core/guest/runner.sh](../src/core/guest/runner.sh))
together with the steps of the profile's current plugins, and the runner is the instance's main process.
Because the steps are uploaded each time, changing a plugin changes existing sandboxes on their next
wake, with no image rebuild.

```
/run/sbx/env                    this boot's settings and one-shot values; read by the runner, then deleted
/run/sbx/boot.d/NN-<name>.sh    kind "boot"
/run/sbx/post.d/NN-<name>.sh    kind "post"
/run/sbx/stop.d/NN-<name>.sh    kind "stop"
/run/sbx/off.d/<name>.sh        kind "off"
/run/sbx/activity.d/<name>.sh   kind "activity"
/run/sbx/agents.json            the registry's agents, for steps that need them
```

| Kind | Runs | How | A failure |
| --- | --- | --- | --- |
| `boot` | on every wake, in order. The sandbox is "ready" after the last one. | *sourced* into the runner's shell | `fail "why"` ends the boot. Anything else is just output, and the boot goes on. |
| `post` | once the sandbox is ready, in order, one after another, in the background | `bash`, a process of its own | ignored: these can neither block nor fail the boot |
| `stop` | on `sbx sleep`, in order, before the snapshot (not on `sbx rm`) | `bash`, started fresh by the broker | ignored. All stop steps together have 180 seconds. |
| `off` | once, at the start of the first boot on which the plugin is no longer in the profile | `bash` | a warning |
| `activity` | whenever something asks what is in use: the sleep watchdog every minute, `sbx activity` | `bash`, with 20 seconds | counts as nothing to say |

`NN` is the step's `order` as two digits: a whole number from 0 to 99 (anything else is refused), 50
when left out. Steps with the same number run in name order. `off` and `activity` steps have no order. Use the plugin's id as the name of its steps, the `off` step above all:
its name is what the runner matches from boot to boot, and what it logs (`<name> is no longer enabled`).

### Activity probes

A sandbox sleeps when nothing in it is in use, and each plugin knows best what "in use" means for its
part. An `activity` step is a probe for that. It prints one of:

```
busy            in use right now
1764700000      the epoch second it was last used
                (nothing: can't tell)
```

and is reported under its own name. A probe that knows several things prints a line for each instead,
`<source> <busy|epoch>`, and if a source is a terminal it adds the device as a third word
(`pane:dev 1764700000 /dev/pts/3`), so that terminal isn't also listed as an anonymous `tty:3`.

```ts
guest: () => ({
  steps: [{
    kind: "activity",
    name: "jupyter",
    // In use while a kernel is busy; otherwise since the notebook server last logged something.
    script: `curl -sf localhost:8888/api/kernels | jq -e 'any(.[]; .execution_state == "busy")' >/dev/null && echo busy || stat -c %Y /var/log/jupyter.log`,
  }],
})
```

[src/core/guest/activity.sh](../src/core/guest/activity.sh) runs the probes and adds every terminal;
`sbx activity NAME` shows the result. A probe only reports. The rule (how long without use, which
sources to leave out) and acting on it belong to the [`sleep` plugin](../README.md#sleeping), which reads
the same report inside the sandbox. Keep probes quick and free of side effects: they run every minute.

### Ordering

The numbers the built-in plugins use, so you can place yours:

| `boot` | | what is true afterwards |
| --- | --- | --- |
| 10 | aws | AWS hostnames point at the edge sidecar |
| 20 | tailscale | the tailnet is up, and the registry's `forwards` are reachable |
| 21 | ssh | sshd and the relay are up; people's accounts are brought up to date (their `/run/sbx/person.d/*.sh` steps); the umask is 002 from here on, so that what later steps and their programs make in `/work` is open to people's accounts (group `sbx`) |
| 22 | cache | the cache volume has its directories; a repo that has a mirror there is cloned with it |
| 25 | tailscale-ssh | the second tailnet and its SSH aliases |
| 25, 26 | claude, codex | the agents' CLIs are installed and configured |
| 28 | antigravity | `agy` is installed, with the registered MCP servers; nobody is signed in by it |
| 29 | coauthors | its hooks, and the `git` that gives them to a commit by the shared account |
| 30 | docker | dockerd is running, and the containers from before the sleep |
| 60 | repos | the repos are cloned under `/work` (the `base` plugin's step) |
| 61 | image | in a sandbox made from a baked image, on its first boot: the repos that were in the image are at the heads of their branches |
| 70 | rex | the Rex server |
| 80 | t3 | the T3 server, which starts agents as it comes up |

So: something that needs the network goes after 20; something that needs the repos, after 60; something
an agent or T3 must find in place, before 65.

| `post` | | what it does |
| --- | --- | --- |
| 7 | cache-mirror | the repos' mirrors on the cache volume are made or fetched, in the background |
| 8 | lazyvim | Neovim, lazygit and your Neovim config; its plugins install in the background |
| 10 | setup | the profile's and the repos' setup scripts |
| 20 | welcome | first boot: runs the welcome script (built-in starter, trusted repo `.sbxctl/welcome.sh`, or custom `welcome.script`) with `/run/sbx/welcome-lib.sh` and `/run/sbx/welcome.d/*.sh` |
| 25 | t3-welcome | first boot: a T3 thread per agent |
| 30 | rex-panes | the repo panes |

| `stop` | | what it does |
| --- | --- | --- |
| 10 | t3 | stops the T3 server, so no thread is mid-write |
| 20 | rex-panes | Ctrl-C to what the repo panes run |
| 30 | rex | stops Rex, which saves its sessions |
| 40 | docker | stops the containers and dockerd |
| 45 | cache | hands what was written to the cache volume over to it (`sync`) |
| 50 | tailscale | logs every tailscaled out |

A stop step that needs the network goes before 50.

### Writing a boot step

A boot step is sourced, so it shares one shell with the runner and with every later step. That gives it
the helpers and the environment, and three rules:

- **Never `exit`.** It would end the instance's main process. End a fatal error with `fail "why"`.
- **Write `${VAR:-}` for anything that may be unset.** The runner runs with `set -u`, where an unset
  variable ends the shell.
- **Leave the shell as you found it**: `cd` in a subshell, and `unset` one-shot values once used.

The helpers:

| | |
| --- | --- |
| `state "text"` | Says what the boot is doing. `sbx up` prints each new state (`cloning`, `installing codex`, `starting-t3`). The runner sets `booting` and `ready` itself. |
| `fail "why"` | Sets the state to `failed: why` and stops there. `sbx up` ends with that and the tail of the boot log; the instance is left running for inspection. |
| `has_word "$LIST" WORD` | True when the space-separated list contains the word, e.g. `has_word "${SBX_AGENTS:-}" claude`. |

Most steps should not be fatal: if the sandbox is still useful without your plugin, print a warning
(`echo "[sbx] warning: …"`) and go on. Output goes to `/var/log/sbx-boot.log`, which `sbx logs NAME`
shows, with the time each step took (`[sbx] step dotfiles: 412 ms`).

`post`, `stop` and `off` steps are separate `bash` processes: they have no helpers, and they may `exit`.

### Environment

The runner exports everything in `/run/sbx/env` and then deletes the file: your `env`, every other
plugin's, and these from sbxctl itself:

| | |
| --- | --- |
| `SBX_NAME` | the sandbox's name |
| `SBX_REPO`, `SBX_BRANCH` | the main repo's URL and the branch asked for (may be empty) |
| `SBX_WORKDIR` | the main repo's directory, `/work/<repo>` |
| `SBX_AGENTS` | ids of the enabled agents, space-separated |
| `SBX_WELCOME`, `SBX_WELCOME_PROMPT` | the first-boot welcome: `1` or `0`, and its prompt |

Plugins add their own. The ones most useful to others are `SBX_NETWORK` (`tailscale` or `ssh`),
`SBX_REPO_DIRS` (every repo directory, space-separated), and `SBX_EDITOR_LABEL` and `SBX_EDITOR_COMMAND`
(the editor pane of the first-boot layout, set from the registry's `editor`).
Plugins can also drop shell helpers into `/run/sbx/welcome.d/<order>-<id>.sh` (sourced by
`/run/sbx/welcome-lib.sh` before any welcome script runs; Rex drops `10-rex.sh` and T3 drops `20-t3.sh`)
or append starter layouts to `registry.welcomeStarters`.
`sbx plan NAME --json | jq .guest.env` lists them all for a profile.

Who sees what:

- **Boot and off steps** see all of it. So do **post steps**, and every process a boot step starts.
- **Stop steps**, `sbx setup` and `sbx run` are started later by the broker and see only the sandbox's own
  environment. The `SBX_*` settings are saved in `/var/lib/sbx/sbx.env` for them:
  `[ -f /var/lib/sbx/sbx.env ] && { set -a; . /var/lib/sbx/sbx.env; set +a; }`.
- **One-shot values** (`secretEnv`) are in the shell like any other variable, which is why they can't be
  named `SBX_*` (they would be saved in the snapshot) and why the step that uses one must `unset` it:
  otherwise every process started after it, the terminals included, inherits it.

  ```sh
  tailscale up ${TS_AUTHKEY:+--auth-key="$TS_AUTHKEY"} … || fail "tailscale up"
  unset TS_AUTHKEY
  ```

Mint a one-shot value in `guest`, only when it is needed and never when `ctx.planning`. When planning, return a placeholder under the same name instead, so `sbx plan` can name what a boot would mint.

### Turning off

While a plugin is in the profile, each boot copies its `off` step into the snapshot
(`/var/lib/sbx/off.d/<name>.sh`). On a boot where the plugin sent none, the runner runs the saved copy
once, before the boot steps, and deletes it. Use it to undo what would otherwise linger and matter: a
config entry, something on `PATH`, a redirect. A plugin without an `off` step just stops being started.

## The registry

Plugins never import each other. What one offers another goes in `ctx.registry`, written in `register`
and read in any later hook:

| Field | Written by | Read by |
| --- | --- | --- |
| `sessionSources` | claude, codex, opencode, antigravity, t3 | sessions: each is `{ harness, command, restore? }`, a command that runs in the sandbox and prints the harness's sessions (see `SessionSource` in [src/core/knowledge.ts](../src/core/knowledge.ts)) |
| `agents` | claude, codex, antigravity, opencode | t3 (a T3 provider and a first-boot thread per agent), rex (a pane per agent in the first-boot layout). Also given to guest steps as `SBX_AGENTS` and `/run/sbx/agents.json`. |
| `network` | tailscale, ssh | t3 (the environment's label, the pairing link), rex, tailscale-ssh, codex-app. `{ kind, hostname(sandbox), url(sandbox, instance), portUrl(sandbox, instance, port), ssh?, clientUrl? }`. `ssh` is `{ host(sandbox), user, noWakeHost?(sandbox) }`: the name a person's ssh knows the sandbox by, and a second one whose connection never wakes it (a sleeping sandbox answers "asleep" and the connection fails), for an app that connects again by itself. The ssh network makes that one the first time it is asked for, so ask only when you use it. A network plugin also publishes the profile's `ports`: `publishedPorts(ctx.settings, ctx.sandbox.kind)` is the list for a sandbox. |
| `clientPorts` | t3, rex | ssh: each `{ name, port }` inside the sandbox is forwarded to a port of its own on each person's machine, found with `network.clientUrl(sandbox, name)` |
| `clientAddresses` | s3 | t3-link: each `{ name, url(sandbox, instance) }` is where any machine reaches one of the `clientPorts` besides the network (S3 Connect's tunnel to T3's server), in the order to try; `url` gives `undefined` while there is none. Unlike `network.clientUrl` it is no one machine's own, so a control plane can hand it out |
| `edge` | github (per person), a plugin of a service that trusts sandboxes | aws: more `domains` for the edge sidecar to route and mint certificates for, `hosts` for `/etc/hosts`, `secrets` (callbacks that name provider secrets the sidecar should have) and `exchanges` (services whose tokens the edge gets by token exchange, [below](#the-edge)) |
| `models` | models | claude (`anthropicBaseUrl`), codex (`openaiBaseUrl`) |
| `forwards` | models | tailscale: each `host:port` on the tailnet is made reachable inside the sandbox, at the same name |
| `editor` | lazyvim | rex: the editor pane of the first-boot layout (given to its steps as `SBX_EDITOR_LABEL` and `SBX_EDITOR_COMMAND`) |
| `mcpServers` | mcp, browse | claude, codex, antigravity, opencode: each writes them into its own configuration, for root and for every person. Also given to guest steps as `/run/sbx/mcp.json`. |
| `lends` | browse | ssh: what a person's own machine lends a sandbox, carried to a socket of that person's in it |

All `register` hooks have run before any other hook, so reading the registry in `sandbox`, `guest` or
`ready` doesn't depend on the order of the plugin list. Reading it inside `register` does.

A new agent is a harness plugin: it installs a CLI and announces it:

```ts
export const myagent = (): SandboxPlugin => ({
  id: "myagent",
  kind: "harness",
  register: (ctx) => {
    ctx.registry.agents.push({ id: "myagent", name: "My Agent", command: "myagent" })
  },
  // image and guest: install the CLI, as in "Image steps" above
})
```

`id` is also the label of its Rex pane. `command` starts it interactively; the first-boot layout appends
the welcome prompt as one quoted argument. An agent names no client. T3 knows which of its providers runs
`claude`, `codex`, `antigravity` and `opencode` by those ids, enables it and starts a first-boot thread with the agent's `model`; for
an agent of your own that one of T3's providers can run, say which: `t3({ providers: { myagent: "opencode" } })`.
An agent T3 has no provider for is still an agent everywhere else (its Rex pane, `SBX_AGENTS`).

An agent that sbx gives no credentials, because a person signs in to it themselves inside the sandbox,
says `signIn: true` (antigravity does). T3 still enables its provider, and starts no first-boot thread with
it: nobody has signed in yet, so the thread could only fail.

### Sessions

A harness says where its sessions are, and knows nothing of where they are kept:

```ts
register: (ctx) => {
  ctx.registry.sessionSources.push({ harness: "myagent", command: "python3 /run/sbx/sessions.d/myagent.py" })
},
guest: () => ({ files: [{ path: "/run/sbx/sessions.d/myagent.py", content: script }] }),
```

The command runs in the sandbox as root. It reads `{ "<id>": "<updatedAt>" }` on stdin, the sessions
already stored, and prints one JSON object per line for each that is new or changed: `id`, `title`,
`updatedAt`, `transcript` (text a person would read), and `createdAt` and `cwd` when it knows them.
`src/plugins/codex/guest/sessions.py` is one.

A harness that can take a session back also prints `native`, its own record of the session as text, and
names a second command, `restore`, which reads `{ "id", "cwd", "native" }` on stdin, puts the session
where the harness finds it and prints how to go on (`src/plugins/claude/guest/sessions-restore.py`).

The `sessions` plugin runs every source and writes the profile's knowledge store, which is not a plugin:
like a secret provider it is one object a profile has (`KnowledgeStore`: `list`, `get`, `put`; built in,
`localStore`, `s3Store` and `modalVolumeStore`), handed to the plugins that keep things in it. Its layout
(`v1/repos/<owner>/<name>/people/<person>/<folder>/…`, in [src/core/knowledge.ts](../src/core/knowledge.ts))
is what another plugin with a folder of its own writes next to `sessions/`.

### The edge

The aws plugin's edge sidecar holds what the sandbox must not: it routes the domains plugins name
(`ctx.registry.edge.domains`, minting certificates for them with the profile's edge CA) and adds
credentials on the way out. A service that can trust a sandbox's identity needs no secret at all:
push an `EdgeExchange` and the edge gets the service's own short-lived token for each sandbox.

```ts
import { definePlugin, type EdgeExchange } from "sbxctl"

export const acme = () =>
  definePlugin({
    id: "acme",
    kind: "credential",
    requires: ["sidecars"],
    register: (ctx) => {
      const exchange: EdgeExchange = {
        id: "acme",                                       // unique in the profile
        domains: ["api.acme.example"],                    // hosts, or parent domains
        tokenEndpoint: "https://auth.acme.example/token", // RFC 8693, https
        audience: "https://auth.acme.example",            // the identity token's aud
        // header: "Authorization", format: "Bearer {token}"   (the defaults)
        // resource: "acme",           sent as RFC 8693's `resource`: which of its tokens
        // basicUser: "x-access-token" for a service that takes the token as a Basic password too
      }
      ctx.registry.edge.exchanges.push(exchange)
    },
    // The sandbox's programs send a placeholder: the edge replaces it.
    sandbox: () => ({ env: { ACME_TOKEN: "sbx-placeholder" } }),
  })
```

What the edge does for it, on every boot:

1. It asks the control plane for the sandbox's identity token: `POST <sandbox_url>/v1/sandbox/identity-token`
   with `{ "audience": "..." }` and `Authorization: Bearer $SBX_EDGE_TOKEN`, a token for this sandbox and
   boot whose `use` is `"edge"`. Only the edge has it; the sandbox's own token (`/run/sbx/token`) is
   refused there, and the edge's is refused everywhere else. The answer is `{ "token", "expires_in": 300 }`:
   a JWT signed with EdDSA by the control plane, `iss` the control plane's issuer, `sub`
   `sbx:<person>:<profile>/<sandbox>` (the sandbox's maker: a sandbox acts as its maker only, since
   everyone in it has sudo and nothing there tells people apart), `aud` the exchange's audience, and `sbx_person`, `sbx_profile`, `sbx_sandbox`,
   `sbx_boot`, and `sbx_emails`: every email the person signs in to the control plane with, as its team
   has them (`sbx team ls`), lowercased. A service can require that whoever trusts the subject signed in with one of them. The service checks it with `<issuer>/.well-known/openid-configuration` and
   `/.well-known/jwks.json`.

   A sandbox made for a delegator (a service the profile trusts with `[auth.delegators.NAME]`, which
   submitted the work with a caller token signed with its key) is no person's: its maker's token says
   so instead. `sub` is `sbx:@<delegator>:<on behalf of>:<profile>/<sandbox>`, where `<on behalf of>`
   is the `sub` of the delegator's caller token (whom it acts for, as it signed), `sbx_delegator` and
   `sbx_on_behalf_of` say the same apart, `sbx_emails` is `[]`, and `sbx_access` is `"read"` when the
   work's context asked for reading only (`access`, or a service's own `<name>_access`, = `"read"`). No
   person's name begins with `@`, so no person's sandbox has such a subject. The control plane alone
   says a sandbox is a delegator's, keeps that with the sandbox, and gives it to every child spawned
   from it. Such a sandbox has that identity and no other: an edge token naming anyone else gets
   none (403), so code in it can never act as a person; nor does one whose stored delegation can't
   be read. The control plane signs an identity only for a person it still lets use the profile, and
   a delegated sandbox's only while its delegator is still trusted. A delegator's caller acts only on the sandboxes made for its delegation (same
   delegator, same behalf): any other is refused, 403 where the control plane answers itself, and a
   delegated token whose sub can't be carried is refused outright.
2. It posts that to `tokenEndpoint` as a form: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
   `subject_token=<jwt>`, `subject_token_type=urn:ietf:params:oauth:token-type:jwt` (and `resource`, when
   the exchange names one), and keeps the `access_token` it gets, in memory only, for its `expires_in`.
   A refusal (a 4xx, its `error` and `error_description`) is what the sandbox's request is answered
   with, 403; another failure, 503.
3. Every request to the exchange's domains leaves with `header` set to `format` (`{token}` replaced),
   whatever the sandbox put there, unless it holds a placeholder (an unsigned JWT, `<b64>.<b64>.placeholder`)
   naming anyone but the maker in its `sbx_person`: that is refused (403), saying a sandbox acts as its
   maker only and to use a sandbox of their own. A refusal from the control plane or the service is
   remembered for 45 seconds, so every request doesn't ask again. The token is got again in the background at 80% of its life, and at
   once when the service answers 401 to one the edge attached; then the request goes once more if its
   body was at most 1 MiB (or it had none). Redirects are never followed, and no token is logged.

   With `basicUser` (the header is then Authorization), the token goes only on a request whose
   Authorization holds a placeholder: an unsigned JWT one, or the github plugin's `sbx-gh-<account>`
   (as a Basic password or user, or as the token), which names its person the same way. One sent as
   Basic leaves as Basic base64(`<basicUser>:<token>`), one sent with another scheme (`token`,
   `Bearer`) keeps it; a request with no placeholder goes as it was. That is how the github plugin's
   `broker` gets git and gh their maker's token from an identity broker.

   `personOnly: true` says the token is a person's own: a sandbox made for a delegator (which acts as
   no person) is not given the exchange at all. After a 401 the token is got again at most once every
   30 seconds, not while a refusal is remembered, and a token the same as the refused one is not sent
   again. On Nitro, an exchange with `resource` or `basicUser` goes only to a node proxy that says it
   handles them (`features` in `/admin/health`): one with an older image is refused, with that said.

The edge starts on it when the sandbox boots, so the first request finds a token waiting. An exchange
needs a control plane (the profile's sandboxes are made by `sbx serve`, or `[control] sandbox_url` says
where they reach one); without one the sandbox is refused, with that said. Its domains go into the
edge CA's name constraints only when the CA is made: on a profile whose CA predates the plugin, run
`sbx init --rotate-ca` (sandboxes pick the new CA up on their next wake). On the provider `nitro` the
edge is the node's shared proxy, not a sidecar: it does the same, for every sandbox on the node.

A profile can name an exchange without a plugin, in its configuration. Neither needs `[aws]`: a
profile without it gets an edge with no AWS access at all (no role, no keys, no AWS domains, nothing
re-signed), there only for its exchanges, on a provider with sidecars (Modal) or on Nitro's node
proxy; Docker has no edge.

```toml
[profiles.P.edge.exchanges.acme]
domains = ["api.acme.example"]
token_endpoint = "https://auth.acme.example/token"
audience = "https://auth.acme.example"
# header = "Authorization", format = "Bearer {token}"   (the defaults)
# resource = "acme", basic_user = "x-access-token"        (see above)
```

### MCP servers

A plugin that brings a tool for the agents registers its MCP server; it doesn't need to know which
agents the profile has, or where each keeps its configuration:

```ts
register: (ctx) => {
  ctx.registry.mcpServers.push({ name: "mytool", command: "/usr/local/bin/mytool", args: ["mcp"] })
  // or an HTTP server: { name: "mytool", url: "https://mcp.example.com/mcp" }
},
```

Names are unique in a profile (lowercase letters, digits, dashes, underscores); two plugins that
register the same one are refused. The entry is the same for every account and never holds a
credential: what differs per person is for the server's command to find out when it runs (`id -un`),
and a token an HTTP server needs is added by an egress rule of the plugin's own (`sandbox: () => ({
egress: [{ domain, headers, secret }] })`), as the `mcp` plugin does.

A harness plugin is the other half. It reads `/run/sbx/mcp.json` in a script of its own, run by its
boot step for root and by its `/run/sbx/person.d/<id>.sh` for each person, and takes out the servers
it wrote on an earlier boot that are no longer registered while leaving the ones people added
themselves: `src/plugins/claude/guest/mcp.sh` (antigravity's is like it) and `src/plugins/codex/guest/mcp.sh` are the two ways
to keep track (a list of names next to a JSON config; a marked block in a TOML one).

### Lends

A lend is something on a person's own machine that a sandbox may use while that person is connected:
their browser. The plugin registers it; the network carries it.

```ts
ctx.registry.lends.push({
  name: "mything",
  // On the person's machine, before anything is started: is it lent to this sandbox?
  offered: (sctx) => mine(sctx) && isSetUp(),
  // In the background process that carries lends: serve it on loopback, say where.
  open: async (sctx, instance, log) => {
    const server = startMyProxy()
    return { port: server.port, close: () => server.stop() }
  },
})
```

Inside the sandbox it is a socket per person, `lendSocket("mything", account)`
(`/run/sbx-lend/mything/<account>.sock`), there only while that person's machine is connected. The
plugin's own command in the sandbox connects to the socket of whoever runs it;
`src/plugins/browse/guest/browse.py` is the example, including what to say when nobody is connected.

Three things to keep in mind:

- What is served on the person's loopback should be a proxy of the plugin's own, not the thing
  itself: it is where a token the sandbox must not have is added, and where what a sandbox may ask
  is narrowed down.
- Sockets, like accounts, say whose a thing is; they don't keep people apart, since everyone in a
  sandbox may use sudo. Default `offered` to the sandboxes the person made, and let them say
  otherwise.
- A network that can't carry lends has no `network.relend`. A plugin that depends on one says
  `needs: ["lends"]`, and such a profile is refused. Call `relend(sandbox)` after what you offer a sandbox changed;
  `network.lending()` names the sandboxes that lends are carried to right now, which is worth
  showing the person whose machine it is.
- The network keeps a lend connected for as long as the sandbox is awake, also across a machine
  that was offline for a while, so `open` runs once and what it serves must outlive connections.

## Capabilities and `requires`

Providers differ, and a plugin says which differences it can't live with:

| Capability | What the provider can do | Modal | local Docker |
| --- | --- | --- | --- |
| `snapshots` | filesystem snapshots (sleep and wake) | yes | yes |
| `egress.headerInjection` | set request headers from a secret, outside the sandbox | yes | no |
| `secrets` | named secrets stored with the provider | yes | no |
| `sidecars` | containers next to the sandbox, reachable by name, with their own secrets | yes | no |
| `sidecars.identity` | a sidecar gets an OIDC identity token of its own | yes | no |
| `runtime.vm` | a full VM with its own kernel | yes | no |
| `tunnels` | provider-managed public HTTPS to a port | yes | no |
| `egress.allowlist` | hold a sandbox to a list of destinations, refusing the rest outside it | yes | no |
| `images` | images built ahead of a sandbox, each of which any number of sandboxes start from | yes | yes |
| `volumes` | persistent named volumes mounted into sandboxes | yes | yes |

```ts
requires: ["egress.headerInjection", "secrets"],
```

A profile whose provider lacks one is refused as soon as it is used, with the plugin named:

```
profile local: the github plugin needs "egress.headerInjection", which the docker provider doesn't have
```

A missing capability is a refusal, never a quiet downgrade. If your plugin has a weaker way of working
(a token inside the sandbox, say), make that an explicit option rather than a fallback, and compute
`requires` from the options, as the built-in ones do: `aws` needs `sidecars.identity` only with a role,
`codex` needs header injection only with an API key. For something optional, look at
`ctx.provider.capabilities.has("…")` inside a hook instead.

### What a plugin needs from the network

Networks differ too, and `needs` is the same promise about them: the profile is refused, with the
plugin named, when its network doesn't offer what the plugin lists, or when it has no network.

| `needs` | What the network does | ssh | tailscale | How a network offers it |
| --- | --- | --- | --- | --- |
| `"ssh"` | people reach the sandbox over ssh, each in an account of their own, by a name their machine's ssh knows | yes | no | `network.ssh` |
| `"lends"` | carries what people's machines [lend](#lends) the sandbox | yes | no | `network.relend` |
| `"forwards"` | the sandbox joins a private network, where the registry's `forwards` are reached | no | yes | `network.forwards: true` |

```ts
needs: ["lends"],
```

```
profile work: the browse plugin needs a network that carries what people's machines lend ("lends"). The tailscale network doesn't offer that; the ssh network does
```

It is checked once every plugin has registered, so the order of a profile's plugins doesn't matter. A
network plugin doesn't list what it offers: it offers a feature by putting what stands for it in the
`NetworkInfo` it registers, so it can't promise one it doesn't have. Compute `needs` from the options
where only part of a plugin depends on the network: `models` needs `"forwards"` only when it is given
tailnet addresses to forward.

## Plugin state

`ctx.state` is a JSON object of the plugin's own, per sandbox, kept in sbxctl's state database on the
broker host and deleted with the sandbox:

```ts
afterBoot: async (ctx, instance) => {
  const id = (await instance.exec("cat /var/lib/sbx/beacon-id 2>/dev/null")).stdout.trim()
  if (id) ctx.state.set({ machineId: id })     // merged into what is there
},
removed: (ctx) => {
  const id = ctx.state.get().machineId         // values are unknown: check their type
  if (typeof id === "string") { /* unregister it */ }
},
```

Use it for what the broker must remember about something the plugin registered outside the sandbox: the
tailscale plugin keeps the device's node id there, so it can delete the device on `sbx rm`. What only
matters inside the sandbox belongs in its filesystem (`/var/lib/sbx`), which the snapshot keeps.

In a shared profile a sandbox is used from several machines, and `ctx.state` travels with it: whoever
removes the sandbox finds the node id there, whoever made it. What is a fact about one machine goes in
`ctx.local` instead, which has the same `get()` and `set(patch)` and never leaves the machine. The T3
plugin keeps there whether this machine's desktop app was paired with the sandbox.

Don't keep per-profile data in the closure of your factory function. In `sbxctl.config.ts` one plugin
object listed in `defaults.plugins` serves every profile, and `sbx ls` works through several profiles in
one process. Compute what depends on the profile from `ctx` inside the hook.

## Plugin commands

```ts
commands: [
  {
    name: "secret acme",
    summary: "store the Acme API token (on stdin)",
    options: { check: { type: "boolean", description: "only say whether a token is stored" } },
    run: async (ctx, { values }) => {
      if (values.check) return (await ctx.provider.hasSecret(secret)) ? 0 : 1
      const token = (await Bun.stdin.text()).trim()
      if (!token) throw new Error("no token on stdin")
      await ctx.provider.putSecret(secret, { ACME_TOKEN: token })
      ctx.say(`stored the token as ${ctx.provider.description} secret ${secret}`)
    },
  },
],
```

- A command runs in a profile (`sbx secret acme -p work`) and gets its `ProfileContext`. It exists only in
  profiles that have the plugin.
- `name` may be several words. The built-in commands win over a plugin's of the same name, and between
  plugins the longest match wins.
- An external plugin's commands (one loaded from a `source`, below: not one sbxctl ships) are under
  `sbx external`, never at the top. Name them as above, without that word: sbxctl puts it before
  each name when it loads the plugin, so `name: "acme auth"` is run as `sbx external acme auth`, is
  listed by `sbx external` and `sbx commands` as `external acme auth` (with `"external": true` in
  `--json`), and is the operation `external_acme_auth` of a control plane's API and MCP server. The
  commands its `ui.actions` name get the word too. Start the name with the plugin's own id, so
  that two external plugins don't want the same one. `sbx acme auth` is refused, saying where it is.
- `positionals` is the usage line of its arguments (`NAME`, `[REPO]`, `FILES...`); `positionalsAbout` says what each is, by that name, for an MCP client of a control plane.
- `options` are those of `node:util`'s `parseArgs` (`type: "string" | "boolean"`, `short`, `multiple`);
  an option that isn't declared is an error. `run` gets `{ values, positionals }`.
- Return a number to set the exit status; throw to fail with a message.
- `remote: true` says the command needs the profile's credentials and nothing of the machine it is
  typed on (holding room on a cluster, building an image). For a profile with a
  [control plane](../README.md#a-control-plane) the control plane runs it, and what it prints is shown
  here. A command without it runs on the person's machine, also then: with `ctx.open(name, { wake,
  admit })` it reaches a sandbox through the control plane (`admit`: and has the person let in, for a
  command that then enters it).
  A plugin the control plane runs from its own `[plugins]` is never loaded on the person's machine:
  its commands, `remote` or not, go to the control plane under `sbx external` (`sbx external acme
  auth --stdin -p work`, with its options and stdin), which runs them there. Nothing else typed on
  the person's machine is sent there for a plugin to answer: a command sbx does not know is unknown.
- `ctx.person` is who runs the command, as their account name: on a control plane, the person
  signed in (the control plane's own user is not anyone's).
- `ctx.readStdin()` is what the command was given on stdin. Use it, not `Bun.stdin`: on a control
  plane a command runs inside its process, and its stdin is what the person's machine sent. `sbx …
  --stdin` sends this machine's stdin with a command that goes to the control plane (a token piped in).
- `sbx commands` lists the profile's plugin commands with their `summary`, `positionals` and
  options, for people and, as `--json`, for coding agents. So the `summary` is how an agent learns the
  command exists: say in it what the command does and where its input comes from ("on stdin").
- Agents run plugin commands too, without a terminal to answer in. Never prompt: read input from
  stdin or an option, and fail with a message that says what was missing. Print a result to stdout
  and progress with `ctx.say` (stderr); where the result is something to read, take a `json` option
  and print one JSON document.

A command's context has three things beyond the profile's, for a command that works on images or
needs a sandbox of its own:

- `ctx.imageSpec()` is the profile's image as it is built from sbxctl's base: every plugin's layers.
- `ctx.buildImage(spec)` builds an image now and returns what the provider calls it.
- `ctx.scratch({ image, repo?, branch? }, use)` makes a sandbox that is nobody's and is thrown
  away. It is created as any sandbox of the profile is, from `image`. Inside it run the steps of
  `base` (the repos, the setup scripts), of the credential plugins and of your plugin, and no
  others: no account, no network identity, no agent, no app, and no machine is introduced to it.
  `use(ctx, instance)` is handed it once it is ready, which is before its setup scripts have
  finished. When `use` returns, a snapshot is taken and the sandbox is removed, also when
  something failed. In it `ctx.sandbox.scratch` is true, which is how your `guest` hook knows to
  give it other steps.

The last two are refused, saying so, where the provider lacks the capability `images`.
`src/plugins/image` is built on these and on `startFrom`.

This is where setup belongs: storing a secret with the provider, creating a role, generating a
certificate. Pair each with a `doctor` finding whose `fix` names the command, so `sbx doctor` leads people
to it:

```ts
doctor: async (ctx) =>
  (await ctx.provider.hasSecret(secret))
    ? [{ level: "ok", label: "Acme API token" }]
    : [{ level: "fix", label: "Acme API token", fix: `sbx secret acme ${ctx.profile.flags}   (token on stdin)` }],
```

### A profile with several providers

A profile can have more than one sandbox provider (`[modal]` and `[nitro]`; in code, `providers: [...]`
next to `provider`), and each sandbox stays on the one it was made on. A plugin never has to know. Every
hook and every command runs with the context of one provider: the one the sandbox is on, or for a
command that is about no sandbox, the profile's own or the one `--provider` names. So `ctx.provider` is
always the right one, and a secret a plugin stores is stored with it. Three things follow:

- Don't branch on `ctx.provider.name`. Ask for what you need with `requires`, or look at
  `ctx.provider.capabilities`.
- Write `ctx.profile.flags` where a message names the command to run, so that it reaches the same
  provider again (`-p work --provider nitro`).
- Keep a file that mirrors something of the provider's under `ctx.profile.providerDir`, not `dir`.

A command is about a sandbox when its first argument names one of the profile's (`sbx ssh api`): it
then runs on that sandbox's provider without being told.

## Checking a service's webhooks

[Webhooks](../README.md#webhooks) arrive at the control plane, which keeps them, answers, and does what
they ask as whoever made them. A plugin adds one thing: how a service shows that a request is its own.
Most sign the body with HMAC-SHA256, which `hmacVerifier` does:

```ts
import { defineConfig, hmacVerifier, modal, webhooks } from "sbxctl"

const acme = hmacVerifier({
  id: "acme",                       // sbx webhook add NAME --verify acme ...
  name: "Acme",
  setup: "In Acme: Settings, Hooks. Paste the address and the secret.",
  header: "X-Acme-Signature",
  prefix: "v1=",
  event: ({ headers }) => headers.get("x-acme-event") ?? undefined,
  delivery: ({ headers }) => headers.get("x-acme-delivery") ?? undefined,
})

export default defineConfig({
  profiles: {
    work: { provider: modal({ profile: "acme" }), plugins: [webhooks({ verifiers: [acme] })] },
  },
})
```

`sbx webhook test NAME --event EVENT` then sends one as Acme would. For that say how `event` and `delivery`
are told: `say: (event, delivery) => ({ headers: { "x-acme-event": event, "x-acme-delivery": delivery } })`.

The other options of `hmacVerifier`:

| | |
| --- | --- |
| `encoding` | `"hex"` (the default) or `"base64"` |
| `timed` | the service signs a time too: `{ read(headers), before(timestamp), write(signature, timestamp), unit?, maxAgeSeconds? }`. `unit` is `"s"`, epoch seconds (the default), or `"ms"`. An older request (300 seconds, or `maxAgeSeconds`) is refused, and one as far ahead |
| `secretFrom` | `"service"` when it makes the secret itself. The person gives it with `sbx webhook change NAME --secret-stdin` |
| `reply` | the answer to a handshake or a ping, once the signature is right; `undefined` for anything else. A service that shakes hands before the person has given its secret is refused then: say in `setup` to have it try again after |
| `refuse` | why a request is refused although its signature is right, or `undefined` |
| `events` | some of its events, and what each is for: people and agents see them in `sbx webhook ls --services` |

A service that sends `X-Pagey-Signature: t=<seconds>,s=<hex>`, over `<seconds>.<body>`:

```ts
export const pagey = hmacVerifier({
  id: "pagey",
  name: "Pagey",
  setup: "In Pagey: Integrations, Add. Paste the address, then bring its secret back here.",
  header: "X-Pagey-Signature",
  secretFrom: "service",
  timed: {
    read: (headers) => {
      const found = /^t=(\d+),s=([0-9a-f]+)$/.exec(headers.get("x-pagey-signature") ?? "")
      return found ? { timestamp: found[1]!, signature: found[2]! } : undefined
    },
    before: (timestamp) => `${timestamp}.`,
    write: (signature, timestamp) => ({ "x-pagey-signature": `t=${timestamp},s=${signature}` }),
  },
  event: ({ body }) => (body as { event?: { kind?: string } }).event?.kind,
  delivery: ({ body }) => (body as { event?: { id?: string } }).event?.id,
  say: (kind, id) => ({ body: { event: { kind, id } } }),
  reply: ({ body }) => ((body as { type?: string }).type === "handshake" ? { token: (body as { token?: string }).token } : undefined),
})
```

**In a plugin you share** it is a field. Three files, and nothing to install:

```ts
// index.ts. `kind` is "tool" when a plugin only brings a service.
import type { SandboxPlugin } from "sbxctl"
import { pagey } from "./pagey.ts"
export const pager = (): SandboxPlugin => ({ id: "pager", kind: "tool", webhookVerifiers: [pagey] })
```

```toml
# sbx-plugin.toml
id = "pager"
version = "1.0.0"
description = "Webhooks from Pagey"
entry = "index.ts"
```

```toml
# a person's config.toml, in a profile that works already
[profiles.work.webhooks]      # built in, so a section of its own: not plugins.webhooks
enabled = true

[profiles.work.plugins.pager]
source = "/path/to/pager"     # a directory, or a git URL
```

A plugin that brings a service does not turn webhooks on. Two plugins that bring the same `id` are
refused; one given to `webhooks()` takes a built-in's place.

**Test it** with `checkWebhook`, which makes of a request what the control plane does (this one does need
`sbxctl`: `bun add -d sbxctl typescript @types/bun`, or a link to a checkout in `node_modules`):

```ts
import { expect, test } from "bun:test"
import { checkWebhook } from "sbxctl"
import { pagey } from "./pagey.ts"

const now = Date.now()
const sent = pagey.send!({ secret: "s".repeat(16), header: "", event: "alert", delivery: "7", body: {}, now })
test("its own request passes; a changed body, another secret, an old one and none do not", async () => {
  expect(await checkWebhook(pagey, { secret: "s".repeat(16), ...sent, now })).toEqual({ ok: true, event: "alert", delivery: "7" })
  for (const wrong of [{ raw: `${sent.raw} ` }, { secret: "t".repeat(16) }, { now: now + 301_000 }, { headers: {} }])
    expect((await checkWebhook(pagey, { secret: "s".repeat(16), ...sent, now, ...wrong })).ok).toBe(false)
})
```

Sign one request with the service's own tool or its documentation's example too: `send` and `verify` are both
yours, and can be wrong together.

**Any other scheme** is a `WebhookVerifier` written out:

```ts
interface WebhookVerifier {
  id: string; name: string; setup: string
  secretFrom?: "sbx" | "service"; newSecret?: () => string
  takesHeader?: boolean                       // the webhook may name the header (--header)
  events?: Record<string, string>
  verify(request: { secret; header; headers: Headers; raw: Buffer; body: unknown; now: number /* epoch ms */ }):
    | { ok: false; why: string }              // refused, 401. `why` is shown to whoever sent it: nothing secret
    | { ok: true; event?: string; delivery?: string; reply?: object }   // with `reply`: answered with it, and nothing done
  send?(request: { secret; header; event; delivery; body; now }): { headers; raw: string }
}
```

`verify` runs on the control plane for a request from anyone on the internet, and may be async. Look at
nothing in the body before the signature is right, compare with `sameSecret(given, right)` and never `===`,
and do nothing else: no request, no write. One that throws refuses, and what it threw is only in the
log. `secret` is never empty. `delivery` is what makes one sent twice acted on once: without it each is new.
That stops a service's own retries (the last 200 deliveries are remembered, for two weeks); it stops someone who
caught a request only when the delivery's id or a time is signed with the body.

## Walk-through: the dotfiles plugin

[examples/plugin-dotfiles/index.ts](../examples/plugin-dotfiles/index.ts) puts your dotfiles in every
sandbox. It is 46 lines and written as a third party would write it: it imports only a type from
`sbxctl`.

```ts
import type { SandboxPlugin } from "sbxctl"

export interface DotfilesOptions {
  /** "owner/name" on GitHub, or a git URL. */
  readonly repo: string
  /** A script in the repo to run after cloning or updating. */
  readonly install?: string
}
```

**The options** are what a profile says about it: `dotfiles({ repo: "you/dotfiles", install: "install.sh" })`.

```ts
const boot = `# Your dotfiles: cloned on the first boot, updated on later ones, then their install script.
if [ -d /root/.dotfiles/.git ]; then
  git -C /root/.dotfiles pull --quiet --ff-only || echo "[sbx] warning: dotfiles did not update"
else
  git clone --quiet "$SBX_DOTFILES_REPO" /root/.dotfiles || echo "[sbx] warning: could not clone $SBX_DOTFILES_REPO"
fi
if [ -n "$SBX_DOTFILES_INSTALL" ] && [ -f "/root/.dotfiles/$SBX_DOTFILES_INSTALL" ]; then
  (cd /root/.dotfiles && bash "./$SBX_DOTFILES_INSTALL") || echo "[sbx] warning: the dotfiles install script failed"
fi
`
```

**The boot step** is the whole feature. Reading it against the rules above:

- It is safe to run on every boot: clone if the directory isn't there, otherwise pull. `/root/.dotfiles`
  is in the snapshot, so only the first boot clones.
- Nothing in it is fatal. Each thing that can go wrong prints a warning and the boot goes on: a sandbox
  without your dotfiles is still a sandbox.
- It never calls `exit`, and it runs the install script in a subshell, so the runner's working directory
  is untouched.
- It reads its settings from `SBX_DOTFILES_*`, which the plugin always sets, so plain `$VAR` is safe here.

```ts
export const dotfiles = (options: DotfilesOptions): SandboxPlugin => ({
  id: "dotfiles",
  kind: "tool",
  guest: () => ({
    env: {
      SBX_DOTFILES_REPO: options.repo.includes("://") ? options.repo : `https://github.com/${options.repo}`,
      SBX_DOTFILES_INSTALL: options.install ?? "",
    },
    steps: [
      // After the repos are cloned (60), before agents and services start.
      { kind: "boot", order: 62, name: "dotfiles", script: boot },
      { kind: "off", name: "dotfiles", script: "rm -rf /root/.dotfiles\n" },
    ],
  }),
})
```

**The plugin** has one hook, `guest`, and it is pure: no minting, no API calls, so it needs no
`ctx.planning` check.

- `env` carries the options into the sandbox, under the plugin's own prefix. The step never has the
  options spliced into its text, so there is no quoting to get wrong.
- The boot step is at 62: after the network (20) and the repos (60), before the agents (65, 66), Rex (70)
  and T3 (80), so a shell or agent that starts later finds the dotfiles in place.
- The `off` step removes the clone on the first boot after you take the plugin out of the profile.
- There is no `image` hook, so the plugin works the same on new and existing sandboxes, and no
  `requires`, so it runs on any provider, local Docker included.
- The clone is over HTTPS. In a profile with the github plugin the provider adds your token to that
  request outside the sandbox, so a private dotfiles repo works with no credential inside.

Try it:

```sh
mkdir -p ~/.config/sbx/plugins && cp -R examples/plugin-dotfiles ~/.config/sbx/plugins/dotfiles
# in ~/.config/sbx/sbxctl.config.ts:
#   import { dotfiles } from "./plugins/dotfiles/index.ts"
#   … plugins: [ …, dotfiles({ repo: "you/dotfiles" }) ]
sbx plan demo                     # boot steps: … 60-repos 62-dotfiles 65-claude …
sbx plan demo --json | jq '.guest.env | with_entries(select(.key | startswith("SBX_DOTFILES")))'
```

After the next `sbx up` of a sandbox in that profile, `sbx logs NAME` shows `[sbx] step dotfiles: … ms`.
Take the plugin out again, and the following wake logs `[sbx] dotfiles is no longer enabled; cleaning up`.

Where it could go next: a `doctor` hook that checks the repo exists; an `image` step for a tool the
install script needs (with a boot step that installs it when missing); a `"post"` step instead of `"boot"`
if the install script is slow and nothing needs it before the sandbox is ready.

## Using a plugin

External plugins can be used directly from `config.toml` via a source link (like Python packages) **or** from `sbxctl.config.ts`.

### From `config.toml` (no code config needed)

Add a plugin by its source link with `sbx plugin add`:

```sh
sbx plugin add https://github.com/you/sbxctl-plugin-dotfiles#v1 --options '{ repo = "you/dotfiles", install = "install.sh" }'
sbx plugin add ./examples/plugin-dotfiles --options '{ repo = "you/dotfiles" }'
sbx plugin ls
sbx plugin update
sbx plugin rm dotfiles
```

Or declare it directly in `config.toml` under `[profiles.<name>.plugins.<plugin>]` (or `[defaults.plugins.<plugin>]` for every profile):

```toml
[profiles.work.plugins.dotfiles]
source = "https://github.com/you/sbxctl-plugin-dotfiles#v1.0.0"
# optional:
# enabled = true                # false disables one inherited from [defaults.plugins]
# path = "packages/dotfiles"    # subdirectory or entry file inside the source package
# export = "dotfiles"           # named export to call (auto-detected if omitted)

[profiles.work.plugins.dotfiles.options]
repo = "you/dotfiles"
install = "install.sh"

# Shorthand when no options are needed (and `motd = false` in a profile turns it off):
[defaults.plugins]
motd = "https://github.com/acme/sbx-plugin-motd#v1"
```

Supported `source` link formats:

- **Git repository**: `https://github.com/org/repo`, `https://github.com/org/repo#v1`, Python-style `git+https://github.com/org/repo.git@v1#subdirectory=plugins/foo`, GitHub browser links (`https://github.com/org/repo/tree/main/plugins/foo`), `github:org/repo#ref`, `org/repo#ref`, `git@github.com:org/repo.git`
- **npm package**: `npm:sbxctl-plugin-mytool@^1.0.0`, `@acme/sbx-plugin`, or bare package name `sbxctl-plugin-mytool`
- **Tarball URL**: `https://example.com/my-plugin.tar.gz` or `.tgz`
- **Local directory**: `./plugins/dotfiles`, `../my-plugin`, `/abs/path/to/plugin`, `~/plugins/foo`, `file:///abs/path` (loaded directly from disk, like an editable install)

#### Required `sbx-plugin.toml` manifest

Every external plugin package (git repo/subdirectory, npm package, tarball, or local directory) must ship an `sbx-plugin.toml` manifest at its package root (see [examples/plugin-dotfiles/sbx-plugin.toml](../examples/plugin-dotfiles/sbx-plugin.toml)):

```toml
# Required:
id = "dotfiles"                  # must match the returned SandboxPlugin.id
version = "0.1.0"                # semver version
description = "Clone a dotfiles repository into each sandbox and run its install script on boot"
entry = "index.ts"               # relative path to the module inside the plugin directory

# Optional:
export = "dotfiles"              # named export to call (default: auto-detected)
sbxctl = ">=0.5.0"               # semver range checked against the running sbxctl version
homepage = "https://github.com/you/sbxctl-plugin-dotfiles"
author = "You"
```

Remote packages are cached under `<stateDir>/plugins` (`SBX_PLUGINS_DIR` overrides), with their own `package.json` dependencies installed automatically if present. Exports are resolved from `[plugins.NAME] export`, then `sbx-plugin.toml` `export`, then auto-detected (`default`, `<id>`, `<name>`, camelCase, `plugin`, or the sole exported factory/`SandboxPlugin`).

#### Policy and locking (`[plugin_policy]`)

Teams and profile authors can disable external plugins altogether or restrict where they may come from using `[plugin_policy]` — and lock those fields with `locked` so personal settings cannot loosen them:

```toml
[defaults]
locked = ["plugin_policy.*"]

[defaults.plugin_policy]
enabled = true                                    # false disables all external plugins without fetching or running them
allow_domains = ["github.com", "*.acme.com"]      # ["*"] (default) allows all; add "local" for local dirs, "npm" for npm; [] blocks all
allow_plugins = [                                 # optional: when non-empty, ONLY these exact { name, source } entries are allowed
  { name = "dotfiles", source = "https://github.com/acme/sbx-dotfiles#v1.0.0" },
]
```

On a control plane, `[plugin_policy]` is config-file-only and cannot be changed from a remote sign-in. `[plugins.*]` can be configured per profile on the control plane (on stored profiles by the profile's maker or an admin via `sbx profile add`/`set`/`unset`, or on file-defined profiles by an admin as team settings), subject to the profile's `[plugin_policy]` and any `locked` rules (such as `locked = ["plugins.*"]`). `plugins` is stripped from client configs handed over by `GET /v1/config`; external plugins always run on the control plane itself (`sbx plugin ls` forwards there to inspect them, and `sbx external` lists their commands, which `sbx external NAME ...` runs there). In a repo's `.sbxctl/config.toml`, setting `[plugin_policy]` pins trust to the exact config.

### From `sbxctl.config.ts`

```ts
import { defineConfig, dockerLocal } from "sbxctl"
import { dotfiles } from "./plugins/dotfiles/index.ts"   // a file next to the config
import { mytool } from "sbxctl-plugin-mytool"            // an npm package

export default defineConfig({
  profiles: {
    local: { provider: dockerLocal(), plugins: [dotfiles({ repo: "you/dotfiles" }), mytool()] },
  },
})
```

- **A local file** is imported by its path relative to the config. It needs no `package.json`.
- **An npm package** is installed next to the config: `cd ~/.config/sbx && bun add sbxctl-plugin-mytool`.
- Either way (in `config.toml` or `sbxctl.config.ts`), `import … from "sbxctl"` inside the plugin resolves to the sbxctl that is running, so a
  plugin package must not list `sbxctl` in its `dependencies`. Bun runs TypeScript directly, so a package
  can ship its `.ts` source.
- Falsy entries in `plugins` are skipped, so `condition && mytool()` works.

The public API is what [src/index.ts](../src/index.ts) exports: `defineConfig`, `definePlugin`,
`fileStep`, every type of the plugin contract, the built-in plugins and providers, and what a provider
needs (`SandboxProvider`, `SbxError`, `NameInUse`).

Keep step scripts in their own `.sh` files if you like; Bun imports them as text, which is what the
built-in plugins do:

```ts
import boot from "./boot.sh" with { type: "text" }
```

## Testing a plugin

**Call the hooks.** A plugin is a plain object, so a test calls a hook with a context that has only what
the hook reads:

```ts
// index.test.ts, run with `bun test`
import { expect, test } from "bun:test"
import type { GuestContribution, SandboxContext } from "sbxctl"
import { dotfiles } from "./index.ts"

/** Enough of a context for the hooks under test; add fields as your plugin reads them. */
const context = (over: Partial<SandboxContext> = {}) =>
  ({
    profile: { name: "work", dir: "/tmp/profiles/work" },
    registry: { agents: [], forwards: [], panes: [] },
    sandbox: { name: "api", repo: null, branch: null, workdir: "/work/work", repos: [], firstBoot: true },
    state: { get: () => ({}), set: () => {} },
    planning: false,
    say: () => {},
    ...over,
  }) as SandboxContext

test("a short repo name becomes a GitHub URL", async () => {
  const guest = (await dotfiles({ repo: "you/dotfiles" }).guest!(context())) as GuestContribution
  expect(guest.env).toEqual({ SBX_DOTFILES_REPO: "https://github.com/you/dotfiles", SBX_DOTFILES_INSTALL: "" })
  expect(guest.steps!.map((s) => [s.kind, s.name, s.order])).toEqual([["boot", "dotfiles", 62], ["off", "dotfiles", undefined]])
})
```

A hook that runs commands in the sandbox gets a fake instance the same way:
`{ id: "sb-1", exec: async (command) => ({ code: 0, stdout: "…", stderr: "" }), tunnelUrl: async () => "", connectToken: …, sidecarExec: … }`.
The imports from `sbxctl` here are types only, so the test runs without sbxctl installed. For the types
themselves, link a checkout into your package (`bun link` in the sbxctl checkout, then `bun link sbxctl`
in yours). sbxctl ships its TypeScript source, so your `tsconfig.json` must allow `.ts` import paths for `tsc` to
read it.

```json
{
  "compilerOptions": {
    "module": "ESNext", "moduleResolution": "bundler", "allowImportingTsExtensions": true,
    "noEmit": true, "strict": true, "skipLibCheck": true, "types": ["bun"], "lib": ["ESNext"]
  },
  "include": ["*.ts"]
}
```

**Look at the plan.** `sbx plan NAME -p PROFILE` shows what a profile's plugins add up to, without
creating or minting anything: your image steps in the image line, your steps in their place among the
others, your environment names. `--json` has the image commands, the environment values and the list of
uploaded files; it works for a name that doesn't exist yet.

**Run it on local Docker.** A profile with `provider: dockerLocal()` boots a real sandbox as a container
on your machine, with no account and no cost, which is the quick way to see a boot step run:

```sh
export SBX_CONFIG_DIR=/tmp/sbx-try/config SBX_STATE_DIR=/tmp/sbx-try/state   # away from your real setup
sbx up try && sbx logs try        # the boot log, with your step's output and time
sbx sleep try && sbx up try       # your stop step, then a boot from the snapshot
sbx rm try
```

Plugins that `require` capabilities Docker doesn't have can't be tried this way; they need Modal.
[TESTING.md](../TESTING.md#without-a-cloud-account) has the full walk-through.

sbxctl's own tests go one step further and run the whole lifecycle against an in-memory provider
([test/fake-provider.ts](../test/fake-provider.ts)). That is for plugins developed inside the sbxctl
repository; it is not part of the public API.

## Writing a provider

A provider is the one service in a profile that owns compute. Anything that can build an image from a
Dockerfile, start a container from it, run commands in it and snapshot its filesystem can be one.
[src/providers/docker/index.ts](../src/providers/docker/index.ts) is the short one to read (about a
hundred lines); [src/providers/modal/index.ts](../src/providers/modal/index.ts) uses every capability;
[src/providers/exe/index.ts](../src/providers/exe/index.ts) is one for a platform of lasting VMs, where
an instance is its own snapshot and most capabilities are built from other things;
[src/providers/nitro/index.ts](../src/providers/nitro/index.ts) is one that runs on something a person
sets up first (a cluster): it makes only what belongs to one sandbox, and says in `sbx doctor` what of the setup is missing.
The contract is [src/core/provider.ts](../src/core/provider.ts).

Unlike a plugin, a provider is written with Effect: a factory returns a `ProviderDefinition`, whose
`layer` provides the `SandboxProvider` service.

```ts
import { Effect, Layer } from "effect"
import { NameInUse, SandboxProvider, SbxError, type Capability, type ProviderDefinition, type ProviderInstance } from "sbxctl"

export const myCloud = (options: { region?: string } = {}): ProviderDefinition => {
  const capabilities: ReadonlySet<Capability> = new Set(["snapshots"])
  const no = (what: string) => Effect.fail(new SbxError({ message: `the mycloud provider has no ${what}` }))

  const wrap = (id: string): ProviderInstance => ({
    id,
    exec: (command, opts) => /* run `bash -c command` with opts.stdin; resolve to { code, stdout, stderr } */,
    alive: /* is it still running? */,
    snapshot: /* snapshot the filesystem; resolve to the snapshot's id */,
    terminate: /* stop and delete it */,
    tunnelUrl: () => no("public tunnels"),
    connectToken: () => no("connect tokens"),
    sidecarExec: () => no("sidecars"),
  })

  const layer = Layer.succeed(SandboxProvider, {
    name: "mycloud",
    description: `My Cloud ${options.region ?? ""}`,   // for people: shown by profile ls, doctor, plan
    app: "sbx",
    capabilities,
    check: /* do the credentials work? */,
    create: (request, { announceBuild }) => /* see below */,
    find: (id) => /* the running instance with that id, or null */,
    deleteSnapshot: (id) => /* … */,
    exitSnapshot: (id) => Effect.succeed({ none: "mycloud keeps nothing of a stopped instance" }),
    discardExitSnapshot: () => Effect.void,
    // With the capability "volumes": mount request.spec.volumes in `create`, making one that is missing.
    hasSecret: () => Effect.succeed(false),
    putSecret: () => no("secrets"),
    readSecret: () => no("secrets"),
    identity: () => no("sidecar identity"),
  })
  return { kind: "provider", name: "mycloud", description: `My Cloud ${options.region ?? ""}`, layer }
}
```

What the engine expects of each part, with how the Docker provider does it:

| | Contract | Docker provider |
| --- | --- | --- |
| `create(request)` | Start an instance named `request.name` (`sbx-<sandbox>`) from `request.image`: either `{ spec }`, an image to build, or `{ snapshot }`, an id your `snapshot` returned. Run `request.command` as its main process, with `request.spec.env`, `cpu`, `memoryMiB`, `timeoutSeconds`. | `docker run -d --name … --cpus … --memory … -e … IMAGE COMMAND` |
| building an image | `FROM spec.base`, then each step's commands, the steps sorted by `order` and then by `id`. Cache it: every sandbox of a profile asks for the same one. Call `announceBuild` when a build will take a while. | A Dockerfile on stdin (`docker build -`), tagged with a hash of its text; built only when that tag is missing |
| a name still in use | Fail with `NameInUse`. A wake right after a sleep can come before the previous instance has gone; the engine retries every 3 seconds for 2 minutes. | A running container of that name is `NameInUse`; a stopped leftover is removed |
| what it can't honour | Fail with an `SbxError`, don't ignore it. | Refuses a spec with egress rules or sidecars |
| `exec` | `bash -c` as root, with `stdin` and a timeout. A non-zero exit is a result, not a failure. The engine uploads each boot's files through `exec("bash -s", { stdin })`, so stdin must work. | `docker exec -i` |
| `alive`, `find(id)` | Whether it still runs. `find` resolves to `null` for one that doesn't: that is how the engine notices an instance that stopped by itself. Fail when you can't tell (no connection, "too many requests"): `null` is never a guess. | `docker inspect`, where only "no such object" means gone |
| `snapshot` | The whole filesystem, kept until `deleteSnapshot`. A sandbox's installs, repos and device identities live there. | `docker commit`, plus a tag so `docker image prune` leaves it alone |
| `terminate` | Stop it and free the name. | `docker rm -f` |
| `buildImage(spec)` (optional) | With the capability `images`: build an image now, start nothing from it, and return what you call it. Two promises go with it. A spec may then name such an image, or a snapshot your `snapshot` returned, as `spec.prebuilt`: start from that in place of `spec.base`, with the steps on top. And any number of sandboxes can be started from one, which stays as it was. Where a snapshot is one sandbox's own VM (exe.dev), leave both out. | The same build as for `create`; a commit is named by its tag |
| `destroy` (optional) | Stop it and keep nothing of it. Only where the snapshot of an instance is the instance itself (exe.dev: a paused VM): there `terminate` leaves that VM, which is right for a sleep and wrong for `sbx rm`. The engine uses it for a removal, and `terminate` where there is none. | Not there |
| `doctor` (optional) | What `sbx doctor` says about the provider beyond its credentials: one finding per piece of a setup it uses and never makes itself (AWS Nitro: the cluster, its namespace and classes), with what to do about a missing one. Asked once `check` has passed. | Not set: `check` is all |
| `lifetimeLimit` (optional) | `false` when an instance runs until it is stopped and `timeoutSeconds` limits nothing (exe.dev). Sandboxes then don't put themselves to sleep ahead of a limit. | Not set: there is one |
| `exitSnapshot(id)` | Every provider has it: it is what lets a sandbox put itself to sleep. The snapshot an instance left when its main process ended (it put itself to sleep, or hit your lifetime limit), kept like one from `snapshot`, or `{ none: why }`. Fail while it is still being written; the engine asks again. | A container whose main process ended is still there, stopped: `docker commit` it, then `docker rm` |
| `discardExitSnapshot(id)` | Delete the exit snapshot of an instance the engine snapshotted itself and then terminated, if your platform made one anyway. | Nothing to do: `terminate` removed the container |
| `capabilities` | Only what really works. Plugins that need more are then refused by name. Where a shared profile keeps its sandboxes is not the provider's: that is a [state provider](#writing-a-state-provider), so any provider can be shared. | `snapshots` |
| secrets, `identity`, `tunnelUrl`, `connectToken`, `sidecarExec` | Needed for the capabilities `secrets`, `sidecars.identity`, `tunnels`, `connectTokens`, `sidecars`. Without them, fail with an `SbxError` (`hasSecret` can just say no). | Not there |
| `connectToken` | `{ url, token, header? }`: the client sends `Bearer <token>` in `header` (default `Authorization`). What it verified about the client (`metadata`) reaches the server inside in a header of the proxy's; name it in the instance's environment as `SBX_CONNECT_METADATA_HEADER` unless it is `X-Verified-User-Data`. | Not there |
| a sidecar | Reachable from the sandbox by its `name`, with `secrets` in its environment only. With `identityToken`, its OIDC token is in the file `SBX_IDENTITY_TOKEN_FILE` names, kept fresh (or in Modal's own variables). A provider whose sidecars are not on the sandbox's network carries the connections to the `ports` the sidecar names, and refuses one that names none. | Not there |

Things to know:

- **The main process is sbxctl's.** `request.command` waits for the broker to upload the boot files and
  then runs the runner. The provider only starts it and keeps the instance alive while it runs.
- **Messages are for the person at the terminal.** An `SbxError`'s message is printed as it is, without a
  stack: say what failed and what to do.
- **`description` and `name` exist without connecting**, on the `ProviderDefinition`, so `sbx profile ls`
  can show them without credentials. Connect inside the layer (see how the Modal provider opens and closes
  its client there).
- **The image must be able to run the runner**: `bash`, `base64` and the usual coreutils, which the base
  image has.
- **A provider can add commands**: `commands` on the `ProviderDefinition`, written as a
  [plugin's commands](#plugin-commands) are. They are for what only this provider can do, and no
  plugin could ask of every provider: the nitro provider's `sbx reserve` holds nodes on its cluster
  ahead of time. They are listed with the profile's other commands, run on this provider (and
  refuse another `--provider`), and get the same context, under the provider's name. Leave them
  out of a profile that did not ask for them, as nitro does unless `reserve` says how much.
- **Use it** from `sbxctl.config.ts`: `provider: myCloud({ region: "…" })`. `config.toml` profiles are
  always Modal.
- **Effect** is imported by the provider itself, so a provider outside the sbxctl repository needs
  `effect` installed next to the config, at the version in sbxctl's `package.json`. Both built-in
  providers live in `src/providers/`.

To test one, run the lifecycle by hand on a scratch config (`SBX_CONFIG_DIR`, `SBX_STATE_DIR`):
`sbx doctor`, `sbx up`, `sbx run`, `sbx sleep`, `sbx up` again, `sbx rm`, and a wake immediately after a
sleep, which is where `NameInUse` matters.

## Writing a secret provider

A sandbox provider needs credentials of its own (Modal's token, exe.dev's key), and a team keeps those
somewhere everyone already signs in to. A secret provider is that place, as sbxctl sees it: given a
secret's name, it answers with the secret's fields. The contract is
[src/core/secrets.ts](../src/core/secrets.ts), and the two built-in ones are about forty lines each:
[src/secrets/aws.ts](../src/secrets/aws.ts) and [src/secrets/onepassword.ts](../src/secrets/onepassword.ts).

```ts
import type { SecretProvider } from "sbxctl"

/** HashiCorp Vault's KV store, read with its CLI. */
export const vault = (options: { mount: string }): SecretProvider => ({
  kind: "secrets",
  name: "vault",
  description: `Vault (${options.mount})`,
  read: async (secret) => {
    const out = Bun.spawnSync(["vault", "kv", "get", "-format=json", `-mount=${options.mount}`, secret])
    if (out.exitCode !== 0) throw new Error(`${out.stderr.toString().trim().split("\n").pop()}. Sign in first: vault login`)
    return JSON.parse(out.stdout.toString()).data.data
  },
})
```

A sandbox provider is handed one secret of it, in a profile written as code:

```ts
provider: modal({ secret: { from: vault({ mount: "team" }), name: "sbx/modal" } })
```

Things to know:

- **A secret is a name and a few fields of text.** Which fields is the sandbox provider's to say: Modal
  wants `token_id` and `token_secret`, exe.dev wants `ssh_key`. Answer with every field the secret has;
  what is missing is reported for you, with the secret and the provider named.
- **`read` may ask the person** to sign in or to approve, and may take a while. It runs when a command
  first needs the sandbox provider, and at most once per command for a secret.
- **Throw an `Error` whose message says what is wrong and what to do.** It is shown after what the secret
  was wanted for: `could not read the Modal token from secret sbx/modal in Vault (team): … Sign in first: vault login`.
- **`description` exists without connecting**, so `sbx profile show` can say where a profile's
  credentials come from without reading anything.
- **Nothing is kept on disk** by sbxctl itself. If the store is slow or asks a person every time, keeping
  what was read is the secret provider's own decision to make and to explain: `onePassword` keeps it for
  `keepHours` in a file only the person can read, because 1Password asks for approval. A provider that
  keeps something has a `forget(secret)` too, which sbxctl calls when what the secret held was refused
  where it is used, so that a rotated token is read anew.
- **In `config.toml`** a profile chooses between the built-in ones with `[secrets] provider`. One of your
  own is for `sbxctl.config.ts`.
- To have a sandbox provider of your own take a secret, give it an option of the type `SecretRef` and
  read it with `secretFields(ref, "the Acme token", ["token"])`, inside its layer, when first needed.

## Writing a state provider

A shared profile keeps its sandboxes in a store everyone who uses it can reach, apart from the sandbox
provider: that store is its state provider, and a profile with one is shared. It is a small key-value
store with five calls. The contract is [src/core/state-provider.ts](../src/core/state-provider.ts); the
built-in ones are [src/state/aws.ts](../src/state/aws.ts) (a DynamoDB table),
[src/state/cloudflare.ts](../src/state/cloudflare.ts) (a D1 database) and
[src/state/file.ts](../src/state/file.ts) (a SQLite file, for one machine).

```ts
import type { StateProvider } from "sbxctl"

/** A table in the team's Postgres, through a small HTTP service of its own. */
export const ourStore = (options: { url: string; token: string }): StateProvider => {
  const call = async (body: object) => {
    const response = await fetch(options.url, { method: "POST", headers: { authorization: `Bearer ${options.token}` }, body: JSON.stringify(body) })
    if (!response.ok) throw new Error(`the store answered ${response.status}. Is ${options.url} up?`)
    return response.json()
  }
  return {
    kind: "state",
    name: "ours",
    description: `our store at ${options.url}`,
    list: (prefix) => call({ op: "list", prefix }),        // [{ key, value }]
    get: (key) => call({ op: "get", key }),                // the value, or null
    put: (key, value, opts) => call({ op: "put", key, value, ...opts }), // ifAbsent, ifValueEquals; whether it wrote
    delete: (key) => call({ op: "delete", key }),
    setup: async () => ({ made: false, said: "the service makes its table itself" }),
  }
}
```

A profile written as code is given one with `state: ourStore({ … })`.

Things to know:

- **Two promises it must keep.** A read sees every write made before it, from anyone: no copy that lags.
  And `put` with `ifAbsent` writes only when the key isn't there, at once for everyone, and says whether
  it wrote. sbxctl's locks, which serve two people who wake one sandbox one after the other, are made of
  that. Workers KV, S3 without conditional writes, and anything eventually consistent are not enough.
- **`put` with `ifValueEquals` writes only when the key holds exactly that text**, at once for everyone, and
  says whether it wrote; a key that isn't there is not written. `sbx ls` writes entries nobody touched for
  two days again, at most 32 each time and 8 at once, each only if it is still what was read. A store that passes the
  condition over still works, but such a write can then undo what a teammate did in that moment: bring back
  a sandbox they removed, or put one they woke back to asleep. Give values back as they were written,
  character for character: one that was parsed and written out anew (a `jsonb` column) never matches, and
  its entry is not renewed.
- **Keys and values are short texts**: `sandbox/<name>`, `lock/<name>` and `gone/<name>`, each a JSON
  document of a few kilobytes. `list("")` is every key; `list("sandbox/")` the ones that start so.
- **Throw an `Error` whose message says what is wrong and what to do.** It is shown with `description` in
  front: `DynamoDB table sbx-state (us-west-2): there is no table … Make it once …: sbx state setup`.
- **Answer or fail, in seconds.** Give every call over a network a time limit (`AbortSignal.timeout(4_000)`):
  one that never settles keeps a command waiting for as long.
- **`transactWrite` is optional**: several writes at once, all or none, among them a `check`, which writes
  nothing and holds the others to what a key has. Without it they are made one after the other.
- **`setup` makes the store**, as someone allowed to, and leaves one that is there alone. It is what
  `sbx state setup` runs; nothing else calls it, so the other four never make anything.
- **Its own credentials** come from the person's sign-in (AWS) or from the profile's
  [secret provider](#writing-a-secret-provider) (Cloudflare's token, given as a `SecretRef` and read with
  `secretFields` when first needed), never from the sandbox provider's account.
- **A store may lose entries.** A machine that finds one of its own sandboxes missing puts it back, so a
  store that drops what nobody touched for a week, or a new store a profile moved to, loses nothing a
  machine has a copy of.
- **In `config.toml`** a profile chooses between the built-in ones with `[state] provider`. One of your own,
  and the SQLite file, are for `sbxctl.config.ts`.

## Writing a cron provider

A sandbox that is asleep cannot wake itself, so a [scheduled wake](../README.md#scheduled-wakes) needs
something that is always on to run `sbx wake --due` every minute. Any machine's own cron can; a cron
provider is that, set up by sbx, somewhere no person has to keep running. The contract is
[src/core/cron-provider.ts](../src/core/cron-provider.ts); the built-in one is
[src/cron/modal.ts](../src/cron/modal.ts), a Modal function on a schedule.

It decides nothing about sandboxes. Which are due, waking them, marking a schedule as acted on and
noting the run where `sbx cron status` reads it are all in that one command (`wakeDue` in
[src/core/engine.ts](../src/core/engine.ts)). A provider has three things to do:

```ts
import type { CronJob, CronProvider } from "sbxctl"

/** A scheduled job on the team's own always-on host, set up over ssh. */
export const hostCron = (options: { host: string }): CronProvider => ({
  kind: "cron",
  name: "host",
  description: `cron on ${options.host}`,
  setup: async (job: CronJob, say) => {
    // job.files: the profile's configuration, by path under a root you choose.
    // job.env: what sbx needs to find it there, with $ROOT for that root.
    // job.args: what follows `sbx` on the line to run every minute.
    // job.sbxctl: which sbxctl to run: this checkout's sources, or a release by its version.
    say(`copying the configuration to ${options.host}`)
    // ... put the files there, install that sbxctl, write the cron line ...
    return { said: `cron on ${options.host} runs \`sbx ${job.args.join(" ")}\` every minute` }
  },
  status: async () => ({ deployed: true, said: `cron on ${options.host} is installed` }),
  remove: async () => ({ removed: true, said: `removed the cron line on ${options.host}` }),
})
```

```ts
profiles: { work: { provider: modal({ ... }), state: awsState({ table: "sbx-state" }), cron: hostCron({ host: "always-on" }) } }
```

Rules it has to keep:

- **It is handed no credential, and takes none from the machine that sets it up.** `job.files` is
  configuration: names of secrets, never their values. What it signs in with where it runs is its own to
  say (the Modal one takes an AWS role with its own identity, `roleArn`, and a secret of its own,
  `secret`).
- **It runs the command as it is given, once a minute, and lets its exit status show.** A run that
  fails has to be visible where the provider's own logs are; sbx notes each run that got as far as the
  state provider, and `sbx doctor` says when none did in the last five minutes.
- **`setup` brings one that is there up to date.** People run it again after the profile's config
  changed, and it has to leave exactly one job behind.
- **Overlapping runs are fine.** A wake can take longer than a minute; sbx's own lock on the sandbox
  keeps two runs from waking it twice.

It wakes as a person called `cron` (`SBX_USER` in `job.env`), who is nobody's maker: a sandbox it wakes
keeps its maker's GitHub sign-in, model proxy and OpenCode providers (`makersOwn` in
[src/core/shared.ts](../src/core/shared.ts)). A plugin whose options are a person's own, and only for
the sandboxes that person makes, uses the same: `makersOwn(ctx, "key", mine)` in its `sandbox` or
`guest` hook gives `mine` in the maker's hands and what the maker's last wake kept in anyone else's.

## Writing an auth provider

A [control plane](../README.md#a-control-plane) runs sbx's commands for people who hold no
credentials of the profile's, so it has to know who each of them is and whether they may. That is
the profile's auth provider: `auth: oidc({ ... })`, `[auth]` in a `config.toml`. The contract is
[src/core/auth.ts](../src/core/auth.ts); the built-in one is [src/auth/oidc.ts](../src/auth/oidc.ts),
any OpenID Connect issuer.

```ts
import { personOf, type AuthProvider } from "sbxctl"

/** People as a company's own directory knows them, by a token that directory hands out. */
export const directory = (options: { url: string; allow: string[] }): AuthProvider => ({
  kind: "auth",
  name: "directory",
  description: `the directory at ${options.url}`,
  // What a client needs to get a token by itself. `sbx login` knows "oidc" (a device code at
  // the issuer); for another kind, people give sbx a token: `sbx login --token-stdin`, SBX_TOKEN.
  signIn: () => ({ kind: "directory", issuer: options.url, clientId: "sbx", scopes: [] }),
  verify: async (token) => {
    const who = await lookUp(options.url, token) // throws, in words for the person, when it is nobody's
    if (!options.allow.includes(who.email)) throw new Error(`${who.email} may not use this profile`)
    return { subject: who.id, email: who.email, person: personOf(who.email), admin: who.isAdmin }
  },
})
```

Rules it has to keep:

- **`verify` takes nothing on trust.** A token is someone's only when it was made for this profile's
  control plane: the OpenID Connect one takes the issuer's ID token made out to its own client, and
  never an access token alone, which another client of the same issuer could have been given.
- **Who may use the profile is not the issuer's to say.** An issuer signs in anyone it knows. The
  built-in provider is given the control plane's people (`sbx team`) and whom the profile is open to
  (`access.people`), and refuses everyone else, in words that tell them who to ask. One of your own
  has its own list, as `allow` here.
- **`person` is a name an account in a sandbox can have** (lowercase letters, digits, dashes and
  underscores; not `root`): it is what `SBX_USER` is for every command the control plane runs for
  them, their account inside sandboxes, and the owner of what they make. `personOf(email)` makes
  one from what stands before the `@`, and refuses an email that gives none.
- **`admin` is for what is the team's**: a provider secret that is not a person's own. Nothing
  else is asked of it: anyone who may use the profile may wake, enter and remove its sandboxes, as
  in a shared profile.
- **A control plane has one sign-in.** `sbx serve` refuses to start when the profiles it would
  serve to other machines say different things in `signIn()`.
