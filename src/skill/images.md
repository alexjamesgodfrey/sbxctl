# sbx: faster new sandboxes

What a new sandbox spends its time on, and the three ways to spend less: a prebuilt image, a cache, and room held ahead on AWS. Each costs something, and each is the person's decision. Read `sbx skill show` first: its rules hold here too.

## Where the time goes

What a new sandbox spends its time on, in order: the image (built once per profile, then reused,
so only the very first is slow), the clone of its repos, and the setup scripts. `sbx logs NAME` on
a sandbox that was slow shows each step's time (`[sbx] step …: N ms`), and `sbx inspect NAME
--json` when its setup finished. When every new sandbox is slow, not only the first, it is the
clone or the setup scripts, never the image.

## A prebuilt image

This is the `image` plugin, off unless a profile turns it on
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

## A cache

A new sandbox downloads its packages and clones its repos anew. A profile can keep both in a
cache that outlives sandboxes, `[cache]`, off unless turned on (`cache.enabled`): `sbx skill show
config` says what it keeps and what it costs. On Modal the first installs in a new sandbox are
slower with it than without, so say that before turning it on for speed.

## Many sandboxes at once, on AWS Nitro

When the person is about to make a batch of sandboxes
and does not want each to wait for a node, room can be held first: `sbx reserve --count N --wait
-p work` (or `sbx reserve --count N --warm --wait -p work` to pre-boot standby Nitro microVMs on
profiles using `[nitro] disk = "ephemeral"`, so both `firstBoot` and wakes claim a ready microVM
in ~1–2s), then the `sbx up`s, then `sbx reserve rm ID -p work` for what is left. Add `--no-scale`
to fill only spare headroom already available on Ready nodes without triggering Karpenter to launch
new nodes (useful for opportunistic warm pools; returns `0` slots when nodes are full). Pass
`--key KEY` to `sbx reserve` to hold an isolated pool for a run: a keyed pool requires `sbx up
--reserve-key KEY` to claim a warm standby microVM or schedule onto a held node, so unkeyed sandboxes
and sandboxes with other keys cannot claim or preempt/reclaim it. Without `--key`, any unkeyed
sandbox can take a slot's place, and if a cold unkeyed sandbox needs room for a different image or
shape, the control plane may cleanly reclaim an unclaimed unkeyed warm standby pod rather than
keeping claimed sandboxes preemptible. `sbx reserve` is always on the profile's nitro provider,
also when that is not the profile's default: it needs no `--provider`. When the profile uses a
control plane, `sbx reserve` (along with `sbx reserve ls`, `sbx reserve rm`, `sbx image build`, and
`sbx image bake`) forwards through the control plane automatically; otherwise it needs the person's
AWS sign-in first (`sbx doctor -p work --provider nitro --json` says, and whether the cluster's
setup allows held room).

It is only there in a profile that says how much may be held: `nitro.reserve`, the most
sandboxes' worth of room held at once by everyone in the profile together, 0 unless set. At 0
`sbx reserve` exits 2 and says that it is off; a `--count` beyond what is left of it is refused.
Turning it on is the person's decision, as holding room is: it costs what the nodes cost for as
long as it is held. "Make them start fast" is not that decision: say what holding room does and
costs, and ask. Do not hold room for one sandbox, or without being asked.
`sbx reserve ls --json` says what is held (`held` of `max`) and how much of it is `ready`.
