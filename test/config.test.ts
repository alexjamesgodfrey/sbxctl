/**
 * Configuration: how `config.toml` is layered and what a profile resolves to, the same for
 * config as code, and which profile a command runs in. A port of tests/test_profiles.py.
 *
 * What a profile's plugins make of their options is read back through an engine on the fake
 * provider (what they register, what `plan` shows). Nothing here reaches Modal, Tailscale or
 * the real ~/.config/sbx.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Effect } from "effect"
import { parse } from "smol-toml"
import type { ProfileConfig } from "../src/core/config.ts"
import type { Capability, SandboxPlugin } from "../src/core/plugin.ts"
import { SbxError } from "../src/core/provider.ts"
import { account } from "../src/core/shared.ts"
import { ALL_CAPABILITIES, fakeProvider } from "./fake-provider.ts"

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-config-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
const { CONFIG_DIR } = await import("../src/core/host.ts")
const { defineConfig, onProvider, providersOf, rootFromInput } = await import("../src/core/config.ts")
const { DEFAULTS, layered, tomlRoot } = await import("../src/core/toml.ts")
const { makeEngine } = await import("../src/core/engine.ts")
const { Store } = await import("../src/core/state.ts")
const { tailscale } = await import("../src/plugins/tailscale/index.ts")

const REPO = resolve(import.meta.dir, "..")
/** Stands in for a profile's directory on the broker host (setup scripts would live there). */
const PROFILE_DIR = join(TMP, "profile-dir")
/** A Tailscale OAuth client file: the plugin wants one to exist before it plans anything. */
const OAUTH_FILE = join(TMP, "tailscale-oauth.json")
const GIT = { name: "Test Person", email: "test@example.com", clone: "full" as const }

let fetched: Mock<typeof fetch>
let previousGitConfig: string | undefined

beforeAll(() => {
  mkdirSync(PROFILE_DIR)
  writeFileSync(OAUTH_FILE, JSON.stringify({ client_id: "test-client", client_secret: "test-secret" }))
  // "auto" takes the commit author from the host's global git config: give it one of our own.
  previousGitConfig = process.env.GIT_CONFIG_GLOBAL
  process.env.GIT_CONFIG_GLOBAL = join(TMP, "gitconfig")
  writeFileSync(process.env.GIT_CONFIG_GLOBAL, "[user]\n\tname = Host Person\n\temail = host@example.com\n")
})

afterAll(() => {
  if (previousGitConfig === undefined) delete process.env.GIT_CONFIG_GLOBAL
  else process.env.GIT_CONFIG_GLOBAL = previousGitConfig
  rmSync(TMP, { recursive: true, force: true })
})

// Resolving and planning a profile must not need the network; if something tries, it fails here
// instead of calling out with made-up credentials.
beforeEach(() => {
  fetched = spyOn(globalThis, "fetch").mockImplementation((() => {
    throw new Error("a config test tried to use the network")
  }) as unknown as typeof fetch)
})
afterEach(() => {
  expect(fetched).not.toHaveBeenCalled()
  fetched.mockRestore()
})

// ---------------------------------------------------------------- helpers

let files = 0
/** Load `text` as a config.toml of its own. */
const root = (text: string) => {
  const dir = join(TMP, `toml-${++files}`)
  mkdirSync(dir)
  const path = join(dir, "config.toml")
  writeFileSync(path, text)
  return tomlRoot(path)
}

const ids = (profile: ProfileConfig) => profile.plugins.map((p) => p.id)
const plugin = (id: string, more: Partial<SandboxPlugin> = {}): SandboxPlugin => ({ id, kind: "tool", ...more })

/**
 * An engine for `profile` on the fake provider, with only the plugins named: what those make of
 * their options, without the rest of the machine (T3, Rex, an editor's files) coming into it.
 */
const engineWith = (profile: ProfileConfig, only: ReadonlyArray<string>, capabilities: ReadonlyArray<Capability> = ALL_CAPABILITIES) =>
  Effect.runPromise(
    makeEngine({ ...profile, dir: PROFILE_DIR, plugins: profile.plugins.filter((p) => only.includes(p.id)) }, new Store(":memory:")).pipe(
      Effect.provide(fakeProvider({ capabilities }).layer),
    ),
  )

/** The SbxError a function throws. */
const refusal = (f: () => unknown): string => {
  try {
    f()
  } catch (error) {
    expect(error).toBeInstanceOf(SbxError)
    return (error as SbxError).message
  }
  throw new Error("expected it to be refused, but it was accepted")
}

// ---------------------------------------------------------------- config.toml

const CFG = `
default_profile = "work"
[defaults.tailscale]
enabled = true
tailnet = "example.ts.net"
oauth_file = "${OAUTH_FILE}"
[defaults.models]
anthropic_base_url = "https://models:8318"
[defaults.sandbox]
cpu = 2.0
[profiles.work.modal]
profile = "acme"
[profiles.work.tailscale]
hostname_prefix = "sbx-"
tag = "tag:corp-dev"
[profiles.personal.modal]
profile = "personal-modal"
environment = "main"
[profiles.personal.models]
anthropic_base_url = "https://elsewhere:8318"
[profiles.personal.sandbox]
memory = 16384
`
const BASE = `[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\noauth_file = "${OAUTH_FILE}"\n[profiles.a.modal]\nprofile = "m"\n`

describe("config.toml", () => {
  test("the file's profiles, in order, and its default profile", () => {
    const r = root(CFG)
    expect(r.names).toEqual(["work", "personal"])
    expect(r.defaultProfile).toBe("work")
    expect(r.path).toEndWith("/config.toml")
    // It need not be the first one; without default_profile it is.
    expect(root(CFG.replace('default_profile = "work"', 'default_profile = "personal"')).defaultProfile).toBe("personal")
    expect(root(CFG.replace('default_profile = "work"', "")).defaultProfile).toBe("work")
    expect(root(BASE).defaultProfile).toBe("a")
  })

  test("built-in defaults <- [defaults] <- [profiles.x]", async () => {
    const r = root(CFG)
    const work = r.profile("work")
    const personal = r.profile("personal")

    expect(work.settings.cpu).toBe(2) // [defaults]
    expect(personal.settings.cpu).toBe(2)
    expect(personal.settings.memoryMiB).toBe(16384) // the profile
    expect(work.settings.memoryMiB).toBe(8192) // built in
    expect(work.settings).toMatchObject({ timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, repos: [], repoPanes: {}, welcome: { enabled: true, prompt: "hello world" } })
    expect(work.settings.region).toBeUndefined()
    expect(work.settings.runtime).toBeUndefined()

    // A section's keys are layered one by one: the profile's modal profile, the built-in or its own environment.
    expect(work.provider.description).toBe("Modal acme/dev")
    expect(personal.provider.description).toBe("Modal personal-modal/main")

    // The model proxy's address: from [defaults] for one, overridden by the other.
    expect((await engineWith(work, ["models"])).context.registry.models).toEqual({ owner: account(), anthropicBaseUrl: "https://models:8318" })
    expect((await engineWith(personal, ["models"])).context.registry.models).toEqual({ owner: account(), anthropicBaseUrl: "https://elsewhere:8318" })

    expect(work.name).toBe("work")
    expect(personal.dir).toBe(join(CONFIG_DIR, "profiles", "personal"))
  })

  test("the tailnet tag and the hostname prefix come from the profile's name unless given", async () => {
    const r = root(CFG)
    const personal = await engineWith(r.profile("personal"), ["tailscale"])
    expect(personal.context.registry.network?.kind).toBe("tailscale")
    expect(personal.context.registry.network?.hostname("api")).toBe("personal-api")
    const derived = await Effect.runPromise(personal.plan("api"))
    expect(derived.guest.env).toMatchObject({ SBX_NETWORK: "tailscale", SBX_TS_HOSTNAME: "personal-api", SBX_TS_TAG: "tag:personal-sandbox" })

    const work = await engineWith(r.profile("work"), ["tailscale"])
    expect(work.context.registry.network?.hostname("t2")).toBe("sbx-t2")
    const given = await Effect.runPromise(work.plan("t2"))
    expect(given.guest.env).toMatchObject({ SBX_TS_HOSTNAME: "sbx-t2", SBX_TS_TAG: "tag:corp-dev" })
    // Planning joins nothing to the tailnet: it only names what a boot would mint.
    expect(derived.guest.oneShot).toEqual(["TS_AUTHKEY"])
    expect(given.guest.oneShot).toEqual(["TS_AUTHKEY"])
  })

  test("profiles do not leak into each other", () => {
    const text = CFG.replace("[profiles.personal.sandbox]", '[profiles.personal.sandbox]\nrepos = ["me/dotfiles"]')
    const file = parse(text) as Record<string, any>
    const builtIn = structuredClone(DEFAULTS)

    const personal = layered(file, "personal")
    expect(personal.models!.anthropic_base_url).toBe("https://elsewhere:8318")
    expect(personal.sandbox!.repos).toEqual(["me/dotfiles"])
    // Scribble all over one profile's sections...
    personal.models!.anthropic_base_url = "mutated"
    personal.models!.tailnet_forwards.push("mutated:1")
    personal.sandbox!.repos.push("mutated/repo")
    personal.sandbox!.cpu = 99
    personal.rex!.port = 1

    // ...and neither the other profile, nor the same one read again, nor the built-ins notice.
    const work = layered(file, "work")
    expect(work.models).toMatchObject({ anthropic_base_url: "https://models:8318", tailnet_forwards: [] })
    expect(work.rex!.port).toBe(8443)
    expect(work.sandbox!.repos).toEqual([])
    expect(work.sandbox!.cpu).toBe(2)
    expect(work.sandbox!.memory).toBe(8192) // personal's own memory setting stayed personal's
    expect(layered(file, "personal").models!.anthropic_base_url).toBe("https://elsewhere:8318")
    expect(layered(file, "personal").sandbox!.repos).toEqual(["me/dotfiles"])
    expect(DEFAULTS).toEqual(builtIn)

    // The same through a loaded file: a resolved profile is nobody else's object.
    const r = root(text)
    const first = r.profile("personal")
    ;(first.settings.repos as string[]).push("mutated/repo")
    ;(first.settings as { cpu: number }).cpu = 99
    expect(r.profile("personal").settings).toMatchObject({ repos: ["me/dotfiles"], cpu: 2 })
    expect(r.profile("work").settings).toMatchObject({ repos: [], cpu: 2, memoryMiB: 8192 })
    // Plugins keep what they derive for their profile, so each profile gets its own.
    expect(r.profile("work").plugins[0]).not.toBe(r.profile("personal").plugins[0])
    expect(DEFAULTS).toEqual(builtIn)
  })

  test("an unknown profile, and a profile without a Modal profile, say what is wrong", () => {
    const r = root(CFG + '\n[profiles.empty.git]\nemail = "x"\n')
    expect(refusal(() => r.profile("nope"))).toBe('unknown profile "nope" (configured: work, personal, empty; see `sbx profile ls`)')
    expect(refusal(() => r.profile("empty"))).toBe('profile empty: needs Modal credentials: [profiles.empty.modal] profile = "<a profile in ~/.modal.toml>", or secret = "<a secret of its secret provider, [secrets]>"')
    // The others are not affected by the broken one.
    expect(r.profile("work").name).toBe("work")
  })

  test("a file without profiles has none, rather than failing to load", () => {
    const r = root("[defaults.sandbox]\ncpu = 1.0\n")
    expect(r.names).toEqual([])
    expect(r.defaultProfile).toBe("")
    expect(refusal(() => r.profile("work"))).toBe('unknown profile "work" (configured: none; see `sbx profile ls`)')
  })

  test("profile names are lowercase letters, digits and dashes", () => {
    for (const name of ["Bad_Name", "9lives", "-dash", "a".repeat(64)]) {
      expect(refusal(() => root(`[profiles.${name}.modal]\nprofile = "m"\n`))).toContain(`profile name "${name}" must be lowercase letters, digits and dashes, starting with a letter, 63 at most`)
    }
    expect(root(`[profiles.team-2.modal]\nprofile = "m"\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n`).profile("team-2").name).toBe("team-2")
    // Longer than the 20 it once was: up to one DNS label.
    const long = "sbxctl-and-infra-for-acme"
    expect(root(`[profiles.${long}.modal]\nprofile = "m"\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n`).profile(long).name).toBe(long)
    expect(root(`[profiles.${"a".repeat(63)}.modal]\nprofile = "m"\n[defaults.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n`).names).toEqual(["a".repeat(63)])
  })

  test("exactly one network, switched on by its section", () => {
    const modal = '[profiles.solo.modal]\nprofile = "m"\n'
    expect(refusal(() => root(modal).profile("solo"))).toBe("profile solo: needs a network: [tailscale] enabled = true, or [ssh] enabled = true")
    expect(refusal(() => root(modal + "[profiles.solo.tailscale]\nenabled = true\n").profile("solo"))).toBe('profile solo: needs a tailnet: [defaults.tailscale] tailnet = "<name>.ts.net"')
    expect(refusal(() => root(modal + '[profiles.solo.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n[profiles.solo.ssh]\nenabled = true\n').profile("solo"))).toBe(
      "profile solo: has two networks: turn one of [tailscale] and [ssh] off",
    )

    const tailnet = root(modal + '[profiles.solo.tailscale]\nenabled = true\ntailnet = "example.ts.net"\n').profile("solo")
    expect(tailnet.plugins[0]).toMatchObject({ id: "tailscale", kind: "network" })
    expect(ids(tailnet)).not.toContain("ssh")

    const ssh = root(modal + "[profiles.solo.ssh]\nenabled = true\n").profile("solo")
    expect(ssh.plugins[0]).toMatchObject({ id: "ssh", kind: "network", requires: ["connectTokens"] })
    expect(ids(ssh)).not.toContain("tailscale")
    // Rex connects over either.
    expect(ids(ssh)).toContain("rex")
    expect(ids(tailnet)).toContain("rex")
  })

  test("a plugin's part that needs another network is refused when the profile is used, with the plugin named", async () => {
    const modal = '[profiles.solo.modal]\nprofile = "m"\n'
    const whyNot = (profile: ProfileConfig, only: ReadonlyArray<string>) =>
      engineWith(profile, only).then(
        () => "accepted",
        (error: unknown) => (error as SbxError).message,
      )
    // Without a tailnet there is nothing to forward a proxy's tailnet address over.
    const forwards = root(modal + '[profiles.solo.ssh]\nenabled = true\n[profiles.solo.models]\nanthropic_base_url = "https://m.example.ts.net"\ntailnet_forwards = ["m.example.ts.net:443"]\n').profile("solo")
    expect(await whyNot(forwards, ["ssh", "models"])).toBe(
      'profile solo: the models plugin needs a private network that the sandbox joins ("forwards"). The ssh network doesn\'t offer that; the tailscale network does',
    )
    // A person's browser is lent over their ssh connection.
    const lent = root(BASE + "[profiles.a.browse]\nenabled = true\n").profile("a")
    expect(await whyNot(lent, ["tailscale", "browse"])).toBe(
      'profile a: the browse plugin needs a network that carries what people\'s machines lend ("lends"). The tailscale network doesn\'t offer that; the ssh network does',
    )
    expect(await whyNot(root(BASE + '[profiles.a.models]\nanthropic_base_url = "https://m.example.ts.net"\ntailnet_forwards = ["m.example.ts.net:443"]\n').profile("a"), ["tailscale", "models"])).toBe("accepted")
  })

  test("Modal credentials from a profile in ~/.modal.toml, or from a secret of the profile's secret provider", async () => {
    const net = "[profiles.solo.ssh]\nenabled = true\n"
    expect(refusal(() => root(net + '[profiles.solo.modal]\nenvironment = "dev"\n').profile("solo"))).toContain("needs Modal credentials")
    expect(root(net + '[profiles.solo.modal]\nprofile = "m"\n').profile("solo").provider.credentials).toBe("profile m in ~/.modal.toml")
    // AWS Secrets Manager unless the profile says otherwise.
    const fromAws = root(net + '[profiles.solo.modal]\nsecret = "team/dev/modal"\nworkspace = "acme"\n').profile("solo")
    expect(fromAws.provider).toMatchObject({ description: "Modal acme/dev", credentials: "secret team/dev/modal in AWS Secrets Manager (us-west-2)" })
    expect(root(net + '[profiles.solo.modal]\nsecret = "team/dev/modal"\n[profiles.solo.secrets]\nregion = "eu-west-1"\n').profile("solo").provider).toMatchObject({
      description: "Modal team/dev/modal/dev",
      credentials: "secret team/dev/modal in AWS Secrets Manager (eu-west-1)",
    })
    const from1Password = root(net + '[profiles.solo.modal]\nsecret = "sbx-modal"\n[profiles.solo.secrets]\nprovider = "1password"\nvault = "Engineering"\n').profile("solo")
    expect(from1Password.provider.credentials).toBe("secret sbx-modal in 1Password (vault Engineering; kept on this machine for 12 h)")
    // One secret provider for a team, set once for every profile.
    expect(root('[defaults.secrets]\nprovider = "1password"\n' + net + '[profiles.solo.modal]\nsecret = "sbx-modal"\n').profile("solo").provider.credentials).toBe("secret sbx-modal in 1Password (any vault; kept on this machine for 12 h)")
    expect(refusal(() => root(net + '[profiles.solo.modal]\nsecret = "x"\n[profiles.solo.secrets]\nprovider = "vault"\n').profile("solo"))).toBe('profile solo: [secrets] provider is "aws" or "1password", not "vault"')
    // 1Password asks a person to approve, so what it gave is kept for a while: how long is each person's own to say.
    const asked = root(net + '[profiles.solo.modal]\nsecret = "sbx-modal"\n[profiles.solo.secrets]\nprovider = "1password"\nkeep_hours = 0\n').profile("solo")
    expect(asked.provider.credentials).toBe("secret sbx-modal in 1Password (any vault; asked every time)")
    expect(root(net + '[profiles.solo.modal]\nsecret = "sbx-modal"\n[profiles.solo.secrets]\nprovider = "1password"\nkeep_hours = 1.5\n').profile("solo").provider.credentials).toContain("kept on this machine for 1.5 h")
    for (const bad of ["-1", '"a day"']) {
      expect(refusal(() => root(net + `[profiles.solo.modal]\nsecret = "x"\n[profiles.solo.secrets]\nkeep_hours = ${bad}\n`).profile("solo"))).toBe(`profile solo: [secrets] keep_hours is a number of hours, 0 or more, not ${bad}`)
    }
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).toContain("secrets.keep_hours")
    // `sbx doctor` says where the credentials come from, next to whether they work.
    const findings = await Effect.runPromise((await engineWith(asked, [])).doctor)
    expect(findings.map((f) => f.label)).toContain("credentials: secret sbx-modal in 1Password (any vault; asked every time)")
  })

  test("an exe.dev key from a file, or from a secret of the profile's secret provider", () => {
    const net = '[profiles.solo]\nprovider = "exe"\n[profiles.solo.ssh]\nenabled = true\n'
    expect(root(net + '[profiles.solo.exe]\nssh_key = "~/.ssh/exe"\n').profile("solo").provider.credentials).toBe("key ~/.ssh/exe")
    expect(root(net + '[profiles.solo.exe]\nsecret = "sbx-exe"\n[profiles.solo.secrets]\nprovider = "1password"\nvault = "Engineering"\n').profile("solo").provider).toMatchObject({
      description: "exe.dev (sbx)",
      credentials: "secret sbx-exe in 1Password (vault Engineering; kept on this machine for 12 h)",
    })
    expect(refusal(() => root(net).profile("solo"))).toContain('needs exe.dev credentials: [profiles.solo.exe] ssh_key = "<a private key registered with your exe.dev account>", or secret =')
  })

  test("the names a provider's AWS secret had before secret providers still work", () => {
    const net = "[profiles.solo.ssh]\nenabled = true\n"
    const before = root(net + '[profiles.solo.modal]\naws_secret = "team/dev/modal"\naws_region = "eu-west-1"\naws_profile = "team"\nworkspace = "acme"\n')
    expect(before.profile("solo").provider).toMatchObject({ description: "Modal acme/dev", credentials: "secret team/dev/modal in AWS Secrets Manager (eu-west-1)" })
    const settings = before.describe!("solo")
    const section = (name: string) => Object.fromEntries((settings.sections.find((s) => s.name === name)?.entries ?? []).map((e) => [e.key, `${JSON.stringify(e.value)} (${e.from})`]))
    expect(section("secrets")).toEqual({ provider: '"aws" (default)', region: '"eu-west-1" (yours)', profile: '"team" (yours)', vault: '"" (default)', account: '"" (default)', keep_hours: "12 (default)" })
    expect(section("modal")).toMatchObject({ secret: '"team/dev/modal" (yours)' })
    expect(Object.keys(section("modal"))).not.toContain("aws_secret")
    const exeBefore = root('[profiles.solo]\nprovider = "exe"\n' + net + '[profiles.solo.exe]\naws_secret = "team/exe"\naws_region = "eu-west-1"\n').profile("solo")
    expect(exeBefore.provider.credentials).toBe("secret team/exe in AWS Secrets Manager (eu-west-1)")
  })

  test("a model proxy at a public address gets its key at the egress", () => {
    const solo = root(
      '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n[profiles.solo.models]\nanthropic_base_url = "https://proxy.example.com/models"\nopenai_base_url = "https://proxy.example.com/models/v1"\nkey_secret = "proxy-key"\n',
    ).profile("solo")
    const models = solo.plugins.find((p) => p.id === "models")!
    expect(models.requires).toEqual(["egress.headerInjection", "secrets"])
    const said: string[] = []
    const ctx = (owner: string) => ({ sandbox: { name: "api", owner }, state: { get: () => ({}), set: () => {} }, planning: false, say: (m: string) => void said.push(m) }) as never
    const spec = (owner: string) => (models.sandbox as (c: never) => unknown)(ctx(owner))
    // Not in a teammate's sandbox: only in your own, or one from before sandboxes had owners.
    expect(spec("someone-else")).toEqual({})
    expect(said).toEqual(["your model proxy is not added to api: it is someone-else's sandbox, and keeps theirs"])
    expect(spec(account())).toEqual(spec(""))
    expect(spec("")).toEqual({
      egress: [{ domain: "proxy.example.com", secret: "proxy-key", headers: { Authorization: "Bearer $SBX_MODELS_KEY", "x-api-key": "$SBX_MODELS_KEY" } }],
    })
  })

  test("docker needs, and implies, the VM runtime", async () => {
    const plain = root(BASE).profile("a")
    expect(ids(plain)).not.toContain("docker")
    expect(plain.settings.runtime).toBeUndefined()
    expect((await Effect.runPromise((await engineWith(plain, ["docker"])).plan("x"))).spec.runtime).toBeUndefined()

    // Nothing says "vm" in the file: the docker plugin asks for it.
    const docker = root(BASE + "[profiles.a.sandbox]\ndocker = true\n").profile("a")
    expect(docker.settings.runtime).toBeUndefined()
    expect(docker.plugins.find((p) => p.id === "docker")).toMatchObject({ kind: "tool", requires: ["runtime.vm"] })
    const plan = await Effect.runPromise((await engineWith(docker, ["docker"])).plan("x"))
    expect(plan.spec.runtime).toBe("vm")
    expect(plan.image.steps.map((s) => s.id)).toContain("docker")
    expect(plan.guest.files).toContain("/run/sbx/boot.d/30-docker.sh")

    // Saying "vm" as well is fine; any other runtime is a contradiction.
    expect(root(BASE + '[profiles.a.sandbox]\ndocker = true\nruntime = "vm"\n').profile("a").settings.runtime).toBe("vm")
    expect(refusal(() => root(BASE + '[profiles.a.sandbox]\ndocker = true\nruntime = "gvisor"\n').profile("a"))).toBe('profile a: [sandbox] docker = true needs runtime = "vm", not "gvisor"')
    expect(refusal(() => root(BASE + '[profiles.a.codex]\nauth = "key"\n').profile("a"))).toBe('profile a: [codex] auth is "proxy" or "api-key", not "key"')
    // Under the name it had before, too.
    expect(refusal(() => root(BASE + '[profiles.a.models]\ncodex_auth = "key"\n').profile("a"))).toBe('profile a: [codex] auth is "proxy" or "api-key", not "key"')
    // Without docker a runtime is just a setting.
    expect(root(BASE + '[profiles.a.sandbox]\nruntime = "gvisor"\n').profile("a").settings.runtime).toBe("gvisor")

    // On a provider that has no VMs the profile is refused, and the message says who wanted one.
    const refused = await engineWith(docker, ["docker"], ALL_CAPABILITIES.filter((c) => c !== "runtime.vm")).then(
      () => null,
      (error: unknown) => error,
    )
    expect(refused).toBeInstanceOf(SbxError)
    expect((refused as SbxError).message).toBe('profile a: the docker plugin needs "runtime.vm", which the fake provider doesn\'t have')
  })

  test("repo panes need a label and a command", () => {
    const panes = (text: string) => root(BASE + `[profiles.a.repo.app]\npanes = [${text}]\n`)
    const settings = panes('{ label = "dev", command = " ./dev.sh " }, { label = "db_2-x", command = "docker compose up db" }').profile("a").settings
    expect(settings.repoPanes).toEqual({ app: [{ label: "dev", command: "./dev.sh" }, { label: "db_2-x", command: "docker compose up db" }] })
    expect(settings.repoPanes["other"]).toBeUndefined()
    expect(root(BASE).profile("a").settings.repoPanes).toEqual({})

    for (const bad of ['{ label = "has space", command = "x" }', '{ label = "dev", command = "" }', '{ label = "dev", command = "   " }', '{ command = "x" }', '{ label = "-dash-first", command = "x" }', '"just a string"']) {
      expect(refusal(() => panes(bad).profile("a"))).toStartWith("profile a: panes of repo app need a label (letters, digits, - and _) and a command, got ")
    }
    // One bad pane among good ones is still refused, and the message shows which.
    expect(refusal(() => panes('{ label = "dev", command = "x" }, { label = "has space", command = "y" }').profile("a"))).toEndWith('got {"label":"has space","command":"y"}')
  })

  test("the commit author: the host's, unless the file says otherwise, key by key", () => {
    expect(root(BASE).profile("a").settings.git).toEqual({ name: "Host Person", email: "host@example.com", clone: "full" })
    expect(root(BASE + '[profiles.a.git]\nname = "auto"\nemail = "auto"\n').profile("a").settings.git).toEqual({ name: "Host Person", email: "host@example.com", clone: "full" })
    expect(root(BASE + '[profiles.a.git]\nemail = "me@work.example"\n').profile("a").settings.git).toEqual({ name: "Host Person", email: "me@work.example", clone: "full" })
    expect(root('[defaults.git]\nname = "Team"\n' + BASE + '[profiles.a.git]\nemail = "me@work.example"\n').profile("a").settings.git).toEqual({ name: "Team", email: "me@work.example", clone: "full" })
  })

  test("the remaining [sandbox] settings map onto the profile", () => {
    const profile = root(
      BASE +
        '[profiles.a.sandbox]\ncpu = 8.0\nmemory = 32768\ntimeout_hours = 12\nidle_minutes = 5\nkeep_snapshots = 4\nregion = "us-east"\n' +
        'repo = "acme/api"\nrepos = ["acme/web", "https://git.example/tools.git"]\n' +
        '[defaults.welcome]\nenabled = false\n[profiles.a.welcome]\nprompt = "say hi"\n',
    ).profile("a")
    expect(profile.settings).toMatchObject({
      cpu: 8, memoryMiB: 32768, timeoutHours: 12, idleMinutes: 5, keepSnapshots: 4, region: "us-east",
      repo: "acme/api", repos: ["acme/web", "https://git.example/tools.git"],
      welcome: { enabled: false, prompt: "say hi" },
    })
  })

  test("[sleep]: on unless turned off, with its own idle time and the sources to leave out", async () => {
    const env = async (profile: ProfileConfig) => (await Effect.runPromise((await engineWith(profile, ["sleep"])).plan("x"))).guest.env
    // Out of the box: the sleep plugin, with [sandbox] idle_minutes as its idle time.
    const usual = root(BASE + "[profiles.a.sandbox]\nidle_minutes = 20\n").profile("a")
    expect(ids(usual).at(-1)).toBe("sleep")
    expect(usual.settings.idleMinutes).toBe(20)
    expect(await env(usual)).toMatchObject({ SBX_SLEEP_IDLE_SECONDS: "1200", SBX_SLEEP_IGNORE: "", SBX_SLEEP_CHECK_SECONDS: "60" })

    // Its own section, when it gives an idle time, wins over [sandbox]'s.
    const tuned = root(
      BASE +
        "[profiles.a.sandbox]\nidle_minutes = 20\n" +
        '[profiles.a.sleep]\nidle_minutes = 5\nignore = ["pane:dev", "tty:*"]\nload = 2.0\ncheck_seconds = 30\nkeep_awake = [{ name = "training", command = "pgrep -f train.py" }]\n',
    ).profile("a")
    expect(tuned.settings.idleMinutes).toBe(5)
    expect(await env(tuned)).toMatchObject({ SBX_SLEEP_IDLE_SECONDS: "300", SBX_SLEEP_IGNORE: "pane:dev tty:*", SBX_SLEEP_CHECK_SECONDS: "30" })
    const files = (await Effect.runPromise((await engineWith(tuned, ["sleep"])).plan("x"))).guest.files
    expect(files).toContain("/run/sbx/activity.d/training.sh")
    expect(files).toContain("/run/sbx/activity.d/load.sh")

    expect(ids(root(BASE + "[profiles.a.sleep]\nenabled = false\n").profile("a"))).not.toContain("sleep")
    // What the plugin refuses is reported as the profile's section.
    expect(refusal(() => root(BASE + '[profiles.a.sleep]\nignore = ["pane dev"]\n').profile("a"))).toBe(
      'profile a: [sleep] can\'t ignore "pane dev": a source is a name such as "pane:dev", "t3" or "tty:*"',
    )
    expect(refusal(() => root(BASE + '[profiles.a.sleep]\nignore = "pane:dev"\n').profile("a"))).toBe("profile a: [sleep] ignore and keep_awake are lists")
  })

  test("each agent has a section of its own, and the names its settings had before still work", async () => {
    /** The agents a profile gets: how each is started, and the secret Codex's key is read from. */
    const agents = async (text: string) => {
      const profile = root(text).profile("a")
      const engine = await engineWith(profile, ["codex", "claude"])
      const egress = (await Effect.runPromise(engine.plan("x"))).spec.egress.filter((rule) => rule.domain === "api.openai.com")
      return { commands: engine.context.registry.agents.map((a) => a.command), secret: egress[0]?.secret }
    }
    expect(await agents(BASE)).toEqual({ commands: ["codex -m gpt-6.3-astra", "claude --model claude-opus-5-5"], secret: undefined })
    expect(await agents(BASE + '[profiles.a.codex]\nmodel = "gpt-new"\nauth = "api-key"\nsecret = "team-openai"\n[profiles.a.claude]\nenabled = false\n')).toEqual({
      commands: ["codex -m gpt-new"],
      secret: "team-openai",
    })
    expect(await agents(BASE + '[profiles.a.claude]\nmodel = "claude-new"\n[profiles.a.codex]\nenabled = false\n')).toEqual({ commands: ["claude --model claude-new"], secret: undefined })
    // The same four settings of Codex and two of Claude, where they were before.
    const before = '[profiles.a.welcome]\ncodex_model = "gpt-old"\nclaude_model = "claude-old"\n[profiles.a.models]\ncodex_auth = "api-key"\nopenai_secret = "old-openai"\n'
    expect(await agents(BASE + before)).toEqual({ commands: ["codex -m gpt-old", "claude --model claude-old"], secret: "old-openai" })
    expect((await agents(BASE + "[profiles.a.agents]\nclaude = false\n")).commands).toEqual(["codex -m gpt-6.3-astra"])
    expect((await agents(BASE + "[profiles.a.agents]\ncodex = false\n")).commands).toEqual(["claude --model claude-opus-5-5"])
    // The other settings of those sections are untouched by the move.
    const mixed = root(BASE + '[profiles.a.welcome]\ncodex_model = "gpt-old"\nprompt = "hi"\n[profiles.a.models]\ncodex_auth = "api-key"\nopenai_base_url = "https://models:8318/v1"\n').profile("a")
    expect(mixed.settings.welcome.prompt).toBe("hi")
    expect(ids(mixed)).toContain("models")
  })

  test("an old name and a new one for the same setting: the later layer wins, and in one layer the new name", async () => {
    const codex = async (text: string) => {
      const profile = root(text).profile("a")
      if (!ids(profile).includes("codex")) return "off"
      return (await engineWith(profile, ["codex"])).context.registry.agents[0]!.command
    }
    // A profile's setting wins over [defaults], whichever name each uses.
    expect(await codex(BASE + '[defaults.codex]\nmodel = "from-defaults"\n[profiles.a.welcome]\ncodex_model = "from-profile"\n')).toBe("codex -m from-profile")
    expect(await codex(BASE + '[defaults.welcome]\ncodex_model = "from-defaults"\n[profiles.a.codex]\nmodel = "from-profile"\n')).toBe("codex -m from-profile")
    expect(await codex(BASE + "[defaults.agents]\ncodex = false\n[profiles.a.codex]\nenabled = true\n")).toBe("codex -m gpt-6.3-astra")
    expect(await codex(BASE + "[defaults.codex]\nenabled = true\n[profiles.a.agents]\ncodex = false\n")).toBe("off")
    // Both in one layer: the section of its own is the one that counts.
    expect(await codex(BASE + '[profiles.a.welcome]\ncodex_model = "old-name"\n[profiles.a.codex]\nmodel = "new-name"\n')).toBe("codex -m new-name")
    expect(await codex(BASE + "[profiles.a.agents]\ncodex = false\n[profiles.a.codex]\nenabled = true\n")).toBe("codex -m gpt-6.3-astra")
  })

  test("settings are shown under today's names, wherever they were written", () => {
    const settings = root(BASE + '[defaults.welcome]\ncodex_model = "gpt-old"\n[profiles.a.agents]\nclaude = false\n[profiles.a.models]\ncodex_auth = "api-key"\n').describe!("a")
    const section = (name: string) => Object.fromEntries((settings.sections.find((s) => s.name === name)?.entries ?? []).map((e) => [e.key, `${JSON.stringify(e.value)} (${e.from})`]))
    expect(section("codex")).toEqual({ enabled: "true (default)", model: '"gpt-old" (your defaults)', auth: '"api-key" (yours)', secret: '"sbx-openai" (default)' })
    expect(section("claude")).toEqual({ enabled: "false (yours)", model: '"claude-opus-5-5" (default)', auth: '"proxy" (default)', secret: '"sbx-anthropic" (default)' })
    expect(settings.sections.map((s) => s.name)).not.toContain("agents")
    expect(Object.keys(section("welcome"))).toEqual(["enabled", "prompt", "threads", "starter", "script"])
    expect(Object.keys(section("models"))).toEqual(["anthropic_base_url", "openai_base_url", "tailnet_forwards", "key_secret"])
    // A file is read, never rewritten: the text of a layer is as it was.
    expect(DEFAULTS.agents).toBeUndefined()
  })

  test("a setting's name today is found from one it had before, and back", async () => {
    const { earlierNames, todaysName } = await import("../src/core/toml.ts")
    expect(todaysName("agents.claude")).toBe("claude.enabled")
    expect(todaysName("modal.aws_profile")).toBe("secrets.profile")
    expect(todaysName("exe.aws_secret")).toBe("exe.secret")
    expect(todaysName("rex.app")).toBe("rex.app")
    expect(earlierNames("secrets.profile")).toEqual(["modal.aws_profile", "exe.aws_profile"])
    expect(earlierNames("codex.model")).toEqual(["welcome.codex_model"])
    expect(earlierNames("rex.app")).toEqual([])
  })

  test("sections switch the built-in plugins on and off", () => {
    const usual = ids(root(BASE).profile("a"))
    for (const id of ["tailscale", "codex", "claude", "antigravity", "lazyvim", "rex", "t3", "sleep"]) expect(usual).toContain(id)
    for (const id of ["models", "github", "docker", "ssh", "tailscale-ssh"]) expect(usual).not.toContain(id)
    // Codex comes before Claude, and Antigravity last: the order of the first-boot layout.
    expect(usual.indexOf("codex")).toBeLessThan(usual.indexOf("claude"))
    expect(usual.indexOf("claude")).toBeLessThan(usual.indexOf("antigravity"))
    expect(ids(root(BASE + "[profiles.a.antigravity]\nenabled = false\n").profile("a"))).not.toContain("antigravity")

    const changed = root(
      BASE +
        "[profiles.a.agents]\nclaude = false\n[profiles.a.editor]\nlazyvim = false\n[profiles.a.rex]\nenabled = false\n[profiles.a.github]\nenabled = true\n" +
        '[profiles.a.models]\nopenai_base_url = "https://models:8318/v1"\n' +
        '[[profiles.a.egress.header]]\ndomain = "api.example.com"\nsecret = "sbx-example"\nheaders = { Authorization = "Bearer $TOKEN" }\n',
    ).profile("a")
    for (const id of ["tailscale", "codex", "t3", "models", "github", "egress-api.example.com"]) expect(ids(changed)).toContain(id)
    for (const id of ["claude", "lazyvim", "rex"]) expect(ids(changed)).not.toContain(id)
    expect(new Set(ids(changed)).size).toBe(ids(changed).length)
  })
})

// ---------------------------------------------------------------- sbxctl.config.ts

describe("config as code", () => {
  const provider = fakeProvider({ name: "fake", description: "Fake default" }).definition
  const other = fakeProvider({ name: "fake", description: "Fake of the profile" }).definition

  test("defineConfig hands the configuration back as written", () => {
    const input = { profiles: { work: { provider } } }
    expect(defineConfig(input)).toBe(input)
  })

  test("the profiles, in order, and the default profile", () => {
    const profiles = { work: { provider }, personal: { provider } }
    expect(rootFromInput("/somewhere/sbxctl.config.ts", defineConfig({ profiles }))).toMatchObject({ path: "/somewhere/sbxctl.config.ts", names: ["work", "personal"], defaultProfile: "work" })
    expect(rootFromInput("x", defineConfig({ defaultProfile: "personal", profiles })).defaultProfile).toBe("personal")
    expect(rootFromInput("x", defineConfig({ profiles: {} }))).toMatchObject({ names: [], defaultProfile: "" })
  })

  test("the defaults' plugins come before a profile's own, and falsy entries are dropped", () => {
    const [a, b, c, d] = ["a", "b", "c", "d"].map((id) => plugin(id))
    const enabled = false as boolean
    const r = rootFromInput(
      "x",
      defineConfig({
        defaults: { provider, git: GIT, plugins: [a, false, null, b, undefined] },
        profiles: { work: { plugins: [enabled && d, c, null, undefined] }, bare: {}, alone: { plugins: [d] } },
      }),
    )
    expect(ids(r.profile("work"))).toEqual(["a", "b", "c"])
    expect(ids(r.profile("bare"))).toEqual(["a", "b"])
    expect(ids(r.profile("alone"))).toEqual(["a", "b", "d"])
    // The plugins themselves, not copies.
    expect(r.profile("work").plugins).toEqual([a!, b!, c!])
    expect(r.profile("work").plugins[2]).toBe(c!)
    // No defaults at all: just the profile's.
    expect(ids(rootFromInput("x", { profiles: { p: { provider, git: GIT, plugins: [c, false, a] } } }).profile("p"))).toEqual(["c", "a"])
    expect(ids(rootFromInput("x", { profiles: { p: { provider, git: GIT } } }).profile("p"))).toEqual([])
  })

  test("settings: built-in defaults <- defaults <- the profile", () => {
    const r = rootFromInput(
      "x",
      defineConfig({
        defaults: { provider, git: GIT, cpu: 2, idleMinutes: 10, region: "us-east", repo: "acme/api", repos: ["acme/web"], runtime: "gvisor" },
        profiles: {
          work: { memoryMiB: 16384, idleMinutes: 5, region: "eu-west", repos: [], runtime: "vm", provider: other },
          bare: {},
        },
      }),
    )
    const work = r.profile("work")
    const bare = r.profile("bare")
    expect(bare.settings).toEqual({
      cpu: 2, memoryMiB: 8192, timeoutHours: 24, idleMinutes: 10, keepSnapshots: 2, region: "us-east", runtime: "gvisor",
      visibility: "profile", maxDepth: 0, maxChildren: 4,
      git: GIT, welcome: { enabled: true, prompt: "hello world", starter: "default", script: "" }, repo: "acme/api", repos: ["acme/web"], repoPanes: {}, image: [], ports: [], preview: {},
    })
    expect(work.settings).toMatchObject({ cpu: 2, memoryMiB: 16384, idleMinutes: 5, region: "eu-west", runtime: "vm", repo: "acme/api", repos: [] })
    expect(bare.provider).toBe(provider)
    expect(work.provider).toBe(other)
    expect(work).toMatchObject({ name: "work", dir: join(CONFIG_DIR, "profiles", "work") })
    // Nothing set anywhere: the built-ins, and no region or runtime at all.
    const plain = rootFromInput("x", { profiles: { p: { provider, git: GIT } } }).profile("p").settings
    expect(plain).toEqual({ cpu: 4, memoryMiB: 8192, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, visibility: "profile", maxDepth: 0, maxChildren: 4, git: GIT, welcome: { enabled: true, prompt: "hello world", starter: "default", script: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} })
  })

  test("repo panes: checked like the TOML ones, and a profile's repos are added to the defaults'", () => {
    const r = rootFromInput(
      "x",
      defineConfig({
        defaults: { provider, git: GIT, repoPanes: { api: [{ label: "dev", command: " make dev " }], web: [{ label: "vite", command: "bun dev" }] } },
        profiles: { work: { repoPanes: { web: [{ label: "storybook", command: "bun storybook" }], docs: [] } }, bad: { repoPanes: { api: [{ label: "has space", command: "x" }] } } },
      }),
    )
    expect(r.profile("work").settings.repoPanes).toEqual({
      api: [{ label: "dev", command: "make dev" }],
      web: [{ label: "storybook", command: "bun storybook" }],
      docs: [],
    })
    expect(refusal(() => r.profile("bad"))).toStartWith("profile bad: panes of repo api need a label")
  })

  test("what cannot work is refused with the profile named", () => {
    const r = rootFromInput("x", defineConfig({ profiles: { work: { provider }, orphan: {}, Bad_Name: { provider } } }))
    expect(refusal(() => r.profile("nope"))).toBe('unknown profile "nope" (configured: work, orphan, Bad_Name; see `sbx profile ls`)')
    expect(refusal(() => r.profile("orphan"))).toStartWith("profile orphan: needs a sandbox provider")
    expect(refusal(() => r.profile("Bad_Name"))).toBe("profile Bad_Name: profile names are lowercase letters, digits and dashes, starting with a letter, 63 at most")
    expect(refusal(() => rootFromInput("x", { profiles: {} }).profile("work"))).toContain("configured: none")
  })

  // BUG (src/core/config.ts:87-104): `git` and `welcome` are taken whole from the profile or
  // from the defaults (`input[key] ?? defaults[key]`), so a profile that sets one key of either
  // loses the defaults' other key: here the author's name becomes the host's ("Host Person") and
  // the welcome is switched back on. config.toml layers the same two sections key by key (see
  // "the commit author" above). Suggested fix: merge them, e.g.
  // `const git = { ...defaults.git, ...input.git }`, and the same for `welcome`.
  test("a profile that sets one key of `git` or `welcome` keeps the defaults' other keys", () => {
    const r = rootFromInput(
      "x",
      defineConfig({
        defaults: { provider, git: { name: "Team", email: "team@example.com" }, welcome: { enabled: false, prompt: "from the defaults" } },
        profiles: { work: { git: { email: "me@work.example" }, welcome: { prompt: "hi" } } },
      }),
    )
    expect(r.profile("work").settings.git).toEqual({ name: "Team", email: "me@work.example", clone: "full" })
    expect(r.profile("work").settings.welcome).toEqual({ enabled: false, prompt: "hi", starter: "default", script: "" })
  })

  // BUG (src/plugins/tailscale/index.ts:23-31 with src/core/config.ts:94): a plugin listed in
  // `defaults.plugins` is one object shared by every profile, and the tailscale plugin keeps the
  // tag and hostname prefix it derives from the profile's name in variables of that object, set
  // by `register`. Making a second profile's engine in the same process (as `sbx ls` does for
  // every profile with something awake) overwrites them: profile work then answers
  // "personal-api" and "tag:personal-sandbox". config.toml is not affected (it builds new
  // plugins for each profile). Suggested fix: keep nothing per profile in the plugin; derive
  // both from `ctx.profile.name` in the hooks that need them.
  test("a plugin shared through the defaults does not carry one profile's names into another", async () => {
    const shared = tailscale({ tailnet: "example.ts.net", oauthFile: OAUTH_FILE })
    const r = rootFromInput("x", defineConfig({ defaults: { provider, git: GIT, plugins: [shared] }, profiles: { work: {}, personal: {} } }))
    const work = await engineWith(r.profile("work"), ["tailscale"])
    expect(work.context.registry.network?.hostname("api")).toBe("work-api")
    const personal = await engineWith(r.profile("personal"), ["tailscale"])
    expect(personal.context.registry.network?.hostname("api")).toBe("personal-api")
    expect(work.context.registry.network?.hostname("api")).toBe("work-api")
    expect((await Effect.runPromise(work.plan("api"))).guest.env).toMatchObject({ SBX_TS_HOSTNAME: "work-api", SBX_TS_TAG: "tag:work-sandbox" })
  })
})

// ---------------------------------------------------------------- which profile a command runs in

describe("a profile with several sandbox providers", () => {
  const both = 'default_profile = "p"\n[profiles.p]\nprovider = "modal"\n[profiles.p.modal]\nprofile = "acme"\n[profiles.p.nitro]\nregion = "us-west-2"\n[profiles.p.ssh]\nenabled = true\n'

  test("config.toml: a section for each, and `provider` says which a new sandbox is made on", () => {
    const profile = root(both).profile("p")
    expect(profile.provider.name).toBe("modal")
    expect(providersOf(profile).map((p) => p.name)).toEqual(["modal", "nitro"])
    expect(providersOf(root(both.replace('"modal"', '"nitro"')).profile("p")).map((p) => p.name)).toEqual(["nitro", "modal"])
    // Without the line there is no telling which, and the refusal says how to say it.
    expect(refusal(() => root(both.replace('provider = "modal"\n', "")).profile("p"))).toContain('say which a new sandbox is made on unless another is asked for, [profiles.p] provider = "modal" or "nitro"')
    // One section: that one, and nothing to choose.
    expect(providersOf(root(both.replace('[profiles.p.nitro]\nregion = "us-west-2"\n', "")).profile("p")).map((p) => p.name)).toEqual(["modal"])
  })

  test("as code: `providers` next to `provider`, one of each name", () => {
    const one = fakeProvider({ name: "one" }).definition
    const two = fakeProvider({ name: "two" }).definition
    const r = rootFromInput("x", { profiles: { p: { provider: one, providers: [two, one], git: GIT }, single: { provider: one, git: GIT } } })
    expect(providersOf(r.profile("p")).map((p) => p.name)).toEqual(["one", "two"])
    expect(providersOf(r.profile("single")).map((p) => p.name)).toEqual(["one"])
    expect(refusal(() => rootFromInput("x", { profiles: { p: { provider: one, providers: ["two" as never], git: GIT } } }).profile("p"))).toContain("providers is a list of sandbox providers")
  })

  test("onProvider is the same profile as one of them runs it, and refuses one it does not have", () => {
    const profile = root(both).profile("p")
    expect(onProvider(profile, undefined)).toBe(profile)
    expect(onProvider(profile, "modal")).toBe(profile)
    const there = onProvider(profile, "nitro")
    expect([there.name, there.provider.name, there.plugins, there.settings]).toEqual([profile.name, "nitro", profile.plugins, profile.settings])
    // Still the same list, its own first: which one is the profile's own does not change.
    expect(providersOf(there).map((p) => p.name)).toEqual(["modal", "nitro"])
    expect(refusal(() => onProvider(profile, "exe"))).toBe("profile p has no provider called exe: it has modal, nitro")
  })

  test("a plugin is told which provider it is on: where to keep its files, and how a command names it", async () => {
    const one = fakeProvider({ name: "one" })
    const two = fakeProvider({ name: "two" })
    const profile = rootFromInput("x", { profiles: { p: { provider: one.definition, providers: [two.definition], git: GIT } } }).profile("p")
    const context = async (name: string, fake: typeof one) =>
      (await Effect.runPromise(makeEngine({ ...onProvider(profile, name), dir: PROFILE_DIR }, new Store(":memory:")).pipe(Effect.provide(fake.layer)))).context.profile
    expect(await context("one", one)).toMatchObject({ dir: PROFILE_DIR, providerDir: PROFILE_DIR, flags: "-p p" })
    expect(await context("two", two)).toMatchObject({ dir: PROFILE_DIR, providerDir: join(PROFILE_DIR, "providers", "two"), flags: "-p p --provider two" })
  })
})

/**
 * The CLI itself, in a process of its own: its configuration, state and home directory are temp
 * directories, its provider is the fake one, and the only command run is `plan`, which creates
 * nothing.
 */
describe("which profile a command runs in", () => {
  const home = join(TMP, "cli-home")
  const env = { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(TMP, "cli-config"), SBX_STATE_DIR: join(TMP, "cli-state") }
  const bun = (...args: string[]) => {
    const done = spawnSync(process.execPath, args, { env, cwd: home, encoding: "utf8", timeout: 30_000 })
    return { code: done.status, stdout: done.stdout, stderr: done.stderr }
  }
  const sbx = (...args: string[]) => bun(join(REPO, "src/cli.ts"), ...args)
  /** The profile `sbx plan ...` ran in. */
  const planned = (...args: string[]) => {
    const done = sbx("plan", ...args, "--json")
    expect(done.stderr).toBe("")
    expect(done.code).toBe(0)
    return (JSON.parse(done.stdout) as { profile: string; provider: string }).profile
  }

  beforeAll(() => {
    for (const dir of [home, env.SBX_CONFIG_DIR]) mkdirSync(dir)
    writeFileSync(
      join(env.SBX_CONFIG_DIR, "sbxctl.config.ts"),
      `import { fakeProvider } from ${JSON.stringify(join(REPO, "test/fake-provider.ts"))}
const git = { name: "Test Person", email: "test@example.com" }
export default {
  defaultProfile: "personal",
  profiles: {
    work: { provider: fakeProvider({ name: "fake-work" }).definition, git },
    personal: { provider: fakeProvider({ name: "fake-personal" }).definition, git },
  },
}
`,
    )
    // A sandbox that exists already, in the profile that is not the default.
    const seed = join(TMP, "seed-state.ts")
    writeFileSync(seed, `import { Store } from ${JSON.stringify(join(REPO, "src/core/state.ts"))}\nnew Store().create("t2", "work", null, null, "/work/work")\n`)
    expect(bun(seed)).toEqual({ code: 0, stdout: "", stderr: "" })
  })

  test("an existing sandbox's own profile, whatever the default is", () => {
    expect(planned("t2")).toBe("work")
    expect(planned("t2", "-p", "work")).toBe("work")
  })

  test("--profile for anything new, before or after the command", () => {
    expect(planned("new", "-p", "work")).toBe("work")
    expect(planned("new", "--profile=work")).toBe("work")
    const before = sbx("--profile", "work", "plan", "new", "--json")
    expect(JSON.parse(before.stdout)).toMatchObject({ sandbox: "new", profile: "work", provider: "Fake fake-work" })
  })

  test("else the configuration's default profile", () => {
    expect(planned("new")).toBe("personal")
  })

  test("asking for a sandbox in a profile it does not belong to is refused", () => {
    const done = sbx("plan", "t2", "-p", "personal", "--json")
    expect(done.code).toBe(1)
    expect(done.stdout).toBe("")
    expect(done.stderr).toContain("t2 belongs to profile work, not personal")
  })

  test("an unknown profile is refused by name", () => {
    const done = sbx("plan", "new", "-p", "nope", "--json")
    expect(done.code).toBe(1)
    expect(done.stderr).toContain('unknown profile "nope" (configured: work, personal')
  })
})

describe("turning T3 off", () => {
  const ssh = '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n'

  test("[t3] enabled = false: no T3 server in the profile's sandboxes", () => {
    expect(ids(root(ssh).profile("solo"))).toContain("t3")
    const off = root(ssh + "[profiles.solo.t3]\nenabled = false\n").profile("solo")
    expect(ids(off)).not.toContain("t3")
    expect(ids(off)).toContain("rex")
  })

  test("[t3] app is one of the settings that only touch your machine", async () => {
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).toContain("t3.app")
    expect(MACHINE_ONLY).not.toContain("t3.enabled")
    expect(MACHINE_ONLY).not.toContain("t3.strip_client")
  })
})

describe("the Codex app", () => {
  const ssh = '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n'

  test("[codex_app] enabled = true: off unless turned on, and nothing of it in the sandbox", async () => {
    expect(DEFAULTS.codex_app).toEqual({ enabled: false })
    expect(ids(root(ssh).profile("solo"))).not.toContain("codex-app")
    const on = root(ssh + "[profiles.solo.codex_app]\nenabled = true\n").profile("solo")
    expect(on.plugins.find((p) => p.id === "codex-app")).toMatchObject({ kind: "client", needs: ["ssh"] })
    // Introduced after T3 and Rex, on a network that has ssh names for sandboxes.
    expect(ids(on).filter((id) => ["t3", "rex", "codex-app"].includes(id))).toEqual(["t3", "rex", "codex-app"])
    const plan = async (profile: ProfileConfig) => Effect.runPromise((await engineWith(profile, ["ssh", "codex", "codex-app"])).plan("x"))
    expect(await plan(on)).toEqual(await plan(root(ssh).profile("solo")))
  })

  test("whether your Codex app hears of sandboxes is your own setting, also in a shared profile", async () => {
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).toContain("codex_app.enabled")
  })
})

describe("linked environments", () => {
  const solo = '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n'

  test("[t3_link] enabled = true: off unless turned on, after [s3], at full access unless you say otherwise", async () => {
    expect(DEFAULTS.t3_link).toEqual({ enabled: false, access: "full-access", sandboxes: false })
    expect(ids(root(solo).profile("solo"))).not.toContain("t3-link")
    const on = root(solo + "[profiles.solo.t3_link]\nenabled = true\n").profile("solo")
    expect(on.plugins.find((p) => p.id === "t3-link")).toMatchObject({ kind: "client" })
    expect(ids(on).indexOf("t3-link")).toBeGreaterThan(ids(on).indexOf("t3"))
    expect(() => root(solo + '[profiles.solo.t3_link]\nenabled = true\naccess = "everything"\n').profile("solo")).toThrow("access")
  })

  test("t3_link.sandboxes alone: links between sandboxes, and nothing of this machine's T3 Code", () => {
    const on = root(solo + "[profiles.solo.t3_link]\nsandboxes = true\n").profile("solo")
    const names = on.plugins.find((p) => p.id === "t3-link")!.commands!.map((c) => c.name)
    expect(names).toContain("t3-link sandbox add")
    expect(names).not.toContain("t3-link add")
  })

  test("whether sandboxes are linked to each other is the team's, not yours", async () => {
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).not.toContain("t3_link.sandboxes")
  })

  test("whether and how your T3 Code is linked is your own setting, also in a shared profile", async () => {
    const { MACHINE_ONLY, PERSON_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).toEqual(expect.arrayContaining(["t3_link.enabled", "t3_link.access"]))
    expect(PERSON_ONLY).toEqual(expect.arrayContaining(["t3_link.enabled", "t3_link.access"]))
  })
})

describe("co-authors", () => {
  test("[claude] auth: an API key added at the egress, in place of the model proxy", async () => {
    const keyed = root(BASE + '[profiles.a.claude]\nauth = "api-key"\n').profile("a")
    const claude = keyed.plugins.find((p) => p.id === "claude")!
    expect(claude.requires).toEqual(["egress.headerInjection", "secrets"])
    expect(claude.commands!.map((c) => c.name)).toEqual(["secret anthropic"])
    const spec = await claude.sandbox!({ sandbox: {}, settings: {}, registry: {} } as never)
    expect(spec).toEqual({
      env: { IS_SANDBOX: "1", ANTHROPIC_API_KEY: "sbx-placeholder" },
      egress: [{ domain: "api.anthropic.com", headers: { "x-api-key": "$ANTHROPIC_API_KEY" }, secret: "sbx-anthropic" }],
    })
    const named = root(BASE + '[profiles.a.claude]\nauth = "api-key"\nsecret = "jobs-anthropic"\n').profile("a").plugins.find((p) => p.id === "claude")!
    expect(((await named.sandbox!({} as never)) as unknown as { egress: Array<{ secret: string }> }).egress[0]!.secret).toBe("jobs-anthropic")
    // Through the proxy, as before: no requirement, no command, no egress rule.
    const proxied = root(BASE).profile("a").plugins.find((p) => p.id === "claude")!
    expect(proxied.requires).toBeUndefined()
    expect(proxied.commands).toEqual([])
    expect(refusal(() => root(BASE + '[profiles.a.claude]\nauth = "oauth"\n').profile("a"))).toContain('[claude] auth is "proxy" or "api-key"')
  })

  test("[start]: a command the sandbox runs on every wake; [sandbox] fresh starts every wake from the image", () => {
    expect(ids(root(BASE).profile("a"))).not.toContain("start")
    expect(root(BASE).profile("a").settings.fresh).toBeUndefined()
    const job = root(BASE + '[profiles.a.start]\ncommand = ".sbxctl/jobs/nightly.sh"\ntimeout_minutes = 30\n[profiles.a.sandbox]\nfresh = true\n').profile("a")
    expect(ids(job)).toContain("start")
    expect(job.settings.fresh).toBe(true)
    // Its results go where the profile keeps what outlasts its sandboxes, with or without [sessions].
    expect(ids(root(BASE + '[profiles.a.start]\ncommand = "true"\n[profiles.a.knowledge]\nbackend = "s3"\nbucket = "team-knowledge"\n').profile("a"))).toContain("start")
    expect(refusal(() => root(BASE + '[profiles.a.start]\ncommand = "true"\n[profiles.a.knowledge]\nbackend = "efs"\n').profile("a"))).toContain('[knowledge] backend is "local"')
    expect(refusal(() => root(BASE + '[profiles.a.start]\ncommand = "true"\ntimeout_minutes = -5\n').profile("a"))).toContain("[start] timeout_minutes is a number of minutes")
    expect(refusal(() => root(BASE + "[profiles.a.start]\ncommand = 5\n").profile("a"))).toContain("[start] command is a shell command line")
  })

  test("[schedule]: a new sandbox for each run of the start command, on a cron line; none unless one is set", () => {
    expect(root(BASE).profile("a").settings.schedule).toBeUndefined()
    const job = '[profiles.a.start]\ncommand = "true"\n'
    expect(root(BASE + job + '[profiles.a.schedule]\ncron = " 0  6,14,22 * * * "\nowner = "alex"\n').profile("a").settings.schedule).toEqual({ cron: "0 6,14,22 * * *", tz: "UTC", owner: "alex", keepFailed: true })
    expect(root(BASE + job + '[profiles.a.schedule]\ncron = "0 8 * * 1-5"\ntz = "America/Los_Angeles"\nkeep_failed = false\n').profile("a").settings.schedule).toMatchObject({ tz: "America/Los_Angeles", owner: "", keepFailed: false })
    expect(refusal(() => root(BASE + '[profiles.a.schedule]\ncron = "0 6 * * *"\n').profile("a"))).toContain("[schedule] cron makes a new sandbox for each run of [start] command")
    expect(refusal(() => root(BASE + job + '[profiles.a.schedule]\ncron = "0 6 * *"\n').profile("a"))).toContain("[schedule] a cron line has five fields")
    expect(refusal(() => root(BASE + job + '[profiles.a.schedule]\ncron = "0 6 * * *"\ntz = "Mars/Olympus"\n').profile("a"))).toContain('[schedule] "Mars/Olympus" is not a time zone')
  })

  test("[sessions]: off unless turned on, kept in the profile's knowledge store, a directory unless said otherwise", () => {
    expect(ids(root(BASE).profile("a"))).not.toContain("sessions")
    expect(ids(root(BASE + "[profiles.a.sessions]\nenabled = true\n").profile("a"))).toContain("sessions")
    expect(ids(root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\npath = "/tmp/sbx-knowledge-test"\n').profile("a"))).toContain("sessions")
    expect(ids(root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "s3"\nbucket = "team-knowledge"\n').profile("a"))).toContain("sessions")
    expect(ids(root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "modal"\n').profile("a"))).toContain("sessions")
    expect(ids(root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "modal"\nvolume = "team-sessions"\n').profile("a"))).toContain("sessions")
    expect(refusal(() => root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "modal"\nvolume = "bad/name"\n').profile("a"))).toBe(
      'profile a: [knowledge] volume is the name of a Modal Volume, not "bad/name"',
    )
    expect(
      refusal(() =>
        root('[profiles.e.exe]\nssh_key = "~/.ssh/id_ed25519"\n[profiles.e.ssh]\nenabled = true\n[profiles.e.sessions]\nenabled = true\n[profiles.e.knowledge]\nbackend = "modal"\n').profile("e"),
      ),
    ).toBe('profile e: [knowledge] backend = "modal" keeps its volume in the Modal workspace of [modal], which this profile has no credentials for: [profiles.e.modal] profile = "..." or secret = "..."')
    expect(refusal(() => root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "s3"\n').profile("a"))).toBe(
      'profile a: [knowledge] bucket is the name of an S3 bucket, not ""',
    )
    expect(refusal(() => root(BASE + '[profiles.a.sessions]\nenabled = true\n[profiles.a.knowledge]\nbackend = "efs"\n').profile("a"))).toBe(
      'profile a: [knowledge] backend is "local" (a directory on this machine), "s3" (a bucket) or "modal" (a Modal Volume), not "efs"',
    )
  })

  test("[coauthors]: off unless turned on, over ssh only, and the same for everyone", async () => {
    const ssh = '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n'
    expect(ids(root(ssh).profile("solo"))).not.toContain("coauthors")
    const on = root(ssh + "[profiles.solo.coauthors]\nenabled = true\n").profile("solo")
    expect(ids(on)).toContain("coauthors")
    const plan = await Effect.runPromise((await engineWith(on, ["ssh", "coauthors"])).plan("x"))
    // Nothing in the sandbox's environment: only a commit is given the plugin's hooks.
    expect(Object.keys(plan.spec.env).filter((name) => name.startsWith("GIT_CONFIG"))).toEqual([])
    expect(plan.guest.files).toContain("/run/sbx/boot.d/29-coauthors.sh")
    expect(plan.guest.files).toContain("/run/sbx/off.d/coauthors.sh")
    // Who is connected is read from people's ssh logins.
    const tailnet = root(BASE + "[profiles.a.coauthors]\nenabled = true\n").profile("a")
    expect(await engineWith(tailnet, ["tailscale", "coauthors"]).then(() => "accepted", (error: unknown) => (error as SbxError).message)).toBe(
      'profile a: the coauthors plugin needs people reaching the sandbox over ssh, each in an account of their own ("ssh"). The tailscale network doesn\'t offer that; the ssh network does',
    )
    // It changes what a sandbox is, so in a shared repo profile it is the repo's to set.
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY.filter((key) => key.startsWith("coauthors."))).toEqual([])
  })
})

describe("MCP servers and browse", () => {
  const ssh = '[profiles.solo.modal]\nprofile = "m"\n[profiles.solo.ssh]\nenabled = true\n'

  test("[mcp.servers.NAME]: a profile's own servers, for every agent", async () => {
    expect(ids(root(ssh).profile("solo"))).not.toContain("mcp")
    const profile = root(
      ssh +
        '[profiles.solo.mcp.servers.docs]\nurl = "https://mcp.example.com/mcp"\n' +
        '[profiles.solo.mcp.servers.tools]\ncommand = "tools-mcp"\nargs = ["--stdio"]\n' +
        '[profiles.solo.mcp.servers.linear]\nurl = "https://mcp.linear.example/mcp"\nsecret = "sbx-linear"\nheaders = { Authorization = "Bearer $LINEAR_TOKEN" }\n',
    ).profile("solo")
    expect(ids(profile)).toContain("mcp")
    const engine = await engineWith(profile, ["mcp"])
    expect(engine.context.registry.mcpServers).toEqual([
      { name: "docs", url: "https://mcp.example.com/mcp" },
      { name: "tools", command: "tools-mcp", args: ["--stdio"] },
      { name: "linear", url: "https://mcp.linear.example/mcp" },
    ])
    const plan = await Effect.runPromise(engine.plan("x"))
    expect(plan.spec.egress).toEqual([{ domain: "mcp.linear.example", headers: { Authorization: "Bearer $LINEAR_TOKEN" }, secret: "sbx-linear" }])
    // Steps inside the sandbox read the registered servers from one file.
    expect(plan.guest.files).toContain("/run/sbx/mcp.json")
    expect(refusal(() => root(ssh + '[profiles.solo.mcp.servers.docs]\nurl = "https://x.example"\ncommand = "x"\n').profile("solo"))).toBe(
      "profile solo: [mcp] server docs needs one of command (a program the agent starts) and url (an HTTP server)",
    )
  })

  test("two plugins can't register MCP servers of one name", async () => {
    const profile = root(ssh).profile("solo")
    const adds = (id: string) => plugin(id, { register: (ctx) => void ctx.registry.mcpServers.push({ name: "docs", command: id }) })
    const twice = { ...profile, plugins: [adds("one"), adds("two")] }
    expect(await engineWith(twice, ["one", "two"]).then(() => "made", (cause) => String((cause as Error).message))).toContain('profile solo: two MCP servers are called "docs"')
    const odd = { ...profile, plugins: [plugin("one", { register: (ctx) => void ctx.registry.mcpServers.push({ name: "My Docs", command: "x" }) })] }
    expect(await engineWith(odd, ["one"]).then(() => "made", (cause) => String((cause as Error).message))).toContain("an MCP server's name is lowercase letters")
  })

  test("[browse]: off unless turned on, over ssh only, with the agents' MCP server", async () => {
    expect(ids(root(ssh).profile("solo"))).not.toContain("browse")
    const on = root(ssh + "[profiles.solo.browse]\nenabled = true\n").profile("solo")
    expect(ids(on)).toContain("browse")
    const engine = await engineWith(on, ["ssh", "browse"])
    expect(engine.context.registry.mcpServers).toEqual([{ name: "browse", command: "/usr/local/bin/browse", args: ["mcp"] }])
    expect(engine.context.registry.lends.map((l) => l.name)).toEqual(["browse"])
    expect(refusal(() => root(ssh + '[profiles.solo.browse]\nenabled = true\nlend = "everyone"\n').profile("solo"))).toBe('profile solo: [browse] lend is "own", "all" or "off", not "everyone"')
  })

  test("whose browser is lent, and to which sandboxes, is each person's own setting", async () => {
    const { MACHINE_ONLY } = await import("../src/core/toml.ts")
    expect(MACHINE_ONLY).toContain("browse.lend")
    expect(MACHINE_ONLY).toContain("browse.context")
    expect(MACHINE_ONLY).not.toContain("browse.enabled")
    // A person's own MCP servers are theirs to add, only to sandboxes they made (test/person-mcp.test.ts).
    expect(MACHINE_ONLY).toContain("mcp.servers")
  })

  test("root.profile() memoizes resolution per key while isolating settings mutations", () => {
    const r = root(ssh)
    const p1 = r.profile("solo")
    const p2 = r.profile("solo")
    expect(p1.provider).toBe(p2.provider)
    expect(p1.plugins).toBe(p2.plugins)
    expect(p1.settings).not.toBe(p2.settings)
    ;(p1.settings as { cpu: number }).cpu = 999
    expect(r.profile("solo").settings.cpu).not.toBe(999)
  })

  test("C1: memoizeProfile keys cache by ALS user/served state and returns cloned settings", async () => {
    const { runWithServedContext } = await import("../src/core/served.ts")
    const file = join(TMP, "memo-als.toml")
    writeFileSync(
      file,
      `[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "m"\n[profiles.team.ssh]\nenabled = true\n` +
        `[profiles.team.auth]\nprovider = "oidc"\nissuer = "https://auth.example.com"\nclient_id = "sbx"\nallow = ["ada@example.com", "bo@example.com"]\n`,
    )
    const r = tomlRoot(file)
    const pAda = runWithServedContext(
      { served: true, user: "ada", personSettings: { profile: "team", sections: { git: { name: "Ada L" } } } },
      () => r.profile("team"),
    )
    const pBo = runWithServedContext(
      { served: true, user: "bo", personSettings: { profile: "team", sections: { git: { name: "Bo T" } } } },
      () => r.profile("team"),
    )
    expect(pAda.settings.git.name).toBe("Ada L")
    expect(pBo.settings.git.name).toBe("Bo T")
    expect(pAda.settings).not.toBe(pBo.settings)
  })
})

describe("[sandbox_secrets]", () => {
  test("store = \"aws\": the profile keeps every sandbox secret in one store, and has an edge to add them even without [aws]", () => {
    const r = root(`[profiles.work.ssh]\nenabled = true\n[profiles.work.modal]\nprofile = "acme"\n[profiles.work.github]\nenabled = true\n[profiles.work.sandbox_secrets]\nstore = "aws"\nregion = "us-east-2"\nprefix = "team/sbx/"\n`)
    const profile = r.profile("work")
    expect(profile.secretStore?.description).toBe("AWS Secrets Manager (us-east-2), under team/sbx/")
    expect(ids(profile)).toContain("aws")
    // Its providers keep no secret of their own: the store does.
    expect(profile.provider.unstored?.name).toBe("modal")
  })

  test("without it, as before; and a store it doesn't know is refused", () => {
    const profile = root(`[profiles.work.ssh]\nenabled = true\n[profiles.work.modal]\nprofile = "acme"\n`).profile("work")
    expect(profile.secretStore).toBeUndefined()
    expect(profile.provider.unstored).toBeUndefined()
    expect(() => root(`[profiles.work.ssh]\nenabled = true\n[profiles.work.modal]\nprofile = "acme"\n[profiles.work.sandbox_secrets]\nstore = "vault"\n`).profile("work")).toThrow(/\[sandbox_secrets\] store is "aws"/)
  })
})
