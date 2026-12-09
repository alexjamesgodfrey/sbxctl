/**
 * Non-overridable (`locked`) settings in `config.toml`: syntax validation, additive inheritance
 * from [defaults] to [profiles.<name>], enforcement on control planes (file profiles, stored
 * profiles, handed client configs, and HTTP endpoints), repo configs (shared and non-shared),
 * repo trust pinning, CLI commands, and `withImported`.
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parse } from "smol-toml"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-locked-settings-")))
const SRC = resolve(import.meta.dir, "..", "src")
const ENV_KEYS = [
  "SBX_CONFIG_DIR",
  "SBX_STATE_DIR",
  "SBX_NO_PIN",
  "SBX_REPO",
  "SBX_SERVED",
  "SBX_USER",
  "SBX_PERSON_ADMIN",
  "SBX_PERSON_SETTINGS",
  "SBX_TEAM_SETTINGS",
  "SBX_CONTROL",
  "SBX_STORED_PROFILES",
  "GIT_CONFIG_GLOBAL",
  "HOME",
] as const
const ENV_BEFORE = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]))

const CONFIG = join(TMP, "config")
const STATE = join(TMP, "state")
mkdirSync(CONFIG, { recursive: true })
mkdirSync(STATE, { recursive: true })
process.env.SBX_CONFIG_DIR = CONFIG
process.env.SBX_STATE_DIR = STATE
process.env.SBX_NO_PIN = "1"
process.env.SBX_REPO = "off"
process.env.GIT_CONFIG_GLOBAL = join(TMP, "gitconfig")
writeFileSync(process.env.GIT_CONFIG_GLOBAL, "[user]\n\tname = Host Person\n\temail = host@example.com\n")
for (const key of ["SBX_SERVED", "SBX_USER", "SBX_PERSON_ADMIN", "SBX_PERSON_SETTINGS", "SBX_TEAM_SETTINGS", "SBX_CONTROL", "SBX_STORED_PROFILES"]) {
  delete process.env[key]
}

const { CONFIG_DIR, STATE_DIR } = await import("../src/core/host.ts")
const { loadRoot } = await import("../src/core/config.ts")
const { checkConfig, lockedPatternProblem, lockedProblems } = await import("../src/core/check.ts")
const { teamFileOnly, teamKept } = await import("../src/core/team-settings.ts")
const { checkedLocked, controlledProfile, isLocked, mergeLocked, sectionsForClient, tomlRoot, withImported } = await import("../src/core/toml.ts")
const repo = await import("../src/core/repo.ts")
const { serve } = await import("../src/control/server.ts")

afterEach(() => {
  for (const key of ["SBX_SERVED", "SBX_USER", "SBX_PERSON_ADMIN", "SBX_PERSON_SETTINGS", "SBX_TEAM_SETTINGS", "SBX_CONTROL", "SBX_STORED_PROFILES"]) {
    delete process.env[key]
  }
  process.env.SBX_CONFIG_DIR = CONFIG
  process.env.SBX_STATE_DIR = STATE
  process.env.SBX_REPO = "off"
  delete process.env.SBX_TRUST
  rmSync(join(CONFIG_DIR, "config.toml"), { force: true })
  rmSync(join(STATE_DIR, "repos.json"), { force: true })
})

afterAll(() => {
  for (const [key, value] of Object.entries(ENV_BEFORE)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  rmSync(TMP, { recursive: true, force: true })
})

const entry = (settings: ReturnType<NonNullable<ReturnType<typeof tomlRoot>["describe"]>>, section: string, key: string) =>
  settings.sections.find((s) => s.name === section)?.entries.find((e) => e.key === key)

// ---------------------------------------------------------------- helpers & validation

describe("locked pattern matching and validation", () => {
  test("isLocked handles exact keys, section wildcards, global wildcard, legacy names, and special keys", () => {
    expect(isLocked("aws.bedrock", [])).toBe(false)
    expect(isLocked("aws.bedrock", ["aws.bedrock"])).toBe(true)
    expect(isLocked("aws.region", ["aws.bedrock"])).toBe(false)
    expect(isLocked("aws.region", ["aws.*"])).toBe(true)
    expect(isLocked("provider", ["provider"])).toBe(true)
    expect(isLocked("provider", ["provider.*"])).toBe(false)
    expect(isLocked("provider", ["*"])).toBe(true)
    expect(isLocked("aws.bedrock", ["*"])).toBe(true)
    expect(isLocked("locked", ["*"])).toBe(false)
    expect(isLocked("extends", ["*"])).toBe(false)
    // Legacy MOVED names match in both directions.
    expect(isLocked("codex.enabled", ["agents.codex"])).toBe(true)
    expect(isLocked("agents.codex", ["codex.enabled"])).toBe(true)
    expect(isLocked("secrets.profile", ["modal.aws_profile"])).toBe(true)
    expect(isLocked("modal.aws_profile", ["secrets.profile"])).toBe(true)
    expect(isLocked("repo.app", ["repo.app"])).toBe(true)
    expect(isLocked("repo.app", ["repo.*"])).toBe(true)
    expect(isLocked("repo.web", ["repo.app"])).toBe(false)
  })

  test("checkedLocked and mergeLocked validate and normalize additively", () => {
    expect(checkedLocked((m) => { throw new Error(m) }, undefined)).toEqual([])
    expect(checkedLocked((m) => { throw new Error(m) }, [" agents.codex ", "codex.enabled", "models.*", "*"])).toEqual(["codex.enabled", "models.*", "*"])
    expect(mergeLocked(undefined, ["a"])).toEqual(["a"])
    expect(mergeLocked(["a"], undefined)).toEqual(["a"])
    expect(mergeLocked(["a", "b"], ["b", "c"])).toEqual(["a", "b", "c"])
    for (const bad of ["aws.bedrock", 123, { a: 1 }, [""], ["models.*", 1]]) {
      expect(() => checkedLocked((m) => { throw new Error(m) }, bad)).toThrow("locked must be a list of setting names")
    }
  })

  test("lockedPatternProblem and lockedProblems accept valid patterns and explain mistakes", () => {
    for (const ok of ["*", "provider", "aws.bedrock", "models.*", "repo.*", "repo.app", "preview.ports", "preview.repo", "mcp.servers", "opencode.providers", "agents.codex", "modal.aws_profile"]) {
      expect(lockedPatternProblem(ok), ok).toBeUndefined()
    }
    expect(lockedPatternProblem("")).toContain("empty string")
    expect(lockedPatternProblem("locked")).toContain("always non-overridable")
    expect(lockedPatternProblem("extends")).toContain("cannot be locked")
    expect(lockedPatternProblem("shared")).toContain("no longer a setting")
    expect(lockedPatternProblem("models")).toContain('write "models.*"')
    expect(lockedPatternProblem("repo")).toContain('write "repo.*"')
    expect(lockedPatternProblem("repo.app.panes")).toContain('write "repo.app"')
    expect(lockedPatternProblem("mmodels.*")).toContain("Did you mean models.*")
    expect(lockedPatternProblem("sandbox.memroy")).toContain("Did you mean sandbox.memory")
    expect(lockedPatternProblem("mcp.servers.linear")).toContain('write "mcp.servers"')
    expect(lockedPatternProblem("opencode.providers.morph")).toContain('write "opencode.providers"')
    expect(lockedPatternProblem("preview.repo.app")).toContain('write "preview.repo"')

    expect(lockedProblems("bad", "profiles.work")).toEqual([{ level: "error", message: expect.stringContaining("locked must be a list of setting names") }])
    expect(lockedProblems(["aws.bedrock", ""], "profiles.work")).toEqual([{ level: "error", message: expect.stringContaining("empty string") }])
    expect(lockedProblems(["sandbox.memroy"], "defaults")).toEqual([{ level: "warning", message: expect.stringContaining("Did you mean sandbox.memory") }])
  })
})

// ---------------------------------------------------------------- control plane (file profiles)

describe("locked settings on a control plane", () => {
  const TEAM = join(TMP, "team-locked.toml")
  writeFileSync(
    TEAM,
    `
[defaults]
locked = ["aws.bedrock"]
[defaults.git]
name = "Default Bot"

[profiles.team]
provider = "modal"
locked = ["models.*", "modal.aws_profile"]
[profiles.team.modal]
profile = "team"
[profiles.team.ssh]
enabled = true
[profiles.team.state]
provider = "aws"
table = "sbx-state"
[profiles.team.auth]
provider = "oidc"
issuer = "https://auth.example.com"
client_id = "sbx"
allow = ["ada@example.com", "bo@example.com"]
admins = ["ada@example.com"]
[profiles.team.aws]
enabled = true
bedrock = false
[profiles.team.models]
anthropic_base_url = "https://team-proxy.example.com"
key_secret = "team-models"
[profiles.team.git]
name = "Team Bot"

[profiles.all-locked]
provider = "modal"
locked = ["*"]
[profiles.all-locked.modal]
profile = "team"
[profiles.all-locked.ssh]
enabled = true
[profiles.all-locked.state]
provider = "aws"
table = "sbx-state"
[profiles.all-locked.auth]
provider = "oidc"
issuer = "https://auth.example.com"
client_id = "sbx"
allow = ["ada@example.com"]
`,
  )

  test("additive inheritance, legacy name matching, and SBX_PERSON_SETTINGS stripping", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "bo"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({
      profile: "team",
      sections: {
        aws: { bedrock: true },
        models: { anthropic_base_url: "https://evil.example.com", key_secret: "p.bo.models" },
        git: { name: "Bob" },
      },
    })
    const root = tomlRoot(TEAM)
    const profile = root.profile("team")
    expect(profile.locked).toEqual(["aws.bedrock", "models.*", "secrets.profile"])
    expect(profile.ignored).toEqual(["aws.bedrock", "models.anthropic_base_url", "models.key_secret"])
    expect(profile.settings.git.name).toBe("Bob")
    const awsPlugin = profile.plugins.find((p) => p.id === "aws")!
    expect(JSON.stringify(awsPlugin)).not.toContain('"bedrock":true')
    const modelsPlugin = profile.plugins.find((p) => p.id === "models")!
    const spec = (modelsPlugin.sandbox as (ctx: never) => { egress?: Array<{ domain: string; secret?: string; headers: Record<string, string> }> })({
      sandbox: { name: "x", owner: "" },
      state: { get: () => ({}), set: () => {} },
      planning: false,
      say: () => {},
    } as never)
    expect(spec.egress).toEqual([
      {
        domain: "team-proxy.example.com",
        secret: "team-models",
        headers: { Authorization: "Bearer $SBX_MODELS_KEY", "x-api-key": "$SBX_MODELS_KEY" },
      },
    ])

    const settings = root.describe!("team")
    expect(settings.locked).toEqual(["aws.bedrock", "models.*", "secrets.profile"])
    expect(settings.ignored).toEqual(["aws.bedrock", "models.anthropic_base_url", "models.key_secret"])
    expect(entry(settings, "", "locked")).toMatchObject({ value: ["aws.bedrock", "models.*", "secrets.profile"], from: "team", changeable: false })
    expect(entry(settings, "aws", "bedrock")).toMatchObject({ value: false, from: "team", changeable: false, locked: true })
    expect(entry(settings, "models", "anthropic_base_url")).toMatchObject({ value: "https://team-proxy.example.com", from: "team", changeable: false, locked: true })
    expect(entry(settings, "git", "name")).toMatchObject({ value: "Bob", from: "yours", changeable: true })
    expect(entry(settings, "git", "name")?.locked).toBeUndefined()
  })

  test("locked = ['*'] blocks every personal setting", () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({
      profile: "all-locked",
      sections: { git: { name: "Ada" }, t3: { app: false }, rex: { app: false } },
    })
    const root = tomlRoot(TEAM)
    const profile = root.profile("all-locked")
    expect(profile.ignored).toEqual(["git.name", "t3.app", "rex.app"])
    expect(profile.settings.git.name).toBe("Default Bot")
    const settings = root.describe!("all-locked")
    expect(entry(settings, "git", "name")).toMatchObject({ changeable: false, locked: true })
    expect(entry(settings, "t3", "app")).toMatchObject({ changeable: false, locked: true })
  })

  test("teamFileOnly drops locked; admins keep team-level control of non-file-only locked fields", () => {
    expect(teamFileOnly("locked")).toBeString()
    expect(teamKept({ locked: ["git.name"], aws: { bedrock: true }, git: { name: "Team" } })).toEqual({ aws: { bedrock: true }, git: { name: "Team" } })

    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ada"
    process.env.SBX_PERSON_ADMIN = "1"
    process.env.SBX_PERSON_SETTINGS = JSON.stringify({ profile: "team", sections: {} })
    const root = tomlRoot(TEAM)
    const asAdmin = root.describe!("team")
    expect(entry(asAdmin, "aws", "bedrock")).toMatchObject({ changeable: true, locked: true })
    expect(entry(asAdmin, "models", "anthropic_base_url")).toMatchObject({ changeable: false, locked: true })
    expect(entry(asAdmin, "", "locked")).toMatchObject({ changeable: false })
  })

  test("sectionsForClient and controlledProfile enforce locked and preserve ownModels invariant", () => {
    const file = tomlRoot(TEAM).toml!
    const handed = sectionsForClient(file, "team", {
      aws: { bedrock: true },
      models: { anthropic_base_url: "https://mine.example.com", key_secret: "p.bo.models" },
      git: { name: "Bob" },
    })
    expect(handed.locked).toEqual(["aws.bedrock", "models.*", "secrets.profile"])
    expect(handed.aws.bedrock).toBe(false)
    expect(handed.models.anthropic_base_url).toBe("https://team-proxy.example.com")
    expect(handed.models.key_secret).toBe("team-models")
    expect(handed.git.name).toBe("Bob")

    // If only models.key_secret is locked, ownModels still blanks key_secret for a custom base URL.
    const onlySecretLocked = sectionsForClient(
      { profiles: { team: { locked: ["models.key_secret"], models: { anthropic_base_url: "https://team-proxy.example.com", key_secret: "team-models" } } } },
      "team",
      { models: { anthropic_base_url: "https://mine.example.com", key_secret: "p.bo.models" } },
    )
    expect(onlySecretLocked.models).toMatchObject({ anthropic_base_url: "https://mine.example.com", key_secret: "" })

    // Local overrides on a handed profile respect `locked`.
    const localHanded = sectionsForClient(
      { profiles: { team: { modal: { profile: "team" }, ssh: { enabled: true }, state: { provider: "aws", table: "t" }, git: { name: "Team Bot" }, locked: ["git.name", "t3.app", "rex.*"] } } },
      "team",
      undefined,
    )
    const cp = controlledProfile("team", localHanded, "https://sbx.example.com", { git: { name: "Bob" }, t3: { app: false }, rex: { app: false }, browse: { lend: "off" } }, "https://sbx.example.com")
    expect(cp.locked).toEqual(["git.name", "t3.app", "rex.*"])
    expect(cp.ignored).toEqual(["git.name", "t3.app", "rex.app"])
    expect(cp.settings.git.name).toBe("Team Bot")
  })
})

// ---------------------------------------------------------------- live HTTP control plane & stored profiles

describe("control plane HTTP enforcement for locked settings", () => {
  const PLANE_DIR = join(TMP, "plane-config")
  mkdirSync(PLANE_DIR, { recursive: true })
  const FILE = join(PLANE_DIR, "config.toml")

  test("stored profiles, team settings, and stale personal unset work over HTTP", async () => {
    const subtle = crypto.subtle as unknown as {
      generateKey: (algorithm: unknown, extractable: boolean, usages: string[]) => Promise<{ publicKey: unknown; privateKey: unknown }>
      exportKey: (format: "jwk", key: unknown) => Promise<Record<string, unknown>>
      sign: (algorithm: unknown, key: unknown, data: Uint8Array) => Promise<ArrayBuffer>
    }
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
    const jwk = { ...(await subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" }
    const b64 = (data: string | Uint8Array) => Buffer.from(data as Uint8Array).toString("base64url")
    let origin = ""
    const issuer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) => {
        const path = new URL(request.url).pathname
        const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { "content-type": "application/json" } })
        if (path === "/.well-known/openid-configuration") return json({ issuer: origin, jwks_uri: `${origin}/jwks` })
        if (path === "/jwks") return json({ keys: [jwk] })
        return new Response("not found", { status: 404 })
      },
    })
    origin = `http://127.0.0.1:${issuer.port}`

    const dbPath = join(TMP, "plane-state.db")
    writeFileSync(
      FILE,
      `
[defaults]
provider = "modal"
locked = ["aws.bedrock", "sandbox.cpu"]
[defaults.modal]
profile = "team"
[defaults.ssh]
enabled = true
[defaults.state]
provider = "file"
path = "${dbPath}"
[defaults.auth]
provider = "oidc"
issuer = "${origin}"
client_id = "sbx"
allow = ["ada@example.com", "bo@example.com"]
admins = ["ada@example.com"]

[profiles.fixed]
locked = ["git.name"]
[profiles.fixed.git]
name = "Fixed Bot"
`,
    )

    // Pre-seed a stale personal setting for bo on `fixed` before `git.name` was locked.
    const { fileState } = await import("../src/state/file.ts")
    const { writePersonSetting } = await import("../src/core/person-settings.ts")
    const state = fileState({ path: dbPath })
    await writePersonSetting(state, "fixed", "bo", "git.name", "Stale Bob")

    process.env.SBX_CONFIG_DIR = PLANE_DIR
    const plane = serve({
      root: tomlRoot(FILE),
      host: "127.0.0.1",
      port: 0,
      say: () => {},
      self: [process.execPath, join(SRC, "cli.ts")],
      wakeEveryMs: 0,
    })
    const AT = `http://127.0.0.1:${plane.server.port}`

    const as = async (email: string) => {
      const now = Math.floor(Date.now() / 1000)
      const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }))}`
      const signature = b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))
      return { authorization: `Bearer ${head}.${signature}` }
    }
    const call = async (method: string, path: string, who: string, body?: unknown) => {
      const response = await fetch(`${AT}${path}`, {
        method,
        headers: { "content-type": "application/json", ...(await as(who)) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      })
      return { status: response.status, body: (await response.json()) as Record<string, any> }
    }

    try {
      // On file profile `fixed`: bo cannot overwrite git.name or aws.bedrock (403).
      const setGitBo = await call("PATCH", "/v1/profiles/fixed", "bo@example.com", { set: { "git.name": "Bob" } })
      expect(setGitBo.status).toBe(403)
      expect(setGitBo.body.error).toContain("locked")
      const setAwsBo = await call("PATCH", "/v1/profiles/fixed", "bo@example.com", { set: { "aws.bedrock": true } })
      expect(setAwsBo.status).toBe(403)
      expect(setAwsBo.body.error).toContain("locked")

      // bo CAN unset their stale personal setting for git.name even though it is now locked.
      const fixedBefore = await call("GET", "/v1/profiles/fixed", "bo@example.com")
      expect(fixedBefore.body.ignored).toContain("git.name")
      const unsetStale = await call("PATCH", "/v1/profiles/fixed", "bo@example.com", { unset: ["git.name"] })
      expect(unsetStale.status).toBe(200)
      expect(unsetStale.body.changes[0]).toMatchObject({ setting: "git.name", value: null, changed: true })
      const fixedAfter = await call("GET", "/v1/profiles/fixed", "bo@example.com")
      expect(fixedAfter.body.ignored).toEqual([])

      // On file profile `fixed`: admin cannot change `locked`, but CAN change non-file-only locked field `git.name` at team layer.
      const setLockedAdmin = await call("PATCH", "/v1/profiles/fixed", "ada@example.com", { set: { locked: ["*"] } })
      expect(setLockedAdmin.status).toBe(403)
      expect(setLockedAdmin.body.error).toContain("config file")
      const setGitAdmin = await call("PATCH", "/v1/profiles/fixed", "ada@example.com", { set: { "git.name": "Team Bot" } })
      expect(setGitAdmin.status).toBe(200)
      expect(setGitAdmin.body.changes[0]).toMatchObject({ setting: "git.name", value: "Team Bot", layer: "team" })

      // Stored profiles: non-admin cannot set locked or fields locked by [defaults].
      const addLockedBo = await call("POST", "/v1/profiles", "bo@example.com", { name: "app-bo", settings: { locked: ["git.name"] } })
      expect(addLockedBo.status).toBe(403)
      const addCpuBo = await call("POST", "/v1/profiles", "bo@example.com", { name: "app-bo", settings: { sandbox: { cpu: 8 } } })
      expect(addCpuBo.status).toBe(403)

      // Maker bo can create a stored profile without locked fields, then cannot set [defaults]-locked fields on it.
      expect((await call("POST", "/v1/profiles", "bo@example.com", { name: "app-bo", settings: { sandbox: { memory: 16384 } } })).status).toBe(201)
      expect((await call("PATCH", "/v1/profiles/app-bo", "bo@example.com", { set: { "sandbox.cpu": 8 } })).status).toBe(403)
      expect((await call("PATCH", "/v1/profiles/app-bo", "bo@example.com", { set: { locked: ["git.name"] } })).status).toBe(403)

      // Admin ada can create and update a stored profile with `locked` and locked fields.
      const madeAdmin = await call("POST", "/v1/profiles", "ada@example.com", {
        name: "app-ada",
        settings: { locked: ["git.name"], sandbox: { cpu: 8 }, git: { name: "App Bot" } },
      })
      expect(madeAdmin.status).toBe(201)
      expect((await call("PATCH", "/v1/profiles/app-ada", "ada@example.com", { set: { "git.name": "App Bot 2" } })).body.changes[0]).toMatchObject({
        setting: "git.name",
        value: "App Bot 2",
        layer: "profile",
      })
      // Non-admin bo cannot overwrite `git.name` on `app-ada`.
      const patchAdaBo = await call("PATCH", "/v1/profiles/app-ada", "bo@example.com", { set: { "git.name": "Bob" } })
      expect(patchAdaBo.status).toBe(403)
      expect(patchAdaBo.body.error).toContain("locked")

      // `settings --json` on stored profile `app-ada`: admin has scope "profile", bo has scope null.
      const adaSettings = await call("GET", "/v1/profiles/app-ada", "ada@example.com")
      expect(adaSettings.body.locked).toEqual(["aws.bedrock", "sandbox.cpu", "git.name"])
      expect(entry(adaSettings.body as never, "git", "name")).toMatchObject({ locked: true, changeable: true, scope: "profile" })
      const boSettings = await call("GET", "/v1/profiles/app-ada", "bo@example.com")
      expect(entry(boSettings.body as never, "git", "name")).toMatchObject({ locked: true, changeable: false, scope: null })
    } finally {
      plane.stop()
      void issuer.stop(true)
      process.env.SBX_CONFIG_DIR = CONFIG
    }
  }, 60_000)
})

// ---------------------------------------------------------------- repo configs & trust pinning

describe("locked settings in repo configs", () => {
  let repos = 0
  const makeRepo = (configToml: string) => {
    const root = join(TMP, `repo-${++repos}`)
    mkdirSync(join(root, ".sbxctl"), { recursive: true })
    writeFileSync(join(root, ".sbxctl", "config.toml"), configToml)
    spawnSync("git", ["init", "-q", root])
    spawnSync("git", ["-C", root, "remote", "add", "origin", "git@github.com:acme/app.git"])
    return root
  }

  test("blocks personal overrides in both non-shared and shared repo profiles, including aws_profile", async () => {
    delete process.env.SBX_REPO
    mkdirSync(CONFIG_DIR, { recursive: true })
    writeFileSync(
      join(CONFIG_DIR, "config.toml"),
      `
aws_profile = "personal-aws"
[defaults]
locked = ["t3.app"]

[profiles.mine]
locked = ["codex.model"]
[profiles.mine.modal]
profile = "acme"
[profiles.mine.ssh]
enabled = true

[profiles.app]
locked = ["*"]
[profiles.app.sandbox]
cpu = 16
[profiles.app.welcome]
prompt = "my prompt"
[profiles.app.git]
name = "My Name"
[profiles.app.secrets]
profile = "override-aws"

[profiles.sharedapp]
extends = "mine"
[profiles.sharedapp.t3]
app = false
[profiles.sharedapp.rex]
app = false
`,
    )

    // 1) Non-shared repo profile with specific locks + user's `locked` must not leak via `extends`.
    const nonSharedRoot = makeRepo(`
[defaults]
locked = ["sandbox.cpu"]
[profiles.app]
extends = "mine"
locked = ["secrets.profile", "state.profile"]
[profiles.app.sandbox]
cpu = 2
[profiles.app.welcome]
prompt = "repo prompt"
`)
    repo.trust(repo.findRepo(nonSharedRoot)!, ["app"])
    const r1 = await loadRoot(nonSharedRoot)
    const app = r1.profile("app")
    expect(app.locked).toEqual(["sandbox.cpu", "secrets.profile", "state.profile"])
    // User's sandbox.cpu and locked are ignored; user's unlocked welcome.prompt wins; base `mine` extends still works.
    expect(app.ignored).toEqual(["locked", "sandbox.cpu", "secrets.profile"])
    expect(app.settings.cpu).toBe(2)
    expect(app.settings.welcome.prompt).toBe("my prompt")
    // User's top-level `aws_profile` does not populate locked `secrets.profile` in repo profile,
    // while `mine` (user's own standalone profile) keeps `aws_profile` even with `locked = ["*"]`.
    const descApp = r1.describe!("app")
    expect(entry(descApp, "secrets", "profile")).toMatchObject({ value: "", from: "default", locked: true, changeable: false })
    expect(entry(descApp, "nitro", "aws_profile")).toMatchObject({ value: "personal-aws", from: "your aws_profile", changeable: true })
    expect(entry(descApp, "t3", "app")).toMatchObject({ changeable: true }) // user's [defaults] locked did NOT leak!

    // Standalone profile with aws_profile + locked = ["*"] still receives its own host aws_profile.
    const standalone = join(TMP, "standalone-aws-locked.toml")
    writeFileSync(
      standalone,
      `
aws_profile = "solo-aws"
[profiles.solo]
locked = ["*"]
[profiles.solo.nitro]
region = "us-west-2"
[profiles.solo.ssh]
enabled = true
`,
    )
    const soloSettings = tomlRoot(standalone).describe!("solo")
    expect(entry(soloSettings, "nitro", "aws_profile")).toMatchObject({ value: "solo-aws", from: "your aws_profile" })

    // 2) Shared repo profile with MACHINE_ONLY lock (`t3.app`) blocks even MACHINE_ONLY personal override.
    const sharedRoot = makeRepo(`
[profiles.sharedapp]
extends = "mine"
locked = ["t3.app"]
[profiles.sharedapp.state]
provider = "aws"
`)
    repo.trust(repo.findRepo(sharedRoot)!, ["sharedapp"])
    const r2 = await loadRoot(sharedRoot)
    const sharedApp = r2.profile("sharedapp")
    expect(sharedApp.ignored).toEqual(["t3.app"])
    expect(entry(r2.describe!("sharedapp"), "t3", "app")).toMatchObject({ value: true, from: "default", locked: true, changeable: false })
    expect(entry(r2.describe!("sharedapp"), "rex", "app")).toMatchObject({ value: false, from: "yours", changeable: true })

    // 3) `extends` remains allowed even when repo profile has `locked = ["*"]`.
    const allLockedRoot = makeRepo(`
[profiles.app]
extends = "mine"
locked = ["*"]
[profiles.app.sandbox]
cpu = 2
`)
    repo.trust(repo.findRepo(allLockedRoot)!, ["app"])
    const allLocked = (await loadRoot(allLockedRoot)).profile("app")
    expect(allLocked.base).toBe("mine")
    expect(allLocked.settings.cpu).toBe(2)
    expect(allLocked.settings.welcome.prompt).toBe("hello world")
    expect(allLocked.ignored).toEqual(["locked", "sandbox.cpu", "welcome.prompt", "git.name", "secrets.profile"])
  })

  test("repo.ts trust pinning: sandbox-only locked stays trusted once; beyond-sandbox pins", () => {
    delete process.env.SBX_REPO
    const inside = makeRepo(`
[defaults]
locked = ["sandbox.*"]
[profiles.app]
extends = "mine"
locked = ["repo.app", "codex.model", "sleep.idle_minutes", "welcome.enabled", "agents.claude"]
`)
    expect(repo.pinnedBecause(repo.findRepo(inside)!)).toBeNull()

    for (const [addition, expected] of [
      ['locked = ["t3.app"]', "locked"],
      ['locked = ["aws.bedrock"]', "locked"],
      ['locked = ["codex.*"]', "locked"],
      ['locked = ["*"]', "locked"],
      ['locked = ["provider"]', "locked"],
      ['locked = "bad"', "locked"],
    ] as const) {
      const pinned = makeRepo(`[profiles.app]\nextends = "mine"\n${addition}\n`)
      expect(repo.pinnedBecause(repo.findRepo(pinned)!), addition).toBe(`its profile app sets ${expected}, which reaches beyond the sandbox`)
    }
    const defaultsPinned = makeRepo('[defaults]\nlocked = ["aws.bedrock"]\n[profiles.app]\nextends = "mine"\n')
    expect(repo.pinnedBecause(repo.findRepo(defaultsPinned)!)).toBe("its [defaults] set locked, which reaches beyond the sandbox")
  })
})

// ---------------------------------------------------------------- CLI & import

describe("CLI, config check, and withImported", () => {
  test("sbx config check, profile set/unset/settings/show, and doctor work end-to-end", async () => {
    const home = join(TMP, "cli-home")
    const cfgDir = join(home, "config")
    const repoDir = join(home, "repo")
    mkdirSync(cfgDir, { recursive: true })
    mkdirSync(join(repoDir, ".sbxctl"), { recursive: true })
    spawnSync("git", ["init", "-q", repoDir])
    spawnSync("git", ["-C", repoDir, "remote", "add", "origin", "git@github.com:acme/app.git"])

    const sbx = (cwd: string, ...args: string[]) => {
      const r = spawnSync(process.execPath, [join(SRC, "cli.ts"), ...args], {
        cwd,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH ?? "",
          HOME: home,
          SBX_CONFIG_DIR: cfgDir,
          SBX_STATE_DIR: join(home, "state"),
          SBX_NO_PIN: "1",
          SBXCTL_PROG: "sbx",
          SBX_TRUST: "1",
        },
      })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr }
    }

    const userToml = join(cfgDir, "config.toml")
    writeFileSync(
      userToml,
      `
[profiles.mine.modal]
profile = "acme"
[profiles.mine.ssh]
enabled = true

[profiles.app.sandbox]
cpu = 16
`,
    )
    writeFileSync(
      join(repoDir, ".sbxctl", "config.toml"),
      `
[profiles.app]
extends = "mine"
locked = ["sandbox.cpu"]
[profiles.app.sandbox]
cpu = 2
`,
    )

    // `config check` passes valid locked, warns on typo, errors on non-list.
    expect(JSON.parse(sbx(repoDir, "config", "check", "--json").stdout).ok).toBe(true)

    // `profile set` refuses locked key and `locked` on repo profile, allows unset.
    const refusedCpu = sbx(repoDir, "profile", "set", "app", "sandbox.cpu", "8")
    expect(refusedCpu.code).toBe(1)
    expect(refusedCpu.stderr).toContain("sandbox.cpu is locked")
    const refusedLocked = sbx(repoDir, "profile", "set", "app", "locked", '["*"]')
    expect(refusedLocked.code).toBe(1)
    expect(refusedLocked.stderr).toContain("repo config to say")

    // `profile settings` (text + JSON), `profile show`, and `doctor` display `locked` and `ignoredOfYours`.
    const settingsText = sbx(repoDir, "profile", "settings", "app").stdout
    expect(settingsText).toContain("(locked)")
    expect(settingsText).toContain("yours, ignored here (locked in the repo's config): sandbox.cpu")
    const settingsJson = JSON.parse(sbx(repoDir, "profile", "settings", "app", "--json").stdout)
    expect(settingsJson.locked).toEqual(["sandbox.cpu"])
    expect(settingsJson.ignored).toEqual(["sandbox.cpu"])
    expect(JSON.parse(sbx(repoDir, "profile", "show", "app").stdout)).toMatchObject({ locked: ["sandbox.cpu"], ignoredOfYours: ["sandbox.cpu"] })
    const doc = JSON.parse(sbx(repoDir, "doctor", "-p", "app", "--json").stdout)
    expect(doc.ignoredOfYours).toEqual(["sandbox.cpu"])

    // Unsetting clears the ignored personal setting.
    expect(sbx(repoDir, "profile", "unset", "app", "sandbox.cpu").code).toBe(0)
    expect(JSON.parse(sbx(repoDir, "profile", "settings", "app", "--json").stdout).ignored).toEqual([])

    // Local profile: `profile set` validates `locked`, writes valid `locked`, and `config check` catches invalid ones.
    const badType = sbx(home, "profile", "set", "mine", "locked", "aws.bedrock")
    expect(badType.code).toBe(1)
    expect(badType.stderr).toContain("locked must be a list")
    const badTypo = sbx(home, "profile", "set", "mine", "locked", '["sandbox.memroy"]')
    expect(badTypo.code).toBe(1)
    expect(badTypo.stderr).toContain("Did you mean sandbox.memory")
    expect(sbx(home, "profile", "set", "mine", "locked", '["aws.bedrock", "models.*"]').code).toBe(0)
    expect(readFileSync(userToml, "utf8")).toContain('locked = ["aws.bedrock", "models.*"]')
    expect(JSON.parse(sbx(home, "config", "check", "--json").stdout).ok).toBe(true)

    // `config check` warns on unknown entry in `locked` and errors on non-list.
    writeFileSync(userToml, readFileSync(userToml, "utf8").replace('["aws.bedrock", "models.*"]', '["sandbox.memroy"]'))
    const warnCheck = sbx(home, "config", "check", "--json")
    expect(warnCheck.code).toBe(1)
    expect(JSON.parse(warnCheck.stdout).problems[0]).toMatchObject({ level: "warning", setting: "locked" })

    writeFileSync(userToml, readFileSync(userToml, "utf8").replace('["sandbox.memroy"]', '"not-a-list"'))
    const errCheck = sbx(home, "config", "check", "--json")
    expect(errCheck.code).toBe(1)
    expect(JSON.parse(errCheck.stdout).problems[0]).toMatchObject({ level: "error", setting: "locked" })

    // `checkConfig()` helper matches too (uses host.ts `CONFIG_DIR`).
    mkdirSync(CONFIG_DIR, { recursive: true })
    writeFileSync(join(CONFIG_DIR, "config.toml"), readFileSync(userToml, "utf8"))
    await expect(checkConfig(home)).resolves.toMatchObject({
      ok: false,
      problems: [expect.objectContaining({ level: "error", setting: "locked" })],
    })
  })

  test("withImported unions [defaults].locked and [profiles.NAME].locked", () => {
    const imported = withImported(
      "",
      `
[defaults]
locked = ["aws.bedrock"]
[profiles.team]
locked = ["models.*", "aws.bedrock"]
[profiles.team.modal]
profile = "acme"
[profiles.team.ssh]
enabled = true
`,
    )
    expect((parse(imported.text) as { profiles: { team: { locked: string[] } } }).profiles.team.locked).toEqual(["aws.bedrock", "models.*"])
  })
})
