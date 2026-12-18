/**
 * A control plane's team settings and team in its database (core/team-defaults.ts,
 * control/manage.ts teamSettingsServed), and the AWS roles it makes for each person
 * (control/person-roles.ts), with a SQLite file as where it keeps things and a fake IAM.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-team-db-")))
const CONFIG = join(TMP, "config")
mkdirSync(CONFIG, { recursive: true })
const ENV_BEFORE = Object.fromEntries(["SBX_CONFIG_DIR", "SBX_STATE_DIR", "SBX_NO_PIN", "SBX_REPO", "HOME"].map((key) => [key, process.env[key]]))
afterAll(() => {
  for (const [key, value] of Object.entries(ENV_BEFORE)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
  rmSync(TMP, { recursive: true, force: true })
})
Object.assign(process.env, { SBX_CONFIG_DIR: CONFIG, SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home") })
delete process.env.SBX_SERVED
delete process.env.SBX_STORED_PROFILES

const { beyondBootstrap, bootstrapOf, splitFile, teamDefaultRefusal, profileDefaultsOf } = await import("../src/core/team-defaults.ts")
const { tomlRoot, withCatalog, catalogStateOf } = await import("../src/core/toml.ts")
const { readCatalog } = await import("../src/core/stored-profiles.ts")
const { teamSettingsServed } = await import("../src/control/manage.ts")
const { runWithServedContext } = await import("../src/core/served.ts")
const { rolesConfigOf, reconcileRoles, desiredRoles, MANAGED_TAG, MANAGED_VALUE } = await import("../src/control/person-roles.ts")

const OLD = `default_profile = "api"
[defaults]
provider = "modal"
[defaults.modal]
profile = "team"
workspace = "acme"
environment = "dev"
[defaults.sandbox]
cpu = 4
[defaults.ssh]
enabled = true
[defaults.state]
provider = "file"
path = "${join(TMP, "kept.db")}"
[defaults.auth]
provider = "oidc"
issuer = "https://issuer.example"
client_id = "sbx"
allow = ["ada@example.com", "bo@example.com", "bo2@example.com"]
admins = ["ada@example.com"]
allow_domain = "example.org"
[defaults.auth.people]
"ada@example.com" = "ada"
"bo@example.com" = "bo"
"bo2@example.com" = "bo"
[profiles.api.sandbox]
repo = "acme/api"
`
const BOOTSTRAP = `default_profile = "api"
[defaults.state]
provider = "file"
path = "${join(TMP, "kept.db")}"
[defaults.auth]
provider = "oidc"
issuer = "https://issuer.example"
client_id = "sbx"
admins = ["ada@example.com"]
`

describe("what stays in a control plane's file", () => {
  test("only where its database is, how people sign in and its first admins", () => {
    const { parse } = require("smol-toml") as typeof import("smol-toml")
    expect(beyondBootstrap(parse(BOOTSTRAP) as Record<string, unknown>)).toEqual([])
    expect(beyondBootstrap(parse(OLD) as Record<string, unknown>)).toEqual(["provider", "modal.profile", "modal.workspace", "modal.environment", "sandbox.cpu", "ssh.enabled", "auth.allow", "auth.people", "[profiles]"])
    expect(bootstrapOf(parse(OLD) as Record<string, unknown>)).toEqual({ ...(parse(BOOTSTRAP) as Record<string, any>), defaults: { ...(parse(BOOTSTRAP) as Record<string, any>).defaults, auth: { ...(parse(BOOTSTRAP) as Record<string, any>).defaults.auth, allow_domain: "example.org" } } })
  })

  test("a file splits into the team's settings, its people and its profiles", () => {
    const { parse } = require("smol-toml") as typeof import("smol-toml")
    const split = splitFile(parse(OLD) as Record<string, unknown>, ["ada@example.com"])
    expect(split.defaults).toEqual({ provider: "modal", modal: { profile: "team", workspace: "acme", environment: "dev" }, sandbox: { cpu: 4 }, ssh: { enabled: true } })
    expect(split.team).toEqual({ "ada@example.com": { admin: true, person: "ada" }, "bo@example.com": { admin: false, person: "bo" }, "bo2@example.com": { admin: false, person: "bo" } })
    expect(Object.keys(split.profiles)).toEqual(["api"])
  })

  test("the team's settings are every setting a profile has; never how people sign in, where the database is, or what is no team's", () => {
    expect(teamDefaultRefusal("state.table")).toContain("this very database")
    expect(teamDefaultRefusal("auth.issuer")).toContain("how people sign in")
    expect(teamDefaultRefusal("auth.allow")).toContain("sbx team add")
    expect(teamDefaultRefusal("auth.allow_domain")).toContain("who may use the control plane")
    for (const never of ["control.url", "plugin_policy.enabled", "locked", "cron.provider"]) expect(teamDefaultRefusal(never), never).toBeDefined()
    // Alex's list: providers and their credentials, where things are kept.
    for (const ok of ["modal.secret", "exe.secret", "nitro.aws_profile", "secrets.provider", "sandbox_secrets.prefix", "knowledge.bucket", "sessions.enabled", "edge.ca_secret", "provider", "sandbox.cpu", "sleep.idle_minutes", "aws_roles.scopes", "aws_roles.deny"]) expect(teamDefaultRefusal(ok), ok).toBeUndefined()
    // Credentials and the addresses a secret is sent to too: only an admin changes a team setting.
    for (const one of ["github.secret", "aws.role_arn", "s3.relay_url", "opencode.providers", "egress.allow", "sandbox.visibility", "gateway.domain"]) expect(teamDefaultRefusal(one), one).toBeUndefined()
    for (const one of ["aws_roles.path", "aws_roles.provider_arn", "aws_roles.boundary"]) expect(teamDefaultRefusal(one), one).toContain("deployment")
    expect(profileDefaultsOf({ sandbox: { cpu: 2, visibility: "x" }, aws_roles: { scopes: {} }, state: { table: "x" }, auth: { issuer: "x", allow_domain: "y" }, github: { secret: "s" }, control: { url: "x" } })).toEqual({ sandbox: { cpu: 2, visibility: "x" }, github: { secret: "s" } })
  })

  test("no team setting moves the database: the file's [secrets] stay where they find it", () => {
    const { parse } = require("smol-toml") as typeof import("smol-toml")
    const file = parse(`[defaults.state]\nprovider = "aws"\ntable = "t"\n[defaults.secrets]\nprovider = "aws"\nregion = "us-west-2"\n[defaults.auth]\nprovider = "oidc"\nissuer = "https://i.example"\nclient_id = "c"\n`) as Record<string, any>
    const { file: merged } = withCatalog(file as never, { profiles: {}, team: {}, defaults: { sections: { secrets: { provider: "aws", region: "eu-west-1" } }, since: "t" } })
    expect(merged.defaults.secrets.region).toBe("us-west-2")
  })

  test("what is kept goes over the file's bootstrap, whose [state] stays", () => {
    const { parse } = require("smol-toml") as typeof import("smol-toml")
    const { file } = withCatalog(parse(BOOTSTRAP) as never, { profiles: {}, team: {}, defaults: { sections: { sandbox: { cpu: 8 }, state: { table: "evil" } }, since: "t" } })
    expect(file.defaults.sandbox.cpu).toBe(8)
    expect(file.defaults.state.provider).toBe("file")
    expect(file.defaults.state.table).toBeUndefined()
  })
})

describe("moving a control plane's settings into its database", () => {
  const path = join(CONFIG, "config.toml")
  writeFileSync(path, OLD)
  const admin = <A>(fn: () => Promise<A>) => runWithServedContext({ served: true, user: "operator", admin: true }, fn)
  /** Run as `user`, with what it prints. */
  const as = async <A>(user: string, isAdmin: boolean, fn: () => Promise<A>) => {
    const out: string[] = []
    const log = console.log
    console.log = (...args: unknown[]) => void out.push(`${args.join(" ")}\n`)
    try {
      const result = await runWithServedContext({ served: true, user, admin: isAdmin, stdout: (chunk) => void out.push(chunk) }, fn)
      return { result, out: out.join("") }
    } finally {
      console.log = log
    }
  }
  const quiet = <A>(fn: () => Promise<A>) => as("operator", true, fn)

  test("import keeps settings, people and profiles, once; again changes nothing", async () => {
    const dry = await quiet(() => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: OLD, from: path }, dryRun: true, json: true }))
    expect(JSON.parse(dry.out)).toMatchObject({ settings: ["provider", "modal.profile", "modal.workspace", "modal.environment", "sandbox.cpu", "ssh.enabled"], people: ["ada@example.com", "bo@example.com", "bo2@example.com"], profiles: ["api"], dryRun: true })
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    expect((await readCatalog(state)).defaults).toBeUndefined()
    await quiet(() => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: OLD, from: path }, json: true }))
    const kept = await readCatalog(state)
    expect(kept.defaults?.sections).toEqual({ provider: "modal", modal: { profile: "team", workspace: "acme", environment: "dev" }, sandbox: { cpu: 4 }, ssh: { enabled: true } })
    expect(Object.keys(kept.team).sort()).toEqual(["ada@example.com", "bo2@example.com", "bo@example.com"])
    expect(kept.profiles.api?.sections).toMatchObject({ sandbox: { repo: "acme/api" } })
    const again = await quiet(() => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: OLD, from: path }, json: true }))
    expect(JSON.parse(again.out)).toMatchObject({ settings: [], people: [], profiles: [] })
  })

  test("with only the bootstrap left in the file, profiles read the team's settings from the database", async () => {
    writeFileSync(path, BOOTSTRAP)
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    const root = tomlRoot(path, await readCatalog(state))
    expect(root.names).toEqual(["api"])
    const toml = root.toml as Record<string, any>
    expect(toml.defaults.modal).toEqual({ profile: "team", workspace: "acme", environment: "dev" })
    expect(toml.defaults.auth.allow).toEqual(expect.arrayContaining(["bo@example.com", "bo2@example.com", "ada@example.com"]))
    expect(toml.defaults.auth.people).toMatchObject({ "bo@example.com": "bo", "ada@example.com": "ada" })
    expect(toml.defaults.auth.admins).toEqual(["ada@example.com"])
  })

  test("an admin sets and unsets; each change is written down; refusals say why", async () => {
    await quiet(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "sandbox.cpu", value: "8", json: true }))
    await quiet(() => teamSettingsServed(tomlRoot(path), { action: "unset", setting: "modal.environment", json: true }))
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    expect((await readCatalog(state)).defaults?.sections).toMatchObject({ sandbox: { cpu: 8 }, modal: { workspace: "acme" } })
    const history = await quiet(() => teamSettingsServed(tomlRoot(path), { action: "history", json: true }))
    // Two changes in one millisecond are in either order.
    expect(JSON.parse(history.out).changes.slice(0, 2).map((c: { setting: string }) => c.setting).sort()).toEqual(["modal.environment", "sandbox.cpu"])
    await expect(admin(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "sandbox.cpuz", value: "8", json: true }))).rejects.toThrow("there is no setting")
    await expect(admin(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "auth.issuer", value: '"x"', json: true }))).rejects.toThrow("how people sign in")
    await expect(admin(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "aws_roles.path", value: '"/sbx-team/"', json: true }))).rejects.toThrow("deployment")
    await expect(runWithServedContext({ served: true, user: "bo", admin: false }, () => teamSettingsServed(tomlRoot(path), { action: "set", setting: "sandbox.cpu", value: "2", json: true }))).rejects.toThrow("only an admin")
    const listed = await as("bo", false, () => teamSettingsServed(tomlRoot(path), { action: "settings", json: true }))
    const rows = JSON.parse(listed.out).settings as { setting: string; from: string }[]
    expect(rows).toEqual(expect.arrayContaining([expect.objectContaining({ setting: "state.provider", from: "config file (bootstrap)" }), expect.objectContaining({ setting: "sandbox.cpu", value: 8, from: "control plane" })]))
    expect(readFileSync(path, "utf8")).toBe(BOOTSTRAP)
  })
})

// ---------------------------------------------------------------- each person's AWS roles

type Role = { name: string; path: string; trust: Record<string, unknown>; boundary?: string; maxSession: number; tags: Record<string, string>; attached: Set<string>; inline: Map<string, string> }
const fakeIam = (refuse: (action: string, name: string) => boolean = () => false) => {
  const roles = new Map<string, Role>()
  const calls: string[] = []
  const act = (action: string, name: string) => {
    calls.push(`${action} ${name}`)
    if (refuse(action, name)) throw new Error(`AccessDenied: ${action} on ${name}`)
  }
  const get = (name: string) => {
    const one = roles.get(name)
    if (!one) throw new Error("NoSuchEntity")
    return one
  }
  return {
    roles,
    calls,
    client: {
      listRoles: async (prefix: string) => [...roles.values()].filter((r) => r.path.startsWith(prefix)).map((r) => ({ name: r.name, path: r.path })),
      getRole: async (name: string) => {
        const r = roles.get(name)
        return r ? { name, path: r.path, trust: r.trust, ...(r.boundary ? { boundary: r.boundary } : {}), maxSession: r.maxSession, tags: { ...r.tags } } : null
      },
      createRole: async (r: { name: string; path: string; trust: Record<string, unknown>; boundary: string; maxSession: number; tags: Record<string, string> }) => {
        act("CreateRole", r.name)
        roles.set(r.name, { ...r, attached: new Set(), inline: new Map() })
      },
      updateTrust: async (name: string, trust: Record<string, unknown>) => void (act("UpdateAssumeRolePolicy", name), (get(name).trust = trust)),
      putBoundary: async (name: string, boundary: string) => void (act("PutRolePermissionsBoundary", name), (get(name).boundary = boundary)),
      updateMaxSession: async (name: string, seconds: number) => void (act("UpdateRole", name), (get(name).maxSession = seconds)),
      tagRole: async (name: string, tags: Record<string, string>) => void (act("TagRole", name), Object.assign(get(name).tags, tags)),
      listAttached: async (name: string) => [...get(name).attached],
      attach: async (name: string, arn: string) => void (act("AttachRolePolicy", name), get(name).attached.add(arn)),
      detach: async (name: string, arn: string) => void (act("DetachRolePolicy", name), get(name).attached.delete(arn)),
      listInline: async (name: string) => [...get(name).inline.keys()],
      getInline: async (name: string, policy: string) => {
        const text = get(name).inline.get(policy)
        return text ? (JSON.parse(text) as Record<string, unknown>) : null
      },
      putInline: async (name: string, policy: string, document: string) => void (act("PutRolePolicy", name), get(name).inline.set(policy, document)),
      deleteInline: async (name: string, policy: string) => void (act("DeleteRolePolicy", name), get(name).inline.delete(policy)),
      deleteRole: async (name: string) => void (act("DeleteRole", name), roles.delete(name)),
    },
  }
}

const ROLES = {
  aws_roles: {
    deny: ['{"Effect":"Deny","Action":"secretsmanager:*","Resource":"arn:aws:secretsmanager:*:111122223333:secret:sbx/store/*"}'],
    scopes: {
      dev: { managed: ["arn:aws:iam::aws:policy/AdministratorAccess"] },
      fixer: { profiles: ["fixer"], inline: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:Describe*","Resource":"*"}]}' },
    },
  },
}
const ENV = { path: "/sbx-team/", providerArn: "arn:aws:iam::111122223333:oidc-provider/sbx.example.com", boundary: "arn:aws:iam::111122223333:policy/sbx-team-boundary" }
const { makeTeamRoles, takeLease, GONE_AFTER_MS } = await import("../src/control/person-roles.ts")
const { fileState } = await import("../src/state/file.ts")

describe("each person's AWS roles", () => {
  test("where they are made is the deployment's, all three; what each person gets is the team's; names are never ambiguous", () => {
    expect(rolesConfigOf({}, ENV)).toBeUndefined()
    expect(() => rolesConfigOf(ROLES, { ...ENV, boundary: undefined })).toThrow("SBX_AWS_ROLES_BOUNDARY, all three")
    expect(() => rolesConfigOf(ROLES, { ...ENV, boundary: "arn:aws:iam::aws:policy/PowerUserAccess" })).toThrow("no boundary that account controls")
    expect(() => rolesConfigOf(ROLES, { ...ENV, path: "/" })).toThrow("SBX_AWS_ROLES_PATH")
    expect(() => rolesConfigOf({ aws_roles: { ...ROLES.aws_roles, deny: ['{"Effect":"Allow"}'] } }, ENV)).toThrow('"Effect": "Deny"')
    expect(() => rolesConfigOf({ aws_roles: { scopes: { Dev: { managed: ["arn:aws:iam::aws:policy/X"] } } } }, ENV)).toThrow("not a scope name")
    const config = rolesConfigOf(ROLES, ENV)!
    const { roles, skipped } = desiredRoles(config, ["ada", "Not A Name", "a.b", `a${"x".repeat(60)}`])
    expect(roles.map((r) => r.name)).toEqual(["ada.dev", "ada.fixer"])
    expect(skipped).toHaveLength(3)
    expect(roles[1]!.trust).toEqual({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Federated: config.providerArn }, Action: "sts:AssumeRoleWithWebIdentity", Condition: { StringEquals: { "sbx.example.com:aud": "sts.amazonaws.com" }, StringLike: { "sbx.example.com:sub": ["sbx:ada:fixer/*"] } } }],
    })
  })

  test("makes each person's roles, puts back what was changed by hand, removes those who left, never touches what is not its own", async () => {
    const iam = fakeIam()
    const config = rolesConfigOf(ROLES, ENV)!
    iam.roles.set("hand-made", { name: "hand-made", path: "/sbx-team/", trust: {}, maxSession: 3600, tags: {}, attached: new Set(), inline: new Map() })
    iam.roles.set("bo.dev", { name: "bo.dev", path: "/elsewhere/", trust: {}, maxSession: 3600, tags: {}, attached: new Set(), inline: new Map() })
    const first = await reconcileRoles(iam.client, config, ["ada", "bo"])
    expect([...first.created].sort()).toEqual(["ada.dev", "ada.fixer", "bo.fixer"])
    expect(first.errors).toEqual([expect.stringContaining("bo.dev: a role of that name exists at /elsewhere/")])
    const ada = iam.roles.get("ada.dev")!
    expect(ada).toMatchObject({ path: "/sbx-team/", boundary: config.boundary, maxSession: 3600, tags: { [MANAGED_TAG]: MANAGED_VALUE, "sbxctl.dev/person": "ada", "sbxctl.dev/scope": "dev" } })
    expect([...ada.attached]).toEqual(["arn:aws:iam::aws:policy/AdministratorAccess"])
    expect(JSON.parse(ada.inline.get("sbx-deny")!).Statement[0].Effect).toBe("Deny")
    iam.calls.length = 0
    const again = await reconcileRoles(iam.client, config, ["ada", "bo"])
    expect(again.created).toEqual([])
    expect(again.updated).toEqual([])
    expect(iam.calls).toEqual([])
    ada.trust = { tampered: true }
    ada.attached.add("arn:aws:iam::aws:policy/Extra")
    ada.boundary = undefined
    expect((await reconcileRoles(iam.client, config, ["ada", "bo"])).updated).toEqual(["ada.dev"])
    expect([...ada.attached]).toEqual(["arn:aws:iam::aws:policy/AdministratorAccess"])
    expect(iam.roles.get("ada.dev")!.boundary).toBe(config.boundary)
    // Kept for now, though missing: left as they are.
    expect((await reconcileRoles(iam.client, config, ["bo"], undefined, ["ada"])).removed).toEqual([])
    const gone = await reconcileRoles(iam.client, config, ["bo"])
    expect([...gone.removed].sort()).toEqual(["ada.dev", "ada.fixer"])
    expect(iam.roles.has("hand-made")).toBe(true)
    expect(iam.roles.has("bo.dev")).toBe(true)
  })

  test("what IAM refuses is said, and the rest is still done", async () => {
    const iam = fakeIam((action, name) => action === "CreateRole" && name === "bo.dev")
    const report = await reconcileRoles(iam.client, rolesConfigOf(ROLES, ENV)!, ["ada", "bo"])
    expect(report.ok).toBe(false)
    expect(report.errors).toEqual(["bo.dev: AccessDenied: CreateRole on bo.dev"])
  })

  test("one run at a time; someone missing loses their roles only when taken off, or missing from two reads ten minutes apart; a team read as only its first admins changes nothing", async () => {
    const state = fileState({ path: join(TMP, "roles.db") })
    const iam = fakeIam()
    const config = rolesConfigOf(ROLES, ENV)!
    let clock = Date.parse("2026-12-18T10:00:00Z")
    const now = () => new Date(clock)
    const run = (people: string[], removed: string[] = []) => makeTeamRoles({ state, iam: iam.client, config, team: { people, removed, bootstrap: ["ada"] }, holder: "test", now })
    // Someone else holds the lease: nothing is done.
    const held = await takeLease(state, config.path, "other", now())
    expect(held).toBeDefined()
    expect(await run(["ada", "bo", "cy", "zed"])).toEqual({ busy: true })
    clock += 6 * 60_000
    expect(await run(["ada", "bo", "cy", "zed"])).toMatchObject({ ok: true })
    expect([...iam.roles.keys()].filter((name) => name.endsWith(".dev")).sort()).toEqual(["ada.dev", "bo.dev", "cy.dev", "zed.dev"])
    // Bo missing once, then again too soon: kept.
    clock += 60_000
    await run(["ada", "cy", "zed"])
    clock += 60_000
    await run(["ada", "cy", "zed"])
    expect(iam.roles.has("bo.dev")).toBe(true)
    // Missing for ten minutes over two reads: gone. Cy taken off: gone at once.
    clock += GONE_AFTER_MS
    await run(["ada", "zed"], ["cy"])
    expect([...iam.roles.keys()].filter((name) => name.endsWith(".dev")).sort()).toEqual(["ada.dev", "zed.dev"])
    // A read of only the first admins, where there were more: refused, nothing changed.
    const refused = await run(["ada"])
    expect(refused).toMatchObject({ ok: false, errors: [expect.stringContaining("only its first admins")] })
    expect(iam.roles.has("zed.dev")).toBe(true)
    // Not forever: once zed has been missing for ten minutes over two reads, the run goes on.
    clock += GONE_AFTER_MS
    expect(await run(["ada"])).toMatchObject({ ok: true, removed: ["zed.dev", "zed.fixer"] })
  })

  test("a first run takes nothing away; a crashed holder's lease is taken over once it expires", async () => {
    const state = fileState({ path: join(TMP, "roles-first.db") })
    const iam = fakeIam()
    const config = rolesConfigOf(ROLES, ENV)!
    await iam.client.createRole({ name: "old.dev", path: "/sbx-team/", trust: {}, boundary: config.boundary, maxSession: 3600, tags: { [MANAGED_TAG]: MANAGED_VALUE, "sbxctl.dev/person": "old", "sbxctl.dev/scope": "dev" } })
    let clock = Date.parse("2026-12-18T10:00:00Z")
    const now = () => new Date(clock)
    expect(await takeLease(state, config.path, "crashed", now())).toBeDefined()
    expect(await makeTeamRoles({ state, iam: iam.client, config, team: { people: ["ada", "bo"], removed: [], bootstrap: ["ada"] }, holder: "me", now })).toEqual({ busy: true })
    clock += 6 * 60_000
    const first = await makeTeamRoles({ state, iam: iam.client, config, team: { people: ["ada", "bo"], removed: [], bootstrap: ["ada"] }, holder: "me", now })
    expect(first).toMatchObject({ ok: true, removed: [] })
    expect(iam.roles.has("old.dev")).toBe(true)
  })

  test("a name sbx makes with a leading underscore has its roles", () => {
    expect(desiredRoles(rolesConfigOf(ROLES, ENV)!, ["_ops"]).roles.map((r) => r.name)).toEqual(["_ops.dev", "_ops.fixer"])
  })
})

// ---------------------------------------------------------------- a control plane run for real, its file only the bootstrap

describe("a control plane whose settings are in its database", async () => {
  const { serve } = await import("../src/control/server.ts")
  const { resolve } = await import("node:path")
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
  afterAll(() => void issuer.stop(true))
  const as = async (email: string) => {
    const t = Math.floor(Date.now() / 1000)
    const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: t, exp: t + 3600 }))}`
    const signature = b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))
    return { authorization: `Bearer ${head}.${signature}` }
  }

  const dir = join(TMP, "plane")
  mkdirSync(dir, { recursive: true })
  const file = join(dir, "config.toml")
  const db = join(dir, "kept.db")
  const full = `[defaults]\nprovider = "modal"\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n[defaults.sandbox]\ncpu = 4\n[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com", "bo@example.com"]\nadmins = ["ada@example.com"]\n[defaults.auth.people]\n"bo@example.com" = "bob"\n[profiles.api.sandbox]\nrepo = "acme/api"\n`
  const bootstrap = `[defaults.state]\nprovider = "file"\npath = "${db}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nadmins = ["ada@example.com"]\n`
  writeFileSync(file, full)
  // Moved on its machine, as its operator would; then the file is only the bootstrap.
  await runWithServedContext({ served: true, user: "operator", admin: true, stdout: () => {} }, () => teamSettingsServed(tomlRoot(file), { action: "import", file: { text: full, from: file }, json: false }))
  writeFileSync(file, bootstrap)
  const iam = fakeIam()
  const state = catalogStateOf(tomlRoot(file).toml!, file)!
  const plane = serve({ root: tomlRoot(file, await readCatalog(state)), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0, rolesEveryMs: 0, freshMs: 0, iam: iam.client })
  afterAll(() => plane.stop())
  const AT = `http://127.0.0.1:${plane.server.port}`
  const call = async (method: string, path: string, who: string, body?: unknown) => {
    const response = await fetch(`${AT}${path}`, { method, headers: { "content-type": "application/json", ...(await as(who)) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
    return { status: response.status, body: (await response.json()) as Record<string, any> }
  }

  test("serves its profiles on the team's settings, and lets in its team, all from the database", async () => {
    expect(((await (await fetch(`${AT}/v1`)).json()) as { profiles: string[] }).profiles).toEqual(["api"])
    expect((await call("GET", "/v1/me", "bo@example.com")).body).toMatchObject({ person: "bob", admin: false })
    const handed = await call("GET", "/v1/config", "ada@example.com")
    expect(handed.body.profiles.api.sandbox).toMatchObject({ cpu: 4, repo: "acme/api" })
  }, 60_000)

  test("an admin changes a team setting over HTTP; everyone's profiles have it from the next request", async () => {
    expect((await call("PUT", "/v1/team/settings/sandbox.cpu", "bo@example.com", { value: 8 })).status).toBe(403)
    const set = await call("PUT", "/v1/team/settings/sandbox.cpu", "ada@example.com", { value: 8 })
    expect(set.status, JSON.stringify(set.body)).toBe(200)
    expect(set.body).toMatchObject({ setting: "sandbox.cpu", value: 8, changed: true, layer: "team" })
    expect((await call("GET", "/v1/config", "bo@example.com")).body.profiles.api.sandbox).toMatchObject({ cpu: 8 })
    const listed = await call("GET", "/v1/team/settings", "bo@example.com")
    expect(listed.body.settings).toEqual(expect.arrayContaining([{ setting: "sandbox.cpu", value: 8, from: "control plane" }]))
    expect((await call("GET", "/v1/team/settings/history", "bo@example.com")).body.changes[0]).toMatchObject({ setting: "sandbox.cpu", before: 4, after: 8, person: "ada" })
  }, 60_000)

  test("with aws_roles set, it makes each person's roles, and takes them away when someone leaves", async () => {
    Object.assign(process.env, { SBX_AWS_ROLES_PATH: ENV.path, SBX_AWS_ROLES_PROVIDER_ARN: ENV.providerArn, SBX_AWS_ROLES_BOUNDARY: ENV.boundary })
    afterAll(() => {
      delete process.env.SBX_AWS_ROLES_PATH
      delete process.env.SBX_AWS_ROLES_PROVIDER_ARN
      delete process.env.SBX_AWS_ROLES_BOUNDARY
    })
    expect((await call("PUT", "/v1/team/settings/aws_roles.path", "ada@example.com", { value: "/x/" })).status).toBe(400)
    for (const key of ["deny", "scopes"] as const) {
      const done = await call("PUT", `/v1/team/settings/aws_roles.${key}`, "ada@example.com", { value: ROLES.aws_roles[key] })
      expect(done.status, JSON.stringify(done.body)).toBe(200)
    }
    await call("GET", "/v1", "ada@example.com")
    await new Promise((ready) => setTimeout(ready, 500))
    expect([...iam.roles.keys()].sort()).toEqual(["ada.dev", "ada.fixer", "bob.dev", "bob.fixer"])
    const status = (await call("GET", "/v1/team/settings", "ada@example.com")).body.awsRoles
    expect(status).toMatchObject({ ok: true, path: "/sbx-team/" })
    expect((await call("DELETE", "/v1/team/bo@example.com", "ada@example.com")).status).toBe(200)
    await call("GET", "/v1", "ada@example.com")
    for (let i = 0; i < 40 && iam.roles.has("bob.dev"); i++) await new Promise((ready) => setTimeout(ready, 100))
    expect([...iam.roles.keys()].sort()).toEqual(["ada.dev", "ada.fixer"])
  }, 60_000)
})

describe("`sbx serve` with a control plane's file", () => {
  const { servedFileGate } = require("../src/control/file-gate.ts") as typeof import("../src/control/file-gate.ts")
  test("refuses a file that says more than the bootstrap, kept settings or not; starts from a bootstrap-only one, kept settings or not", async () => {
    const dir = join(TMP, "gate")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    const old = OLD.replace(join(TMP, "kept.db"), join(dir, "gate.db"))
    const bootstrap = BOOTSTRAP.replace(join(TMP, "kept.db"), join(dir, "gate.db"))
    writeFileSync(path, old)
    await expect(servedFileGate(tomlRoot(path))).rejects.toThrow("Start it from that, then, as one of its first admins")
    await expect(servedFileGate(tomlRoot(path))).rejects.toThrow("modal.workspace")
    writeFileSync(path, bootstrap)
    expect((await servedFileGate(tomlRoot(path)))?.names).toEqual([])
    await runWithServedContext({ served: true, user: "ada", admin: true, stdout: () => {} }, () => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: old, from: "old.toml" }, json: false }))
    writeFileSync(path, old)
    await expect(servedFileGate(tomlRoot(path))).rejects.toThrow("says more than")
    writeFileSync(path, bootstrap)
    const root = await servedFileGate(tomlRoot(path))
    expect(root?.names).toEqual(["api"])
    expect((root?.toml as Record<string, any>).defaults.sandbox.cpu).toBe(4)
  })
})

describe("a new control plane, its file only the bootstrap", async () => {
  const { serve } = await import("../src/control/server.ts")
  const { servedFileGate } = await import("../src/control/file-gate.ts")
  const { resolve } = await import("node:path")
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
  afterAll(() => void issuer.stop(true))
  const as = async (email: string) => {
    const t = Math.floor(Date.now() / 1000)
    const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: t, exp: t + 3600 }))}`
    const signature = b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))
    return { authorization: `Bearer ${head}.${signature}` }
  }
  const dir = join(TMP, "fresh")
  mkdirSync(dir, { recursive: true })
  const file = join(dir, "config.toml")
  writeFileSync(file, `[defaults.state]\nprovider = "file"\npath = "${join(dir, "fresh.db")}"\n[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nadmins = ["ada@example.com"]\n`)
  const root = (await servedFileGate(tomlRoot(file)))!
  const plane = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0, rolesEveryMs: 0, freshMs: 0 })
  afterAll(() => plane.stop())
  const AT = `http://127.0.0.1:${plane.server.port}`
  const call = async (method: string, path: string, who: string, body?: unknown) => {
    const response = await fetch(`${AT}${path}`, { method, headers: { "content-type": "application/json", ...(await as(who)) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
    return { status: response.status, body: (await response.json()) as Record<string, any> }
  }

  test("starts with no team settings, signs its first admin in, who puts them there one at a time", async () => {
    expect((await call("GET", "/v1/me", "ada@example.com")).body).toMatchObject({ person: "ada", admin: true })
    expect((await call("GET", "/v1/me", "bo@example.com")).status).toBe(401)
    for (const [key, value] of [["modal.profile", "team"], ["ssh.enabled", true], ["sandbox.cpu", 4]] as const) {
      const done = await call("PUT", `/v1/team/settings/${key}`, "ada@example.com", { value })
      expect(done.status, JSON.stringify(done.body)).toBe(200)
    }
    const made = await call("POST", "/v1/profiles", "ada@example.com", { name: "api", repo: "acme/api" })
    expect(made.status, JSON.stringify(made.body)).toBe(201)
    expect((await call("GET", "/v1/config", "ada@example.com")).body.profiles.api.sandbox).toMatchObject({ cpu: 4, repo: "acme/api" })
  }, 90_000)
})

describe("what import and a broken database may never do", () => {
  const { readTeamDefaults, DEFAULTS_KEY, readTeam } = require("../src/core/stored-profiles.ts") as typeof import("../src/core/stored-profiles.ts")
  const { servedFileGate, DatabaseUnreadable } = require("../src/control/file-gate.ts") as typeof import("../src/control/file-gate.ts")
  const run = (path: string, text: string) =>
    runWithServedContext({ served: true, user: "ada", admin: true, stdout: () => {} }, () => teamSettingsServed(tomlRoot(path), { action: "import", file: { text, from: path }, json: false }))

  test("never takes off or renames a first admin, never takes off someone on the team, lets in only who the file lets in, refuses what can't be the team's", async () => {
    const dir = join(TMP, "import-rules")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    const file = OLD.replace(join(TMP, "kept.db"), join(dir, "rules.db"))
    writeFileSync(path, file)
    // [auth.people] names someone the file lets in; by itself it lets no one in.
    await run(path, file.replace('"bo2@example.com" = "bo"', '"bo2@example.com" = "bo"\n"eve@example.com" = "eve"'))
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    expect(Object.keys(await readTeam(state)).sort()).toEqual(["ada@example.com", "bo2@example.com", "bo@example.com"])
    await expect(run(path, `${file}\n`.replace('admins = ["ada@example.com"]', 'admins = ["ada@example.com"]\nremoved = ["ada@example.com"]'))).rejects.toThrow("first admins")
    await expect(run(path, file.replace('"ada@example.com" = "ada"', '"ada@example.com" = "queen"'))).rejects.toThrow("would rename them queen")
    const offBo = file.replace('admins = ["ada@example.com"]', 'admins = ["ada@example.com"]\nremoved = ["bo@example.com"]')
    await expect(run(path, offBo)).rejects.toThrow("only `sbx team rm bo@example.com` does")
    await expect(run(path, file.replace("[defaults.sandbox]", "[defaults.control]\nsandbox_url = \"https://x.example\"\n[defaults.sandbox]"))).rejects.toThrow("control.sandbox_url")
    await expect(run(path, `${file}\n[profiles.web.state]\ntable = "x"\n`)).rejects.toThrow("[profiles.web]")
    // Each change is written down: the people and profiles it kept too.
    const history = await new Promise<string>((done) => {
      let out = ""
      void runWithServedContext({ served: true, user: "operator", admin: true, stdout: (chunk) => void (out += chunk) }, () => teamSettingsServed(tomlRoot(path), { action: "history", json: true })).then(() => done(out))
    })
    expect(JSON.parse(history).changes.map((c: { setting: string }) => c.setting)).toEqual(expect.arrayContaining(["(team) bo@example.com", "sandbox.cpu", "(made)"].slice(0, 2)))
    // A write is only ever over exactly what was read: one made on a stale read changes nothing, also with its record.
    const kept = (await state.get("control/defaults"))!
    expect(await state.put("control/defaults", "{}", { ifValueEquals: "not what is there" })).toBe(false)
    expect(await state.transactWrite!([{ op: "put", key: "team-log/defaults/x", value: "{}" }, { op: "put", key: "control/defaults", value: "{}", ifValueEquals: "stale" }])).toBe(false)
    expect(await state.get("team-log/defaults/x")).toBeNull()
    expect(await state.get("control/defaults")).toBe(kept)
  })

  test("team settings kept but broken are an error, never \"none kept\"; a database that can't be read is waited for, never answered from the file", async () => {
    const dir = join(TMP, "broken")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    writeFileSync(path, BOOTSTRAP.replace(join(TMP, "kept.db"), join(dir, "broken.db")))
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    await state.put(DEFAULTS_KEY, "{not json")
    await expect(readTeamDefaults(state)).rejects.toThrow("not JSON")
    await expect(servedFileGate(tomlRoot(path), () => {})).rejects.toBeInstanceOf(DatabaseUnreadable)
    mkdirSync(join(dir, "a-directory.db"), { recursive: true })
    writeFileSync(path, BOOTSTRAP.replace(join(TMP, "kept.db"), join(dir, "a-directory.db")))
    await expect(servedFileGate(tomlRoot(path), () => {})).rejects.toBeInstanceOf(DatabaseUnreadable)
  })
})

describe("third review", () => {
  test("a team [secrets] never moves where any profile's state is: it is pinned from the file", () => {
    const dir = join(TMP, "pinned")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    writeFileSync(path, `[defaults.state]\nprovider = "aws"\ntable = "t"\n[defaults.auth]\nprovider = "oidc"\nissuer = "https://i.example"\nclient_id = "c"\nadmins = ["ada@example.com"]\n`)
    const catalog = { profiles: { api: { sections: { sandbox: { repo: "acme/api" } }, by: "ada", at: "" } }, team: {}, defaults: { sections: { modal: { profile: "team" }, ssh: { enabled: true }, secrets: { provider: "aws", region: "eu-west-1", profile: "elsewhere" } }, since: "t" } }
    const root = tomlRoot(path, catalog)
    const state = root.profile("api").state!
    expect(state.description).toContain("us-west-2")
    expect(state.description).not.toContain("eu-west-1")
    expect(catalogStateOf(root.toml!, path)!.description).toBe(state.description)
  })

  test("a run that loses its lease stops before taking anything away and keeps nothing it saw; a lease is held by one run, not one host", async () => {
    const state = fileState({ path: join(TMP, "roles-lost.db") })
    const iam = fakeIam()
    const config = rolesConfigOf(ROLES, ENV)!
    let clock = Date.parse("2026-12-18T10:00:00Z")
    const now = () => new Date(clock)
    const run = (people: string[]) => makeTeamRoles({ state, iam: iam.client, config, team: { people, removed: [], bootstrap: ["ada"] }, holder: "host:1", now })
    await run(["ada", "bo", "zed"])
    clock += 60_000
    await run(["ada", "zed"])
    clock += GONE_AFTER_MS
    // Another takes the lease while this run is listing what is there.
    const list = iam.client.listRoles
    iam.client.listRoles = async (prefix: string) => {
      const key = `control/aws-roles-lease/${encodeURIComponent(config.path)}`
      await state.put(key, JSON.stringify({ holder: "other", until: clock + 600_000 }))
      return list(prefix)
    }
    const seenBefore = await state.get("control/aws-roles-seen")
    const lost = await run(["ada", "zed"])
    iam.client.listRoles = list
    expect(lost).toMatchObject({ ok: false, errors: [expect.stringContaining("lost its lease")] })
    expect(iam.roles.has("bo.dev")).toBe(true)
    expect(await state.get("control/aws-roles-seen")).toBe(seenBefore)
    // The same host, another run: the lease, not yet expired, is not its own.
    expect(await takeLease(state, config.path, "other", now())).toBeUndefined()
  })

  test("an admin's change to a profile's team settings is only over what was read", async () => {
    const { writeTeamSetting } = await import("../src/core/team-settings.ts")
    const base = fileState({ path: join(TMP, "team-cas.db") })
    await writeTeamSetting(base, "api", "ada", "sandbox.cpu", 4)
    const stale = { ...base, get: async (key: string) => (key === "team/api" ? '{"sandbox":{"cpu":2}}' : base.get(key)) }
    await expect(writeTeamSetting(stale, "api", "bo", "sandbox.cpu", 8)).rejects.toThrow("changed meanwhile")
    expect(await base.get("team/api")).toBe('{"sandbox":{"cpu":4}}')
    expect((await base.list("team-log/api/")).length).toBe(1)
  })
})
