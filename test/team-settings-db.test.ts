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
[profiles.api.auth]
provider = "oidc"
issuer = "https://issuer.example"
client_id = "sbx"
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
    expect(beyondBootstrap(parse(OLD) as Record<string, unknown>)).toEqual(["provider", "modal.profile", "modal.workspace", "modal.environment", "sandbox.cpu", "ssh.enabled", "auth.allow", "auth.allow_domain", "auth.people", "[profiles]"])
    expect(bootstrapOf(parse(OLD) as Record<string, unknown>)).toEqual(parse(BOOTSTRAP))
  })

  test("a file splits into the team's settings, its people and its profiles", () => {
    const { parse } = require("smol-toml") as typeof import("smol-toml")
    const split = splitFile(parse(OLD) as Record<string, unknown>)
    expect(split.defaults).toEqual({ provider: "modal", modal: { profile: "team", workspace: "acme", environment: "dev" }, sandbox: { cpu: 4 }, ssh: { enabled: true }, auth: { allow_domain: "example.org" } })
    expect(split.team).toEqual({ "bo@example.com": { admin: false, person: "bo" }, "bo2@example.com": { admin: false, person: "bo" }, "ada@example.com": { admin: true, person: "ada" } })
    expect(Object.keys(split.profiles)).toEqual(["api"])
  })

  test("the team's settings never hold where the database is, how people sign in, or the team", () => {
    expect(teamDefaultRefusal("state.table")).toContain("this very database")
    expect(teamDefaultRefusal("auth.issuer")).toContain("how people sign in")
    expect(teamDefaultRefusal("auth.allow")).toContain("sbx team add")
    expect(teamDefaultRefusal("auth.allow_domain")).toBeUndefined()
    expect(teamDefaultRefusal("modal.secret")).toBeUndefined()
    expect(teamDefaultRefusal("aws_roles.nope")).toContain("there is no setting")
    expect(profileDefaultsOf({ sandbox: { cpu: 2 }, aws_roles: { path: "/x/" }, state: { table: "x" }, auth: { issuer: "x", allow_domain: "y" } })).toEqual({ sandbox: { cpu: 2 }, auth: { allow_domain: "y" } })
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

  test("set is refused until they were moved", async () => {
    await expect(admin(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "sandbox.cpu", value: "8", json: true }))).rejects.toThrow("sbx team settings import")
  })

  test("import keeps settings, people and profiles, once; again changes nothing", async () => {
    const dry = await quiet(() => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: OLD, from: path }, dryRun: true, json: true }))
    expect(JSON.parse(dry.out)).toMatchObject({ settings: ["provider", "modal.profile", "modal.workspace", "modal.environment", "sandbox.cpu", "ssh.enabled", "auth.allow_domain"], people: ["bo@example.com", "bo2@example.com", "ada@example.com"], profiles: ["api"], dryRun: true })
    const state = catalogStateOf(tomlRoot(path).toml!, path)!
    expect((await readCatalog(state)).defaults).toBeUndefined()
    await quiet(() => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: OLD, from: path }, json: true }))
    const kept = await readCatalog(state)
    expect(kept.defaults?.sections).toEqual({ provider: "modal", modal: { profile: "team", workspace: "acme", environment: "dev" }, sandbox: { cpu: 4 }, ssh: { enabled: true }, auth: { allow_domain: "example.org" } })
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
    await expect(admin(() => teamSettingsServed(tomlRoot(path), { action: "set", setting: "aws_roles.path", value: '"/sbx-team/"', json: true }))).rejects.toThrow("provider_arn")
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
    path: "/sbx-team/",
    provider_arn: "arn:aws:iam::111122223333:oidc-provider/sbx.example.com",
    boundary: "arn:aws:iam::111122223333:policy/sbx-team-boundary",
    deny: ['{"Effect":"Deny","Action":"secretsmanager:*","Resource":"arn:aws:secretsmanager:*:111122223333:secret:sbx/store/*"}'],
    scopes: {
      dev: { managed: ["arn:aws:iam::aws:policy/AdministratorAccess"] },
      fixer: { profiles: ["fixer"], inline: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:Describe*","Resource":"*"}]}' },
    },
  },
}

describe("each person's AWS roles", () => {
  test("the setting is checked: a boundary is required, names are refused that IAM would not take", () => {
    expect(rolesConfigOf({})).toBeUndefined()
    expect(() => rolesConfigOf({ aws_roles: { ...ROLES.aws_roles, boundary: undefined } })).toThrow("boundary is required")
    expect(() => rolesConfigOf({ aws_roles: { ...ROLES.aws_roles, path: "/" } })).toThrow("aws_roles.path")
    expect(() => rolesConfigOf({ aws_roles: { ...ROLES.aws_roles, deny: ['{"Effect":"Allow"}'] } })).toThrow('"Effect": "Deny"')
    expect(() => rolesConfigOf({ aws_roles: { ...ROLES.aws_roles, scopes: { Dev: { managed: ["arn:aws:iam::aws:policy/X"] } } } })).toThrow("not a scope name")
    const config = rolesConfigOf(ROLES)!
    const { roles, skipped } = desiredRoles(config, ["ada", "Not A Name", `a${"x".repeat(60)}`])
    expect(roles.map((r) => r.name)).toEqual(["ada-dev", "ada-fixer"])
    expect(skipped).toHaveLength(2)
    expect(roles[1]!.trust).toEqual({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Federated: config.providerArn }, Action: "sts:AssumeRoleWithWebIdentity", Condition: { StringEquals: { "sbx.example.com:aud": "sts.amazonaws.com" }, StringLike: { "sbx.example.com:sub": ["sbx:ada:fixer/*"] } } }],
    })
  })

  test("makes each person's roles, puts back what was changed by hand, removes those who left, never touches what is not its own", async () => {
    const iam = fakeIam()
    const config = rolesConfigOf(ROLES)!
    // Someone else's role under the path, and one of the same name elsewhere.
    iam.roles.set("hand-made", { name: "hand-made", path: "/sbx-team/", trust: {}, maxSession: 3600, tags: {}, attached: new Set(), inline: new Map() })
    iam.roles.set("bo-dev", { name: "bo-dev", path: "/elsewhere/", trust: {}, maxSession: 3600, tags: {}, attached: new Set(), inline: new Map() })
    const first = await reconcileRoles(iam.client, config, ["ada", "bo"])
    expect([...first.created].sort()).toEqual(["ada-dev", "ada-fixer", "bo-fixer"])
    expect(first.errors).toEqual([expect.stringContaining("bo-dev: a role of that name exists at /elsewhere/")])
    const ada = iam.roles.get("ada-dev")!
    expect(ada).toMatchObject({ path: "/sbx-team/", boundary: config.boundary, maxSession: 3600, tags: { [MANAGED_TAG]: MANAGED_VALUE, "sbxctl.dev/person": "ada", "sbxctl.dev/scope": "dev" } })
    expect([...ada.attached]).toEqual(["arn:aws:iam::aws:policy/AdministratorAccess"])
    expect(JSON.parse(ada.inline.get("sbx-deny")!).Statement[0].Effect).toBe("Deny")
    expect([...iam.roles.get("ada-fixer")!.inline.keys()].sort()).toEqual(["fixer", "sbx-deny"])

    iam.calls.length = 0
    const again = await reconcileRoles(iam.client, config, ["ada", "bo"])
    expect(again.created).toEqual([])
    expect(again.updated).toEqual([])
    expect(iam.calls).toEqual([])

    ada.trust = { tampered: true }
    ada.attached.add("arn:aws:iam::aws:policy/Extra")
    ada.boundary = undefined
    const putRight = await reconcileRoles(iam.client, config, ["ada", "bo"])
    expect(putRight.updated).toEqual(["ada-dev"])
    expect([...ada.attached]).toEqual(["arn:aws:iam::aws:policy/AdministratorAccess"])
    expect(iam.roles.get("ada-dev")!.boundary).toBe(config.boundary)

    const gone = await reconcileRoles(iam.client, config, ["bo"])
    expect([...gone.removed].sort()).toEqual(["ada-dev", "ada-fixer"])
    expect(iam.roles.has("hand-made")).toBe(true)
    expect(iam.roles.has("bo-dev")).toBe(true)
  })

  test("what IAM refuses is said, and the rest is still done", async () => {
    const iam = fakeIam((action, name) => action === "CreateRole" && name === "bo-dev")
    const report = await reconcileRoles(iam.client, rolesConfigOf(ROLES)!, ["ada", "bo"])
    expect(report.ok).toBe(false)
    expect(report.errors).toEqual(["bo-dev: AccessDenied: CreateRole on bo-dev"])
    expect([...report.created].sort()).toEqual(["ada-dev", "ada-fixer", "bo-fixer"])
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
    const config = ROLES.aws_roles
    for (const key of ["provider_arn", "boundary", "deny", "scopes", "path"] as const) {
      const done = await call("PUT", `/v1/team/settings/aws_roles.${key}`, "ada@example.com", { value: config[key] })
      expect(done.status, JSON.stringify(done.body)).toBe(200)
    }
    await call("GET", "/v1", "ada@example.com")
    await new Promise((ready) => setTimeout(ready, 500))
    expect([...iam.roles.keys()].sort()).toEqual(["ada-dev", "ada-fixer", "bob-dev", "bob-fixer"])
    const status = (await call("GET", "/v1/team/settings", "ada@example.com")).body.awsRoles
    expect(status).toMatchObject({ ok: true, path: "/sbx-team/" })
    expect((await call("DELETE", "/v1/team/bo@example.com", "ada@example.com")).status).toBe(200)
    await call("GET", "/v1", "ada@example.com")
    await new Promise((ready) => setTimeout(ready, 500))
    expect([...iam.roles.keys()].sort()).toEqual(["ada-dev", "ada-fixer"])
  }, 60_000)
})

describe("`sbx serve` with a control plane's file", () => {
  const { servedFileGate } = require("../src/control/file-gate.ts") as typeof import("../src/control/file-gate.ts")
  test("before the settings moved: starts from the file, saying loudly how to move them; after: refuses a file that says more, starts from the database with one that doesn't", async () => {
    const dir = join(TMP, "gate")
    mkdirSync(dir, { recursive: true })
    const path = join(dir, "config.toml")
    const old = OLD.replace(join(TMP, "kept.db"), join(dir, "gate.db"))
    writeFileSync(path, old)
    const said: string[] = []
    expect(await servedFileGate(tomlRoot(path), (line) => void said.push(line))).toBeUndefined()
    expect(said[0]).toContain("WARNING")
    expect(said[0]).toContain(`sbx team settings import ${path}`)
    await runWithServedContext({ served: true, user: "operator", admin: true, stdout: () => {} }, () => teamSettingsServed(tomlRoot(path), { action: "import", file: { text: old, from: path }, json: false }))
    await expect(servedFileGate(tomlRoot(path), () => {})).rejects.toThrow("take these out of the file")
    writeFileSync(path, BOOTSTRAP.replace(join(TMP, "kept.db"), join(dir, "gate.db")))
    const root = await servedFileGate(tomlRoot(path), () => {})
    expect(root?.names).toEqual(["api"])
    expect((root?.toml as Record<string, any>).defaults.sandbox.cpu).toBe(4)
  })
})
