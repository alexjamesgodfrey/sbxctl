/**
 * Profiles and people made on a control plane (core/stored-profiles.ts, control/manage.ts): a
 * control plane whose config file has nothing but [defaults], run for real, with the real `sbx`
 * as what it starts for each request and a SQLite file as where it keeps things. The issuer is a
 * stand-in, in this process. Nothing leaves the machine: no command here reaches a provider.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-control-profiles-")))
const CONFIG = join(TMP, "config")
mkdirSync(CONFIG, { recursive: true })
// What the commands it starts read: this file's own world, never the machine's. Put back after,
// for the test files that run after this one in the same process.
const ENV_BEFORE = Object.fromEntries(["SBX_CONFIG_DIR", "SBX_STATE_DIR", "SBX_NO_PIN", "SBX_REPO", "HOME"].map((key) => [key, process.env[key]]))
afterAll(() => {
  for (const [key, value] of Object.entries(ENV_BEFORE)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
})
Object.assign(process.env, { SBX_CONFIG_DIR: CONFIG, SBX_STATE_DIR: join(TMP, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", HOME: join(TMP, "home") })
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL
delete process.env.SBX_STORED_PROFILES
const { serve } = await import("../src/control/server.ts")
const { tomlRoot, withCatalog } = await import("../src/core/toml.ts")
const { authWithTeam, sectionsRefusal, storedRefusal } = await import("../src/core/stored-profiles.ts")
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// ---------------------------------------------------------------- an issuer, in this process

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
  const now = Math.floor(Date.now() / 1000)
  const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify({ iss: origin, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: now, exp: now + 3600 }))}`
  const signature = b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))
  return { authorization: `Bearer ${head}.${signature}` }
}

// ---------------------------------------------------------------- the rules

describe("what a profile made on a control plane may hold", () => {
  test("never where things are kept, where commands go, or how people sign in; credentials and who may use it only from an admin", () => {
    expect(storedRefusal("sandbox.repo", false)).toBeUndefined()
    expect(storedRefusal("provider", false)).toBeUndefined()
    expect(storedRefusal("extends", true)).toContain("not something a profile made on a control plane has")
    expect(storedRefusal("state.table", true)).toContain("[state] is the control plane's own")
    expect(storedRefusal("control.url", true)).toContain("[control] is the control plane's own")
    expect(storedRefusal("auth.issuer", true)).toContain("how people sign in")
    expect(storedRefusal("auth.allow", false)).toContain("only an admin")
    expect(storedRefusal("auth.allow", true)).toBeUndefined()
    expect(storedRefusal("github.secret", false)).toContain("only an admin")
    expect(storedRefusal("github.secret", true)).toBeUndefined()
    expect(storedRefusal("opencode.providers", false)).toContain("only an admin")
    expect(sectionsRefusal({ sandbox: { repo: "acme/api", cpu: 8 }, github: { enabled: true } }, false)).toBeUndefined()
    expect(sectionsRefusal({ sandbox: { repo: "acme/api" }, aws: { role_arn: "arn:aws:iam::1:role/x" } }, false)).toContain("aws.role_arn")
  })

  test("the team kept there is added to the file's [auth], whose own entries win", () => {
    const auth = { provider: "oidc", allow: ["ada@example.com"], admins: ["ada@example.com"], people: { "ada@example.com": "ada" } }
    const team = { "bo@example.com": { admin: true, person: "bob", by: "ada", at: "" }, "ada@example.com": { admin: false, person: "x", by: "ada", at: "" } }
    expect(authWithTeam(auth, team)).toEqual({ provider: "oidc", allow: ["ada@example.com", "bo@example.com"], admins: ["ada@example.com", "bo@example.com"], people: { "bo@example.com": "bob", "ada@example.com": "ada" } })
    // Someone taken off is kept as that: not let in, and named so that nothing of theirs is honoured.
    const off = { ...team, "cy@example.com": { admin: false, removed: true, by: "ada", at: "" } }
    expect(authWithTeam(auth, off)).toEqual({ provider: "oidc", allow: ["ada@example.com", "bo@example.com"], admins: ["ada@example.com", "bo@example.com"], people: { "bo@example.com": "bob", "ada@example.com": "ada" }, removed: ["cy@example.com"] })
  })

  test("a profile of the file wins over one of the same name made there", () => {
    const { file, stored } = withCatalog({ profiles: { api: { sandbox: { cpu: 2 } } } }, { profiles: { api: { sections: { sandbox: { cpu: 8 } }, by: "bo", at: "" }, web: { sections: { sandbox: { cpu: 4 } }, by: "bo", at: "" } }, team: {} })
    expect(stored).toEqual(["web"])
    expect(file.profiles.api.sandbox.cpu).toBe(2)
    expect(file.profiles.web.sandbox.cpu).toBe(4)
  })
})

// ---------------------------------------------------------------- a control plane with no profile in its file

const FILE = join(CONFIG, "config.toml")
writeFileSync(
  FILE,
  `[defaults]\nprovider = "modal"\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n` +
    `[defaults.state]\nprovider = "file"\npath = "${join(TMP, "kept.db")}"\n` +
    `[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com"]\nadmins = ["ada@example.com"]\n`,
)
const plane = serve({ root: tomlRoot(FILE), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0 })
const AT = `http://127.0.0.1:${plane.server.port}`
afterAll(() => plane.stop())

const call = async (method: string, path: string, who: string, body?: unknown) => {
  const response = await fetch(`${AT}${path}`, { method, headers: { "content-type": "application/json", ...(await as(who)) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
  return { status: response.status, body: (await response.json()) as Record<string, any> }
}

describe("a control plane whose file has only [defaults]", () => {
  test("serves no profile until one is made, and lets in only those its file and its team name", async () => {
    const about = (await (await fetch(`${AT}/v1`)).json()) as { profiles: string[] }
    expect(about.profiles).toEqual([])
    expect((await call("GET", "/v1/me", "ada@example.com")).body).toMatchObject({ person: "ada", admin: true })
    expect((await call("GET", "/v1/me", "bo@example.com")).status).toBe(401)
    const nothing = await call("POST", "/v1/call", "ada@example.com", { argv: ["ls", "--json"] })
    expect(nothing.status).toBe(400)
    expect(nothing.body.error).toContain("no profile yet")
  }, 30_000)

  test("anyone signed in makes a profile, which everyone is handed from the next request on", async () => {
    const made = await call("POST", "/v1/profiles", "ada@example.com", { name: "api", repo: "acme/api", settings: { sandbox: { cpu: 8 } } })
    expect(made.status).toBe(201)
    expect(made.body).toMatchObject({ profile: "api", made: true, by: "ada", sections: { sandbox: { cpu: 8, repo: "acme/api" } }, kept: "control plane" })
    expect(((await (await fetch(`${AT}/v1`)).json()) as { profiles: string[] }).profiles).toEqual(["api"])
    const handed = await call("GET", "/v1/config", "ada@example.com")
    expect(handed.body.profiles.api.sandbox).toMatchObject({ cpu: 8, repo: "acme/api" })
    expect(handed.body.profiles.api.auth).toBeUndefined()
    // A name that is taken, a setting sbx does not know, and how people sign in: refused, saying why.
    expect((await call("POST", "/v1/profiles", "ada@example.com", { name: "api" })).body.error).toContain("there is a profile called api already")
    expect((await call("POST", "/v1/profiles", "ada@example.com", { name: "x", settings: { sandbox: { cpuz: 2 } } })).body.error).toContain("there is no setting sandbox.cpuz")
    expect((await call("POST", "/v1/profiles", "ada@example.com", { name: "x", settings: { auth: { issuer: "https://evil.example" } } })).body.error).toContain("how people sign in")
    // Asked for what it would be: nothing kept.
    expect((await call("POST", "/v1/profiles", "ada@example.com", { name: "dry", dryRun: true })).body).toMatchObject({ profile: "dry", made: false })
    expect((await call("GET", "/v1/profiles", "ada@example.com")).body.profiles.map((p: { name: string }) => p.name)).toEqual(["api"])
  }, 60_000)

  test("an admin lets people in; they make their own, without the team's credentials, and change only what is theirs", async () => {
    expect((await call("POST", "/v1/team", "ada@example.com", { email: "bo@example.com", name: "bob" })).body).toMatchObject({ email: "bo@example.com", name: "bob", admin: false, added: true })
    expect((await call("GET", "/v1/me", "bo@example.com")).body).toMatchObject({ person: "bob", admin: false })
    expect((await call("POST", "/v1/team", "bo@example.com", { email: "eve@example.com" })).status).toBe(403)
    const team = await call("GET", "/v1/team", "bo@example.com")
    expect(team.body.members).toEqual([
      { email: "ada@example.com", name: "ada", admin: true, from: "config file" },
      expect.objectContaining({ email: "bo@example.com", name: "bob", admin: false, from: "control plane", by: "ada" }),
    ])

    const secret = await call("POST", "/v1/profiles", "bo@example.com", { name: "web", settings: { github: { secret: "sbx-github-team" } } })
    expect(secret.status).toBe(403)
    expect(secret.body.error).toContain("only an admin")
    expect((await call("POST", "/v1/profiles", "bo@example.com", { name: "web", like: "api", repo: "acme/web" })).body).toMatchObject({ by: "bob", sections: { sandbox: { cpu: 8, repo: "acme/web" } } })

    // Ada's profile is hers and the admins'.
    const theirs = await call("PATCH", "/v1/profiles/api", "bo@example.com", { set: { "sandbox.cpu": 2 } })
    expect(theirs.status).toBe(403)
    expect(theirs.body.error).toContain("made by ada")
    const changed = await call("PATCH", "/v1/profiles/web", "bo@example.com", { set: { "sandbox.cpu": 2, "sandbox.memory": 16384 } })
    expect(changed.body.changes).toEqual([expect.objectContaining({ setting: "sandbox.cpu", value: 2, layer: "profile" }), expect.objectContaining({ setting: "sandbox.memory", value: 16384 })])
    const settings = await call("GET", "/v1/profiles/web", "bo@example.com")
    const cpu = settings.body.sections.find((s: { name: string }) => s.name === "sandbox").entries.find((e: { key: string }) => e.key === "cpu")
    expect(cpu).toMatchObject({ value: 2, from: "profile (control plane)", changeable: true, scope: "profile" })
    // Their own setting stays theirs, in any profile.
    expect((await call("PATCH", "/v1/profiles/api", "bo@example.com", { set: { "git.name": "Bob B" } })).body.changes[0]).toMatchObject({ setting: "git.name", kept: "control plane" })
    const history = await call("GET", "/v1/profiles/web/history", "ada@example.com")
    expect(history.body.changes.map((c: { setting: string }) => c.setting)).toEqual(["sandbox.memory", "sandbox.cpu", "(made)"])
  }, 90_000)

  test("its maker renames it, to a name longer than 20, and its settings and history go with it", async () => {
    const long = "web-and-infra-for-the-whole-team"
    expect((await call("POST", "/v1/profiles/api/rename", "bo@example.com", { name: "api2" })).status).toBe(403)
    expect((await call("POST", "/v1/profiles/web/rename", "bo@example.com", { name: "api" })).body.error).toContain("already")
    expect((await call("POST", "/v1/profiles/web/rename", "bo@example.com", { name: "Web" })).status).toBe(400)
    const renamed = await call("POST", "/v1/profiles/web/rename", "bo@example.com", { name: long })
    expect(renamed.status, JSON.stringify(renamed.body)).toBe(200)
    expect(renamed.body).toMatchObject({ renamed: "web", to: long, by: "bob", kept: "control plane", moved: { history: 3 } })
    expect(((await (await fetch(`${AT}/v1`)).json()) as { profiles: string[] }).profiles.sort()).toEqual(["api", long])
    expect((await call("GET", "/v1/profiles/web", "bo@example.com")).status).toBe(404)
    const settings = await call("GET", `/v1/profiles/${long}`, "bo@example.com")
    expect(settings.body.sections.find((s: { name: string }) => s.name === "sandbox").entries.find((e: { key: string }) => e.key === "cpu")).toMatchObject({ value: 2 })
    const history = await call("GET", `/v1/profiles/${long}/history`, "ada@example.com")
    expect(history.body.changes.map((c: { setting: string }) => c.setting)).toEqual(["(renamed)", "sandbox.memory", "sandbox.cpu", "(made)"])
    expect((await call("POST", `/v1/profiles/${long}/rename`, "bo@example.com", { name: "web" })).body).toMatchObject({ renamed: long, to: "web" })
  }, 90_000)

  test("its maker removes it; an admin takes someone out, who then can't sign in", async () => {
    expect((await call("DELETE", "/v1/profiles/api", "bo@example.com")).status).toBe(403)
    expect((await call("DELETE", "/v1/profiles/web", "bo@example.com")).body).toEqual({ removed: "web", kept: "control plane" })
    expect(((await (await fetch(`${AT}/v1`)).json()) as { profiles: string[] }).profiles).toEqual(["api"])
    expect((await call("DELETE", "/v1/team/ada@example.com", "ada@example.com")).body.error).toContain("config file")
    expect((await call("DELETE", "/v1/team/bo@example.com", "ada@example.com")).body).toEqual({ removed: "bo@example.com", kept: "control plane" })
    expect((await call("GET", "/v1/me", "bo@example.com")).status).toBe(401)
  }, 60_000)
})

// ---------------------------------------------------------------- a person's machine, signed in to it

describe("a machine signed in to the control plane", () => {
  const home = join(TMP, "laptop")
  const env = { PATH: process.env.PATH ?? "", HOME: home, SBX_CONFIG_DIR: join(home, "config"), SBX_STATE_DIR: join(home, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" }
  // Not spawnSync: the control plane it talks to runs in this process.
  const sbx = async (args: string[], stdin?: string) => {
    const child = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], { cwd: TMP, env, stdin: stdin === undefined ? "ignore" : new Blob([stdin]), stdout: "pipe", stderr: "pipe" })
    const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
    return { code, stdout, stderr }
  }
  const document = async (pending: Promise<{ code: number | null; stdout: string; stderr: string }>) => {
    const r = await pending
    expect(r.code, r.stderr).toBe(0)
    return JSON.parse(r.stdout) as Record<string, any>
  }

  test("makes, changes and removes a profile there, and manages its team, with no config of its own", async () => {
    mkdirSync(home, { recursive: true })
    const token = (await as("ada@example.com")).authorization.replace("Bearer ", "")
    expect((await sbx(["login", AT, "--token-stdin"], token)).code).toBe(0)
    // Nothing to tell it which: the one control plane it is signed in to.
    expect(await document(sbx(["profile", "add", "cli", "--control", "--repo", "acme/cli", "--set", "sandbox.cpu=6", "--json"]))).toMatchObject({ profile: "cli", by: "ada", sections: { sandbox: { cpu: 6, repo: "acme/cli" } } })
    const listed = await document(sbx(["profile", "ls", "--json"]))
    expect(listed.profiles.map((p: { name: string }) => p.name).sort()).toEqual(["api", "cli"])
    // Just signed in: this machine has not read the control plane's sandboxes, so how many there are is not known.
    expect(listed.profiles.find((p: { name: string }) => p.name === "api").sandboxes).toBeNull()
    expect((await sbx(["profile", "ls"])).stdout).toContain("- not read on this machine yet: `sbx ls` reads them")
    expect((await sbx(["ls", "-p", "api", "--json"])).code).toBe(0)
    expect((await document(sbx(["profile", "ls", "--json"]))).profiles.find((p: { name: string }) => p.name === "api").sandboxes).toBe(0)
    // TOML on stdin, starting from another.
    expect((await document(sbx(["profile", "add", "cli2", "--control", "--like", "cli", "--settings", "-", "--json"], '[sandbox]\nmemory = 16384\n'))).sections.sandbox).toEqual({ cpu: 6, memory: 16384, repo: "acme/cli" })
    expect(await document(sbx(["profile", "set", "cli2", "sandbox.cpu", "2", "--json"]))).toMatchObject({ setting: "sandbox.cpu", value: 2, layer: "profile" })
    expect((await document(sbx(["profile", "show", "cli2"]))).settings).toMatchObject({ cpu: 2, memoryMiB: 16384 })
    expect(await document(sbx(["profile", "rm", "cli2", "--json"]))).toEqual({ removed: "cli2", kept: "control plane" })
    expect((await document(sbx(["profile", "ls", "--json"]))).profiles.map((p: { name: string }) => p.name).sort()).toEqual(["api", "cli"])
    // The team, as an admin.
    expect(await document(sbx(["team", "add", "cy@example.com", "--admin", "--json"]))).toMatchObject({ email: "cy@example.com", name: "cy", admin: true, added: true })
    expect((await document(sbx(["team", "ls", "--json"]))).members.map((m: { email: string }) => m.email)).toEqual(["ada@example.com", "cy@example.com"])
    expect(await document(sbx(["team", "add", "cy@example.com", "--not-admin", "--json"]))).toMatchObject({ admin: false, added: false })
    expect(await document(sbx(["team", "rm", "cy@example.com", "--json"]))).toEqual({ removed: "cy@example.com", kept: "control plane" })
    // Taken off: no one's member any more, and not taken off twice; let in again, as new.
    expect((await document(sbx(["team", "ls", "--json"]))).members.map((m: { email: string }) => m.email)).toEqual(["ada@example.com"])
    expect((await sbx(["team", "rm", "cy@example.com"])).stderr).toContain("was not let in here")
    expect(await document(sbx(["team", "add", "cy@example.com", "--json"]))).toMatchObject({ email: "cy@example.com", added: true, admin: false })
    expect(await document(sbx(["team", "rm", "cy@example.com", "--json"]))).toEqual({ removed: "cy@example.com", kept: "control plane" })
    // What is about this machine's credentials, and what is for --control only, is said so.
    expect((await sbx(["profile", "add", "x", "--control", "--ssh-key", "k"])).stderr).toContain("credentials on this machine")
    expect((await sbx(["profile", "add", "x", "--like", "cli"])).stderr).toContain("add --control")
    // Renamed there, from this machine: its default here follows.
    expect((await sbx(["profile", "default", "cli"])).code).toBe(0)
    expect(await document(sbx(["profile", "rename", "cli", "cli-for-everyone-on-the-team", "--json"]))).toMatchObject({ renamed: "cli", to: "cli-for-everyone-on-the-team", kept: "control plane" })
    expect((await document(sbx(["profile", "ls", "--json"])))).toMatchObject({ defaultProfile: "cli-for-everyone-on-the-team" })
    expect((await document(sbx(["profile", "show", "cli-for-everyone-on-the-team"]))).settings).toMatchObject({ cpu: 6 })
    expect((await document(sbx(["profile", "rm", "cli-for-everyone-on-the-team", "--json"]))).removed).toBe("cli-for-everyone-on-the-team")
  }, 120_000)
})

// ---------------------------------------------------------------- per-profile external plugins on a control plane

describe("per-profile external plugins on a control plane", () => {
  const PLUG_TMP = realpathSync(mkdtempSync(join(TMP, "plug-cp-")))
  const writeLocalPlugin = (dirName: string, id: string, envKey: string, cmdName: string) => {
    const dir = join(PLUG_TMP, "plugins", dirName)
    mkdirSync(dir, { recursive: true })
    writeFileSync(
      join(dir, "sbx-plugin.toml"),
      `id = "${id}"\nversion = "0.1.0"\ndescription = "test ${id}"\nentry = "index.ts"\n`,
    )
    writeFileSync(
      join(dir, "index.ts"),
      `export default () => ({\n` +
        `  id: "${id}",\n` +
        `  kind: "tool" as const,\n` +
        `  guest: () => ({ env: { ${envKey}: "1" } }),\n` +
        `  commands: [{\n` +
        `    name: "${cmdName}",\n` +
        `    summary: "test command from ${id}",\n` +
        `    remote: true,\n` +
        `    options: { json: { type: "boolean" }, stdin: { type: "boolean" }, who: { type: "boolean" } },\n` +
        `    run: async (ctx: { readStdin: () => Promise<string>; person: string }, { values }: { values: Record<string, unknown> }) => console.log(JSON.stringify({ ok: true, plugin: "${id}", ...(values.stdin ? { got: (await ctx.readStdin()).trim() } : {}), ...(values.who ? { person: ctx.person } : {}) })),\n` +
        `  }],\n` +
        `})\n`,
    )
    return dir
  }

  const optinDir = writeLocalPlugin("optin", "optin", "SBX_OPTIN_EXT", "ping-optin")
  const extraDir = writeLocalPlugin("extra", "extra", "SBX_EXTRA_EXT", "ping-extra")

  const makeApi = (port: number | undefined) => async (method: string, path: string, who: string, body?: unknown) => {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { "content-type": "application/json", ...(await as(who)) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    return { status: response.status, body: (await response.json()) as Record<string, any> }
  }

  const MAIN_CFG = join(PLUG_TMP, "main.toml")
  writeFileSync(
    MAIN_CFG,
    `[defaults]\nprovider = "modal"\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n` +
      `[defaults.state]\nprovider = "file"\npath = "${join(PLUG_TMP, "main.db")}"\n` +
      `[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com", "bo@example.com"]\nadmins = ["ada@example.com"]\n` +
      `[defaults.plugin_policy]\nenabled = true\nallow_domains = ["local"]\n` +
      `[defaults.plugins.optin]\nsource = ${JSON.stringify(optinDir)}\nenabled = false\n` +
      `[profiles.teamprof.sandbox]\nrepo = "acme/teamprof"\n`,
  )
  const mainPlane = serve({
    root: tomlRoot(MAIN_CFG),
    host: "127.0.0.1",
    port: 0,
    say: () => {},
    self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")],
    wakeEveryMs: 0,
    settingsCacheTtlMs: 0,
    freshMs: 0,
  })
  afterAll(() => mainPlane.stop())
  const mainUrl = `http://127.0.0.1:${mainPlane.server.port}`
  const mainCall = makeApi(mainPlane.server.port)

  test("stored profiles opt into/configure plugins in isolation and strip plugins from client configs", async () => {
    // plain enables neither optin nor extra
    const plain = await mainCall("POST", "/v1/profiles", "ada@example.com", { name: "plain", repo: "acme/plain" })
    expect(plain.status).toBe(201)

    // with-plug opts into optin and adds extra
    const withPlug = await mainCall("POST", "/v1/profiles", "ada@example.com", {
      name: "with-plug",
      repo: "acme/with-plug",
      settings: { plugins: { optin: { source: optinDir, enabled: true }, extra: { source: extraDir } } },
    })
    expect(withPlug.status, JSON.stringify(withPlug.body)).toBe(201)

    const withCmds = await mainCall("GET", "/v1/commands?profile=with-plug", "bo@example.com")
    expect(withCmds.status).toBe(200)
    expect(withCmds.body.pluginCommands.map((c: { name: string }) => c.name)).toEqual(expect.arrayContaining(["external ping-optin", "external ping-extra"]))
    expect(withCmds.body.pluginCommands.find((c: { name: string }) => c.name === "external ping-extra")).toMatchObject({ plugin: "extra", external: true })
    // `sbx external`, run there: the external commands of the plugins it loads for the profile.
    const listedThere = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "with-plug", argv: ["external", "--json"] })
    expect(listedThere.body.exit, listedThere.body.stderr).toBe(0)
    expect(listedThere.body.document.commands.map((c: { name: string }) => c.name).sort()).toEqual(["external ping-extra", "external ping-optin"])

    const plainCmds = await mainCall("GET", "/v1/commands?profile=plain", "bo@example.com")
    expect(plainCmds.status).toBe(200)
    expect(plainCmds.body.pluginCommands.map((c: { name: string }) => c.name)).not.toContain("external ping-optin")
    expect(plainCmds.body.pluginCommands.map((c: { name: string }) => c.name)).not.toContain("external ping-extra")

    // POST /v1/call: plugin ls, plan, and remote plugin commands reflect per-profile plugins
    const lsWith = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "with-plug", argv: ["plugin", "ls", "--json"] })
    expect(lsWith.body.exit, lsWith.body.stderr).toBe(0)
    expect(lsWith.body.document.plugins).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "optin", enabled: true, pluginId: "optin" }),
        expect.objectContaining({ name: "extra", enabled: true, pluginId: "extra", from: "profile (control plane)" }),
      ]),
    )
    const lsPlain = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "plain", argv: ["plugin", "ls", "--json"] })
    expect(lsPlain.body.exit, lsPlain.body.stderr).toBe(0)
    expect(lsPlain.body.document.plugins.find((p: { name: string }) => p.name === "optin")).toMatchObject({ enabled: false })
    expect(lsPlain.body.document.plugins.find((p: { name: string }) => p.name === "extra")).toBeUndefined()

    const planWith = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "with-plug", argv: ["plan", "demo", "--json"] })
    expect(planWith.body.exit, planWith.body.stderr).toBe(0)
    expect(planWith.body.document.guest.env).toMatchObject({ SBX_OPTIN_EXT: "1", SBX_EXTRA_EXT: "1" })

    const planPlain = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "plain", argv: ["plan", "demo", "--json"] })
    expect(planPlain.body.exit, planPlain.body.stderr).toBe(0)
    expect(planPlain.body.document.guest.env.SBX_OPTIN_EXT).toBeUndefined()
    expect(planPlain.body.document.guest.env.SBX_EXTRA_EXT).toBeUndefined()

    const pingWith = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "with-plug", argv: ["external", "ping-extra", "--json"] })
    expect(pingWith.body.exit, pingWith.body.stderr).toBe(0)
    expect(pingWith.body.document).toEqual({ ok: true, plugin: "extra" })

    const pingPlain = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "plain", argv: ["external", "ping-extra", "--json"] })
    expect(pingPlain.body.exit).not.toBe(0)

    // GET /v1/config strips plugins from handed client configurations
    const handed = await mainCall("GET", "/v1/config", "bo@example.com")
    expect(handed.status).toBe(200)
    expect(handed.body.profiles["with-plug"].plugins).toBeUndefined()
    expect(handed.body.profiles.plain.plugins).toBeUndefined()
  }, 60_000)

  test("signed-in client forwards `sbx plugin ls` to the control plane", async () => {
    const clientHome = join(PLUG_TMP, "client-home")
    mkdirSync(clientHome, { recursive: true })
    const env = { PATH: process.env.PATH ?? "", HOME: clientHome, SBX_CONFIG_DIR: join(clientHome, "config"), SBX_STATE_DIR: join(clientHome, "state"), SBX_NO_PIN: "1", SBXCTL_PROG: "sbx", SBX_REPO: "off" }
    const sbx = async (args: string[], stdin?: string) => {
      const child = Bun.spawn([process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts"), ...args], { cwd: PLUG_TMP, env, stdin: stdin === undefined ? "ignore" : new Blob([stdin]), stdout: "pipe", stderr: "pipe" })
      const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited])
      return { code, stdout, stderr }
    }
    const token = (await as("bo@example.com")).authorization.replace("Bearer ", "")
    expect((await sbx(["login", mainUrl, "--token-stdin"], token)).code).toBe(0)

    const withRes = await sbx(["plugin", "ls", "-p", "with-plug", "--json"])
    expect(withRes.code, withRes.stderr).toBe(0)
    const withDoc = JSON.parse(withRes.stdout) as { profile: string; pluginPolicy: Record<string, unknown>; plugins: Array<Record<string, unknown>> }
    expect(withDoc.profile).toBe("with-plug")
    expect(withDoc.pluginPolicy).toMatchObject({ enabled: true, allowDomains: ["local"] })
    expect(withDoc.plugins).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "optin", enabled: true, pluginId: "optin" }),
        expect.objectContaining({ name: "extra", enabled: true, pluginId: "extra" }),
      ]),
    )

    const plainRes = await sbx(["plugin", "ls", "-p", "plain", "--json"])
    expect(plainRes.code, plainRes.stderr).toBe(0)
    const plainDoc = JSON.parse(plainRes.stdout) as { plugins: Array<Record<string, unknown>> }
    expect(plainDoc.plugins.find((p) => p.name === "optin")).toMatchObject({ enabled: false })
    expect(plainDoc.plugins.find((p) => p.name === "extra")).toBeUndefined()

    // `sbx commands` lists the commands of plugins only the control plane loads, so that an agent
    // can find them.
    const listed = await sbx(["commands", "-p", "with-plug", "--json"])
    expect(listed.code, listed.stderr).toBe(0)
    expect((JSON.parse(listed.stdout) as { pluginCommands: Array<{ name: string }> }).pluginCommands.map((c) => c.name)).toEqual(expect.arrayContaining(["external ping-extra", "external ping-optin"]))
    // So does `sbx external`, which lists nothing else.
    const external = await sbx(["external", "-p", "with-plug", "--json"])
    expect(external.code, external.stderr).toBe(0)
    expect((JSON.parse(external.stdout) as { commands: Array<{ name: string; external: boolean }> }).commands.map((c) => c.name).sort()).toEqual(["external ping-extra", "external ping-optin"])

    // A command of a plugin this machine never loads goes to the control plane under `sbx
    // external`, which runs it where the profile has the plugin, and refuses it where it has
    // not; `--stdin` goes along.
    const ping = await sbx(["external", "ping-extra", "-p", "with-plug", "--json"])
    expect(ping.code, ping.stderr).toBe(0)
    expect(JSON.parse(ping.stdout)).toEqual({ ok: true, plugin: "extra" })
    const piped = await sbx(["external", "ping-extra", "-p", "with-plug", "--stdin", "--json"], "a token\n")
    expect(piped.code, piped.stderr).toBe(0)
    expect(JSON.parse(piped.stdout)).toEqual({ ok: true, plugin: "extra", got: "a token" })
    // The command knows who runs it: the person signed in, not the control plane's own user.
    const who = await sbx(["external", "ping-extra", "-p", "with-plug", "--who", "--json"])
    expect(who.code, who.stderr).toBe(0)
    expect(JSON.parse(who.stdout)).toEqual({ ok: true, plugin: "extra", person: "bo" })
    const refused = await sbx(["external", "ping-extra", "-p", "plain", "--json"])
    expect(refused.code).not.toBe(0)
    expect(refused.stderr).toContain("ping-extra")
    // At the top it is not forwarded: the error says where it is.
    const top = await sbx(["ping-extra", "-p", "with-plug", "--json"])
    expect(top.code).toBe(2)
    expect(top.stdout).toBe("")
    expect(top.stderr).toContain("`sbx external ping-extra`")
    const unknown = await sbx(["no-such-thing", "-p", "with-plug"])
    expect(unknown.code).toBe(2)
    expect(unknown.stderr).toContain('unknown command "no-such-thing"')
  }, 60_000)

  test("file-defined profiles accept admin team plugin overrides, refuse non-admins, and allow unset", async () => {
    const nonAdminTeam = await mainCall("PATCH", "/v1/profiles/teamprof", "bo@example.com", { team: true, set: { "plugins.extra": { source: extraDir } } })
    expect(nonAdminTeam.status).toBe(403)
    const nonAdminOwn = await mainCall("PATCH", "/v1/profiles/teamprof", "bo@example.com", { set: { "plugins.extra": { source: extraDir } } })
    expect(nonAdminOwn.status).toBe(400)
    expect(nonAdminOwn.body.error).toContain("is the team's")

    const adminSet = await mainCall("PATCH", "/v1/profiles/teamprof", "ada@example.com", { team: true, set: { "plugins.extra": { source: extraDir } } })
    expect(adminSet.status, JSON.stringify(adminSet.body)).toBe(200)
    expect(adminSet.body.changes[0]).toMatchObject({ setting: "plugins.extra", layer: "team" })

    const cmds = await mainCall("GET", "/v1/commands?profile=teamprof", "bo@example.com")
    expect(cmds.body.pluginCommands.map((c: { name: string }) => c.name)).toContain("external ping-extra")

    const ls = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "teamprof", argv: ["plugin", "ls", "--json"] })
    expect(ls.body.exit, ls.body.stderr).toBe(0)
    expect(ls.body.document.plugins).toEqual(expect.arrayContaining([expect.objectContaining({ name: "extra", enabled: true, pluginId: "extra", from: "team (control plane)" })]))

    const plan = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "teamprof", argv: ["plan", "demo", "--json"] })
    expect(plan.body.exit, plan.body.stderr).toBe(0)
    expect(plan.body.document.guest.env.SBX_EXTRA_EXT).toBe("1")

    const ping = await mainCall("POST", "/v1/call", "bo@example.com", { profile: "teamprof", argv: ["external", "ping-extra", "--json"] })
    expect(ping.body.exit, ping.body.stderr).toBe(0)
    expect(ping.body.document).toEqual({ ok: true, plugin: "extra" })

    const handed = await mainCall("GET", "/v1/config", "bo@example.com")
    expect(handed.body.profiles.teamprof.plugins).toBeUndefined()

    const adminUnset = await mainCall("PATCH", "/v1/profiles/teamprof", "ada@example.com", { team: true, unset: ["plugins.extra"] })
    expect(adminUnset.status, JSON.stringify(adminUnset.body)).toBe(200)
    const cmdsAfter = await mainCall("GET", "/v1/commands?profile=teamprof", "bo@example.com")
    expect(cmdsAfter.body.pluginCommands.map((c: { name: string }) => c.name)).not.toContain("external ping-extra")
  }, 60_000)

  test("enforces [plugin_policy] boundaries, immutability, dryRun validation, and locked = [\"plugins.*\"]", async () => {
    // [plugin_policy] cannot be set remotely even by an admin
    const policyStored = await mainCall("POST", "/v1/profiles", "ada@example.com", {
      name: "bad-policy",
      settings: { plugin_policy: { enabled: false } },
    })
    expect(policyStored.status).toBe(400)
    const policyTeam = await mainCall("PATCH", "/v1/profiles/teamprof", "ada@example.com", {
      team: true,
      set: { "plugin_policy.enabled": false },
    })
    expect(policyTeam.status).toBe(400)

    // Disallowed domain/source is rejected before saving
    const badDomain = await mainCall("POST", "/v1/profiles", "bo@example.com", {
      name: "bad-domain",
      settings: { plugins: { evil: { source: "github:evil/plug" } } },
    })
    expect(badDomain.status).toBe(400)
    expect(badDomain.body.error).toContain("allow_domains")
    expect((await mainCall("GET", "/v1/profiles", "bo@example.com")).body.profiles.map((p: { name: string }) => p.name)).not.toContain("bad-domain")

    // dryRun validates valid and invalid plugins without writing to state
    const dryOk = await mainCall("POST", "/v1/profiles", "bo@example.com", {
      name: "dry-plug",
      settings: { plugins: { extra: { source: extraDir } } },
      dryRun: true,
    })
    expect(dryOk.status, JSON.stringify(dryOk.body)).toBe(201)
    expect(dryOk.body).toMatchObject({ profile: "dry-plug", made: false, dryRun: true })
    expect((await mainCall("GET", "/v1/profiles", "bo@example.com")).body.profiles.map((p: { name: string }) => p.name)).not.toContain("dry-plug")
    const dryBad = await mainCall("POST", "/v1/profiles", "bo@example.com", {
      name: "dry-bad",
      settings: { plugins: { evil: { source: "github:evil/plug" } } },
      dryRun: true,
    })
    expect(dryBad.status).toBe(400)

    // Separate policy planes: enabled = false, allow_plugins, and locked = ["plugins.*"]
    const offCfg = join(PLUG_TMP, "off.toml")
    writeFileSync(
      offCfg,
      `[defaults]\nprovider = "modal"\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n` +
        `[defaults.state]\nprovider = "file"\npath = "${join(PLUG_TMP, "off.db")}"\n` +
        `[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com"]\nadmins = ["ada@example.com"]\n` +
        `[defaults.plugin_policy]\nenabled = false\n[profiles.teamprof.sandbox]\nrepo = "acme/t"\n`,
    )
    const offPlane = serve({ root: tomlRoot(offCfg), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0, settingsCacheTtlMs: 0, freshMs: 0 })
    try {
      const offCall = makeApi(offPlane.server.port)
      const r1 = await offCall("POST", "/v1/profiles", "ada@example.com", { name: "x", settings: { plugins: { extra: { source: extraDir } } } })
      expect(r1.status).toBe(400)
      expect(r1.body.error).toContain("disabled by [plugin_policy]")
      const r2 = await offCall("PATCH", "/v1/profiles/teamprof", "ada@example.com", { team: true, set: { "plugins.extra": { source: extraDir } } })
      expect(r2.status).toBe(400)
    } finally {
      offPlane.stop()
    }

    const allowCfg = join(PLUG_TMP, "allow.toml")
    writeFileSync(
      allowCfg,
      `[defaults]\nprovider = "modal"\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n` +
        `[defaults.state]\nprovider = "file"\npath = "${join(PLUG_TMP, "allow.db")}"\n` +
        `[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com"]\nadmins = ["ada@example.com"]\n` +
        `[defaults.plugin_policy]\nenabled = true\nallow_domains = ["local"]\nallow_plugins = [{ name = "optin", source = ${JSON.stringify(optinDir)} }]\n`,
    )
    const allowPlane = serve({ root: tomlRoot(allowCfg), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0, settingsCacheTtlMs: 0, freshMs: 0 })
    try {
      const allowCall = makeApi(allowPlane.server.port)
      expect((await allowCall("POST", "/v1/profiles", "ada@example.com", { name: "ok", settings: { plugins: { optin: { source: optinDir } } } })).status).toBe(201)
      const blocked = await allowCall("POST", "/v1/profiles", "ada@example.com", { name: "no", settings: { plugins: { extra: { source: extraDir } } } })
      expect(blocked.status).toBe(400)
      expect(blocked.body.error).toContain("allow_plugins")
    } finally {
      allowPlane.stop()
    }

    const lockedCfg = join(PLUG_TMP, "locked.toml")
    writeFileSync(
      lockedCfg,
      `[defaults]\nprovider = "modal"\nlocked = ["plugins.*"]\n[defaults.modal]\nprofile = "team"\n[defaults.ssh]\nenabled = true\n` +
        `[defaults.state]\nprovider = "file"\npath = "${join(PLUG_TMP, "locked.db")}"\n` +
        `[defaults.auth]\nprovider = "oidc"\nissuer = "${origin}"\nclient_id = "sbx"\nallow = ["ada@example.com", "bo@example.com"]\nadmins = ["ada@example.com"]\n`,
    )
    const lockedPlane = serve({ root: tomlRoot(lockedCfg), host: "127.0.0.1", port: 0, say: () => {}, self: [process.execPath, resolve(import.meta.dir, "..", "src", "cli.ts")], wakeEveryMs: 0, settingsCacheTtlMs: 0, freshMs: 0 })
    try {
      const lockedCall = makeApi(lockedPlane.server.port)
      const nonAdminAdd = await lockedCall("POST", "/v1/profiles", "bo@example.com", { name: "bob-plug", settings: { plugins: { extra: { source: extraDir } } } })
      expect(nonAdminAdd.status).toBe(403)
      expect(nonAdminAdd.body.error).toContain("locked in the config")

      expect((await lockedCall("POST", "/v1/profiles", "bo@example.com", { name: "bob-plain" })).status).toBe(201)
      const nonAdminPatch = await lockedCall("PATCH", "/v1/profiles/bob-plain", "bo@example.com", { set: { "plugins.extra": { source: extraDir } } })
      expect(nonAdminPatch.status).toBe(403)
      expect(nonAdminPatch.body.error).toContain("locked in the config")

      const adminAdd = await lockedCall("POST", "/v1/profiles", "ada@example.com", { name: "ada-plug", settings: { plugins: { extra: { source: extraDir } } } })
      expect(adminAdd.status, JSON.stringify(adminAdd.body)).toBe(201)
    } finally {
      lockedPlane.stop()
    }
  }, 60_000)
})
