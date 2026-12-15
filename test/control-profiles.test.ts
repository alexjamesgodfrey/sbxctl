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
