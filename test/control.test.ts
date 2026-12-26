/**
 * The control plane (src/control/): `sbx serve` as a server, a person's machine as its client,
 * and the engine in each of its two roles (src/core/served.ts).
 *
 * The server is the real one, on a loopback port. What it starts for a request is a stand-in for
 * `sbx` (a small script written here) that notes what it was started with and answers as sbx
 * would, so that nothing reaches a provider. The issuer people sign in at is a stand-in too, in
 * this process. Nothing leaves the machine.
 */
import { keepPeople, peopleOf } from "./people.ts"
import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { connect as tcpConnect } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Effect, Exit, Layer } from "effect"
import { COMMANDS } from "../src/commands.ts"
import { bridgeDirectTunnelLoopback } from "../src/core/loopback-bridge.ts"
import type { Capability, CoreSettings, Instance, SandboxPlugin, SandboxSpec } from "../src/core/plugin.ts"
import type { DirectTunnel, ProviderInstance } from "../src/core/provider.ts"
import { SbxError } from "../src/core/provider.ts"
import type { Sandbox } from "../src/core/state.ts"
import { fakeProvider } from "./fake-provider.ts"

const waitUntil = async (pred: () => boolean | Promise<boolean>, timeoutMs = 4000, stepMs = 20): Promise<void> => {
  for (const deadline = Date.now() + timeoutMs; Date.now() < deadline; ) {
    if (await pred()) return
    await Bun.sleep(stepMs)
  }
  throw new Error(`timeout waiting for predicate (${timeoutMs}ms)`)
}

// core/host.ts reads these when it is first imported: point them at a temp dir before that.
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-control-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
delete process.env.SBX_TOKEN
delete process.env.SBX_SERVED
delete process.env.SBX_CONTROL
const { oidc } = await import("../src/auth/oidc.ts")
const client = await import("../src/control/client.ts")
const { serve } = await import("../src/control/server.ts")
const { resolveProfile, rootFromInput } = await import("../src/core/config.ts")
const { makeEngine } = await import("../src/core/engine.ts")
// Where sbx keeps its state in this process: this file's own directory, unless another test
// file was first to import core/host.ts.
const { STATE_DIR } = await import("../src/core/host.ts")
const { checkedPerson, runWithQuietStdout, runWithServedContext } = await import("../src/core/served.ts")
const { account, me } = await import("../src/core/shared.ts")
const { person: knowledgePerson } = await import("../src/knowledge/person.ts")
const state = await import("../src/core/state.ts")
const { tomlRoot } = await import("../src/core/toml.ts")
const { fileState } = await import("../src/state/file.ts")
const { writePersonSetting } = await import("../src/core/person-settings.ts")
const { emitControlBootEvent, served, servedPerson } = await import("../src/core/served.ts")
const { SandboxProvider } = await import("../src/core/provider.ts")
const { controlProvider } = await import("../src/control/provider.ts")
const { makeMirror } = await import("../src/control/mirror.ts")
const { createInProcessRunner } = await import("../src/control/in-process.ts")
const { nitro } = await import("../src/providers/nitro/index.ts")
const { image } = await import("../src/plugins/image/index.ts")
const { prebuiltId, readPrebuilt } = await import("../src/plugins/image/id.ts")
const { AGENT_CONTROL_PORT, AgentPortForbiddenError } = await import("../src/providers/nitro/shared-proxies.ts")
const { ssh } = await import("../src/plugins/ssh/index.ts")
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
const sign = async (claims: Record<string, unknown>) => {
  const head = `${b64(JSON.stringify({ alg: "EdDSA", kid: "k1" }))}.${b64(JSON.stringify(claims))}`
  return `${head}.${b64(new Uint8Array(await subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(head))))}`
}
/** What the issuer is told to do next: who approves a device code, and how long a token lasts. */
const issuing = { email: "ada@example.com", ttl: 3600, refreshes: 0 }
const devices = new Map<string, string>()
const refreshTokens = new Map<string, string>()
/** Where the issuer is, once it listens. */
let origin = ""
const issuerServer = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: async (request): Promise<Response> => {
    const url = new URL(request.url)
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } })
    if (url.pathname === "/.well-known/openid-configuration") return json({ issuer: origin, jwks_uri: `${origin}/jwks`, token_endpoint: `${origin}/token`, device_authorization_endpoint: `${origin}/device` })
    if (url.pathname === "/jwks") return json({ keys: [jwk] })
    const form = new URLSearchParams(await request.text())
    if (url.pathname === "/device") {
      const code = crypto.randomUUID()
      devices.set(code, issuing.email)
      return json({ device_code: code, user_code: "ABCD-1234", verification_uri: `${origin}/activate`, verification_uri_complete: `${origin}/activate?user_code=ABCD-1234`, interval: 0.05, expires_in: 30 })
    }
    if (url.pathname === "/token") {
      const refreshing = form.get("grant_type") === "refresh_token"
      const email = refreshing ? refreshTokens.get(form.get("refresh_token") ?? "") : devices.get(form.get("device_code") ?? "")
      if (!email) return json({ error: "invalid_grant" }, 400)
      if (refreshing) issuing.refreshes++
      const refresh = crypto.randomUUID()
      refreshTokens.set(refresh, email)
      return json({ id_token: await idToken(email, issuing.ttl), access_token: `access-${email}`, refresh_token: refresh, expires_in: 86_400 })
    }
    return json({ error: "not found" }, 404)
  },
})
origin = `http://127.0.0.1:${issuerServer.port}`
const ISSUER: string = origin
const idToken = (email: string, ttl = 3600, more: Record<string, unknown> = {}): Promise<string> => {
  const now = Math.floor(Date.now() / 1000)
  return sign({ iss: ISSUER, aud: "sbx", sub: `user-${email}`, email, email_verified: true, iat: now, exp: now + ttl, ...more })
}
afterAll(() => void issuerServer.stop(true))

// ---------------------------------------------------------------- a stand-in for sbx

/** What the stand-in keeps between the commands it is started for. */
const WORLD = join(TMP, "world")
mkdirSync(WORLD, { recursive: true })
const world = {
  calls: (): Array<{ argv: string[]; env: Record<string, string | undefined>; stdin: string; at: number }> =>
    existsSync(join(WORLD, "calls.jsonl")) ? readFileSync(join(WORLD, "calls.jsonl"), "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line)) : [],
  records: (): Sandbox[] => (existsSync(join(WORLD, "records.json")) ? JSON.parse(readFileSync(join(WORLD, "records.json"), "utf8")) : []),
  setRecords: (records: Sandbox[]) => writeFileSync(join(WORLD, "records.json"), JSON.stringify(records)),
  reset: () => {
    rmSync(WORLD, { recursive: true, force: true })
    mkdirSync(WORLD, { recursive: true })
  },
}
const record = (name: string, more: Partial<Sandbox> = {}): Sandbox => ({
  name, profile: "team", repo: null, branch: null, workdir: "/work/work", status: "asleep", instanceId: null, snapshotId: "snap-1", snapshotHistory: [],
  createdAt: 1_800_000_000, wokeAt: null, sleptAt: 1_800_000_100, plugins: { core: { provider: "fake" } }, kind: "dev", owner: "ada", rev: 1, ...more,
})

const STUB = join(TMP, "stub.ts")
writeFileSync(
  STUB,
  `
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
const WORLD = ${JSON.stringify(WORLD)}
const all = process.argv.slice(2)
const stdin = await Bun.stdin.text()
const env = Object.fromEntries(["SBX_SERVED", "SBX_USER", "SBX_PERSON", "SBX_PERSON_ADMIN", "SBX_TOKEN", "SBX_NO_PIN", "SBX_PERSON_SETTINGS", "SBX_WAKE_FOR"].map((name) => [name, process.env[name]]))
appendFileSync(join(WORLD, "calls.jsonl"), JSON.stringify({ argv: all, env, stdin, at: Date.now() }) + "\\n")
// After "-p PROFILE" and an optional "--provider P".
let argv = all.slice(2)
if (argv[0] === "--provider") argv = argv.slice(2)
const [command, ...rest] = argv
const records = () => (existsSync(join(WORLD, "records.json")) ? JSON.parse(readFileSync(join(WORLD, "records.json"), "utf8")) : [])
const save = (list) => writeFileSync(join(WORLD, "records.json"), JSON.stringify(list))
const out = (value) => console.log(JSON.stringify(value))
const name = rest.find((word) => !word.startsWith("-"))
if (command === "_records" && all[1] === "broken") {
  process.stderr.write("sbx: the state provider said no\\n")
  process.exit(1)
} else if (command === "wake" && rest.includes("--due")) {
  await Bun.sleep(Number(process.env.STUB_WAKE_MS ?? 0))
  appendFileSync(join(WORLD, "calls.jsonl"), JSON.stringify({ argv: ["(done)"], env, stdin, at: Date.now() }) + "\\n")
  out({ profile: all[1], outcomes: [] })
} else if (command === "_records") out({ sandboxes: records().filter((sandbox) => name === undefined || sandbox.name === name) })
else if (command === "_provider") out({ name: "fake", description: "a fake", app: "sbx", capabilities: ["snapshots", "secrets", "connectTokens", "sidecars"], lifetimeLimit: true })
else if (command === "_instance") {
  const request = JSON.parse(stdin)
  if (request.action === "exec") out({ code: request.command === "false" ? 1 : 0, stdout: "ran: " + request.command, stderr: "" })
  else if (request.action === "alive") out({ alive: records().some((sandbox) => sandbox.instanceId === request.id) })
  else out({ url: "https://tunnel.example/" + request.port })
} else if (command === "_secret") {
  const request = JSON.parse(stdin)
  if (request.name.startsWith("team-") && process.env.SBX_PERSON_ADMIN !== "1") {
    process.stderr.write("sbx: " + request.name + " is not a secret of your own\\n")
    process.exit(1)
  }
  if (request.action === "rm") out({ removed: request.name === "there" || request.name.startsWith("team-") })
  else out({ has: request.action === "put" || request.name === "there" })
} else if (command === "_connect") {
  const port = rest[rest.indexOf("--port") + 1]
  if (port === "2222") {
    console.log(JSON.stringify({ url: "http://127.0.0.1:" + process.env.STUB_ECHO_PORT + "/relay", token: "inner", held: true }))
    await new Promise(() => {})
  }
  if (name === "gone") {
    process.stderr.write("sbx: no sandbox of profile team runs as gone\\n")
    process.exit(1)
  }
  out({ url: "https://proxy.example/" + name, token: "provider-token", header: "X-Token" })
} else if (command === "up") {
  const list = records()
  const found = list.find((sandbox) => sandbox.name === name)
  if (name === "broken") {
    process.stderr.write("sbx: the provider said no\\n")
    process.exit(1)
  }
  const woke = { ...(found ?? { name, profile: "team", repo: null, branch: null, workdir: "/work/work", snapshotId: null, snapshotHistory: [], createdAt: Date.now() / 1000, sleptAt: null, plugins: { core: { provider: "fake" } }, kind: "dev", owner: process.env.SBX_USER ?? "", rev: 1 }), status: "awake", instanceId: found?.instanceId ?? "i-" + name + "-" + Date.now(), wokeAt: Date.now() / 1000 }
  save([...list.filter((sandbox) => sandbox.name !== name), woke])
  process.stderr.write("sbx: " + name + " ready in 0s\\n")
  if (name.startsWith("slow-admit")) {
    await Bun.sleep(350)
    process.stderr.write("sbx: " + name + " admitted\\n")
  }
} else if (command === "sleep") {
  save(records().map((sandbox) => (sandbox.name === name ? { ...sandbox, status: "asleep", instanceId: null } : sandbox)))
  process.stderr.write("sbx: " + name + " asleep\\n")
} else if (command === "rm") {
  save(records().filter((sandbox) => sandbox.name !== name))
  process.stderr.write("sbx: removed " + name + "\\n")
} else if (command === "run") {
  process.stdout.write("out " + stdin)
  process.stderr.write("sbx: err\\n")
  process.exit(rest.includes("false") ? 3 : 0)
} else out({ argv, env, stdin })
`,
)
const SELF = [process.execPath, STUB]

/** A WebSocket that answers what it is sent, in capitals: what a sandbox's port would be. */
const seen: Array<{ path: string; authorization: string | null }> = []
const echo = Bun.serve<undefined, never>({
  hostname: "127.0.0.1",
  port: 0,
  fetch: (request, server) => {
    seen.push({ path: new URL(request.url).pathname, authorization: request.headers.get("authorization") })
    return server.upgrade(request, { data: undefined }) ? undefined : new Response("not a websocket", { status: 426 })
  },
  websocket: { message: (socket, message) => void socket.send(String(message).toUpperCase()) },
})
process.env.STUB_ECHO_PORT = String(echo.port)
afterAll(() => void echo.stop(true))

// ---------------------------------------------------------------- the two control planes

const SETTINGS = { cpu: 2, memoryMiB: 4096 }
/** What a person's own settings are handed to a command as, when nothing is kept for them. */
const NO_SETTINGS = JSON.stringify({ profile: "team", sections: {} })
const fake = fakeProvider()
const remote: SandboxPlugin = { id: "remote", kind: "tool", commands: [{ name: "batch", summary: "x", remote: true, run: () => {} }, { name: "here", summary: "y", run: () => {} }] }
const teamRoot = rootFromInput(join(TMP, "team.ts"), {
  profiles: {
    team: {
      provider: fake.definition, plugins: [remote], ...SETTINGS,
      auth: oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: { admin: true }, bo: {} }) }),
    },
  },
})
const said: string[] = []
const team = serve({ root: teamRoot, host: "127.0.0.1", port: 0, say: (line) => void said.push(line), self: SELF })
const TEAM = `http://127.0.0.1:${team.server.port}`
const mine = serve({ root: rootFromInput(join(TMP, "mine.ts"), { profiles: { own: { provider: fake.definition, plugins: [remote], ...SETTINGS } } }), host: "127.0.0.1", port: 0, say: () => {}, self: SELF })
const MINE = `http://127.0.0.1:${mine.server.port}`
afterAll(() => {
  team.stop()
  mine.stop()
})

const post = async (base: string, path: string, body: unknown, headers: Record<string, string> = {}) => {
  const response = await fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) })
  return { status: response.status, body: (await response.json()) as Record<string, any> }
}
const as = async (email: string) => ({ authorization: `Bearer ${await idToken(email)}` })
const refused = async (work: Promise<unknown>) => {
  try {
    await work
  } catch (cause) {
    return (cause as Error).message
  }
  throw new Error("expected it to be refused")
}

beforeEach(() => world.reset())

// ---------------------------------------------------------------- how large a request may be

describe("a request that is too large", () => {
  /** What a raw request is answered, to the end of its connection. */
  const raw = (head: string, body?: { readonly chunk: Buffer; readonly times: number; readonly last: string }) =>
    new Promise<string>((done) => {
      const socket = tcpConnect(mine.server.port!, "127.0.0.1")
      let got = ""
      socket.on("data", (data) => (got += data))
      socket.on("error", () => undefined)
      socket.on("close", () => done(got))
      socket.write(`${head}Host: 127.0.0.1\r\n\r\n`)
      let left = body?.times ?? 0
      const pump = () => {
        while (left-- > 0 && !socket.destroyed) if (!socket.write(body!.chunk)) return void socket.once("drain", pump)
        if (body && !socket.destroyed) socket.write(body.last)
      }
      pump()
    })

  test("is refused as before, wherever it is not a sandbox's address, before it is there", async () => {
    for (const path of ["/v1/run", "/v1/call", "/v1/claim", "/v1/hooks/none", "/mcp", "/nothing"]) {
      const answer = await raw(`POST ${path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: ${200 * 1024 ** 2}\r\n`)
      // Signing in the first admin asks who it is first.
      expect(answer, path).toStartWith(path === "/v1/claim" ? "HTTP/1.1 401" : "HTTP/1.1 413")
      expect(answer.toLowerCase(), path).toContain("connection: close")
    }
  })

  test("without a length, is refused once more came than may be held", async () => {
    const size = 1024 ** 2
    const chunk = Buffer.concat([Buffer.from(`${size.toString(16)}\r\n`), Buffer.alloc(size, 32), Buffer.from("\r\n")])
    // One byte too many, and no more: macOS drops an answer nobody read yet when more is sent to a closed connection.
    const answer = await raw("POST /v1/run HTTP/1.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n", { chunk, times: 128, last: "1\r\n \r\n" })
    expect(answer).toStartWith("HTTP/1.1 413")
  }, 20_000)
})

// ---------------------------------------------------------------- the table

describe("the command table", () => {
  test("says where each command runs for a profile with a control plane", () => {
    const where = (kind: string) => COMMANDS.filter((c) => c.control === kind).map((c) => c.name)
    expect(where("both")).toEqual(["up", "sleep", "rm", "restore", "resize", "ls", "preview ls", "preview rm", "external"])
    expect(where("forward")).toEqual(["spawn", "children", "snapshot", "inspect", "activity", "logs", "plan", "run", "setup", "wake", "webhook ls", "webhook add", "webhook change", "webhook rm", "webhook test", "webhook deliveries", "repos", "tag", "secret migrate", "profile ls", "profile add", "profile settings", "profile set", "profile unset", "profile history", "profile rename", "profile rm", "plugin ls", "welcome show", "welcome set", "welcome unset", "welcome run", "team ls", "team add", "team change", "team rm", "team email add", "team email rm", "team merge", "team domain", "team settings", "team set", "team unset", "team history", "doctor", "cron status"])
    // What is about the machine it is typed on, or sets up a cloud account, stays there.
    for (const name of ["pair", "url", "profile default", "config import", "state setup", "cron setup", "trust", "skill setup", "login", "serve", "tui", "team recover"]) {
      expect(COMMANDS.find((c) => c.name === name)!.control, name).toBe("local")
    }
  })

  test("gives each command's options as data, from its usage line", () => {
    const options = (name: string) => COMMANDS.find((c) => c.name === name)!.options
    expect(options("up")).toContainEqual({ name: "--repo", value: "URL" })
    expect(options("up")).toContainEqual({ name: "--pair", value: null })
    expect(options("ls")).toContainEqual({ name: "--tag", value: "KEY[=VALUE]" })
    expect(options("logs")).toEqual([{ name: "-n", value: "LINES" }])
    expect(options("wake")).toContainEqual({ name: "--cron", value: '"M H DOM MON DOW"' })
    for (const c of COMMANDS) expect(c.options.some((o) => o.name === "--json"), c.name).toBe(c.json === "flag")
  })
})

// ---------------------------------------------------------------- a team's control plane

describe("a team's control plane", () => {
  test("says what it is and how to sign in, to anyone", async () => {
    expect(said[0]).toContain(`serving team on http://127.0.0.1:${team.server.port}`)
    expect(said[0]).toContain(`signed in to at ${ISSUER}`)
    expect(await client.about(TEAM)).toEqual({
      name: "sbxctl", version: expect.any(String), profiles: ["team"], defaultProfile: "team",
      signIn: { kind: "oidc", issuer: ISSUER, clientId: "sbx", scopes: ["openid", "email", "profile", "offline_access"] },
    })
    expect(await (await fetch(`${TEAM}/healthz`)).text()).toBe("ok\n")
    expect(await refused(client.about(ISSUER))).toContain("is not an sbx control plane")
  })

  test("takes nobody without the issuer's token for them, and nobody the profile does not name", async () => {
    const call = (headers: Record<string, string>) => post(TEAM, "/v1/call", { argv: ["inspect", "api", "--json"] }, headers)
    expect(await call({})).toEqual({ status: 401, body: { error: "not signed in: `sbx login` (a program sends the sign-in as Authorization: Bearer)" } })
    expect((await call({ authorization: "Bearer nonsense" })).status).toBe(401)
    expect((await call({ authorization: `Bearer ${await idToken("eve@example.com")}` })).body.error).toContain("eve@example.com may not use this control plane")
    expect((await call({ authorization: `Bearer ${await idToken("ada@example.com", 3600, { aud: "another-app" })}` })).body.error).toContain("not for this profile's client")
    expect((await call({ authorization: `Bearer ${await idToken("ada@example.com", -100)}` })).body.error).toBe("your sign-in has expired: `sbx login`")
    // Nothing was started for any of them.
    expect(world.calls()).toEqual([])
    expect((await post(TEAM, "/v1/call", { profile: "other", argv: ["ls"] }, await as("ada@example.com"))).body.error).toBe("this control plane has no profile called other: it serves team")
  })

  test("runs a command as the person who signed in, in the profile, and as its own", async () => {
    const person = Buffer.from(JSON.stringify({ key: "ssh-ed25519 AAAAC3Nza ada@laptop", gitName: "Ada L", gitEmail: "ada@example.com", extra: "dropped" })).toString("base64")
    const done = await post(TEAM, "/v1/call", { argv: ["inspect", "api", "--json"], stdin: "in" }, { ...(await as("ada@example.com")), "x-sbx-person": person })
    expect(done.status).toBe(200)
    expect(done.body.exit).toBe(0)
    expect(done.body.document).toEqual({
      argv: ["inspect", "api", "--json"],
      env: { SBX_SERVED: "1", SBX_USER: "ada", SBX_PERSON: JSON.stringify({ key: "ssh-ed25519 AAAAC3Nza ada@laptop", gitName: "Ada L", gitEmail: "ada@example.com" }), SBX_PERSON_ADMIN: "1", SBX_NO_PIN: "1", SBX_PERSON_SETTINGS: NO_SETTINGS },
      stdin: "in",
    })
    expect(world.calls()[0]!.argv).toEqual(["-p", "team", "inspect", "api", "--json"])
    // Someone who is no admin, and who sent nothing of themselves.
    const bo = await post(TEAM, "/v1/call", { argv: ["activity", "api", "--json"] }, await as("bo@example.com"))
    expect(bo.body.document.env).toEqual({ SBX_SERVED: "1", SBX_USER: "bo", SBX_PERSON: "{}", SBX_NO_PIN: "1", SBX_PERSON_SETTINGS: NO_SETTINGS })
    expect((await post(TEAM, "/v1/call", { argv: ["ls"] }, { ...(await as("bo@example.com")), "x-sbx-person": "not base64 json" })).body.error).toContain("x-sbx-person is not what a person's machine sends")
    // snapshot and restore forward through a team control plane too.
    const snapCall = await post(TEAM, "/v1/call", { argv: ["snapshot", "api", "--json"] }, await as("ada@example.com"))
    expect(snapCall.status).toBe(200)
    expect(snapCall.body.exit).toBe(0)
    expect(snapCall.body.document.argv).toEqual(["snapshot", "api", "--json"])
    const restoreCall = await post(TEAM, "/v1/call", { argv: ["restore", "api", "nitro:s3:snap-1", "--json"] }, await as("ada@example.com"))
    expect(restoreCall.status).toBe(200)
    expect(restoreCall.body.exit).toBe(0)
    expect(restoreCall.body.document.argv).toEqual(["restore", "api", "nitro:s3:snap-1", "--json"])
  })

  test("what a person's machine says of them is taken only as far as it can be used", () => {
    expect(checkedPerson({ key: "ssh-ed25519 AAAA me@host", gitName: "Me", gitEmail: "me@example.com" })).toEqual({ key: "ssh-ed25519 AAAA me@host", gitName: "Me", gitEmail: "me@example.com" })
    // No key that is not one, nothing with a second line in it, nothing that is not text.
    expect(checkedPerson({ key: "ssh-ed25519 AAAA\nssh-ed25519 BBBB", gitName: "Me\nroot", gitEmail: 7 })).toEqual({})
    expect(checkedPerson({ key: "command=\"evil\" ssh-ed25519 AAAA" })).toEqual({})
    expect(checkedPerson("nonsense")).toEqual({})
  })

  test("a command as its parts is the same command", async () => {
    const done = await post(TEAM, "/v1/call", { command: "up", args: ["api"], options: { repo: "acme/app", tag: ["team=search", "tier=1"], "wait-setup": true, pair: false, json: true } }, await as("ada@example.com"))
    expect(done.body.exit).toBe(0)
    expect(world.calls()[0]!.argv).toEqual(["-p", "team", "up", "--repo", "acme/app", "--tag", "team=search", "--tag", "tier=1", "--wait-setup", "--json", "api"])
    expect((await post(TEAM, "/v1/call", { nothing: true }, await as("ada@example.com"))).body.error).toBe('a command is "argv": [...], or "command" with "args" and "options"')
  })

  test("takes only what needs the profile's credentials, and never which profile from the command itself", async () => {
    const ada = await as("ada@example.com")
    const error = async (argv: string[]) => (await post(TEAM, "/v1/call", { argv }, ada)).body.error
    expect(await error(["profile", "default", "team"])).toBe("`sbx profile default` is about the machine it is typed on, so this control plane does not run it: run it there")
    expect(await error(["pair", "api"])).toContain("is about the machine it is typed on")
    expect(await error(["config", "import", "/etc/passwd"])).toContain("is about the machine it is typed on")
    expect(await error(["tui"])).toBe("`sbx tui` is for a person at a terminal: it is not run through a control plane")
    expect(await error(["serve"])).toContain("is for a person at a terminal")
    expect(await error(["-p", "other", "ls"])).toBe('the profile is the request\'s "profile", not an option among argv')
    expect(await error(["ls", "--profile=other"])).toContain('the request\'s "profile"')
    expect(await error(["nonsense"])).toBe('sbx has no command "nonsense" in profile team: GET /v1/commands lists them')
    // What only the control plane itself asks of its sbx.
    expect(await error(["_secret"])).toContain('sbx has no command "_secret"')
    expect(await error(["_connect", "i-1", "--port", "22"])).toContain('sbx has no command "_connect"')
    expect(await error(["_export-secret", "sbx-github"])).toContain('sbx has no command "_export-secret"')
    // A plugin's command: only one that says it runs where the credentials are.
    expect(await error(["here"])).toBe("`sbx here` is about the machine it is typed on, so this control plane does not run it: run it there")
    expect(await error([])).toContain("argv is what follows `sbx`")
    expect(world.calls()).toEqual([])
    expect((await post(TEAM, "/v1/call", { argv: ["batch", "--count", "2"] }, ada)).body.exit).toBe(0)
    // What follows `--` is the sandbox's own command line: a -p there is not sbx's.
    expect((await post(TEAM, "/v1/call", { argv: ["run", "api", "--", "ls", "-p", "x"] }, ada)).body.exit).toBe(0)
    expect((await post(TEAM, "/v1/call", { argv: ["--provider", "fake", "_records"] }, ada)).body.document).toEqual({ sandboxes: [] })
  })

  test("answers a command as it runs: what it prints, then how it ended", async () => {
    const out: string[] = []
    const err: string[] = []
    const token = (await as("ada@example.com")).authorization.slice(7)
    process.env.SBX_TOKEN = token
    try {
      expect(await client.runRemote(TEAM, { argv: ["run", "api", "--stdin", "--", "true"], stdin: "given" }, { stdout: (text) => void out.push(text), stderr: (text) => void err.push(text) })).toBe(0)
      expect(out.join("")).toBe("out given")
      expect(err.join("")).toBe("sbx: err\n")
      // Its exit status is the command's own.
      expect(await client.callRemote(TEAM, { argv: ["run", "api", "--", "false"] })).toEqual({ exit: 3, stdout: "out ", stderr: "sbx: err\n" })
      expect(await client.documentRemote(TEAM, { argv: ["inspect", "api", "--json"] })).toMatchObject({ argv: ["inspect", "api", "--json"] })
      // A command that failed is refused with what it said.
      expect(await refused(client.documentRemote(TEAM, { argv: ["up", "broken"] }))).toBe("the provider said no")
      // The sign-in of whoever asked is not handed on to what runs for them.
      expect(world.calls().every((call) => call.env.SBX_TOKEN === undefined)).toBe(true)
    } finally {
      delete process.env.SBX_TOKEN
    }
  })

  test("lists its commands, with where each runs", async () => {
    const listed = (await (await fetch(`${TEAM}/v1/commands`, { headers: await as("bo@example.com") })).json()) as { commands: Array<{ name: string; control: string }>; profile: string; pluginCommands: Array<{ name: string; control: string }> }
    expect(listed.profile).toBe("team")
    expect(listed.commands.find((c) => c.name === "up")!.control).toBe("both")
    expect(listed.pluginCommands).toEqual([expect.objectContaining({ name: "batch", control: "forward" }), expect.objectContaining({ name: "here", control: "local" })])
  })

  test("a secret is kept or looked for, never read back; whose it is, sbx itself says", async () => {
    const bo = await as("bo@example.com")
    expect(await post(TEAM, "/v1/secret", { action: "put", name: "p.bo.linear", values: { LINEAR: "k" } }, bo)).toEqual({ status: 200, body: { has: true } })
    expect(world.calls()[0]).toMatchObject({ argv: ["-p", "team", "_secret"], stdin: JSON.stringify({ action: "put", name: "p.bo.linear", values: { LINEAR: "k" } }) })
    expect(await post(TEAM, "/v1/secret", { action: "has", name: "there" }, bo)).toEqual({ status: 200, body: { has: true } })
    expect(await post(TEAM, "/v1/secret", { action: "has", name: "absent" }, bo)).toEqual({ status: 200, body: { has: false } })
    // The team's: refused by the command, which knows whether they are an admin.
    expect(await post(TEAM, "/v1/secret", { action: "put", name: "team-key", values: { A: "b" } }, bo)).toEqual({ status: 400, body: { error: "team-key is not a secret of your own" } })
    expect((await post(TEAM, "/v1/secret", { action: "put", name: "team-key", values: { A: "b" } }, await as("ada@example.com"))).body).toEqual({ has: true })
    // Taken away the same way: their own, or the team's as an admin.
    expect(await post(TEAM, "/v1/secret", { action: "rm", name: "there" }, bo)).toEqual({ status: 200, body: { removed: true } })
    expect(JSON.parse(world.calls().at(-1)!.stdin)).toEqual({ action: "rm", name: "there" })
    expect(await post(TEAM, "/v1/secret", { action: "rm", name: "absent" }, bo)).toEqual({ status: 200, body: { removed: false } })
    expect(await post(TEAM, "/v1/secret", { action: "rm", name: "team-key" }, bo)).toEqual({ status: 400, body: { error: "team-key is not a secret of your own" } })
    expect((await post(TEAM, "/v1/secret", { action: "rm", name: "team-key" }, await as("ada@example.com"))).body).toEqual({ removed: true })
    for (const bad of [
      { action: "put", name: "../etc", values: { A: "b" } },
      { action: "put", name: "ok", values: {} },
      { action: "put", name: "ok", values: { "not a name": "b" } },
      { action: "put", name: "ok", values: { A: 1 } },
      { action: "read", name: "ok" },
      { action: "rm", name: "../etc" },
    ]) {
      expect((await post(TEAM, "/v1/secret", bad, bo)).status, JSON.stringify(bad)).toBe(400)
    }
  })

  test("a way in that the provider gives is handed on; who connects is the control plane's to say", async () => {
    const bo = await as("bo@example.com")
    const made = await post(TEAM, "/v1/connect", { instance: "i-9", port: 8080, metadata: JSON.stringify({ user: "root", from: "laptop" }) }, bo)
    expect(made).toEqual({ status: 200, body: { url: "https://proxy.example/i-9", token: "provider-token", header: "X-Token" } })
    // What the sandbox hears of who connects: the person signed in, whatever their machine said.
    expect(world.calls()[0]!.argv).toEqual(["-p", "team", "_connect", "i-9", "--port", "8080", "--metadata", JSON.stringify({ user: "bo", from: "laptop" })])
    expect((await post(TEAM, "/v1/connect", { instance: "gone", port: 8080 }, bo)).body.error).toBe("no sandbox of profile team runs as gone")
    expect((await post(TEAM, "/v1/connect", { instance: "i-9", port: 0 }, bo)).status).toBe(400)
    expect((await post(TEAM, "/v1/connect", { instance: "i-9", port: 8080, provider: "nope" }, bo)).body.error).toContain("has no provider called")
  })

  test("a way in that lives with the process that asked is carried by the control plane itself", async () => {
    process.env.SBX_TOKEN = (await as("ada@example.com")).authorization.slice(7)
    try {
      const made = await client.connectRemote(TEAM, { instance: "i-9", port: 2222, metadata: "{}" })
      expect(made.url).toStartWith(`${TEAM}/v1/carry/`)
      expect(made.header).toBeUndefined()
      const carried = await new Promise<string>((resolve, reject) => {
        const socket = new WebSocket(made.url.replace(/^http/, "ws"), { headers: { Authorization: `Bearer ${made.token}` } } as unknown as string[])
        socket.onopen = () => socket.send("hello")
        socket.onmessage = (event) => {
          resolve(String(event.data))
          socket.close()
        }
        socket.onerror = () => reject(new Error("the carried connection failed"))
      })
      expect(carried).toBe("HELLO")
      // The sandbox's port was reached with the way in the stand-in gave, not with the client's token.
      expect(seen.at(-1)).toEqual({ path: "/relay", authorization: "Bearer inner" })
      // Without its token, or with another's, there is no such way in.
      const wrong = await fetch(made.url, { headers: { authorization: "Bearer guess" } })
      expect(wrong.status).toBe(404)
      expect((await fetch(`${TEAM}/v1/carry/made-up`, { headers: { authorization: `Bearer ${made.token}` } })).status).toBe(404)
    } finally {
      delete process.env.SBX_TOKEN
    }
  })
})

// ---------------------------------------------------------------- one on your own machine

describe("a control plane on your own machine", () => {
  test("asks for no sign-in, and runs a command as you would run it", async () => {
    expect((await client.about(MINE)).signIn).toBeNull()
    expect(await client.whoami(MINE)).toEqual({ person: me(), email: null, admin: true, signedIn: false })
    const done = await post(MINE, "/v1/call", { argv: ["profile", "ls", "--json"] })
    expect(done.body.exit).toBe(0)
    // Not as a control plane's own: this machine's half is done too.
    expect(done.body.document.env.SBX_SERVED).toBeUndefined()
    expect(done.body.document.env.SBX_USER).toBeUndefined()
    expect(world.calls()[0]!.argv).toEqual(["-p", "own", "profile", "ls", "--json"])
    expect((await post(MINE, "/v1/call", { argv: ["here"] })).body.exit).toBe(0)
    expect((await post(MINE, "/v1/call", { argv: ["tui"] })).body.error).toContain("for a person at a terminal")
  })

  test("is refused anywhere but on loopback, for a profile that says nobody who may use it", () => {
    const root = rootFromInput(join(TMP, "open.ts"), { profiles: { own: { provider: fake.definition, ...SETTINGS } } })
    const notes: string[] = []
    expect(() => serve({ root, host: "0.0.0.0", port: 0, say: (line) => void notes.push(line), self: SELF })).toThrow("no profile to serve on 0.0.0.0")
    expect(notes[0]).toContain("not serving profile own: it has no auth provider")
    // Profiles that sign people in differently are not one control plane.
    const mixed = rootFromInput(join(TMP, "mixed.ts"), {
      profiles: {
        a: { provider: fake.definition, ...SETTINGS, auth: oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ a: { emails: ["a@b.c"] } }) }) },
        b: { provider: fake.definition, ...SETTINGS, auth: oidc({ issuer: ISSUER, clientId: "other", people: peopleOf({ a: { emails: ["a@b.c"] } }) }) },
      },
    })
    expect(() => serve({ root: mixed, host: "127.0.0.1", port: 0, say: () => {}, self: SELF })).toThrow("sign people in differently")
  })
})

// ---------------------------------------------------------------- a person's machine

describe("a person's machine", () => {
  test("a control plane's address is https, or this machine", () => {
    expect(client.controlUrl("https://sbx.example.com/")).toBe("https://sbx.example.com")
    expect(client.controlUrl("http://127.0.0.1:8321")).toBe("http://127.0.0.1:8321")
    expect(() => client.controlUrl("http://sbx.example.com")).toThrow("a control plane's address is https://...")
    expect(() => client.controlUrl("sbx.example.com")).toThrow("a control plane's address")
  })

  test("signs in with a device code, keeps the sign-in to itself, and renews it", async () => {
    client.logout(TEAM)
    expect(client.signedIn(TEAM)).toBeNull()
    expect(await client.bearer(TEAM)).toBeUndefined()
    expect(await refused(client.whoami(TEAM))).toContain("not signed in")
    expect(await client.personAt(TEAM)).toBeUndefined()

    issuing.email = "bo@example.com"
    issuing.ttl = 3600
    const lines: string[] = []
    const opened: string[] = []
    const who = await client.login(TEAM, { say: (line) => void lines.push(line), open: (address) => void opened.push(address) })
    expect(who).toEqual({ person: "bo", email: "bo@example.com", admin: false, signedIn: true, url: TEAM })
    expect(lines).toEqual([`to sign in, open ${ISSUER}/activate?user_code=ABCD-1234`, "the code it shows should be ABCD-1234"])
    expect(opened).toEqual([`${ISSUER}/activate?user_code=ABCD-1234`])
    expect(client.signedIn(TEAM)).toMatchObject({ person: "bo", email: "bo@example.com", renews: true })
    expect(await client.personAt(TEAM)).toBe("bo")
    // Kept where only this person reads it.
    const kept = join(STATE_DIR, "control")
    const file = join(kept, (await Array.fromAsync(new Bun.Glob("*.json").scan(kept))).find((name) => !name.includes(".provider"))!)
    expect(statSync(file).mode & 0o777).toBe(0o600)
    expect(JSON.parse(readFileSync(file, "utf8"))).toMatchObject({ url: TEAM, issuer: ISSUER, clientId: "sbx", accessToken: "access-bo@example.com", person: "bo" })

    // A token that is about to end is renewed before it is sent, once, whoever asks first.
    const before = issuing.refreshes
    writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, "utf8")), expiresAt: Date.now() / 1000 + 5 }))
    const sent = await Promise.all([client.bearer(TEAM), client.bearer(TEAM), client.bearer(TEAM)])
    expect(new Set(sent).size).toBe(1)
    expect(issuing.refreshes - before).toBe(1)
    expect(await client.whoami(TEAM)).toMatchObject({ person: "bo" })

    expect(client.logout(TEAM)).toBe(true)
    expect(client.logout(TEAM)).toBe(false)
    expect(client.signedIn(TEAM)).toBeNull()
  })

  test("a token that is given is the sign-in, as it is", async () => {
    const who = await client.login(TEAM, { token: `${await idToken("ada@example.com")}\n`, say: () => {} })
    expect(who).toMatchObject({ person: "ada", admin: true })
    expect(client.signedIn(TEAM)).toMatchObject({ person: "ada", renews: false })
    expect(await refused(client.login(TEAM, { token: "  ", say: () => {} }))).toBe("no token given")
    // One the control plane does not take is not kept as if it were.
    expect(await refused(client.login(TEAM, { token: await idToken("eve@example.com"), say: () => {} }))).toContain("may not use this control plane")
    client.logout(TEAM)
    // SBX_TOKEN in the environment is used in place of a kept sign-in.
    process.env.SBX_TOKEN = await idToken("bo@example.com")
    try {
      expect(await client.whoami(TEAM)).toMatchObject({ person: "bo", signedIn: true })
      expect(await client.personAt(TEAM)).toBe("bo")
    } finally {
      delete process.env.SBX_TOKEN
    }
  })

  test("says so when the control plane can't be reached", async () => {
    expect(await refused(client.about("http://127.0.0.1:1"))).toContain("could not reach the control plane at http://127.0.0.1:1")
  })
})

// ---------------------------------------------------------------- the engine's two roles

/** Progress lines (`sbx: ...` on stderr), without the prefix. */
let lines: string[] = []
let stderr: Mock<typeof process.stderr.write>
let log: Mock<typeof console.log>
beforeEach(() => {
  lines = []
  stderr = spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
    lines.push(...String(chunk).split("\n").filter(Boolean).map((line) => line.replace(/^sbx: /, "")))
    return true
  }) as typeof process.stderr.write)
  log = spyOn(console, "log").mockImplementation(() => {})
})
afterEach(() => {
  stderr.mockRestore()
  log.mockRestore()
})

const run = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> => Effect.runPromise(effect)
const failure = async (effect: Effect.Effect<unknown, SbxError>): Promise<string> => {
  const exit = await Effect.runPromiseExit(effect)
  if (Exit.isSuccess(exit)) throw new Error("expected the command to be refused")
  return (Cause.squash(exit.cause) as Error).message
}

/** A plugin that notes which of its hooks were called, and with what. */
const noting = (said: string[]): SandboxPlugin => ({
  id: "noting",
  kind: "network",
  bring: () => (said.push("bring"), { key: "ssh-ed25519 AAAA me@laptop", gitName: "Me" }),
  admit: (ctx) => void said.push(`admit ${ctx.sandbox.name}`),
  ready: async (ctx, instance: Instance, options) => {
    said.push(`ready ${ctx.sandbox.name} pair=${options.pair} as ${instance.id.replace(/-\d+$/, "")}`)
  },
  bootEvent: (_ctx, _instance, event) => void said.push(`event ${event}`),
  info: (ctx) => [`ssh sbx-${ctx.sandbox.name}`],
  removed: (ctx) => void said.push(`removed ${ctx.sandbox.name}`),
  commands: [{ name: "enter", summary: "x", run: () => {} }],
})

const FULL: CoreSettings = { cpu: 2, memoryMiB: 4096, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2, git: { name: "T", email: "t@example.com" }, welcome: { enabled: true, prompt: "hi" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} }
const DIR = join(TMP, "profile")
mkdirSync(DIR, { recursive: true })

describe("the engine on a person's machine, for a profile with a control plane", () => {
  const through = async (plugins: SandboxPlugin[]) => {
    process.env.SBX_TOKEN = await idToken("ada@example.com")
    const profile = resolveProfile("team", { provider: fakeProvider().definition, plugins, control: { url: TEAM }, ...SETTINGS })
    const store = new state.Store(":memory:")
    const engine = await Effect.runPromise(makeEngine({ ...profile, dir: DIR, settings: FULL }, store).pipe(Effect.provide(profile.provider.layer)))
    return { engine, store, profile }
  }
  afterEach(() => void delete process.env.SBX_TOKEN)

  test("the profile's provider is the control plane's, and its sandboxes are everyone's", async () => {
    const { engine, profile } = await through([])
    expect(profile.control).toEqual({ url: TEAM })
    expect(profile.shared).toBe(true)
    expect(profile.state).toBeUndefined()
    expect(profile.provider.name).toBe("fake")
    const own = fakeProvider().definition.description
    expect(profile.provider.description).toBe(`${own}, through ${TEAM}`)
    expect(profile.provider.credentials).toBe(`your sign-in at ${TEAM} (\`sbx login\`)`)
    // What the provider can do is what the control plane says it can.
    expect(engine.facts.capabilities).toEqual(["connectTokens", "secrets", "sidecars", "snapshots"])
    // On the control plane itself, and switched off, the profile is used as it is.
    for (const [name, value] of [["SBX_SERVED", "1"], ["SBX_CONTROL", "off"]] as const) {
      process.env[name] = value
      try {
        const direct = resolveProfile("team", { provider: fakeProvider().definition, control: { url: TEAM }, ...SETTINGS })
        expect(direct.control, name).toBeUndefined()
        expect(direct.provider.description, name).toBe(own)
        expect(direct.direct?.control, name).toEqual({ url: TEAM })
      } finally {
        delete process.env[name]
      }
    }
    expect(() => resolveProfile("team", { provider: fakeProvider().definition, control: { url: "http://example.com" }, ...SETTINGS })).toThrow("profile team: [control] url: a control plane's address is https://...")
  })

  test("up: what you bring is told, the control plane makes it, and this machine does its own half", async () => {
    const said: string[] = []
    const { engine, store } = await through([noting(said)])
    await run(engine.up("api", { repo: "acme/app", tags: { team: "search" }, open: false }))
    // The control plane was asked, as this person, with what their machine says of them.
    const up = world.calls().find((call) => call.argv.includes("up"))!
    expect(up.argv).toEqual(["-p", "team", "up", "api", "--repo", "acme/app", "--tag", "team=search"])
    expect(up.env).toMatchObject({ SBX_SERVED: "1", SBX_USER: "ada", SBX_PERSON: JSON.stringify({ key: "ssh-ed25519 AAAA me@laptop", gitName: "Me" }) })
    // Letting them in was the control plane's; this machine did its half, on a first boot with its apps.
    expect(said).toEqual(["bring", "ready api pair=true as i-api"])
    expect(lines).toContain("api ready in 0s")
    // This machine's copy is the control plane's record.
    expect(store.get("api")).toMatchObject({ profile: "team", status: "awake", owner: "ada" })

    // Again, for one that runs: asked again (someone else may have woken it), and no pairing unless asked.
    said.length = 0
    await run(engine.up("api", { open: false }))
    expect(said).toEqual(["bring", "ready api pair=false as i-api"])
    expect(await failure(engine.up("broken"))).toBe("team's control plane did not bring broken up: what it said is above")
    expect(lines).toContain("the provider said no")
    expect(await failure(engine.preview("pr-1", { branch: "feat" }))).toContain("team's control plane does not make them yet")
  })

  test("up: starts network ready() in parallel as soon as the control plane streams ready, without duplicating it, and falls back on error", async () => {
    const events: string[] = []
    let readyCalls = 0
    let admittedSeenDuringReady = true
    const net: SandboxPlugin = {
      id: "net",
      kind: "network",
      ready: async (ctx, instance) => {
        readyCalls++
        admittedSeenDuringReady = lines.includes("slow-admit-ok admitted")
        events.push(`net:${ctx.sandbox.name}:${instance.id.slice(0, 12)}`)
      },
    }
    const { engine } = await through([net])
    await run(engine.up("slow-admit-ok", { open: false }))
    expect(readyCalls).toBe(1)
    expect(admittedSeenDuringReady).toBe(false)
    expect(events).toHaveLength(1)
    expect(lines).toContain("slow-admit-ok ready in 0s")
    expect(lines).toContain("slow-admit-ok admitted")

    // If the early attempt fails, sequential introduce() retries cleanly after `up` exits.
    let attempts = 0
    const flakyNet: SandboxPlugin = {
      id: "flaky-net",
      kind: "network",
      ready: async () => {
        attempts++
        if (attempts === 1) throw new Error("transient early connect error")
      },
    }
    const { engine: engine2 } = await through([flakyNet])
    await run(engine2.up("slow-admit-retry", { open: false }))
    expect(attempts).toBe(2)
  })

  test("up: forwards --reserve-key to the control plane and validates locally first", async () => {
    const { engine } = await through([])
    await run(engine.up("keyed", { reserveKey: "eval-1", open: false }))
    const up = world.calls().find((call) => call.argv.includes("up"))!
    expect(up.argv).toEqual(["-p", "team", "up", "keyed", "--reserve-key", "eval-1"])

    const before = world.calls().length
    expect(await failure(engine.up("keyed", { reserveKey: "bad key!", open: false }))).toContain("--reserve-key")
    expect(world.calls().length).toBe(before)
  })

  test("a command that enters a sandbox someone else woke asks the control plane to let this person in, once", async () => {
    const said: string[] = []
    const plugin = noting(said)
    const { engine } = await through([plugin])
    world.setRecords([record("theirs", { status: "awake", instanceId: "i-theirs-1", owner: "bo" })])
    const context = engine.commandContext(plugin)
    const opened = await context.open("theirs", { admit: true })
    expect(opened!.instance.id).toBe("i-theirs-1")
    const ups = () => world.calls().filter((call) => call.argv.includes("up")).length
    expect(ups()).toBe(1)
    // Not again while it is the same instance.
    await context.open("theirs", { admit: true })
    expect(ups()).toBe(1)
    // It woke anew since: let in again.
    world.setRecords([record("theirs", { status: "awake", instanceId: "i-theirs-2", owner: "bo" })])
    await context.open("theirs", { admit: true })
    expect(ups()).toBe(2)
    // One that sleeps is woken by the control plane, or left alone when it is not to be woken.
    world.setRecords([record("asleep")])
    expect(await context.open("asleep", { wake: false })).toBeNull()
    expect((await context.open("asleep", { wake: true }))!.instance.id).toStartWith("i-asleep-")
    // This machine's half never ran: a command opened it, not `sbx up`.
    expect(said.filter((line) => line.startsWith("ready"))).toEqual(["ready asleep pair=false as i-asleep"])
  })

  test("what this machine asks of a running sandbox goes through the control plane", async () => {
    const plugin = noting([])
    const { engine } = await through([plugin])
    world.setRecords([record("api", { status: "awake", instanceId: "i-api-1" })])
    const opened = (await engine.commandContext(plugin).open("api"))!
    expect(await opened.instance.exec("t3 pair", { stdin: "in", timeoutSeconds: 9 })).toEqual({ code: 0, stdout: "ran: t3 pair", stderr: "" })
    expect(JSON.parse(world.calls().at(-1)!.stdin)).toEqual({ id: "i-api-1", action: "exec", command: "t3 pair", stdin: "in", timeoutSeconds: 9 })
    expect((await opened.instance.exec("false")).code).toBe(1)
    expect(await opened.instance.connectToken(8080, "{}")).toEqual({ url: "https://proxy.example/i-api-1", token: "provider-token", header: "X-Token" })
    expect(await opened.instance.tunnelUrl(3000)).toBe("https://tunnel.example/3000")
    // A sidecar holds the credentials themselves: not reachable from a person's machine.
    expect(await refused(opened.instance.sidecarExec("edge", "cat /run/edge/people/bo.json"))).toBe(`a command in a sandbox's sidecar is done by profile team's control plane (${TEAM}), not from this machine`)
    // A secret is kept through it, and never read back.
    await engine.context.provider.putSecret("sbx-github-ada", { T: "x" })
    expect(JSON.parse(world.calls().at(-1)!.stdin)).toEqual({ action: "put", name: "sbx-github-ada", values: { T: "x" } })
    expect(await engine.context.provider.hasSecret("there")).toBe(true)
    expect(await engine.context.provider.deleteSecret!("there")).toBe(true)
    expect(JSON.parse(world.calls().at(-1)!.stdin)).toEqual({ action: "rm", name: "there" })
    expect(await engine.context.provider.deleteSecret!("absent")).toBe(false)
    expect(await refused(engine.context.provider.readSecret("sbx-github-ada"))).toContain("reading a secret back is done by profile team's control plane")
  })

  test("sleep and rm are the control plane's; this machine clears what it set up", async () => {
    const said: string[] = []
    const { engine, store } = await through([noting(said)])
    world.setRecords([record("api", { status: "awake", instanceId: "i-api-1" }), record("old")])
    await run(engine.sleep("api"))
    expect(store.get("api")).toMatchObject({ status: "asleep", instanceId: null })
    await run(engine.rm("old", { force: true }))
    expect(world.calls().at(-1)!.argv).toEqual(["-p", "team", "rm", "old", "--force"])
    expect(said).toEqual(["removed old"])
    expect(store.get("old")).toBeNull()
    expect(await failure(engine.rm("never-was"))).toBe("no sandbox named never-was")
  })

  test("its list is the control plane's: what is gone there is gone here, and another profile's sandbox is left alone", async () => {
    const { engine, store } = await through([])
    store.create("mine", "personal", null, null, "/work/work")
    store.create("stale", "team", null, null, "/work/work")
    world.setRecords([record("api"), record("mine", { owner: "bo" })])
    await run(engine.check)
    expect(world.calls().at(-1)!.argv).toEqual(["-p", "team", "_records", "--check"])
    expect(store.all().map((sandbox) => `${sandbox.name}:${sandbox.profile}`)).toEqual(["api:team", "mine:personal"])
    expect(lines.join("\n")).toContain("team has a sandbox called mine, and so does your profile personal")
    // What this machine alone knows of a sandbox stays when its record is taken again.
    store.local("api", "ssh").set({ port: 37730 })
    await run(engine.sync)
    expect(store.local("api", "ssh").get()).toEqual({ port: 37730 })
    // Without the control plane the check fails, saying why, and what this machine last saw stays:
    // whoever asked says that the list may be behind (`unread` in `sbx ls --json`).
    delete process.env.SBX_TOKEN
    expect(await failure(engine.check)).toContain("not signed in to the control plane")
    expect(store.get("api")).not.toBeNull()
  })
})

describe("the engine, where the profile's credentials are", () => {
  const direct = async (plugins: SandboxPlugin[]) => {
    const provider = fakeProvider()
    const store = new state.Store(":memory:")
    const engine = await Effect.runPromise(
      makeEngine({ name: "team", base: "team", dir: DIR, provider: provider.definition, plugins, settings: FULL, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer)),
    )
    return { engine, provider, store }
  }

  test("on a person's own machine: letting them in, then this machine's half", async () => {
    const said: string[] = []
    const { engine } = await direct([noting(said)])
    await run(engine.up("api", { open: false }))
    expect(said.filter((line) => !line.startsWith("event"))).toEqual(["admit api", "ready api pair=true as sb"])
    // `bring` is only for a control plane to be told: here there is none.
    expect(said).not.toContain("bring")
    expect(said).toContain("event created")
    // The same for a command that enters one that runs already.
    said.length = 0
    const plugin = engine.plugins.find((p) => p.id === "noting")!
    await engine.commandContext(plugin).open("api", { admit: true })
    expect(said).toEqual(["admit api"])
    await engine.commandContext(plugin).open("api")
    expect(said).toEqual(["admit api"])
  })

  test("as a control plane's own: the person is let in, and nothing of this machine is done or said", async () => {
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "bo"
    try {
      const said: string[] = []
      const { engine, store } = await direct([noting(said)])
      await run(engine.up("api", { open: true, pair: true }))
      expect(said).toEqual(["admit api"])
      expect(store.get("api")).toMatchObject({ status: "awake", owner: "bo" })
      expect(log).not.toHaveBeenCalled()
      // One that runs already: let in, and no more.
      said.length = 0
      await run(engine.up("api"))
      expect(said).toEqual(["admit api"])
      expect(log).not.toHaveBeenCalled()
    } finally {
      delete process.env.SBX_SERVED
      delete process.env.SBX_USER
    }
  })

  test("a person keeps the secrets that are theirs; the team's, only as an admin", async () => {
    const naming: SandboxPlugin = { id: "naming", kind: "credential", register: (ctx) => void (ctx.registry.personSecrets ??= []).push((person) => `sbx-github-${person}`) }
    // On their own machine, with the profile's credentials: anything.
    expect((await direct([naming])).engine.mayKeep("anything-at-all")).toBe(true)
    process.env.SBX_SERVED = "1"
    process.env.SBX_USER = "ann"
    try {
      const { engine } = await direct([naming])
      expect(account()).toBe("ann")
      expect(engine.mayKeep("sbx-github-ann")).toBe(true)
      expect(engine.mayKeep("p.ann.linear")).toBe(true)
      // Not another person's, also not one whose name only ends like theirs.
      expect(engine.mayKeep("sbx-github-mary-ann")).toBe(false)
      expect(engine.mayKeep("p.mary-ann.linear")).toBe(false)
      expect(engine.mayKeep("p.annx.linear")).toBe(false)
      expect(engine.mayKeep("sbx-github")).toBe(false)
      expect(engine.mayKeep("team-key-ann")).toBe(false)
      process.env.SBX_PERSON_ADMIN = "1"
      expect((await direct([naming])).engine.mayKeep("sbx-github")).toBe(true)
    } finally {
      delete process.env.SBX_SERVED
      delete process.env.SBX_USER
      delete process.env.SBX_PERSON_ADMIN
    }
  })
})

describe("a secret that is a person's own", () => {
  test("a profile names it for whoever made the sandbox: {person} is their account", async () => {
    const provider = fakeProvider()
    const store = new state.Store(":memory:")
    const rules: SandboxPlugin = {
      id: "rules",
      kind: "credential",
      sandbox: (): Partial<SandboxSpec> => ({
        egress: [
          { domain: "api.linear.app", headers: { Authorization: "Bearer $LINEAR_API_KEY" }, secret: "p.{person}.linear" },
          { domain: "api.example.com", headers: { "X-Key": "$KEY" }, secret: "team-key" },
          { domain: "plain.example.com", headers: { "X-A": "b" } },
        ],
        sidecars: [{ name: "edge", image: { base: "x", steps: [] }, command: ["run"], memoryMiB: 256, secrets: ["sbx-github-{person}", "sbx-edge-ca"] }],
      }),
    }
    process.env.SBX_USER = "bo"
    try {
      const engine = await Effect.runPromise(
        makeEngine({ name: "team", base: "team", dir: DIR, provider: provider.definition, plugins: [rules], settings: FULL, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer)),
      )
      const plan = await run(engine.plan("mine"))
      expect(plan.spec.egress.map((rule) => rule.secret)).toEqual(["p.bo.linear", "team-key", undefined])
      expect(plan.spec.sidecars[0]!.secrets).toEqual(["sbx-github-bo", "sbx-edge-ca"])
      // In a sandbox someone else made, it is theirs, whoever wakes it.
      await run(engine.up("mine", { open: false }))
      process.env.SBX_USER = "ada"
      const theirs = await Effect.runPromise(
        makeEngine({ name: "team", base: "team", dir: DIR, provider: provider.definition, plugins: [rules], settings: FULL, shared: false, source: "" }, store).pipe(Effect.provide(provider.layer)),
      )
      await run(theirs.sleep("mine"))
      await run(theirs.up("mine", { open: false }))
      expect(provider.requests.at(-1)!.spec.egress[0]!.secret).toBe("p.bo.linear")
    } finally {
      delete process.env.SBX_USER
    }
  })
})

describe("a control plane whose configuration is data", () => {
  test("hands each person the profiles with their own settings in, and hands those to what it runs for them", async () => {
    const file = join(TMP, "keeper.toml")
    writeFileSync(
      file,
      `[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "team"\n[profiles.team.ssh]\nenabled = true\n[profiles.team.git]\nname = "Team Bot"\n` +
        `[profiles.team.auth]\nprovider = "oidc"\nissuer = "${ISSUER}"\nclient_id = "sbx"\n`,
    )
    const toml = tomlRoot(file, { profiles: {}, people: peopleOf({ ada: {}, bo: {} }) })
    const kept = fileState({ path: join(TMP, "keeper.db") })
    await writePersonSetting(kept, "team", "ada", "git.name", "Ada L")
    // The profile as it is, with a store of its own in place of DynamoDB.
    const root = { ...toml, profile: (name: string) => ({ ...toml.profile(name), state: kept }) }
    const keeper = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, self: SELF })
    try {
      const at = `http://127.0.0.1:${keeper.server.port}`
      const config = await fetch(`${at}/v1/config`, { headers: await as("ada@example.com") })
      const body = (await config.json()) as { profiles: Record<string, any>; defaultProfile: string; person: string }
      expect(body.person).toBe("ada")
      expect(body.defaultProfile).toBe("team")
      expect(body.profiles.team.git.name).toBe("Ada L")
      expect(body.profiles.team.auth).toBeUndefined()
      const bo = (await (await fetch(`${at}/v1/config`, { headers: await as("bo@example.com") })).json()) as { profiles: Record<string, any> }
      expect(bo.profiles.team.git.name).toBe("Team Bot")
      expect((await fetch(`${at}/v1/config`)).status).toBe(401)
      await post(at, "/v1/call", { argv: ["inspect", "api", "--json"] }, await as("ada@example.com"))
      expect(JSON.parse(world.calls()[0]!.env.SBX_PERSON_SETTINGS!)).toEqual({ profile: "team", sections: { git: { name: "Ada L" } } })
    } finally {
      keeper.stop()
    }
  })

  test("a program that only one profile lets in is told who it is, and handed that profile alone", async () => {
    // A second issuer, for programs: the same keys, another address.
    let ci = ""
    const ciServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request): Response => {
        const path = new URL(request.url).pathname
        const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } })
        if (path === "/.well-known/openid-configuration") return json({ issuer: ci, jwks_uri: `${ci}/jwks` })
        if (path === "/jwks") return json({ keys: [jwk] })
        return json({ error: "not found" }, 404)
      },
    })
    ci = `http://127.0.0.1:${ciServer.port}`
    const file = join(TMP, "programs.toml")
    const auth = `provider = "oidc"\nissuer = "${ISSUER}"\nclient_id = "sbx"\n`
    writeFileSync(
      file,
      `default_profile = "team"\n[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "team"\n[profiles.team.ssh]\nenabled = true\n[profiles.team.auth]\n${auth}` +
        `[profiles.jobs]\nprovider = "modal"\n[profiles.jobs.modal]\nprofile = "team"\n[profiles.jobs.ssh]\nenabled = true\n[profiles.jobs.auth]\n${auth}` +
        `[[profiles.jobs.auth.also]]\nissuer = "${ci}"\naudience = "sbx-ci"\nperson = "ci"\n[profiles.jobs.auth.also.require]\nrepository = "acme/app"\n`,
    )
    const toml = tomlRoot(file, { profiles: {}, people: peopleOf({ ada: {}, bo: {} }) })
    const keeper = serve({ root: toml, host: "127.0.0.1", port: 0, say: () => {}, self: SELF })
    try {
      const at = `http://127.0.0.1:${keeper.server.port}`
      const now = Math.floor(Date.now() / 1000)
      const program = { authorization: `Bearer ${await sign({ iss: ci, aud: "sbx-ci", sub: "repo:acme/app:ref:refs/heads/main", repository: "acme/app", iat: now, exp: now + 300 })}` }
      // Asked of no profile: the default one does not know it, the one it is for does.
      expect(await (await fetch(`${at}/v1/me`, { headers: program })).json()).toEqual({ person: "ci", email: null, admin: false, signedIn: true })
      const handed = (await (await fetch(`${at}/v1/config`, { headers: program })).json()) as { profiles: Record<string, unknown>; defaultProfile: string; person: string }
      expect(Object.keys(handed.profiles)).toEqual(["jobs"])
      expect(handed.defaultProfile).toBe("jobs")
      expect(handed.person).toBe("ci")
      // It runs commands in its own profile, and in no other.
      world.reset()
      expect((await post(at, "/v1/call", { profile: "jobs", argv: ["ls", "--json"] }, program)).status).toBe(200)
      expect(world.calls()[0]!.env).toMatchObject({ SBX_SERVED: "1", SBX_USER: "ci" })
      expect((await post(at, "/v1/call", { profile: "team", argv: ["ls", "--json"] }, program)).status).toBe(401)
      // Another repository's program is nobody.
      const other = { authorization: `Bearer ${await sign({ iss: ci, aud: "sbx-ci", sub: "repo:eve/app:ref:refs/heads/main", repository: "eve/app", iat: now, exp: now + 300 })}` }
      expect((await fetch(`${at}/v1/me`, { headers: other })).status).toBe(401)
      // A person of both profiles is handed both.
      const ada = (await (await fetch(`${at}/v1/config`, { headers: await as("ada@example.com") })).json()) as { profiles: Record<string, unknown>; defaultProfile: string }
      expect(Object.keys(ada.profiles).sort()).toEqual(["jobs", "team"])
      expect(ada.defaultProfile).toBe("team")
    } finally {
      keeper.stop()
      void ciServer.stop(true)
    }
  })

  test("one whose configuration is code hands none over", async () => {
    const response = await fetch(`${TEAM}/v1/config`, { headers: await as("ada@example.com") })
    expect(response.status).toBe(404)
  })
})

describe("a control plane's scheduled wakes", () => {
  const kept = fileState({ path: join(TMP, "wakes.db") })
  const shared = (name: string) => resolveProfile(name, { provider: fake.definition, ...SETTINGS, state: kept, auth: oidc({ issuer: ISSUER, clientId: "sbx", people: peopleOf({ ada: {}, cy: {}, gone: { removed: { by: "ada", at: "" } } }), access: ["ada"] }) }, {}, { source: "" })
  const plane = (every: number) => {
    const root = rootFromInput(join(TMP, "wakes.ts"), { profiles: { team: { provider: fake.definition, ...SETTINGS } } })
    const lines: string[] = []
    const made = serve({ root: { ...root, names: ["team", "broken"], profile: (name: string) => shared(name) }, host: "127.0.0.1", port: 0, say: (line) => void lines.push(line), self: SELF, wakeEveryMs: every })
    return { ...made, lines }
  }
  const wakes = (of = "team") => world.calls().filter((call) => call.argv[1] === of && call.argv[2] === "wake")
  const until = async (done: () => boolean) => {
    for (let i = 0; i < 200 && !done(); i++) await Bun.sleep(20)
  }
  const scheduledBy = (name: string, owner: string, wake = true) => record(name, { owner, plugins: { core: { provider: "fake", ...(wake ? { wake: { cron: "0 8 * * *", tz: "UTC" } } : {}) } } })

  test("runs `wake --due` once for each maker, as them and with their own settings, and once as itself for sandboxes nobody made", async () => {
    await writePersonSetting(kept, "team", "ada", "models.url", "https://models.example")
    world.setRecords([scheduledBy("a1", "ada"), scheduledBy("a2", "ada"), scheduledBy("b1", "bo"), scheduledBy("c1", "ada", false), scheduledBy("old", "")])
    const p = plane(50)
    try {
      await until(() => wakes().length >= 3)
    } finally {
      await p.stop()
    }
    expect(p.lines).toContain("acting on the schedules of team, broken every 0s (`sbx wake --due`)")
    const [ada, bo, nobody] = wakes()
    expect(ada!.argv).toEqual(["-p", "team", "wake", "--due", "--json"])
    expect(ada!.env).toMatchObject({ SBX_SERVED: "1", SBX_USER: "ada", SBX_WAKE_FOR: "ada", SBX_PERSON_SETTINGS: JSON.stringify({ profile: "team", sections: { models: { url: "https://models.example" } } }) })
    expect(ada!.env.SBX_PERSON_ADMIN).toBeUndefined()
    expect(bo!.env).toMatchObject({ SBX_SERVED: "1", SBX_USER: "bo", SBX_WAKE_FOR: "bo", SBX_PERSON_SETTINGS: JSON.stringify({ profile: "team", sections: {} }) })
    expect(nobody!.env).toMatchObject({ SBX_WAKE_FOR: "-" })
    expect(nobody!.env.SBX_SERVED).toBeUndefined()
    expect(nobody!.env.SBX_USER).toBeUndefined()
    // What a person asks it is not one maker's.
    await post(`http://127.0.0.1:${p.server.port}`, "/v1/call", { argv: ["inspect", "a1", "--json"] }, await as("ada@example.com")).catch(() => {})
  })

  test("nothing of someone taken off the team, or whom the profile is not open to, is woken any more", async () => {
    world.setRecords([scheduledBy("g1", "gone"), scheduledBy("c1", "cy"), scheduledBy("a1", "ada"), scheduledBy("old", "")])
    const p = plane(50)
    try {
      await until(() => wakes().length >= 3)
    } finally {
      await p.stop()
    }
    expect(new Set(wakes().map((call) => call.env.SBX_WAKE_FOR))).toEqual(new Set(["ada", "-"]))
    expect(p.lines).toContain("scheduled wakes in team: gone's sandboxes are not woken: gone is no longer on the control plane's team")
    expect(p.lines).toContain("scheduled wakes in team: cy's sandboxes are not woken: the profile is not open to cy")
  })

  test("with no schedule, it still runs, as itself, so that it is seen to act; one profile that fails stops no other", async () => {
    world.setRecords([scheduledBy("c1", "ada", false)])
    const p = plane(50)
    try {
      await until(() => wakes().length >= 2 && p.lines.some((line) => line.includes("broken")))
    } finally {
      await p.stop()
    }
    expect(wakes()[0]!.env).toMatchObject({ SBX_WAKE_FOR: "-" })
    expect(p.lines).toContain("scheduled wakes in broken: the state provider said no")
    expect(wakes("broken")).toEqual([])
  })

  test("a profile's next run waits for its last", async () => {
    world.setRecords([scheduledBy("a1", "ada")])
    process.env.STUB_WAKE_MS = "300"
    const p = plane(40)
    try {
      await until(() => world.calls().filter((call) => call.argv[0] === "(done)").length >= 2)
    } finally {
      await p.stop()
      delete process.env.STUB_WAKE_MS
    }
    // Each run of the team's starts with its list, after the one before it is done.
    const team = world.calls().filter((call) => (call.argv[1] === "team" && call.argv[2] === "_records") || call.argv[0] === "(done)")
    for (let i = 1; i < team.length; i++) expect(team[i]!.argv[0] === "(done)").toBe(team[i - 1]!.argv[0] !== "(done)")
  })

  test("not for a profile nobody signs in to, nor for one that is not shared", () => {
    expect(said.some((line) => line.startsWith("acting on the schedules"))).toBe(false)
  })
})

const modalToml = (
  profiles: Record<string, { modal?: string; app?: string; open?: string[]; statePath?: string }>,
  defaults?: { modal?: string; statePath?: string },
) => {
  const sec = (hdr: string, kv: Record<string, unknown>) =>
    [`[${hdr}]`, ...Object.entries(kv).filter(([, v]) => v !== undefined).map(([k, v]) => `${k} = ${JSON.stringify(v)}`)].join("\n")
  const out: string[] = []
  if (defaults) {
    out.push(sec("defaults", { provider: "modal" }), sec("defaults.modal", { profile: defaults.modal ?? "m" }), sec("defaults.ssh", { enabled: true }))
    if (defaults.statePath) out.push(sec("defaults.state", { provider: "file", path: defaults.statePath }))
    out.push(sec("defaults.auth", { provider: "oidc", issuer: ISSUER, client_id: "sbx" }))
  }
  for (const [name, p] of Object.entries(profiles)) {
    out.push(sec(`profiles.${name}`, { provider: "modal" }))
    if (!defaults || p.modal || p.app) out.push(sec(`profiles.${name}.modal`, { app: p.app, profile: p.modal ?? "t" }), sec(`profiles.${name}.ssh`, { enabled: true }))
    if (p.statePath) out.push(sec(`profiles.${name}.state`, { provider: "file", path: p.statePath }))
    if (!defaults) out.push(sec(`profiles.${name}.auth`, { provider: "oidc", issuer: ISSUER, client_id: "sbx" }))
    if (p.open) out.push(sec(`profiles.${name}.access`, { people: p.open }))
  }
  return `${out.join("\n")}\n`
}

const ADA_AND_BO = peopleOf({ ada: { admin: true }, bo: {} })
const oidcTeamAuth = (people = ADA_AND_BO) => oidc({ issuer: ISSUER, clientId: "sbx", people })

const writeModalTomlRoot = (name: string, content: string) => {
  const file = join(TMP, name)
  writeFileSync(file, content)
  // Where it keeps what is made on it, the people are there; elsewhere they are handed to it.
  const kept = /\[defaults\.state\]\nprovider = "file"\npath = "([^"]+)"/.exec(content)?.[1]
  if (kept) void keepPeople(kept, ADA_AND_BO)
  return tomlRoot(file, { profiles: {}, people: ADA_AND_BO })
}

const askJson = (base: string, profile: string, argv: ReadonlyArray<string>, opts: { onEvent?: (ev: string) => void; stderr?: (s: string) => void; signal?: AbortSignal; person?: { key: string } } = {}) =>
  client.ask(base, { profile, argv: [...argv], ...(opts.person ? { person: opts.person } : {}) }, { stdout: () => {}, stderr: opts.stderr ?? (() => {}), onEvent: opts.onEvent, signal: opts.signal })

const startSrv = (root: ReturnType<typeof rootFromInput>, opts: Partial<Parameters<typeof serve>[0]> = {}) => {
  const srv = serve({ root, host: "127.0.0.1", port: 0, say: () => {}, store: new state.Store(":memory:"), wakeEveryMs: 0, ...opts })
  return { srv, base: `http://127.0.0.1:${srv.server.port}` }
}

describe("provider commands and reserve integration through the control plane", () => {
  test("lists nitro provider commands as forward, runs reserve through POST /v1/call with SBX_SERVED=1, and refuses with 400 when disabled", async () => {
    const auth = oidcTeamAuth()
    const nitroBase = fakeProvider().definition
    const nitroWithCmds: typeof nitroBase = {
      ...nitroBase, name: "nitro",
      commands: [
        { name: "reserve", summary: "hold room", remote: true, options: { count: { type: "string" }, warm: { type: "boolean" }, key: { type: "string" }, json: { type: "boolean" } }, run: () => {} },
        { name: "reserve ls", summary: "list room", remote: true, options: { key: { type: "string" }, json: { type: "boolean" } }, run: () => {} },
        { name: "reserve rm", summary: "release room", remote: true, positionals: "ID...", options: { all: { type: "boolean" }, key: { type: "string" }, json: { type: "boolean" } }, run: () => {} },
      ],
    }
    const { srv, base } = startSrv(rootFromInput(join(TMP, "nitro-cp.ts"), {
      profiles: {
        nitroteam: { provider: nitroWithCmds, plugins: [], ...SETTINGS, auth },
        noreserve: { provider: nitro({ region: "us-west-2", reserve: 0 }), plugins: [ssh()], ...SETTINGS, auth },
        other: { provider: fakeProvider().definition, plugins: [], ...SETTINGS, auth },
      },
    }), { self: SELF })
    try {
      const bo = await as("bo@example.com")
      const listed = (await (await fetch(`${base}/v1/commands?profile=nitroteam`, { headers: bo })).json()) as { profile: string; pluginCommands: Array<{ name: string; plugin: string; control: string }> }
      expect(listed.profile).toBe("nitroteam")
      expect(listed.pluginCommands).toEqual(["reserve", "reserve ls", "reserve rm"].map((name) => expect.objectContaining({ name, plugin: "nitro", control: "forward" })))

      const called = await post(base, "/v1/call", { profile: "nitroteam", argv: ["reserve", "--count", "2", "--warm", "--key", "eval-1", "--json"] }, bo)
      expect(called.status).toBe(200)
      expect(called.body.exit).toBe(0)
      const out = JSON.parse(called.body.stdout) as { argv: string[]; env: Record<string, string | undefined> }
      expect(out.argv).toEqual(["reserve", "--count", "2", "--warm", "--key", "eval-1", "--json"])
      expect(out.env).toMatchObject({ SBX_SERVED: "1", SBX_USER: "bo" })

      const off = await post(base, "/v1/call", { profile: "noreserve", argv: ["reserve", "--count", "1"] }, bo)
      expect(off.status).toBe(400)
      expect(off.body.error).toContain("[nitro] reserve = 0")
      expect(off.body.error).toContain("sbx profile set noreserve nitro.reserve N")

      const wrong = await post(base, "/v1/call", { profile: "other", argv: ["reserve", "--count", "1"] }, bo)
      expect(wrong.status).toBe(400)
      expect(wrong.body.error).toContain("the nitro provider's")
    } finally {
      await srv.stop()
    }
  })
})

describe("in-process control plane, streaming boot events, providerFacts & settings TTL cache", () => {
  test("runs concurrent requests in-process with isolated identity/settings/stdout, streams boot events + final sandbox frame, and embeds providerFacts", async () => {
    const provider = fakeProvider()
    const baseState = fileState({ path: join(TMP, "inproc-state.db") })
    const stateGets: string[] = []
    const countedState: typeof baseState = { ...baseState, get: (key) => (stateGets.push(key), baseState.get(key)) }
    await writePersonSetting(baseState, "team", "ada", "git.name", "Ada Lovelace")
    await writePersonSetting(baseState, "team", "bo", "git.name", "Bo Tester")

    const eventsPlugin: SandboxPlugin = {
      id: "events-probe", kind: "tool",
      admit: async (ctx) => {
        emitControlBootEvent("ssh:ready")
        emitControlBootEvent(`t3:pair-url:https://secret.example/${ctx.sandbox.name}`)
        await Bun.sleep(25)
        ctx.say(`admitted ${ctx.sandbox.name} as ${me()} served=${served()} key=${servedPerson().key ?? "none"}`)
      },
      commands: [{
        name: "whoami-inproc", summary: "print isolated caller info", remote: true,
        run: async (ctx) => { await Bun.sleep(25); console.log(JSON.stringify({ user: me(), served: served(), person: servedPerson(), profile: ctx.profile.name })) },
      }],
    }

    const { srv, base } = startSrv(rootFromInput(join(TMP, "inproc.ts"), { profiles: { team: { provider: provider.definition, plugins: [eventsPlugin], ...SETTINGS, state: countedState, auth: oidcTeamAuth() } } }))
    try {
      expect((await client.about(base)).providerFacts).toBeUndefined()

      const b64Json = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64")
      const [adaRes, boRes] = await Promise.all([
        post(base, "/v1/call", { argv: ["whoami-inproc"] }, { ...(await as("ada@example.com")), "x-sbx-person": b64Json({ key: "ssh-ed25519 AAAA ada@mac", gitName: "Ada" }) }),
        post(base, "/v1/call", { argv: ["whoami-inproc"] }, { ...(await as("bo@example.com")), "x-sbx-person": b64Json({ key: "ssh-ed25519 BBBB bo@linux", gitName: "Bo" }) }),
      ])
      expect([adaRes.status, boRes.status]).toEqual([200, 200])
      expect(adaRes.body.document).toEqual({ user: "ada", served: true, person: { key: "ssh-ed25519 AAAA ada@mac", gitName: "Ada" }, profile: "team" })
      expect(boRes.body.document).toEqual({ user: "bo", served: true, person: { key: "ssh-ed25519 BBBB bo@linux", gitName: "Bo" }, profile: "team" })

      const beforeGets = stateGets.length
      await post(base, "/v1/call", { argv: ["whoami-inproc"] }, await as("ada@example.com"))
      await fetch(`${base}/v1/me`, { headers: await as("bo@example.com") })
      await post(base, "/v1/call", { argv: ["_provider"] }, await as("bo@example.com"))
      expect(stateGets.slice(beforeGets)).toEqual([])

      process.env.SBX_TOKEN = (await as("ada@example.com")).authorization.slice(7)
      try {
        const proxied = controlProvider(provider.definition, { url: base }, "team")
        const svc = await Effect.runPromise(Effect.scoped(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(proxied.layer))))
        expect([svc.name, svc.capabilities.has("snapshots")]).toEqual(["fake", true])
        const events: string[] = []
        let stderrText = ""
        const first = await askJson(base, "team", ["up", "streamed", "--no-open"], { person: { key: "ssh-ed25519 AAAA ada@mac" }, stderr: (c) => (stderrText += c), onEvent: (ev) => void events.push(ev) })
        expect(first.exit).toBe(0)
        expect(events).toEqual(["created", "ssh:ready", "t3:pair-url:https://secret.example/streamed"])
        expect(stderrText).not.toContain("t3:pair-url:")
        expect(stderrText).toContain("admitted streamed as ada served=true key=ssh-ed25519 AAAA ada@mac")
        expect(first.result).toMatchObject({ firstBoot: true, sandbox: { name: "streamed", profile: "team", status: "awake", owner: "ada" } })

        const clientStore = new state.Store(":memory:")
        const mirror = makeMirror({ url: base }, clientStore, resolveProfile("team", { provider: provider.definition, control: { url: base }, ...SETTINGS }))
        expect(mirror.adopt(first.result!.sandbox)).toBe(true)
        expect(clientStore.get("streamed")).toMatchObject({ name: "streamed", status: "awake", owner: "ada" })
        expect((await askJson(base, "team", ["up", "streamed", "--no-open"])).result?.firstBoot).toBe(false)
      } finally {
        delete process.env.SBX_TOKEN
      }
    } finally {
      await srv.stop()
    }
  })

  test("caches OIDC token_endpoint across refreshes and serves stale handedConfigs without blocking", async () => {
    client.logout(TEAM); issuing.email = "ada@example.com"; issuing.ttl = 3600
    await client.login(TEAM, { say: () => {} })
    const keptDir = join(STATE_DIR, "control")
    const keptFile = join(keptDir, (await Array.fromAsync(new Bun.Glob("*.json").scan(keptDir))).find((name) => /^[0-9a-f]{16}\.json$/.test(name))!)
    expect((JSON.parse(readFileSync(keptFile, "utf8")) as { tokenEndpoint?: string }).tokenEndpoint).toBe(`${ISSUER}/token`)

    const { srv, base: at } = startSrv(writeModalTomlRoot("swr.toml", modalToml({ swr: {} })))
    try {
      await client.login(at, { token: await idToken("ada@example.com"), say: () => {} })
      const fetched = await client.fetchConfig(at)
      expect(fetched.providerFacts?.swr?.modal).toMatchObject({ name: "modal" })
      const configFile = join(keptDir, (await Array.fromAsync(new Bun.Glob("*.config.json").scan(keptDir))).find((name) => {
        try { return (JSON.parse(readFileSync(join(keptDir, name), "utf8")) as { url?: string }).url === at } catch { return false }
      })!)
      writeFileSync(configFile, JSON.stringify({ ...fetched, at: Math.floor(Date.now() / 1000) - 3600, defaultProfile: "stale-sentinel" }))
      expect((await client.handedConfigs()).find((h) => h.url === at)?.defaultProfile).toBe("stale-sentinel")
      await waitUntil(() => (JSON.parse(readFileSync(configFile, "utf8")) as { defaultProfile: string }).defaultProfile === "swr", 1000, 25)
      expect((JSON.parse(readFileSync(configFile, "utf8")) as { defaultProfile: string }).defaultProfile).toBe("swr")
    } finally {
      client.logout(at); client.logout(TEAM); await srv.stop()
    }
  })

  test("aborting a streaming in-process request interrupts its Effect fiber and releases state locks", async () => {
    const kept = fileState({ path: join(TMP, "abort-state.db") })
    let interrupted = false
    let started!: () => void
    const startedP = new Promise<void>((r) => (started = r))
    const hangPlugin: SandboxPlugin = {
      id: "hang", kind: "tool",
      preflight: () => Effect.sync(() => started()).pipe(Effect.andThen(Effect.never), Effect.onInterrupt(() => Effect.sync(() => { interrupted = true }))),
    }
    const { srv, base } = startSrv(rootFromInput(join(TMP, "abort.ts"), { profiles: { team: { provider: fakeProvider().definition, plugins: [hangPlugin], ...SETTINGS, state: kept, auth: oidcTeamAuth(peopleOf({ ada: {} })) } } }))
    process.env.SBX_TOKEN = (await as("ada@example.com")).authorization.slice(7)
    try {
      const ac = new AbortController()
      const req = askJson(base, "team", ["up", "cancelme", "--no-open"], { signal: ac.signal }).catch(() => "aborted")
      await startedP; ac.abort(); await req
      await waitUntil(() => interrupted, 1000, 25)
      expect(interrupted).toBe(true)
      await waitUntil(async () => (await kept.get("lock/cancelme")) === null, 1000, 25)
      expect(await kept.get("lock/cancelme")).toBeNull()
    } finally {
      delete process.env.SBX_TOKEN; await srv.stop()
    }
  })

  test("Seam A + C4: streams live bootEvents, client up + urls makes 0 _records RPCs, and client snapshot + restore forward cleanly", async () => {
    const provider = fakeProvider({ exec: (c) => c.includes("cat /run/sbx/state") ? { stdout: "E:ssh:ready\nE:t3:ready\nE:t3:pair-url:https://pair.example/secret-tok-123\nE:overlay:ready\nS:ready\n" } : {} })
    const netPlugin: SandboxPlugin = {
      id: "testnet", kind: "network",
      register: (ctx) => { ctx.registry.network = { kind: "tailscale", hostname: (sb) => sb, url: async (sb) => `https://${sb}.test.ts.net`, forwards: true } },
    }
    const { srv } = startSrv(rootFromInput(join(TMP, "seam-ab.ts"), { profiles: { team: { provider: provider.definition, plugins: [netPlugin], ...SETTINGS, auth: oidcTeamAuth(peopleOf({ ada: {} })) } } }))
    const recordedCalls: Array<{ readonly path: string; readonly argv?: ReadonlyArray<string> }> = []
    const proxy = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch: async (req) => {
        const url = new URL(req.url)
        const bodyText = req.method === "POST" ? await req.text() : undefined
        let argv: ReadonlyArray<string> | undefined
        if (bodyText !== undefined) { try { argv = (JSON.parse(bodyText) as { argv?: ReadonlyArray<string> }).argv } catch {} }
        recordedCalls.push({ path: url.pathname, ...(argv ? { argv } : {}) })
        return fetch(`http://127.0.0.1:${srv.server.port}${url.pathname}${url.search}`, { method: req.method, headers: req.headers, ...(bodyText !== undefined ? { body: bodyText } : {}) })
      },
    })
    const proxyUrl = `http://127.0.0.1:${proxy.port}`
    process.env.SBX_TOKEN = await idToken("ada@example.com")
    try {
      await client.about(proxyUrl); recordedCalls.length = 0
      const said: string[] = []
      const clientNet: SandboxPlugin = { ...netPlugin, bring: () => (said.push("bring"), { key: "ssh-ed25519 AAAA ada@laptop" }), bootEvent: (_c, _i, ev) => void said.push(`event:${ev}`), ready: (_c, _i, opts) => void said.push(`ready:pair=${opts.pair}`) }
      const clientProfile = resolveProfile("team", { provider: provider.definition, plugins: [clientNet], control: { url: proxyUrl }, ...SETTINGS })
      const clientStore = new state.Store(":memory:")
      const clientEngine = await Effect.runPromise(makeEngine({ ...clientProfile, dir: join(TMP, "dir"), settings: { ...SETTINGS, timeoutHours: 1, idleMinutes: 10, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} } }, clientStore).pipe(Effect.provide(clientProfile.provider.layer)))

      const liveEvents: string[] = []
      const stderrBefore = lines.length
      await Effect.runPromise(clientEngine.up("stream-api", { open: false, onBootEvent: (ev) => void liveEvents.push(ev) }))
      const upStderr = lines.slice(stderrBefore).join("\n")
      expect(liveEvents).toEqual(["created", "ssh:ready", "t3:ready", "t3:pair-url:https://pair.example/secret-tok-123", "overlay:ready"])
      expect(upStderr).not.toContain("secret-tok-123")
      expect(upStderr).not.toContain("t3:pair-url:")
      expect(said).toContain("event:t3:pair-url:https://pair.example/secret-tok-123")
      expect(said).toContain("ready:pair=true")
      expect(clientStore.get("stream-api")).toMatchObject({ name: "stream-api", profile: "team", status: "awake", owner: "ada" })
      expect(await Effect.runPromise(clientEngine.urls("stream-api", { refresh: false }))).toEqual([{ name: "sandbox", url: "https://stream-api.test.ts.net" }])
      expect(recordedCalls.filter((c) => c.argv?.includes("_records"))).toEqual([])
      expect(recordedCalls.filter((c) => c.path === "/v1/run" && c.argv?.[0] === "up")).toHaveLength(1)

      said.length = 0; recordedCalls.length = 0
      await Effect.runPromise(clientEngine.up("stream-api", { open: false }))
      expect(said).toContain("ready:pair=false")
      expect(recordedCalls.filter((c) => c.argv?.includes("_records"))).toEqual([])

      const snap = await Effect.runPromise(clientEngine.snapshot("stream-api"))
      expect(snap.sandbox).toBe("stream-api")
      expect((await Effect.runPromise(clientEngine.snapshots("stream-api"))).current).toBe(snap.snapshotId)
      expect(await Effect.runPromise(clientEngine.restore("stream-api", { snapshotId: snap.snapshotId, wake: false }))).toEqual({ sandbox: "stream-api", snapshotId: snap.snapshotId, status: "asleep" })
      expect(clientStore.get("stream-api")).toMatchObject({ status: "asleep", snapshotId: snap.snapshotId })
    } finally {
      delete process.env.SBX_TOKEN; proxy.stop(true); await srv.stop()
    }
  })

  test("Regression Bugs 2, 4, 6 & M1: AsyncLocalStorage personLayer/admin, knowledge/person isolation, runtime invalidation, and factsCache recovery", async () => {
    const [prevUser, prevAdmin] = [process.env.SBX_USER, process.env.SBX_PERSON_ADMIN]
    delete process.env.SBX_USER; delete process.env.SBX_PERSON_ADMIN
    try {
      const root = writeModalTomlRoot("als-person-layer.toml", `[profiles.team]\nprovider = "modal"\n[profiles.team.modal]\nprofile = "t"\n[profiles.team.models]\nenabled = true\nkey_secret = "team-key"\n`)
      for (const [admin, key, wantIgnored] of [[true, "p.ada.my-key", false], [false, "p.bob.stolen-key", true]] as const) {
        runWithServedContext({ served: true, user: "ada", admin, personSettings: { profile: "team", sections: { models: { key_secret: key } } } }, () => {
          const desc = root.describe!("team")
          if (!wantIgnored) expect(desc.sections.find((s) => s.name === "models")?.entries.find((e) => e.key === "key_secret")?.value).toBe(key)
          expect(desc.ignored.includes("models.key_secret")).toBe(wantIgnored)
          // One of the file is changed by nobody through a control plane, an admin neither.
          expect(desc.sections.find((s) => s.name === "sandbox")?.entries.find((e) => e.key === "cpu")?.changeable).toBe(false)
        })
      }
      expect(await Promise.all([runWithServedContext({ served: true, user: "ada" }, () => knowledgePerson()), runWithServedContext({ served: true, user: "bo" }, () => knowledgePerson())])).toEqual(["ada", "bo"])
    } finally {
      if (prevUser !== undefined) process.env.SBX_USER = prevUser
      if (prevAdmin !== undefined) process.env.SBX_PERSON_ADMIN = prevAdmin
    }

    let providerBuilds = 0
    const makeTrackedProvider = (tag: string, failOnce = false) => {
      const fk = fakeProvider({ description: `fake-${tag}` })
      let fails = failOnce ? 1 : 0
      return {
        ...fk.definition,
        layer: Layer.effect(SandboxProvider, Effect.gen(function* () {
          if (fails-- > 0) return yield* Effect.fail(new SbxError({ message: "transient facts error" }))
          providerBuilds++
          return { ...(yield* SandboxProvider), description: `fake-${tag}` }
        }).pipe(Effect.provide(fk.definition.layer))),
      }
    }
    const [p1, p2] = [makeTrackedProvider("v1"), makeTrackedProvider("v2")]
    const rtRoot = rootFromInput(join(TMP, "rt-inval.ts"), { profiles: { team: { provider: p1, plugins: [], ...SETTINGS } } })
    const runner = createInProcessRunner({ root: rtRoot, store: new state.Store(":memory:") })
    try {
      const profV1 = rtRoot.profile("team")
      const r1 = await runner.complete({ profile: profV1, identity: { subject: "s", person: "ada", admin: true }, person: {} }, ["_provider"], undefined)
      expect([r1.exit, (r1.document as { description: string }).description, providerBuilds]).toEqual([0, "fake-v1", 1])

      runner.invalidateProfile("team")
      const profV2 = { ...profV1, provider: p2, providers: [p2], direct: { providers: [p2] } }
      const r2 = await runner.complete({ profile: profV2, identity: { subject: "s", person: "ada", admin: true }, person: {} }, ["_provider"], undefined)
      expect([r2.exit, (r2.document as { description: string }).description, providerBuilds]).toEqual([0, "fake-v2", 2])

      const flakey = makeTrackedProvider("flakey", true)
      const flakeyProf = { ...profV1, provider: flakey, providers: [flakey], direct: { providers: [flakey] } }
      await expect(runner.providerFactsFor(new Map([["flakey", flakeyProf]]))).rejects.toThrow("transient facts error")
      expect((await runner.providerFactsFor(new Map([["flakey", flakeyProf]]))).flakey?.fake?.description).toBe("fake-flakey")
    } finally {
      await runner.dispose()
    }
  })

  test("C2, H1, H4, M1: cross-profile /v1/connect 404, in-process strict checks, concurrent quiet stdout, own settings under NO_SETTINGS_COMMANDS, and scoped invalidation", async () => {
    const [pAlpha, pBeta] = [fakeProvider(), fakeProvider()]
    const kept = fileState({ path: join(TMP, "audit-c2-h4.db") })
    await writePersonSetting(kept, "alpha", "ada", "git.name", "Ada Alpha")
    await writePersonSetting(kept, "alpha", "bo", "git.name", "Bo Alpha")

    const auth = oidcTeamAuth()
    const auditRoot = rootFromInput(join(TMP, "audit-c2.ts"), {
      profiles: {
        alpha: { provider: pAlpha.definition, plugins: [], ...SETTINGS, state: kept, auth },
        beta: { provider: pBeta.definition, plugins: [], ...SETTINGS, state: kept, auth },
      },
    })
    const { srv, base } = startSrv(auditRoot)
    try {
      const adaHdr = await as("ada@example.com")
      process.env.SBX_TOKEN = adaHdr.authorization.slice(7)
      const up = await askJson(base, "alpha", ["up", "alpha-box", "--no-open"])
      expect(up.exit).toBe(0)
      expect((await post(base, "/v1/connect", { profile: "beta", instance: up.result!.sandbox.instanceId!, port: 2222 }, adaHdr)).status).toBe(404)
    } finally {
      delete process.env.SBX_TOKEN; await srv.stop()
    }

    const m1Toml = writeModalTomlRoot("m1-inval.toml", modalToml({ alpha: { modal: "m" } }))
    const m1Kept = fileState({ path: join(TMP, "m1-inval.db") })
    const m1Reads: string[] = []
    const m1Counted: typeof m1Kept = { ...m1Kept, get: (k) => (m1Reads.push(k), m1Kept.get(k)) }
    await writePersonSetting(m1Kept, "alpha", "ada", "git.name", "Ada Alpha")
    await writePersonSetting(m1Kept, "alpha", "bo", "git.name", "Bo Alpha")
    const { srv: m1Srv, base: m1Base } = startSrv({ ...m1Toml, profile: (n) => ({ ...m1Toml.profile(n), state: m1Counted }) })
    try {
      const [adaHdr, boHdr] = [await as("ada@example.com"), await as("bo@example.com")]
      const readSettings = (h: Record<string, string>) => post(m1Base, "/v1/call", { profile: "alpha", argv: ["profile", "settings", "alpha", "--json"] }, h)
      await readSettings(adaHdr); await readSettings(boHdr); m1Reads.length = 0
      await readSettings(adaHdr); await readSettings(boHdr)
      expect(m1Reads.filter((k) => k.startsWith("settings/") )).toEqual([])

      expect((await post(m1Base, "/v1/call", { profile: "alpha", argv: ["profile", "set", "alpha", "git.name", "Ada New"] }, adaHdr)).body.exit).toBe(0)
      m1Reads.length = 0; await readSettings(adaHdr); await readSettings(boHdr)
      expect(m1Reads.filter((k) => k.startsWith("settings/") )).toEqual(["settings/alpha/ada"])

    } finally {
      await m1Srv.stop()
    }

    const runner = createInProcessRunner({ root: auditRoot, store: new state.Store(":memory:") })
    try {
      const caller = { profile: auditRoot.profile("alpha"), identity: { subject: "s", person: "ada", admin: true }, person: {} }
      expect((await runner.complete(caller, ["_secret"], JSON.stringify({ action: "delete", name: "k" }))).exit).toBe(1)
      expect((await runner.complete(caller, ["ls", "--provider", "fake"], undefined)).exit).toBe(2)
      expect(((await runner.complete(caller, ["profile", "ls", "--json"], undefined)).document as { profiles: unknown[] }).profiles.length).toBeGreaterThanOrEqual(2)

      const teamRoot = writeModalTomlRoot("h1-team.toml", modalToml({ team: {} }, { modal: "m", statePath: join(TMP, "h1-team.db") }))
      const teamRunner = createInProcessRunner({ root: teamRoot, store: new state.Store(":memory:") })
      try {
        expect((await teamRunner.complete({ profile: teamRoot.profile("team"), identity: { subject: "s", person: "ada", admin: true }, person: {} }, ["team", "ls", "--json"], undefined)).document).toMatchObject({ you: "ada" })
      } finally {
        await teamRunner.dispose()
      }
      expect((await runner.complete(caller, ["preview", "ls", "--json"], undefined)).document).toHaveProperty("previews")

      let [outA, outB] = ["", ""]
      await Promise.all([
        runWithServedContext({ served: true, user: "ada", stdout: (c) => void (outA += c), stderr: () => {} }, () => runWithQuietStdout(async () => { console.log("suppressed-A"); await Bun.sleep(20) })),
        runWithServedContext({ served: true, user: "bo", stdout: (c) => void (outB += c), stderr: () => {} }, async () => { await Bun.sleep(5); console.log("visible-B") }),
      ])
      expect([outA, outB]).toEqual(["", "visible-B\n"])
    } finally {
      await runner.dispose()
    }

    const { srv: h4Srv, base: h4Base } = startSrv(rootFromInput(join(TMP, "h4.ts"), { profiles: { alpha: auditRoot.profile("alpha") } }), { self: SELF })
    try {
      world.reset()
      await post(h4Base, "/v1/call", { profile: "alpha", argv: ["ls", "--json"] }, await as("ada@example.com"))
      const lsEnv = world.calls()[0]!.env
      expect(JSON.parse(lsEnv.SBX_PERSON_SETTINGS!)).toEqual({ profile: "alpha", sections: {} })
    } finally {
      await h4Srv.stop()
    }

  })

  test("PR #64 review fixes: callerProfile isolation, authoritative firstBoot, handedConfigs expiry guard, and multi-provider secondary up --json", async () => {
    const auth = oidcTeamAuth(peopleOf({ ada: { admin: true } }))
    const cpRoot = writeModalTomlRoot("pr64-caller.toml", modalToml({ alpha: { modal: "m-alpha", open: ["ada"] }, beta: { modal: "m-beta", open: ["ada"] } }) + "[profiles.beta.sandbox]\ncpu = 12\n")
    const cpRunner = createInProcessRunner({ root: cpRoot, store: new state.Store(":memory:") })
    try {
      const same = { identity: { subject: "s", person: "ada", admin: true }, person: {}, settings: { git: { name: "Ada" } } }
      expect((await cpRunner.complete({ profile: cpRoot.profile("alpha"), ...same }, ["profile", "ls", "--json"], undefined)).exit).toBe(0)
      const betaPlan = await cpRunner.complete({ profile: cpRoot.profile("beta"), ...same }, ["plan", "box", "--json"], undefined)
      expect([betaPlan.exit, (betaPlan.document as { resources: { cpu: number } }).resources.cpu]).toEqual([0, 12])
    } finally {
      await cpRunner.dispose()
    }

    const [p1, p2Base] = [fakeProvider(), fakeProvider()]
    const p2Def = { ...p2Base.definition, name: "fake2", layer: Layer.effect(SandboxProvider, Effect.map(SandboxProvider, (svc) => ({ ...svc, name: "fake2" }))).pipe(Layer.provide(p2Base.definition.layer)) }
    const netPlugin: SandboxPlugin = { id: "pr64-net", kind: "network", register: (ctx) => { ctx.registry.network = { kind: "tailscale", hostname: (n) => n, url: async (n) => `https://${n}.${ctx.provider.name}.test` } } }
    const mpRoot = rootFromInput(join(TMP, "pr64-mp.ts"), {
      profiles: { "fresh-prof": { provider: p1.definition, plugins: [netPlugin], ...SETTINGS, fresh: true, auth }, multi: { provider: p1.definition, providers: [p1.definition, p2Def], plugins: [netPlugin], ...SETTINGS, auth } },
    })
    const mpStore = new state.Store(":memory:")
    const { srv: mpSrv, base: mpBase } = startSrv(mpRoot, { store: mpStore })
    process.env.SBX_TOKEN = await idToken("ada@example.com")
    try {
      expect((await askJson(mpBase, "fresh-prof", ["up", "fb-box", "--no-open"])).result?.firstBoot).toBe(true)
      expect((await askJson(mpBase, "fresh-prof", ["up", "fb-box", "--no-open"])).result?.firstBoot).toBe(false)
      expect((await askJson(mpBase, "fresh-prof", ["sleep", "fb-box"])).exit).toBe(0)
      expect(mpStore.get("fb-box")?.snapshotId).toBeTruthy()
      expect((await askJson(mpBase, "fresh-prof", ["up", "fb-box", "--no-open"])).result?.firstBoot).toBe(true)

      await askJson(mpBase, "multi", ["up", "seed-box", "--no-open"])
      const snapId = (await askJson(mpBase, "multi", ["sleep", "seed-box"])).result?.sandbox?.snapshotId ?? mpStore.get("seed-box")?.snapshotId!
      expect((await askJson(mpBase, "multi", ["up", "from-snap", "--snapshot", snapId, "--no-open"])).result?.firstBoot).toBe(false)
      expect((await askJson(mpBase, "multi", ["up", "--provider", "fake2", "sec-box", "--no-open"])).result?.sandbox.plugins.core?.provider).toBe("fake2")

      const clientProfile = resolveProfile("multi", { provider: p1.definition, providers: [p1.definition, p2Def], plugins: [netPlugin], control: { url: mpBase }, ...SETTINGS })
      const clientStore = new state.Store(":memory:")
      const clientEngine = await Effect.runPromise(makeEngine({ ...clientProfile, dir: join(TMP, "dir2"), settings: { ...SETTINGS, timeoutHours: 1, idleMinutes: 10, keepSnapshots: 1, git: { name: "", email: "" }, welcome: { enabled: true, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {} } }, clientStore).pipe(Effect.provide(clientProfile.provider.layer)))
      await Effect.runPromise(clientEngine.up("sec-box", { open: false }))
      expect(clientStore.get("sec-box")?.plugins.core?.provider).toBe("fake2")
      expect(await Effect.runPromise(clientEngine.urls("sec-box", { refresh: false }))).toEqual([{ name: "sandbox", url: "https://sec-box.fake2.test" }])
    } finally {
      delete process.env.SBX_TOKEN; await mpSrv.stop()
    }

    const { srv: swrSrv, base: swrUrl } = startSrv(writeModalTomlRoot("pr64-swr.toml", modalToml({ swr2: {} })))
    try {
      await client.login(swrUrl, { token: await idToken("ada@example.com"), say: () => {} })
      const fetched = await client.fetchConfig(swrUrl)
      const controlDir = join(STATE_DIR, "control")
      const files = await Array.fromAsync(new Bun.Glob("*.json").scan(controlDir))
      const findByUrl = (re: RegExp) => files.filter((f) => re.test(f)).map((f) => join(controlDir, f)).find((p) => (JSON.parse(readFileSync(p, "utf8")) as { url?: string }).url === swrUrl)!
      const [keptPath, cfgPath] = [findByUrl(/^[0-9a-f]{16}\.json$/), findByUrl(/\.config\.json$/)]
      writeFileSync(keptPath, JSON.stringify({ ...JSON.parse(readFileSync(keptPath, "utf8")), expiresAt: Math.floor(Date.now() / 1000) + 30 }))
      writeFileSync(cfgPath, JSON.stringify({ ...fetched, at: Math.floor(Date.now() / 1000) - 3600, defaultProfile: "stale-sentinel" }))
      issuing.refreshes = 0
      expect((await client.handedConfigs()).find((h) => h.url === swrUrl)?.defaultProfile).toBe("stale-sentinel")
      await Bun.sleep(150)
      expect([issuing.refreshes, await Array.fromAsync(new Bun.Glob("*.renewing").scan(controlDir))]).toEqual([0, []])
    } finally {
      client.logout(swrUrl); await swrSrv.stop()
    }

  })

  test("/v1/connect bridges /v1/carry to openDirectTunnel, enforces 403 agent port, and falls back when null", async () => {
    const store = new state.Store(":memory:")
    store.put({ name: "demo", profile: "own", repo: null, branch: null, workdir: "/work", status: "awake", instanceId: "i-direct-1", snapshotId: null, snapshotHistory: [], createdAt: Date.now() / 1000, wokeAt: Date.now() / 1000, sleptAt: null, kind: "dev", owner: "me", rev: 0, plugins: {} })
    let [directClosed, returnNull] = [0, false]
    let capturedUserData: string | null = null
    const relaySrv = Bun.serve<{ readonly port: number }>({
      hostname: "127.0.0.1", port: 0,
      fetch(req, bun) {
        capturedUserData = req.headers.get("x-verified-user-data")
        return bun.upgrade(req, { data: { port: Number(new URL(req.url).searchParams.get("p") ?? "2222") } }) ? undefined : new Response("upgrade required", { status: 400 })
      },
      websocket: {
        open: (ws) => { ws.send(Buffer.from(`SSH-BANNER:${ws.data.port}\n`)) },
        message: (ws, msg) => { ws.send(Buffer.from(`DIRECT:${typeof msg === "string" ? msg : Buffer.from(msg).toString("utf8")}`)) },
      },
    })
    const makeDirectTunnel = (): DirectTunnel => {
      let onDataCb: ((c: Uint8Array) => void) | undefined
      let onCloseCb: (() => void) | undefined
      let closed = false
      const pending: Uint8Array[] = []
      const sock = tcpConnect({ host: "127.0.0.1", port: relaySrv.port! })
      const finish = () => { if (!closed) { closed = true; directClosed++; onCloseCb?.() } }
      sock.on("data", (chunk: Buffer) => { if (!closed) onDataCb ? onDataCb(new Uint8Array(chunk)) : pending.push(new Uint8Array(chunk)) })
      sock.on("close", finish); sock.on("error", finish)
      return {
        send: (data) => { if (!closed && !sock.destroyed) sock.write(data) },
        onData: (cb) => { onDataCb = cb; while (pending.length > 0 && !closed) cb(pending.shift()!) },
        onClose: (cb) => { onCloseCb = cb },
        close: () => { if (!closed) { closed = true; directClosed++; sock.destroy(); onCloseCb?.() } },
      }
    }
    const baseFake = fakeProvider()
    const inst: ProviderInstance = {
      id: "i-direct-1", exec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }), alive: Effect.succeed(true), snapshot: Effect.succeed("s-1"),
      terminate: Effect.void, tunnelUrl: () => Effect.fail({} as any), connectToken: () => Effect.succeed({ url: "http://127.0.0.1:9999", token: "legacy" }),
      sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
      openDirectTunnel: async (port) => {
        if (port === AGENT_CONTROL_PORT) throw new AgentPortForbiddenError(`port ${port} is reserved`)
        return returnNull ? null : makeDirectTunnel()
      },
    }
    const carryDef = { ...baseFake.definition, layer: Layer.effect(SandboxProvider, Effect.map(SandboxProvider, (svc) => ({ ...svc, find: () => Effect.succeed(inst) }))).pipe(Layer.provide(baseFake.definition.layer)) }
    const root = rootFromInput(join(TMP, "carry.ts"), { profiles: { own: { provider: carryDef, ...SETTINGS } } })
    const fbScript = join(TMP, "fallback-self.mjs")
    writeFileSync(fbScript, `process.stdout.write(JSON.stringify({ url: "https://fallback.example/i-direct-1", token: "fallback-tok" }) + "\\n")\n`)
    const { srv, base } = startSrv(root, { self: [process.execPath, fbScript], inProcess: true, store })
    try {
      const cRes = await fetch(`${base}/v1/connect`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ instance: "i-direct-1", port: 2222, metadata: JSON.stringify({ from: "test-cli" }) }) })
      expect(cRes.status).toBe(200)
      const cBody = (await cRes.json()) as { carry?: string; token?: string }
      expect(cBody.carry).toMatch(/^\/v1\/carry\//)
      await Bun.sleep(10)

      const frames = await new Promise<string[]>((resolve, reject) => {
        const out: string[] = []
        const ws = new WebSocket(`ws://127.0.0.1:${srv.server.port}${cBody.carry}`, { headers: { Authorization: `Bearer ${cBody.token}` } } as unknown as string[])
        ws.binaryType = "arraybuffer"
        ws.onopen = () => ws.send(Buffer.from("hello-direct"))
        ws.onmessage = (ev) => { out.push(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data as ArrayBuffer).toString("utf8")); if (out.length >= 2) { ws.close(); resolve(out) } }
        ws.onerror = () => reject(new Error("carry websocket failed"))
      })
      expect(frames).toEqual(["SSH-BANNER:2222\n", "DIRECT:hello-direct"])
      expect(JSON.parse(capturedUserData!)).toMatchObject({ user: expect.any(String), from: "test-cli" })
      await waitUntil(() => directClosed > 0, 1000, 10)
      expect(directClosed).toBe(1)

      const forbiddenRes = await fetch(`${base}/v1/connect`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ instance: "i-direct-1", port: AGENT_CONTROL_PORT }) })
      expect([forbiddenRes.status, ((await forbiddenRes.json()) as { error: string }).error.includes("19222")]).toEqual([403, true])

      returnNull = true
      const fbRes = await fetch(`${base}/v1/connect`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ instance: "i-direct-1", port: 8080 }) })
      expect(fbRes.status).toBe(200)
      expect(await fbRes.json()).toEqual({ url: "https://fallback.example/i-direct-1", token: "fallback-tok" })
    } finally {
      relaySrv.stop(true); await srv.stop()
    }
  })

  test("a reader slower than the sandbox gets every byte, over a way in it carries and through the gateway", async () => {
    const [frames, size] = [640, 65_536]
    const frame = (i: number) => {
      const bytes = Buffer.alloc(size, i & 255)
      bytes.writeUInt32LE(i, 0)
      return bytes
    }
    const wanted = new Bun.CryptoHasher("sha256")
    for (let i = 0; i < frames; i++) wanted.update(frame(i))
    const all = wanted.digest("hex")
    const pump = (ws: { data: { next: number }; send: (data: Buffer) => number }) => {
      while (ws.data.next < frames) if (ws.send(frame(ws.data.next++)) <= 0) return
    }
    const app = Bun.serve<{ next: number }>({
      hostname: "127.0.0.1", port: 0,
      fetch: (req, bun) => (bun.upgrade(req, { data: { next: 0 } }) ? undefined : new Response(null, { status: 204, headers: { "x-sbx-forwarder": "ok" } })),
      websocket: { backpressureLimit: 1 << 30, open: pump, drain: pump, message: () => undefined },
    })
    const script = join(TMP, "slow-reader-self.mjs")
    const record = { name: "app", profile: "own", repo: null, branch: null, workdir: "/w", status: "awake", instanceId: "i-1", snapshotId: null, snapshotHistory: [], createdAt: 1, wokeAt: 1, sleptAt: null, kind: "dev", owner: "me", rev: 0, plugins: { core: { provider: "fake" }, gateway: { secret: "s".repeat(40) } } }
    writeFileSync(script, `if (process.argv.includes("_connect")) {
  console.log(JSON.stringify({ url: "http://127.0.0.1:${app.port}", token: "t", held: true }))
  setInterval(() => {}, 1000)
} else console.log(JSON.stringify({ sandboxes: [${JSON.stringify(record)}] }))
`)
    const auth = { kind: "auth" as const, name: "oidc", description: "", signIn: () => ({ kind: "oidc" as const, issuer: ISSUER, clientId: "sbx", scopes: [] }), verify: async () => ({ subject: "s", person: "me", admin: true }) }
    const root = rootFromInput(join(TMP, "slow-reader.ts"), { profiles: { own: { provider: fakeProvider().definition, ...SETTINGS, auth, ports: [{ name: "web", port: 3000 }], gateway: { domain: "slow.example.com", hosts: "subdomain", public: true, clientId: "" } } } })
    const { srv, base } = startSrv(root, { self: [process.execPath, script], inProcess: false, catalog: null })
    try {
      const made = (await (await fetch(`${base}/v1/connect`, { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer x" }, body: JSON.stringify({ instance: "i-1", port: 2222 }) })).json()) as { carry: string; token: string }
      for (const [path, headers] of [[made.carry, { authorization: `Bearer ${made.token}` }], ["/", { host: "web.app.slow.example.com" }]] as const) {
        const ws = new WebSocket(`${base.replace("http", "ws")}${path}`, { headers } as unknown as string[])
        ws.binaryType = "arraybuffer"
        const [got, seen] = [new Bun.CryptoHasher("sha256"), { bytes: 0, closed: 0 }]
        ws.onclose = (event) => (seen.closed = event.code)
        ws.onmessage = (event) => {
          if (!seen.bytes) {
            // It reads nothing for a while: long enough for all of it to be sent, if nothing held it back.
            ws.pause()
            setTimeout(() => ws.resume(), 700)
          }
          seen.bytes += (event.data as ArrayBuffer).byteLength
          got.update(event.data as ArrayBuffer)
        }
        await waitUntil(() => seen.bytes >= frames * size || seen.closed > 0, 6000).catch(() => undefined)
        expect([path, seen]).toEqual([path, { bytes: frames * size, closed: 0 }])
        expect(got.digest("hex")).toBe(all)
        ws.close()
      }
    } finally {
      app.stop(true)
      await srv.stop()
    }
  }, 30_000)

  test("openDirectTunnel runs in RequestContext and bridgeDirectTunnelLoopback rejects bad secrets", async () => {
    const teamToml = writeModalTomlRoot("pr96-tunnel-ctx.toml", modalToml({ t: { app: "base-app", modal: "base-p", open: ["ada"] } }))
    const seenContexts: Array<{ served: boolean; user: string | undefined }> = []
    const baseFake = fakeProvider()
    const inst: ProviderInstance = {
      id: "i-team-tun", exec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }), alive: Effect.succeed(true), snapshot: Effect.succeed("s-1"),
      terminate: Effect.void, tunnelUrl: () => Effect.fail({} as any), connectToken: () => Effect.succeed({ url: "http://127.0.0.1:9999", token: "legacy" }),
      sidecarExec: () => Effect.succeed({ code: 0, stdout: "", stderr: "" }),
      openDirectTunnel: async () => {
        const { served, servedUser } = await import("../src/core/served.ts")
        seenContexts.push({ served: served(), user: servedUser() })
        return { send: () => {}, onData: () => {}, onClose: () => {}, close: () => {} }
      },
    }
    const tunDef = { ...baseFake.definition, layer: Layer.effect(SandboxProvider, Effect.map(SandboxProvider, (svc) => ({ ...svc, find: () => Effect.succeed(inst) }))).pipe(Layer.provide(baseFake.definition.layer)) }
    const wrapProfile = (base: ReturnType<typeof teamToml.profile>) => ({
      ...base,
      provider: tunDef,
      providers: [tunDef],
      ...(base.direct ? { direct: { ...base.direct, providers: [tunDef] } } : {}),
    })
    const runner = createInProcessRunner({
      root: {
        ...teamToml,
        names: ["t"],
        profile: (n) => wrapProfile(teamToml.profile(n)),
      },
      store: new state.Store(":memory:"),
    })
    try {
      const opened = await runner.openDirectTunnel(
        { profile: wrapProfile(teamToml.profile("t")), identity: { subject: "s", person: "ada", admin: false }, person: {}, settings: {} },
        "i-team-tun",
        2222,
      )
      expect(opened).not.toBeNull()
      await opened!.openTunnel()
      opened!.first.close()
      expect(seenContexts).toEqual([
        { served: true, user: "ada" },
        { served: true, user: "ada" },
      ])
    } finally {
      await runner.dispose()
    }

    let closed = 0
    const received: string[] = []
    const bridge = await bridgeDirectTunnelLoopback(
      {
        send: (d) => void received.push(Buffer.from(d).toString("utf8")),
        onData: () => {},
        onClose: () => {},
        close: () => { closed++ },
      },
      async () => null,
      { secret: "top-secret-token" },
    )
    try {
      const port = Number(new URL(bridge.url).port)
      for (const badHead of [
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Sbx-Bridge-Auth: Bearer wrong\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token\r\n\r\n",
      ]) {
        const unauthClosed = await new Promise<boolean>((resolve) => {
          const s = tcpConnect({ host: "127.0.0.1", port })
          s.on("close", () => resolve(true))
          s.write(badHead)
        })
        expect(unauthClosed).toBe(true)
      }
      expect(received).toEqual([])
      expect(closed).toBe(0)

      await new Promise<void>((resolve) => {
        const s = tcpConnect({ host: "127.0.0.1", port })
        s.write("GET / HTTP/1.1\r\nHost: localhost\r\nX-Sbx-Bridge-Auth: Bearer top-secret-token\r\nAuthorization: Bearer app-token\r\n\r\n", () => {
          setTimeout(() => { s.destroy(); resolve() }, 30)
        })
      })
      const forwarded = received.join("")
      expect(forwarded).toBe("GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer app-token\r\n\r\n")
      expect(forwarded).not.toContain("top-secret-token")
      expect(forwarded).not.toContain("X-Sbx-Bridge-Auth")
    } finally {
      bridge.close()
    }
  })

  test("image build and image bake run in-process on a control plane, handle --provider and off/incomplete errors, and controlProvider exposes accurate buildImage errors", async () => {
    const auth = oidcTeamAuth()
    const bakingExec = (command: string) =>
      command.includes("setup-done")
        ? { stdout: "done\n0 2026-12-15T00:00:00Z\n" }
        : command.includes("clean.sh")
          ? { stdout: "baked\n", code: 0 }
          : undefined
    const p1 = fakeProvider({ name: "modal", exec: bakingExec })
    const p2 = fakeProvider({ name: "nitro", exec: bakingExec })
    const noImg = fakeProvider({ name: "exe", capabilities: ["snapshots"] })
    const imgStore = new state.Store(":memory:")
    const root = rootFromInput(join(TMP, "image-cp.ts"), {
      profiles: {
        imgteam: { provider: p1.definition, providers: [p1.definition, p2.definition], plugins: [image()], ...SETTINGS, auth },
        noimage: { provider: p1.definition, plugins: [], ...SETTINGS, auth },
        noimgprov: { provider: noImg.definition, plugins: [image()], ...SETTINGS, auth },
      },
    })
    const { srv, base } = startSrv(root, { store: imgStore })
    try {
      const bo = await as("bo@example.com")
      const listed = (await (await fetch(`${base}/v1/commands?profile=imgteam`, { headers: bo })).json()) as {
        profile: string
        pluginCommands: Array<{ name: string; plugin: string; control: string }>
      }
      expect(listed.profile).toBe("imgteam")
      expect(listed.pluginCommands).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ name: "image build", plugin: "image", control: "forward" }),
          expect.objectContaining({ name: "image bake", plugin: "image", control: "forward" }),
        ]),
      )

      // 1. `image build --json` over POST /v1/run streams progress and prints BuiltImage JSON.
      process.env.SBX_TOKEN = await idToken("bo@example.com")
      let buildOut = ""
      let buildErr = ""
      const buildExit = await client.runRemote(
        base,
        { profile: "imgteam", argv: ["image", "build", "--json"] },
        { stdout: (s) => (buildOut += s), stderr: (s) => (buildErr += s) },
      )
      expect(buildExit).toBe(0)
      const built = JSON.parse(buildOut) as { image: string; provider: string; base: string; layers: string[]; seconds: number }
      expect(built.provider).toBe("modal")
      expect(readPrebuilt(built.image)).toMatchObject({ provider: "modal", id: "built-1" })
      expect(buildErr).toContain("building the image of profile imgteam")
      expect(p1.builds).toHaveLength(1)

      // 2. `image bake --json` over POST /v1/run creates a scratch sandbox, cleans & snapshots it, removes it, and keeps the snapshot.
      let bakeOut = ""
      let bakeErr = ""
      const bakeExit = await client.runRemote(
        base,
        { profile: "imgteam", argv: ["image", "bake", "--repo", "acme/web", "--branch", "main", "--json"] },
        { stdout: (s) => (bakeOut += s), stderr: (s) => (bakeErr += s) },
      )
      expect(bakeExit).toBe(0)
      const baked = JSON.parse(bakeOut) as { image: string; provider: string; repo: string | null; branch: string | null; repos: string[] }
      expect(baked).toMatchObject({ provider: "modal", repo: "https://github.com/acme/web", branch: "main", repos: [] })
      expect(readPrebuilt(baked.image)).toMatchObject({ provider: "modal", id: "im-1" })
      expect(bakeErr).toContain("baking an image of profile imgteam")
      expect(imgStore.all()).toEqual([])
      expect(p1.running()).toEqual([])
      expect(p1.snapshots.has("im-1")).toBe(true)

      // 3. `--provider nitro` targets the secondary provider over POST /v1/call.
      const nitroBuild = await post(base, "/v1/call", { profile: "imgteam", argv: ["--provider", "nitro", "image", "build", "--json"] }, bo)
      expect(nitroBuild.status).toBe(200)
      expect(nitroBuild.body.exit).toBe(0)
      expect(nitroBuild.body.document).toMatchObject({ provider: "nitro" })
      expect(p2.builds).toHaveLength(1)

      // 4. Bare `image` (missing subcommand) and off profile return clear 400 errors.
      const bare = await post(base, "/v1/call", { profile: "imgteam", argv: ["image"] }, bo)
      expect(bare.status).toBe(400)
      expect(bare.body.error).toContain("`sbx image build`, `sbx image bake`")

      const off = await post(base, "/v1/call", { profile: "noimage", argv: ["image", "bake"] }, bo)
      expect(off.status).toBe(400)
      expect(off.body.error).toContain("image plugin")
      expect(off.body.error).toContain("sbx profile set noimage image.enabled true")

      // 5. controlProvider on a profile whose remote provider supports "images":
      //    - exposes buildImage failing with the control-plane message (never "has no images built ahead of a sandbox")
      //    - allows startSpec with a prebuilt image without falsely failing canPrebuild
      const cpModal = controlProvider(p1.definition, { url: base }, "imgteam")
      const modalSvc = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(cpModal.layer)))
      expect(modalSvc.capabilities.has("images")).toBe(true)
      expect(modalSvc.buildImage).toBeDefined()
      const buildFail = await Effect.runPromiseExit(modalSvc.buildImage!({ base: "python:3.12-slim-trixie", steps: [] }, { announceBuild: () => {} }))
      if (!Exit.isFailure(buildFail)) throw new Error("expected controlProvider.buildImage to fail")
      expect((Cause.squash(buildFail.cause) as Error).message).toContain(`building an image is done by profile imgteam's control plane (${base})`)

      const prebuilt = prebuiltId("modal", "im-1", { base: "python:3.12-slim-trixie", steps: [] })
      const localProfile = resolveProfile("imgteam", { provider: p1.definition, plugins: [image({ prebuilt })], control: { url: base }, ...SETTINGS })
      const localEngine = await Effect.runPromise(
        makeEngine({ ...localProfile, dir: DIR, settings: FULL }, new state.Store(":memory:")).pipe(Effect.provide(localProfile.provider.layer)),
      )
      const startSpec = await localEngine.commandContext(localEngine.plugins.find((p) => p.id === "image")!).startSpec!()
      expect(startSpec.prebuilt).toBe("im-1")

      // 6. controlProvider on a provider without "images" capability keeps buildImage undefined.
      const cpExe = controlProvider(noImg.definition, { url: base }, "noimgprov")
      const exeSvc = await Effect.runPromise(Effect.gen(function* () { return yield* SandboxProvider }).pipe(Effect.provide(cpExe.layer)))
      expect(exeSvc.capabilities.has("images")).toBe(false)
      expect(exeSvc.buildImage).toBeUndefined()
    } finally {
      delete process.env.SBX_TOKEN
      await srv.stop()
    }
  })
})
