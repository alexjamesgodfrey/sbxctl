/**
 * What command-docs.ts says of each command, held to what the commands do: every operation has an
 * output schema and a word for each of its parameters, and the documents the commands really print
 * (in scratch worlds, on a fake provider) are what the schemas say they are.
 *
 * Two worlds, neither of which reaches anything: one whose profiles run on the fake provider
 * (test/fake-provider.ts), with every command of it run in one process so that a sandbox stays
 * awake from one command to the next; and one with a config.toml, for what only a config.toml
 * has (a profile's settings, `profile set`, `config import`).
 */
import { keepPeople, keepProfile, peopleOf } from "./people.ts"
import { afterAll, describe, expect, test } from "bun:test"
import { spawn, spawnSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { COMMANDS } from "../src/commands.ts"
import { COMMAND_DOCS } from "../src/control/api/command-docs.ts"
import { commandOperations, NOT_OPERATIONS, opName, resultOf } from "../src/control/api/commands.ts"
import type { CommandDone } from "../src/control/api/kit.ts"
import type { JsonSchema } from "../src/control/api/operation.ts"

const REPO = join(import.meta.dir, "..")
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-api-docs-test-")))
afterAll(() => rmSync(TMP, { recursive: true, force: true }))

// ---------------------------------------------------------------- a small JSON Schema checker

/**
 * What of `value` does not fit `schema`, as `path: why` lines: type, enum, required, properties,
 * additionalProperties (a schema), items, anyOf, minItems, format date-time. And with `strict`,
 * a property the document has that the schema does not describe (where it lists properties).
 */
const check = (schema: JsonSchema, value: unknown, path = "$", strict = true): string[] => {
  const problems: string[] = []
  const s = schema as Record<string, any>
  if (Array.isArray(s.anyOf)) {
    const each = s.anyOf.map((one: JsonSchema) => check(one, value, path, strict))
    if (!each.some((found: string[]) => found.length === 0)) problems.push(`${path}: fits none of anyOf (${each.map((found: string[]) => found[0]).join(" | ")})`)
    return problems
  }
  if (s.type !== undefined) {
    const types: string[] = Array.isArray(s.type) ? s.type : [s.type]
    const is = (type: string) =>
      type === "null" ? value === null
      : type === "array" ? Array.isArray(value)
      : type === "object" ? typeof value === "object" && value !== null && !Array.isArray(value)
      : type === "integer" ? Number.isInteger(value)
      : type === "number" ? typeof value === "number"
      : typeof value === type
    if (!types.some(is)) return [`${path}: is ${value === null ? "null" : Array.isArray(value) ? "an array" : typeof value}, not ${types.join(" or ")}`]
  }
  if (Array.isArray(s.enum) && !s.enum.includes(value)) problems.push(`${path}: ${JSON.stringify(value)} is not one of ${s.enum.join(", ")}`)
  if (s.format === "date-time" && typeof value === "string" && Number.isNaN(Date.parse(value))) problems.push(`${path}: ${JSON.stringify(value)} is not a time`)
  if (Array.isArray(value)) {
    if (typeof s.minItems === "number" && value.length < s.minItems) problems.push(`${path}: fewer than ${s.minItems} items`)
    if (s.items) value.forEach((item, i) => problems.push(...check(s.items, item, `${path}[${i}]`, strict)))
  }
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const object = value as Record<string, unknown>
    for (const key of s.required ?? []) if (!Object.hasOwn(object, key)) problems.push(`${path}: has no ${key}`)
    const properties = (s.properties ?? {}) as Record<string, JsonSchema>
    for (const [key, one] of Object.entries(object)) {
      if (Object.hasOwn(properties, key)) problems.push(...check(properties[key]!, one, `${path}.${key}`, strict))
      else if (typeof s.additionalProperties === "object") problems.push(...check(s.additionalProperties, one, `${path}.${key}`, strict))
      else if (strict && s.properties) problems.push(`${path}: ${key} is printed, and the schema does not say what it is`)
    }
  }
  return problems
}

test("the checker finds what does not fit", () => {
  const schema = { type: "object", properties: { a: { type: "integer" }, b: { anyOf: [{ type: "string" }, { type: "null" }] }, c: { type: "array", items: { type: "string", enum: ["x"] } } }, required: ["a"] }
  expect(check(schema, { a: 1, b: null, c: ["x"] })).toEqual([])
  expect(check(schema, { a: 1.5 })).toEqual(["$.a: is number, not integer"])
  expect(check(schema, { b: 3 })).toHaveLength(2)
  expect(check(schema, { a: 1, c: ["y"] })).toEqual(['$.c[0]: "y" is not one of x'])
  expect(check(schema, { a: 1, d: 1 })).toEqual(["$: d is printed, and the schema does not say what it is"])
  expect(check(schema, { a: 1, d: 1 }, "$", false)).toEqual([])
})

// ---------------------------------------------------------------- what every operation has

const rows = COMMANDS.filter((info) => !(info.name in NOT_OPERATIONS))
const operations = commandOperations()

describe("every command that is an operation", () => {
  test("has its docs, with an object as its output", () => {
    for (const info of rows) {
      const doc = COMMAND_DOCS[info.name]
      expect(doc, info.name).toBeDefined()
      expect((doc!.output as { type?: unknown }).type, info.name).toBe("object")
      expect(operations.find((op) => op.name === opName(info.name))?.output, info.name).toBe(doc!.output)
      expect(doc!.title, info.name).toBeString()
    }
    // And nothing else: a doc for a command that is not one is a name gone stale.
    for (const name of Object.keys(COMMAND_DOCS)) expect(rows.some((info) => info.name === name), name).toBe(true)
  })

  test("never closes an object of its output: what sbx prints grows", () => {
    const closed = (schema: unknown, path: string): string[] =>
      Array.isArray(schema) ? schema.flatMap((one, i) => closed(one, `${path}[${i}]`))
      : typeof schema === "object" && schema !== null
        ? Object.entries(schema).flatMap(([key, one]) => (key === "additionalProperties" && one === false ? [path] : closed(one, `${path}.${key}`)))
        : []
    for (const info of rows) expect(closed(COMMAND_DOCS[info.name]!.output, info.name)).toEqual([])
  })

  test("says what each of its parameters is", () => {
    for (const info of rows) {
      const doc = COMMAND_DOCS[info.name]!
      const op = operations.find((one) => one.name === opName(info.name))!
      const keys = Object.keys((op.input as { properties: Record<string, unknown> }).properties).filter((key) => key !== "profile")
      for (const key of keys) expect(Boolean(doc.params?.[key] ?? doc.stdin?.[key]), `${info.name}: ${key}`).toBe(true)
      // And of nothing it does not take.
      for (const key of Object.keys(doc.params ?? {})) expect(keys, `${info.name}: ${key}`).toContain(key)
    }
  })

  test("keeps sbx's own: a command whose exit is an answer is tolerated, one that failed is not", () => {
    const done = (exit: number, document: unknown, stderr = ""): CommandDone => ({ exit, stdout: document === null ? "" : JSON.stringify(document), stderr, document })
    for (const name of ["doctor", "config check", "secret has", "wake"]) {
      expect(COMMAND_DOCS[name]!.tolerate?.(done(1, { ready: false })), name).toBe(true)
      expect(COMMAND_DOCS[name]!.tolerate?.(done(1, null, "sbx: no profile called x\n")), name).toBe(false)
    }
    // `run`: the command's own exit is its answer; sbx failing is not.
    expect(COMMAND_DOCS.run!.tolerate?.(done(3, null, "sbx: waking api\nmake: *** [test] Error 1\n"))).toBe(true)
    expect(COMMAND_DOCS.run!.tolerate?.(done(1, null, ""))).toBe(true)
    expect(COMMAND_DOCS.run!.tolerate?.(done(1, null, "sbx: no sandbox named api\n"))).toBe(false)
  })
})

// ---------------------------------------------------------------- the documents the commands print

/** One command's run: its words, and what it printed. */
interface Ran {
  readonly argv: ReadonlyArray<string>
  readonly exit: number
  readonly stdout: string
  readonly stderr: string
}

const asDone = (ran: Ran): CommandDone => {
  let document: unknown = null
  try {
    document = JSON.parse(ran.stdout)
  } catch {}
  return { exit: ran.exit, stdout: ran.stdout, stderr: ran.stderr, document }
}

/** The command of the table an argv is, as `rowsFor` would pick it: the longest name it starts with. */
const commandOf = (argv: ReadonlyArray<string>) => {
  const words = argv.filter((word, i) => !(word === "-p" || argv[i - 1] === "-p"))
  return rows.filter((info) => info.name.split(" ").every((word, i) => words[i] === word)).sort((a, b) => b.name.length - a.name.length)[0]
}

const validated = new Set<string>()

/** What a run gives back as an operation, held to its command's schema. */
const holds = (ran: Ran) => {
  const info = commandOf(ran.argv)
  expect(info, ran.argv.join(" ")).toBeDefined()
  const doc = COMMAND_DOCS[info!.name]!
  const done = asDone(ran)
  const json = info!.json !== "no"
  if (ran.exit !== 0 && !doc.tolerate?.(done)) throw new Error(`sbx ${ran.argv.join(" ")} failed (exit ${ran.exit}): ${ran.stderr.trim().split("\n").pop()}`)
  if (json) expect(done.document, `sbx ${ran.argv.join(" ")} printed no document: ${ran.stdout.slice(0, 200)}`).not.toBeNull()
  expect(check(doc.output, resultOf(info!.name, done, json)), `sbx ${ran.argv.join(" ")}`).toEqual([])
  validated.add(info!.name)
}

const ENV = (dir: string) => ({ PATH: process.env.PATH ?? "", HOME: dir, SBX_CONFIG_DIR: join(dir, "config"), SBX_STATE_DIR: join(dir, "state"), SBX_NO_PIN: "1", SBX_REPO: "off", SBXCTL_PROG: "sbx", TZ: "UTC" })

/**
 * Several commands in one process, one after another, as a control plane runs them (core/context.ts),
 * each with what its request's environment adds (`env`: who asked, on a control plane).
 */
const runInOne = (dir: string, steps: ReadonlyArray<{ argv: string[]; stdin?: string; env?: Record<string, string> }>): Ran[] => {
  const runner = join(dir, "runner.ts")
  writeFileSync(
    runner,
    `import { readFileSync, writeFileSync } from "node:fs"
const { withRequestContext } = await import(${JSON.stringify(join(REPO, "src/core/context.ts"))})
const { runCliArgv } = await import(${JSON.stringify(join(REPO, "src/cli-main.ts"))})
const steps = JSON.parse(readFileSync(process.argv[2], "utf8"))
const ran = []
for (const step of steps) {
  const stdout = [], stderr = []
  const exit = await withRequestContext({ env: step.env ?? {}, stdout, stderr, ...(step.stdin !== undefined ? { stdin: step.stdin } : {}) }, () => runCliArgv(step.argv, "sbx"))
  ran.push({ argv: step.argv, exit, stdout: stdout.join(""), stderr: stderr.join("") })
}
writeFileSync(process.argv[3], JSON.stringify(ran))
process.exit(0)
`,
  )
  writeFileSync(join(dir, "steps.json"), JSON.stringify(steps))
  const r = spawnSync(process.execPath, [runner, join(dir, "steps.json"), join(dir, "ran.json")], { cwd: dir, encoding: "utf8", env: ENV(dir), timeout: 120_000 })
  if (r.status !== 0) throw new Error(`the runner failed (${r.status}): ${r.stderr}`)
  return JSON.parse(readFileSync(join(dir, "ran.json"), "utf8")) as Ran[]
}

describe("on the fake provider", () => {
  const dir = join(TMP, "fake")
  mkdirSync(join(dir, "config"), { recursive: true })
  // Answers for what the engine asks of a sandbox: inspect's one line, activity's sources.
  writeFileSync(
    join(dir, "config", "sbxctl.config.ts"),
    `import { defineConfig } from "sbxctl"
import { defaultExec, fakeProvider } from ${JSON.stringify(join(REPO, "test/fake-provider.ts"))}
import { fileState } from ${JSON.stringify(join(REPO, "src/state/file.ts"))}
const b64 = (text: string) => Buffer.from(text).toString("base64")
const exec = (command: string) => {
  if (command.includes("part cat /run/sbx/state")) {
    return { stdout: JSON.stringify({ state: b64("ready"), setup: b64("0 2026-12-12T10:00:00Z"), threads: b64(JSON.stringify([{ threadId: "t1", title: "Fix the build", status: "idle", updatedAt: "2026-12-12T10:00:00Z", archivedAt: null }])), docker: true, containers: b64(JSON.stringify({ Names: "db", Image: "postgres:16", Status: "Up 2 minutes" })) }) + "\\n" }
  }
  if (command.includes("activity.sh")) return { stdout: \`terminal busy\\nclaude \${Math.floor(Date.now() / 1000) - 120}\\nverdict: busy 0 terminal 1800\\n\` }
  if (command.includes("echo printed")) return { stdout: "printed\\n" }
  return defaultExec(command, undefined as never)
}
export default defineConfig({
  defaultProfile: "test",
  profiles: {
    test: { provider: fakeProvider({ exec }).definition, plugins: [] },
    shared: { provider: fakeProvider({ name: "fake2" }).definition, plugins: [], state: fileState({ path: ${JSON.stringify(join(dir, "shared.db"))} }) },
  },
})
`,
  )
  const steps: Array<{ argv: string[]; stdin?: string }> = [
    { argv: ["up", "api", "--no-open", "--tag", "team=search", "--json"] },
    { argv: ["ls", "--json"] },
    { argv: ["ls", "--tag", "team=search", "--local", "--json"] },
    { argv: ["tag", "api", "note=a b", "--rm", "team", "--json"] },
    { argv: ["tag", "api", "--json"] },
    { argv: ["url", "api", "--json"] },
    { argv: ["inspect", "api", "--json"] },
    { argv: ["activity", "api", "--json"] },
    { argv: ["snapshot", "api", "--json"] },
    { argv: ["snapshot", "api", "--ls", "--json"] },
    { argv: ["plan", "web", "--json"] },
    { argv: ["wake", "api", "--cron", "0 8 * * 1-5", "--tz", "UTC", "--json"] },
    { argv: ["wake", "api", "--at", "+2h", "--json"] },
    { argv: ["wake", "api", "--json"] },
    { argv: ["wake", "--json"] },
    { argv: ["wake", "--due", "--json"] },
    { argv: ["wake", "api", "--off", "--json"] },
    { argv: ["run", "api", "--", "echo printed"] },
    { argv: ["logs", "api", "-n", "5"] },
    { argv: ["secret", "set", "token", "--json"], stdin: "API_KEY=one\nOTHER=two\n" },
    { argv: ["secret", "has", "token", "--json"] },
    { argv: ["secret", "rm", "token", "--json"] },
    { argv: ["secret", "has", "token", "--json"] },
    { argv: ["doctor", "--json"] },
    { argv: ["cron", "status", "--json"] },
    { argv: ["preview", "ls", "--json"] },
    { argv: ["profile", "ls", "--json"] },
    { argv: ["profile", "show", "test", "--json"] },
    { argv: ["commands", "--json"] },
    { argv: ["config", "path", "--json"] },
    { argv: ["config", "check", "--json"] },
    { argv: ["sleep", "api", "--json"] },
    { argv: ["restore", "api", "--no-wake", "--json"] },
    { argv: ["restore", "api", "--json"] },
    { argv: ["resize", "api", "--cpu", "8", "--memory", "16G", "--json"] },
    { argv: ["sleep", "api", "--until", "+1d", "--json"] },
    { argv: ["resize", "api", "--reset", "--no-wake", "--json"] },
    { argv: ["state", "setup", "-p", "shared", "--json"] },
    { argv: ["up", "together", "-p", "shared", "--no-open", "--json"] },
    { argv: ["profile", "history", "shared", "--json"] },
    { argv: ["cron", "status", "-p", "shared", "--json"] },
    { argv: ["wake", "together", "--cron", "30 9 * * *", "--tz", "Europe/London", "--json"] },
    { argv: ["wake", "--json"] },
    { argv: ["ls", "--json"] },
    { argv: ["rm", "api", "--force", "--json"] },
    { argv: ["rm", "together", "--force", "--json"] },
    { argv: ["version", "--json"] },
    { argv: ["skill", "status", "--json"] },
    { argv: ["skill", "show"] },
  ]
  const ran = runInOne(dir, steps)

  for (const one of ran) {
    test(`sbx ${one.argv.join(" ")}`, () => holds(one))
  }

  test("a sandbox's report is the whole of it, awake", () => {
    const up = asDone(ran[0]!).document as { sandbox: { status: string; tags: Record<string, string> } }
    expect(up.sandbox.status).toBe("awake")
    expect(up.sandbox.tags).toEqual({ team: "search" })
    // inspect and activity read what the sandbox answered, not nothing.
    expect((asDone(ran[6]!).document as { threads: unknown[] }).threads).toHaveLength(1)
    expect((asDone(ran[7]!).document as { sources: unknown[] }).sources).toHaveLength(2)
    // A secret taken away: `has` is false, exit 1, and the document is still the answer.
    expect(ran[22]!.exit).toBe(1)
    expect((asDone(ran[22]!).document as { has: boolean }).has).toBe(false)
  })
})

describe("on a config.toml", () => {
  const dir = join(TMP, "toml")
  mkdirSync(join(dir, "config"), { recursive: true })
  writeFileSync(
    join(dir, "config", "config.toml"),
    `default_profile = "work"

[defaults.ssh]
enabled = true

[profiles.work.modal]
profile = "scratch-none"
`,
  )
  const sbx = (argv: string[], stdin?: string): Ran => {
    const r = spawnSync(process.execPath, [join(REPO, "src/cli.ts"), ...argv], { cwd: dir, encoding: "utf8", env: ENV(dir), timeout: 60_000, ...(stdin !== undefined ? { input: stdin } : {}) })
    return { argv, exit: r.status ?? -1, stdout: r.stdout, stderr: r.stderr }
  }
  const given = `default_profile = "platform"

[profiles.platform.modal]
profile = "scratch-none"
environment = "dev"

[profiles.platform.ssh]
enabled = true
`

  const commands: Array<[string[], string?]> = [
    [["profile", "ls", "--json"]],
    [["profile", "show", "work"]],
    [["profile", "settings", "work", "--json"]],
    [["profile", "set", "work", "sandbox.cpu", "4", "--json"]],
    [["profile", "set", "work", "sandbox.cpu", "4", "--json"]],
    [["profile", "unset", "work", "sandbox.cpu", "--json"]],
    [["profile", "default", "work", "--json"]],
    [["config", "path", "--json"]],
    [["config", "check", "--json"]],
    [["config", "aws-profile", "--json"]],
    [["config", "aws-profile", "someone", "--json"]],
    [["config", "aws-profile", "--unset", "--json"]],
    [["config", "import", "-", "--dry-run", "--json"], given],
    [["config", "import", "-", "--json"], given],
    [["profile", "add", "spare", "--provider", "nitro", "--region", "us-east-1", "--aws-profile", "someone", "--repo", "acme/spare", "--json"]],
    [["profile", "add", "other", "--provider", "exe", "--ssh-key", join(dir, "no-such-key"), "--dry-run", "--json"]],
    [["profile", "rm", "spare", "--json"]],
    [["plugin", "ls", "--json"]],
    [["logout", "http://127.0.0.1:9", "--json"]],
    [["commands", "--json"]],
    [["version", "--json"]],
  ]
  for (const [argv, stdin] of commands) {
    test(`sbx ${argv.join(" ")}`, () => holds(sbx(argv, stdin)))
  }

  test("sbx whoami, of a control plane that asks for no sign-in", async () => {
    const port = await new Promise<number>((done) => {
      const probe = createServer().listen(0, "127.0.0.1", () => {
        const { port } = probe.address() as { port: number }
        probe.close(() => done(port))
      })
    })
    const server = spawn(process.execPath, [join(REPO, "src/cli.ts"), "serve", "--host", "127.0.0.1", "--port", String(port)], { cwd: dir, env: ENV(dir), stdio: "ignore" })
    try {
      const url = `http://127.0.0.1:${port}`
      for (let i = 0; i < 100; i++) {
        if (await fetch(`${url}/v1/about`).then(() => true, () => false)) break
        await Bun.sleep(100)
      }
      holds(sbx(["whoami", url, "--json"]))
    } finally {
      server.kill()
    }
  }, 30_000)
})

describe("as a control plane runs them, for an admin", () => {
  // What `sbx serve` gives a command it runs for someone who signed in (control/server.ts, requestEnv).
  const dir = join(TMP, "plane")
  mkdirSync(join(dir, "config"), { recursive: true })
  writeFileSync(
    join(dir, "config", "config.toml"),
    `default_profile = "work"

[defaults]
provider = "modal"

[defaults.modal]
profile = "scratch-none"

[defaults.ssh]
enabled = true

[defaults.state]
provider = "file"
path = ${JSON.stringify(join(dir, "kept.db"))}

[defaults.auth]
provider = "oidc"
issuer = "http://127.0.0.1:9"
client_id = "sbx"
`,
  )
  void keepPeople(join(dir, "kept.db"), peopleOf({ ada: { admin: true } }))
  void keepProfile(join(dir, "kept.db"), "work", { sandbox: { repo: "acme/app" } })
  const at = "2026-01-02T03:04:05.000Z"
  const snapshot = join(dir, "served.json")
  writeFileSync(snapshot, JSON.stringify({ profiles: { work: { sections: { sandbox: { repo: "acme/app" } }, by: "ada", at } }, people: peopleOf({ ada: { admin: true } }) }))
  const env = { SBX_SERVED: "1", SBX_USER: "ada", SBX_EMAIL: "ada@example.com", SBX_PERSON_ADMIN: "1", SBX_STORED_PROFILES: snapshot }
  const ran = runInOne(
    dir,
    [
      ["team", "ls", "--json"],
      ["team", "add", "bo@example.com", "--name", "bob", "--json"],
      ["team", "change", "bob", "--admin", "--json"],
      ["team", "ls", "--json"],
      ["team", "rm", "bob", "--json"],
      ["profile", "add", "made", "--repo", "acme/api", "--set", "sandbox.cpu=8", "--json"],
      ["profile", "add", "dry", "--dry-run", "--json"],
      ["profile", "set", "work", "sandbox.cpu", "4", "--json"],
      ["profile", "history", "work", "--json"],
      ["profile", "settings", "work", "--json"],
      ["profile", "unset", "work", "sandbox.cpu", "--json"],
    ].map((argv) => ({ argv, env })),
  )
  for (const one of ran) {
    test(`sbx ${one.argv.join(" ")}`, () => holds(one))
  }

  test("is what was asked: the people and the profile, kept there", () => {
    expect((asDone(ran[3]!).document as { people: Array<{ name: string; admin: boolean }> }).people.map((one) => [one.name, one.admin])).toEqual([["ada", true], ["bob", true]])
    expect(asDone(ran[7]!).document).toMatchObject({ layer: "profile", kept: "control plane" })
    expect((asDone(ran[8]!).document as { changes: unknown[] }).changes).toHaveLength(1)
  })
})

test("covers what it set out to", () => {
  // Commands whose real output is checked above; the rest are only described (they need a
  // control plane with sign-in, GitHub, or a cloud account).
  for (const name of [
    "up", "sleep", "rm", "snapshot", "restore", "resize", "ls", "inspect", "activity", "url", "logs", "plan", "run", "wake", "tag",
    "secret set", "secret rm", "secret has", "profile ls", "profile add", "profile show", "profile settings", "profile default", "profile set", "profile unset", "profile history", "profile rm",
    "plugin ls",
    "doctor", "config path", "config check", "config aws-profile", "config import", "state setup", "cron status", "logout", "whoami", "skill show", "skill status", "commands", "version", "preview ls",
    "team ls", "team add", "team rm",
  ]) {
    expect(validated.has(name), name).toBe(true)
  }
})
