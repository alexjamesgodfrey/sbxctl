/**
 * Secret providers: where a profile's sandbox provider gets its own credentials (core/secrets.ts),
 * and the two built-in ones. The `aws` and `op` CLIs are stood in for; nothing here reaches AWS,
 * 1Password or the real state folder.
 */
import { afterAll, describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { RunResult } from "../src/core/host.ts"
import type { SecretProvider } from "../src/core/secrets.ts"

// The state folder is a temp directory in every test (test/preload.ts).
const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-secrets-test-")))
const { STATE_DIR } = await import("../src/core/host.ts")
const { SbxError } = await import("../src/core/provider.ts")
const { describeSecret, forgetSecret, secretFields } = await import("../src/core/secrets.ts")
const { awsSecrets } = await import("../src/secrets/aws.ts")
const { onePassword } = await import("../src/secrets/onepassword.ts")
const { makeTransport } = await import("../src/providers/exe/client.ts")
const { modal } = await import("../src/providers/modal/index.ts")
const { exe } = await import("../src/providers/exe/index.ts")

afterAll(() => rmSync(TMP, { recursive: true, force: true }))

/** A CLI that answers each call with the next of `answers`, and remembers what it was asked. */
const cli = (...answers: Array<Partial<RunResult>>) => {
  const calls: string[] = []
  const run = async (command: string, args: ReadonlyArray<string>): Promise<RunResult> => {
    calls.push([command, ...args].join(" "))
    return { code: 0, stdout: "", stderr: "", ...answers[Math.min(calls.length, answers.length) - 1] }
  }
  return { calls, run }
}

/** A secret provider of a test's own, which counts how often it is asked. */
const counting = (secrets: Record<string, Record<string, string> | Error>): SecretProvider & { asked: string[] } => {
  const asked: string[] = []
  return {
    kind: "secrets", name: "test", description: "a test's own secrets", asked,
    read: async (name) => {
      asked.push(name)
      const found = secrets[name]
      if (!found) throw new Error("there is no such secret")
      if (found instanceof Error) throw found
      return found
    },
  }
}

const refused = async (promise: Promise<unknown>): Promise<string> => {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(SbxError)
    return (error as Error).message
  }
  throw new Error("expected it to be refused")
}

describe("a secret of a secret provider", () => {
  test("is read once per process, and gives the fields asked for", async () => {
    const from = counting({ "team/modal": { token_id: "ak-1", token_secret: "as-1", note: "ignored" } })
    const ref = { from, name: "team/modal" }
    expect(describeSecret(ref)).toBe("secret team/modal in a test's own secrets")
    const [first, second] = await Promise.all([secretFields(ref, "the Modal token", ["token_id", "token_secret"]), secretFields(ref, "the Modal token", ["token_id"])])
    expect(first).toMatchObject({ token_id: "ak-1", token_secret: "as-1" })
    expect(second.token_id).toBe("ak-1")
    expect(from.asked).toEqual(["team/modal"])
    // Until what it held is refused where it is used: then it is read again.
    forgetSecret(ref)
    await secretFields(ref, "the Modal token", ["token_id"])
    expect(from.asked).toEqual(["team/modal", "team/modal"])
  })

  test("says what it was for and what is missing, in words for the person", async () => {
    const from = counting({ half: { token_id: "ak-1", token_secret: "" }, locked: new Error("sign in first") })
    expect(await refused(secretFields({ from, name: "half" }, "the Modal token", ["token_id", "token_secret"]))).toBe(
      "secret half in a test's own secrets should hold the Modal token as token_id and token_secret; it has no token_secret",
    )
    expect(await refused(secretFields({ from, name: "locked" }, "the exe.dev key", ["ssh_key"]))).toBe("could not read the exe.dev key from secret locked in a test's own secrets: sign in first")
    expect(await refused(secretFields({ from, name: "gone" }, "the Modal token", ["token_id"]))).toBe("could not read the Modal token from secret gone in a test's own secrets: there is no such secret")
  })

  test("a failure isn't kept: signing in and asking again works in the same process", async () => {
    const secrets: Record<string, Record<string, string> | Error> = { key: new Error("sign in first") }
    const from = counting(secrets)
    await refused(secretFields({ from, name: "key" }, "the key", ["ssh_key"]))
    secrets.key = { ssh_key: "k" }
    expect((await secretFields({ from, name: "key" }, "the key", ["ssh_key"])).ssh_key).toBe("k")
    expect(from.asked).toEqual(["key", "key"])
  })
})

describe("AWS Secrets Manager", () => {
  test("a secret is a JSON object of fields, read with the aws CLI and the person's sign-in", async () => {
    const aws = cli({ stdout: '{"token_id": "ak-1", "token_secret": "as-1", "rotated": 3}\n' })
    const from = awsSecrets({ region: "eu-west-1", profile: "team" }, aws)
    expect(from).toMatchObject({ kind: "secrets", name: "aws", description: "AWS Secrets Manager (eu-west-1)" })
    // Fields are text; what isn't is left out.
    expect(await from.read("team/dev/modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(aws.calls).toEqual(["aws secretsmanager get-secret-value --secret-id team/dev/modal --query SecretString --output text --region eu-west-1 --profile team"])
    const plain = cli({ stdout: "{}" })
    await awsSecrets({}, plain).read("x")
    expect(plain.calls[0]).toEndWith("--region us-west-2")
    expect(awsSecrets().description).toBe("AWS Secrets Manager (us-west-2)")
  })

  test("says what to do when it can't be read", async () => {
    const message = (answer: Partial<RunResult>) => awsSecrets({}, cli(answer)).read("team/dev/modal").then(() => "read", (e: Error) => e.message)
    expect(await message({ code: 255, stderr: "\nUnable to locate credentials. You can configure credentials by running \"aws login\".\n" })).toBe(
      'Unable to locate credentials. You can configure credentials by running "aws login". Sign in to AWS with your default profile (`aws sso login`), or name the one you use: `sbx config aws-profile <yours>` (an AWS profile in ~/.aws/config)',
    )
    const named = await awsSecrets({ profile: "acme" }, cli({ code: 255, stderr: "expired" })).read("x").then(() => "read", (e: Error) => e.message)
    expect(named).toBe("expired. Sign in with the AWS profile acme (`aws sso login --profile acme`), or name the one you use: `sbx config aws-profile <yours>`")
    // A profile the aws CLI does not have is to be made, not signed in to.
    const gone = await awsSecrets({ profile: "acme" }, cli({ code: 255, stderr: "\nThe config profile (acme) could not be found\n" })).read("x").then(() => "read", (e: Error) => e.message)
    expect(gone).toBe("The config profile (acme) could not be found. The aws CLI on this machine has no profile called acme: make it (`aws configure sso --profile acme`), or name the one you sign in with: `sbx config aws-profile <yours>`")
    expect(await message({ code: -1, stderr: "Error: spawn aws ENOENT" })).toBe("it is read with the aws CLI, which didn't start (Error: spawn aws ENOENT)")
    expect(await message({ stdout: "not json" })).toBe('its value is not a JSON object of fields, like {"name": "value"}')
    expect(await message({ stdout: '["a"]' })).toBe('its value is not a JSON object of fields, like {"name": "value"}')
  })
})

describe("1Password", () => {
  const item = {
    id: "abc", title: "sbx-modal",
    fields: [
      { id: "notesPlain", type: "STRING", purpose: "NOTES", label: "notesPlain" },
      { id: "f0", section: { id: "old" }, type: "STRING", label: "token_id", value: "an earlier id" },
      { id: "f1", type: "STRING", label: "token_id", value: "ak-1" },
      { id: "f2", type: "CONCEALED", label: "token_secret", value: "as-1" },
      { id: "f3", section: { id: "old" }, type: "CONCEALED", label: "token_secret", value: "an earlier one" },
    ],
  }
  /** Asked every time: these tests are about what is asked and what is made of the answer. */
  const asking = { keepHours: 0 }

  test("a secret is an item, and its fields are the item's fields by their labels", async () => {
    const op = cli({ stdout: JSON.stringify(item) })
    const from = onePassword({ vault: "Engineering", account: "acme.1password.com", ...asking }, op)
    expect(from).toMatchObject({ kind: "secrets", name: "1password", description: "1Password (vault Engineering; asked every time)" })
    // Of two fields with one label, the one outside any section counts, wherever it comes; one
    // without a value is no field.
    expect(await from.read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(op.calls).toEqual(["op item get sbx-modal --format json --reveal --vault Engineering --account acme.1password.com"])
    const any = cli({ stdout: JSON.stringify(item) })
    await onePassword(asking, any).read("sbx-modal")
    expect(any.calls).toEqual(["op item get sbx-modal --format json --reveal"])
    expect(onePassword().description).toBe("1Password (any vault; kept on this machine for 12 h)")
    expect(() => onePassword({ keepHours: -1 })).toThrow("1password: keepHours is a number of hours, 0 or more, not -1")
  })

  test("an item of the kind SSH Key gives its private key as ssh_key, in the form ssh reads", async () => {
    const key = {
      id: "k", title: "sbx-exe", category: "SSH_KEY",
      fields: [
        { id: "public_key", type: "STRING", label: "public key", value: "ssh-ed25519 AAAA" },
        { id: "private_key", type: "SSHKEY", label: "private key", value: "-----BEGIN PRIVATE KEY-----\npkcs8\n-----END PRIVATE KEY-----\n", ssh_formats: { openssh: { reference: "op://v/i/private key?ssh-format=openssh", value: "-----BEGIN OPENSSH PRIVATE KEY-----\nopenssh\n-----END OPENSSH PRIVATE KEY-----\n" } } },
      ],
    }
    const read = await onePassword(asking, cli({ stdout: JSON.stringify(key) })).read("sbx-exe")
    expect(read.ssh_key).toBe("-----BEGIN OPENSSH PRIVATE KEY-----\nopenssh\n-----END OPENSSH PRIVATE KEY-----\n")
    expect(read["private key"]).toBe(read.ssh_key!)
    // A field called ssh_key is the one asked for, where an item has both.
    const both = { ...key, fields: [...key.fields, { id: "x", type: "CONCEALED", label: "ssh_key", value: "its own" }] }
    expect((await onePassword(asking, cli({ stdout: JSON.stringify(both) })).read("sbx-exe")).ssh_key).toBe("its own")
    // Only that kind of item: another's "private key" is a field like any other.
    const note = { ...key, category: "SECURE_NOTE" }
    expect((await onePassword(asking, cli({ stdout: JSON.stringify(note) })).read("sbx-exe")).ssh_key).toBeUndefined()
  })

  test("an op from before concealed values were hidden is asked without --reveal", async () => {
    const op = cli({ code: 1, stderr: "[ERROR] 2026/01/01 10:00:00 unknown flag: --reveal" }, { stdout: JSON.stringify(item) })
    expect(await onePassword({ vault: "Engineering", ...asking }, op).read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(op.calls).toEqual(["op item get sbx-modal --format json --reveal --vault Engineering", "op item get sbx-modal --format json --vault Engineering"])
  })

  test("a service account's token says which account it is: op is not told as well", async () => {
    const before = process.env.OP_SERVICE_ACCOUNT_TOKEN
    process.env.OP_SERVICE_ACCOUNT_TOKEN = "ops_test"
    try {
      const op = cli({ stdout: JSON.stringify(item) })
      await onePassword({ vault: "Engineering", account: "acme.1password.com", ...asking }, op).read("sbx-modal")
      expect(op.calls).toEqual(["op item get sbx-modal --format json --reveal --vault Engineering"])
    } finally {
      if (before === undefined) delete process.env.OP_SERVICE_ACCOUNT_TOKEN
      else process.env.OP_SERVICE_ACCOUNT_TOKEN = before
    }
  })

  test("says what to do when it can't be read, by what is wrong", async () => {
    // Each on a machine of its own, with a person at the terminal: what one left unanswered is not the next one's.
    let machines = 0
    const message = (answer: Partial<RunResult>, name = "sbx-modal") =>
      onePassword(asking, { ...cli(answer), keptIn: join(TMP, `says-${++machines}`), attended: () => true }).read(name).then(() => "read", (e: Error) => e.message)
    // 1Password answered, and has no such item: nothing about signing in.
    expect(await message({ code: 1, stderr: '[ERROR] 2026/01/01 10:00:00 "sbx-modal" isn\'t an item. Specify the item with its UUID, name, or domain.\n' })).toBe(
      '"sbx-modal" isn\'t an item. Specify the item with its UUID, name, or domain. Check the item\'s title, and the vault and account in [secrets]',
    )
    expect(await message({ code: 1, stderr: '[ERROR] 2026/01/01 10:00:00 More than one item matches "sbx-modal". Try again and specify the item by its ID:\n\t* for the item "sbx-modal" in vault Private: abc\n' })).toBe(
      'More than one item matches "sbx-modal". Try again and specify the item by its ID. Say which vault ([secrets] vault), or name the item by its id (in the app: Copy Item UUID)',
    )
    expect(await message({ code: -1, stderr: "Error: spawn op ENOENT" })).toBe(
      "it is read with 1Password's CLI, op, which didn't start (Error: spawn op ENOENT): https://developer.1password.com/docs/cli/get-started",
    )
    // Stopped for taking too long is not "didn't start": someone was asked and didn't answer.
    expect(await message({ code: -1, stderr: "", timedOut: true })).toBe("1Password did not answer within two minutes: is the app locked, or waiting for you to approve?")
    expect(await message({ stdout: "welcome to op" })).toBe("op did not answer with the item as JSON")
    // As op 2.43 says it when the app's integration is off: its first line is what is wrong.
    expect(await message({ code: 1, stderr: "No accounts configured for use with 1Password CLI.\n\n - Turn on the 1Password desktop app integration to sign in with the accounts you've added to the app: https://www.1password.dev/cli/app-integration/ for details.\n" })).toStartWith(
      "No accounts configured for use with 1Password CLI. In the 1Password app, turn on Settings > Developer",
    )
    // A reference names one field of an item, not an item: refused before anyone is asked.
    const op = cli({ stdout: JSON.stringify(item) })
    expect(await onePassword(asking, op).read("op://Engineering/sbx-modal").then(() => "read", (e: Error) => e.message)).toBe(
      "name the item by its title or id, and its vault with [secrets] vault, not by an op:// reference",
    )
    expect(op.calls).toEqual([])
  })
})

describe("1Password asks a person to approve, so what was read is kept", () => {
  const item = { fields: [{ label: "token_id", value: "ak-1" }, { label: "token_secret", value: "as-1" }] }
  let folders = 0
  /** A machine of its own: where things are kept, its clock, and its op. */
  const machine = (...answers: Array<Partial<RunResult>>) => {
    const keptIn = join(TMP, `kept-${++folders}`)
    const clock = { now: Date.parse("2026-12-04T09:00:00Z") }
    const op = cli(...(answers.length ? answers : [{ stdout: JSON.stringify(item) }]))
    /** Whether the command has a terminal, and so a person at it. */
    const at = { terminal: false }
    const provider = (options: Parameters<typeof onePassword>[0] = {}) => onePassword({ vault: "Engineering", ...options }, { ...op, keptIn, now: () => clock.now, attended: () => at.terminal })
    const files = () => (existsSync(keptIn) ? readdirSync(keptIn) : [])
    return { keptIn, clock, op, provider, files, at }
  }
  const HOUR = 3600_000

  test("the next command, a background one too, reads what the first one was given", async () => {
    const m = machine()
    expect(await m.provider().read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    // Another process later that day: a provider made anew, and nobody is asked.
    m.clock.now += 11 * HOUR
    expect(await m.provider().read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(m.op.calls).toHaveLength(1)
    // In a file of sbx's own that only the person can read.
    expect(m.files()).toHaveLength(1)
    expect(statSync(join(m.keptIn, m.files()[0]!)).mode & 0o777).toBe(0o600)
    expect(statSync(m.keptIn).mode & 0o777).toBe(0o700)
  })

  test("after the hours it is kept for, 1Password is asked again", async () => {
    const m = machine()
    await m.provider().read("sbx-modal")
    m.clock.now += 12 * HOUR + 1
    await m.provider().read("sbx-modal")
    expect(m.op.calls).toHaveLength(2)
    // A shorter time of a person's own choosing.
    await m.provider({ keepHours: 1 }).read("other")
    m.clock.now += HOUR + 1
    await m.provider({ keepHours: 1 }).read("other")
    expect(m.op.calls).toHaveLength(4)
  })

  test("refused where it is used, it is forgotten and read anew", async () => {
    const m = machine()
    const from = m.provider()
    const ref = { from, name: "sbx-modal" }
    await secretFields(ref, "the Modal token", ["token_id", "token_secret"])
    expect(m.files()).toHaveLength(1)
    // What Modal does with a token it refuses.
    forgetSecret(ref)
    expect(m.files()).toHaveLength(0)
    await secretFields(ref, "the Modal token", ["token_id", "token_secret"])
    expect(m.op.calls).toHaveLength(2)
  })

  test("a secret found lacking a field is not kept that way: put right, it is read as it is", async () => {
    const m = machine({ stdout: JSON.stringify({ fields: [{ label: "token_id", value: "ak-1" }] }) }, { stdout: JSON.stringify(item) })
    const ref = { from: m.provider(), name: "sbx-modal" }
    expect(await refused(secretFields(ref, "the Modal token", ["token_id", "token_secret"]))).toContain("it has no token_secret")
    expect(m.files()).toHaveLength(0)
    expect((await secretFields(ref, "the Modal token", ["token_id", "token_secret"])).token_secret).toBe("as-1")
  })

  test("keepHours 0: nothing is kept, what was kept before goes, and 1Password is asked every time", async () => {
    const m = machine()
    await m.provider().read("sbx-modal")
    expect(m.files()).toHaveLength(1)
    await m.provider({ keepHours: 0 }).read("sbx-modal")
    expect(m.files()).toHaveLength(0)
    await m.provider({ keepHours: 0 }).read("sbx-modal")
    expect(m.op.calls).toHaveLength(3)
  })

  test("the same title in another vault or account is another secret", async () => {
    const m = machine()
    await m.provider().read("sbx-modal")
    await m.provider({ vault: "Private" }).read("sbx-modal")
    await m.provider({ account: "other.1password.com" }).read("sbx-modal")
    expect(m.op.calls).toHaveLength(3)
    expect(m.files()).toHaveLength(3)
  })

  test("a read that failed keeps nothing", async () => {
    const m = machine({ code: 1, stderr: '[ERROR] 2026/01/01 10:00:00 "sbx-modal" isn\'t an item. Specify the item with its UUID, name, or domain.' }, { stdout: JSON.stringify(item) })
    expect(await m.provider().read("sbx-modal").then(() => "read", (e: Error) => e.message)).toContain("isn't an item")
    expect(m.files()).toHaveLength(0)
    // Nor is the background kept from asking: 1Password answered, the item was what was wrong.
    expect(await m.provider().read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(m.op.calls).toHaveLength(2)
  })

  test("a prompt nobody approved is not followed by another from the background", async () => {
    // As op 2.43 says it when the Touch ID prompt runs out with nobody there.
    const unanswered = { code: 1, stderr: "[ERROR] 2026/12/04 15:44:10 error initializing client: authorization timeout" }
    const m = machine(unanswered, { stdout: JSON.stringify(item) })
    const read = () => m.provider().read("sbx-modal").then(() => "read", (e: Error) => e.message)
    // An app's connection in the night: it asks, and nobody is there.
    expect(await read()).toBe("error initializing client: authorization timeout. 1Password asked you to approve and got no yes: run it again, and approve when it asks")
    // Its next tries, every few minutes, put nothing on the screen.
    m.clock.now += 5 * 60_000
    expect(await read()).toBe(
      "1Password asked for approval earlier and nobody gave it, so nothing in the background asks again for now. Run an sbx command in a terminal (`sbx doctor`) and approve there",
    )
    m.clock.now += 5 * 60_000
    await read()
    expect(m.op.calls).toHaveLength(1)
    // A person at a terminal is asked, whatever happened before; once they approve, everything works again.
    m.at.terminal = true
    expect(await read()).toBe("read")
    m.at.terminal = false
    expect(await read()).toBe("read")
    expect(m.op.calls).toHaveLength(2)
    expect(m.files()).toHaveLength(1)
  })

  test("the background asks once more after twelve hours, and a read that was only slow counts as unanswered too", async () => {
    const m = machine({ code: -1, stderr: "", timedOut: true }, { code: 1, stderr: "[ERROR] 2026/12/04 15:44:10 authorization prompt dismissed, please try again" }, { stdout: JSON.stringify(item) })
    const read = () => m.provider({ keepHours: 0 }).read("sbx-modal").then(() => "read", (e: Error) => e.message)
    expect(await read()).toStartWith("1Password did not answer within two minutes")
    expect(await read()).toStartWith("1Password asked for approval earlier")
    m.clock.now += 12 * HOUR + 1
    // Asked again, and someone says no: quiet again.
    expect(await read()).toStartWith("authorization prompt dismissed, please try again. 1Password asked you to approve and got no yes")
    expect(await read()).toStartWith("1Password asked for approval earlier")
    expect(m.op.calls).toHaveLength(2)
    m.clock.now += 12 * HOUR + 1
    expect(await read()).toBe("read")
  })
})

describe("what the sandbox providers make of a secret", () => {
  test("Modal names where its token comes from, however that was written", () => {
    const from = counting({})
    expect(modal({ secret: { from, name: "team/dev/modal" }, workspace: "acme" })).toMatchObject({ description: "Modal acme/dev", credentials: "secret team/dev/modal in a test's own secrets" })
    expect(modal({ secret: { from, name: "team/dev/modal" } }).description).toBe("Modal team/dev/modal/dev")
    expect(modal({ profile: "work" }).credentials).toBe("profile work in ~/.modal.toml")
    // As it was written before secret providers.
    expect(modal({ awsSecret: { id: "team/dev/modal", region: "eu-west-1" } }).credentials).toBe("secret team/dev/modal in AWS Secrets Manager (eu-west-1)")
    expect(() => modal({})).toThrow("modal: needs a profile in ~/.modal.toml, or a secret that holds the token")
    // Nothing is read to describe a profile.
    expect(from.asked).toEqual([])
  })

  test("exe.dev keeps the secret's key in a file of its own, read again once a day", async () => {
    const dir = mkdtempSync(join(TMP, "key-"))
    expect(spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "id")]).status).toBe(0)
    const key = readFileSync(join(dir, "id"), "utf8")
    const from = counting({ "team/exe": { ssh_key: key.trimEnd() }, "not-a-key": { ssh_key: "hello" } })
    expect(exe({ secret: { from, name: "team/exe" } })).toMatchObject({ description: "exe.dev (sbx)", credentials: "secret team/exe in a test's own secrets" })
    expect(exe({ awsSecret: { id: "team/exe" } }).credentials).toBe("secret team/exe in AWS Secrets Manager (us-west-2)")
    expect(exe({ sshKey: "~/.ssh/exe" }).credentials).toBe("key ~/.ssh/exe")
    expect(() => exe()).toThrow("exe: needs a key of your exe.dev account")

    // A token signed with the account's key: the key was read from the secret to do it.
    const keys = () => (existsSync(join(STATE_DIR, "exe")) ? readdirSync(join(STATE_DIR, "exe")).filter((file) => file.startsWith("key-")) : [])
    const before = keys()
    const token = await makeTransport({ secret: { from, name: "team/exe" } }).sign({ exp: 123456, cmds: ["ls"] })
    expect(token).toStartWith("exe0.")
    const kept = keys().filter((file) => !before.includes(file))
    expect(kept).toHaveLength(1)
    const path = join(STATE_DIR, "exe", kept[0]!)
    expect(readFileSync(path, "utf8")).toBe(key)
    expect(statSync(path).mode & 0o777).toBe(0o600)
    // Another command the same day uses the file and asks nobody.
    await makeTransport({ secret: { from, name: "team/exe" } }).sign({ exp: 123456, cmds: ["ls"] })
    expect(from.asked).toEqual(["team/exe"])

    const wrong = await makeTransport({ secret: { from, name: "not-a-key" } }).sign({ exp: 1 }).then(() => "signed", (e: Error) => e.message)
    expect(wrong).toBe('secret not-a-key in a test\'s own secrets should hold a private key as ssh_key, with its lines as they are (in 1Password: an item of the kind "SSH Key")')
    expect(existsSync(path)).toBe(true)
  })

  test("a key keeps its lines: Windows line ends are put right, and one squeezed into a line is refused", async () => {
    const dir = mkdtempSync(join(TMP, "key-"))
    expect(spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "id")]).status).toBe(0)
    const key = readFileSync(join(dir, "id"), "utf8")
    const from = counting({ windows: { ssh_key: key.replaceAll("\n", "\r\n") }, "one-line": { ssh_key: key.replaceAll("\n", " ") } })
    const keys = () => (existsSync(join(STATE_DIR, "exe")) ? readdirSync(join(STATE_DIR, "exe")).filter((file) => file.startsWith("key-")) : [])
    const before = keys()
    expect(await makeTransport({ secret: { from, name: "windows" } }).sign({ exp: 123456, cmds: ["ls"] })).toStartWith("exe0.")
    expect(readFileSync(join(STATE_DIR, "exe", keys().filter((file) => !before.includes(file))[0]!), "utf8")).toBe(key)
    // What a one-line text field makes of a key: said so, and not remembered that way.
    const squeezed = await makeTransport({ secret: { from, name: "one-line" } }).sign({ exp: 1 }).then(() => "signed", (e: Error) => e.message)
    expect(squeezed).toContain('with its lines as they are (in 1Password: an item of the kind "SSH Key")')
    await makeTransport({ secret: { from, name: "one-line" } }).sign({ exp: 1 }).catch(() => {})
    expect(from.asked.filter((name) => name === "one-line")).toHaveLength(2)
  })
})
