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
      'Unable to locate credentials. You can configure credentials by running "aws login". Sign in to AWS first (aws login, SSO or AWS_PROFILE)',
    )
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
      { id: "f1", type: "STRING", label: "token_id", value: "ak-1" },
      { id: "f2", type: "CONCEALED", label: "token_secret", value: "as-1" },
      { id: "f3", section: { id: "old" }, type: "CONCEALED", label: "token_secret", value: "an earlier one" },
    ],
  }

  test("a secret is an item, and its fields are the item's fields by their labels", async () => {
    const op = cli({ stdout: JSON.stringify(item) })
    const from = onePassword({ vault: "Engineering", account: "acme.1password.com" }, op)
    expect(from).toMatchObject({ kind: "secrets", name: "1password", description: "1Password (vault Engineering)" })
    // The first field of a label counts; one without a value is no field.
    expect(await from.read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(op.calls).toEqual(["op item get sbx-modal --format json --reveal --vault Engineering --account acme.1password.com"])
    const any = cli({ stdout: JSON.stringify(item) })
    await onePassword({}, any).read("sbx-modal")
    expect(any.calls).toEqual(["op item get sbx-modal --format json --reveal"])
    expect(onePassword().description).toBe("1Password (any vault)")
  })

  test("an op from before concealed values were hidden is asked without --reveal", async () => {
    const op = cli({ code: 1, stderr: "[ERROR] 2026/01/01 10:00:00 unknown flag: --reveal" }, { stdout: JSON.stringify(item) })
    expect(await onePassword({ vault: "Engineering" }, op).read("sbx-modal")).toEqual({ token_id: "ak-1", token_secret: "as-1" })
    expect(op.calls).toEqual(["op item get sbx-modal --format json --reveal --vault Engineering", "op item get sbx-modal --format json --vault Engineering"])
  })

  test("says what to do when it can't be read", async () => {
    const message = (answer: Partial<RunResult>) => onePassword({}, cli(answer)).read("sbx-modal").then(() => "read", (e: Error) => e.message)
    expect(await message({ code: 1, stderr: '[ERROR] 2026/01/01 10:00:00 "sbx-modal" isn\'t an item. Specify the item with its UUID, name, or domain.\n' })).toBe(
      '"sbx-modal" isn\'t an item. Specify the item with its UUID, name, or domain. In the 1Password app, turn on Settings > Developer > "Integrate with 1Password CLI" and unlock it; without the app, set OP_SERVICE_ACCOUNT_TOKEN',
    )
    expect(await message({ code: -1, stderr: "Error: spawn op ENOENT" })).toBe(
      "it is read with 1Password's CLI, op, which didn't start (Error: spawn op ENOENT): https://developer.1password.com/docs/cli/get-started",
    )
    expect(await message({ stdout: "welcome to op" })).toBe("op did not answer with the item as JSON")
    // As op 2.43 says it when the app's integration is off: its first line is what is wrong.
    expect(await message({ code: 1, stderr: "No accounts configured for use with 1Password CLI.\n\n - Turn on the 1Password desktop app integration to sign in with the accounts you've added to the app: https://www.1password.dev/cli/app-integration/ for details.\n" })).toStartWith(
      "No accounts configured for use with 1Password CLI. In the 1Password app, turn on Settings > Developer",
    )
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
    expect(wrong).toBe("secret not-a-key in a test's own secrets should hold a private key as ssh_key")
    expect(existsSync(path)).toBe(true)
  })
})
