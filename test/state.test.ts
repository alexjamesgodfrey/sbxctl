/**
 * State providers (src/state): where a shared profile keeps its sandboxes. Each is tried against a
 * stand-in for its service that behaves as the real one does where sbx depends on it: a write
 * that happens only when the key is absent, reads that see every write before them, lists that
 * come in pages. Cloudflare's stand-in runs the SQL it is sent in a real SQLite database.
 */
import { Database } from "bun:sqlite"
import { describe, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { SecretProvider } from "../src/core/secrets.ts"
import type { StateProvider } from "../src/core/state-provider.ts"
import { exportAwsCredentials, fetchImdsCredentials } from "../src/core/aws-sigv4.ts"
import { Store } from "../src/core/state.ts"
import { awsState, type AwsStateOverrides } from "../src/state/aws.ts"
import { cloudflareState } from "../src/state/cloudflare.ts"
import { fileState } from "../src/state/file.ts"

const TMP = realpathSync(mkdtempSync(join(tmpdir(), "sbx-state-test-")))
process.env.SBX_CONFIG_DIR = join(TMP, "config")
process.env.SBX_STATE_DIR = join(TMP, "state")
mkdirSync(join(TMP, "config"), { recursive: true })

/** What every state provider has to do, whatever keeps it. */
const behaves = async (state: StateProvider) => {
  expect(await state.get("lock/api")).toBeNull()
  expect(await state.put("lock/api", "alice", { ifAbsent: true })).toBe(true)
  expect(await state.put("lock/api", "bob", { ifAbsent: true })).toBe(false)
  expect(await state.get("lock/api")).toBe("alice")
  await state.put("sandbox/api", '{"rev":1}')
  await state.put("sandbox/api", '{"rev":2}')
  await state.put("sandbox/web", "x".repeat(5000))
  await state.put("gone/old", "{}")
  expect(await state.get("sandbox/api")).toBe('{"rev":2}')
  expect((await state.list("sandbox/")).map((e) => e.key).sort()).toEqual(["sandbox/api", "sandbox/web"])
  expect((await state.list("")).length).toBe(4)
  await state.delete("lock/api")
  await state.delete("lock/never-there")
  expect(await state.get("lock/api")).toBeNull()
  expect(await state.put("lock/api", "bob", { ifAbsent: true })).toBe(true)
  // Compare and swap: only over exactly what was read, and never where nothing is.
  expect(await state.put("sandbox/api", '{"rev":3}', { ifValueEquals: '{"rev":1}' })).toBe(false)
  expect(await state.put("sandbox/api", '{"rev":2,"at":1}', { ifValueEquals: '{"rev":2}' })).toBe(true)
  expect(await state.get("sandbox/api")).toBe('{"rev":2,"at":1}')
  await state.put("sandbox/api", '{"rev":2}')
  expect(await state.put("sandbox/never-there", "x", { ifValueEquals: "x" })).toBe(false)
  expect(await state.get("sandbox/never-there")).toBeNull()
}

// ---------------------------------------------------------------- AWS: a DynamoDB table

const fakeDynamo = (options: { pageSize?: number } = {}) => {
  const tables = new Map<string, Map<string, string>>()
  const calls: Array<{ action: string; headers: Record<string, string>; body: any }> = []
  const answer = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) })
  const fail = (type: string, message: string) => answer(400, { __type: `com.amazonaws.dynamodb.v20120810#${type}`, message })
  const fetch = async (url: string, init: { method: string; headers: Record<string, string>; body: string }) => {
    const action = init.headers["x-amz-target"]!.replace("DynamoDB_20120810.", "")
    const body = JSON.parse(init.body)
    calls.push({ action, headers: init.headers, body })
    expect(url).toBe("https://dynamodb.eu-west-1.amazonaws.com/")
    if (action === "CreateTable") {
      tables.set(body.TableName, new Map())
      return answer(200, { TableDescription: { TableStatus: "CREATING" } })
    }
    const tableName = body.TableName ?? body.TransactItems?.[0]?.Put?.TableName ?? body.TransactItems?.[0]?.Delete?.TableName ?? body.TransactItems?.[0]?.ConditionCheck?.TableName
    const table = tables.get(tableName)
    if (!table) return fail("ResourceNotFoundException", "Requested resource not found")
    switch (action) {
      case "DescribeTable":
        return answer(200, { Table: { TableStatus: "ACTIVE", KeySchema: [{ AttributeName: "k", KeyType: "HASH" }] } })
      case "GetItem": {
        const value = table.get(body.Key.k.S)
        return answer(200, value === undefined ? {} : { Item: { k: { S: body.Key.k.S }, v: { S: value } } })
      }
      case "PutItem":
        if (body.ConditionExpression === "attribute_not_exists(k)" && table.has(body.Item.k.S)) return fail("ConditionalCheckFailedException", "The conditional request failed")
        if (body.ConditionExpression === "v = :expected" && table.get(body.Item.k.S) !== body.ExpressionAttributeValues[":expected"].S) return fail("ConditionalCheckFailedException", "The conditional request failed")
        table.set(body.Item.k.S, body.Item.v.S)
        return answer(200, {})
      case "DeleteItem":
        table.delete(body.Key.k.S)
        return answer(200, {})
      case "TransactWriteItems": {
        const reasons: Array<{ Code: string; Message?: string }> = []
        let cancelled = false
        for (const item of body.TransactItems as Array<Record<string, any>>) {
          if (item.ConditionCheck) {
            const same = table.get(item.ConditionCheck.Key.k.S) === item.ConditionCheck.ExpressionAttributeValues[":expected"].S
            cancelled ||= !same
            reasons.push({ Code: same ? "None" : "ConditionalCheckFailed" })
          } else if (item.Put) {
            if (item.Put.ConditionExpression === "attribute_not_exists(k)" && table.has(item.Put.Item.k.S)) {
              cancelled = true
              reasons.push({ Code: "ConditionalCheckFailed", Message: "The conditional request failed" })
            } else {
              reasons.push({ Code: "None" })
            }
          } else if (item.Delete) {
            const expected = item.Delete.ExpressionAttributeValues?.[":expected"]?.S
            const cur = table.get(item.Delete.Key.k.S)
            if (item.Delete.ConditionExpression === "v = :expected" && cur !== expected) {
              cancelled = true
              reasons.push({ Code: "ConditionalCheckFailed", Message: "The conditional request failed" })
            } else {
              reasons.push({ Code: "None" })
            }
          }
        }
        if (cancelled) {
          return answer(400, {
            __type: "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            message: "Transaction cancelled",
            CancellationReasons: reasons,
          })
        }
        for (const item of body.TransactItems as Array<Record<string, any>>) {
          if (item.Put) table.set(item.Put.Item.k.S, item.Put.Item.v.S)
          else if (item.Delete) table.delete(item.Delete.Key.k.S)
        }
        return answer(200, {})
      }
      case "Scan": {
        const keys = [...table.keys()].sort()
        const from = body.ExclusiveStartKey ? keys.indexOf(body.ExclusiveStartKey.k.S) + 1 : 0
        const page = keys.slice(from, from + (options.pageSize ?? 100))
        const prefix = body.ExpressionAttributeValues?.[":p"]?.S ?? ""
        return answer(200, {
          Items: page.filter((k) => k.startsWith(prefix)).map((k) => ({ k: { S: k }, v: { S: table.get(k)! } })),
          ...(from + page.length < keys.length ? { LastEvaluatedKey: { k: { S: page.at(-1)! } } } : {}),
        })
      }
    }
    return fail("UnknownOperationException", action)
  }
  return { tables, calls, fetch }
}

const signedIn = { AccessKeyId: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session", Expiration: "2099-01-01T00:00:00Z" }

describe("aws: a DynamoDB table", () => {
  test("keeps what it is given as every state provider must, with one sign-in per command", async () => {
    const dynamo = fakeDynamo({ pageSize: 1 })
    const runs: string[][] = []
    const state = awsState(
      { table: "team-sbx", region: "eu-west-1", profile: "work" },
      { fetch: dynamo.fetch, run: async (command, args) => (runs.push([command, ...args]), { code: 0, stdout: JSON.stringify(signedIn), stderr: "" }) },
    )
    expect(state.description).toBe("DynamoDB table team-sbx (eu-west-1)")
    expect(await state.setup()).toEqual({ made: true, said: "made DynamoDB table team-sbx (eu-west-1)" })
    expect(await state.setup()).toEqual({ made: false, said: "DynamoDB table team-sbx (eu-west-1) is there already" })
    await behaves(state)
    expect(runs).toEqual([["aws", "configure", "export-credentials", "--format", "process", "--profile", "work"]])
    const call = dynamo.calls.find((c) => c.action === "GetItem")!
    expect(call.body.ConsistentRead).toBe(true)
    expect(call.headers["x-amz-security-token"]).toBe("session")
    expect(call.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/eu-west-1\/dynamodb\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=[0-9a-f]{64}$/)
    expect(dynamo.calls.find((c) => c.action === "CreateTable")!.body).toMatchObject({ BillingMode: "PAY_PER_REQUEST", KeySchema: [{ AttributeName: "k", KeyType: "HASH" }] })
  })

  test("signs as AWS does (Signature Version 4)", async () => {
    // Worked out independently of the code under test, from the steps AWS documents.
    const { createHash, createHmac } = await import("node:crypto")
    let seen: Record<string, string> = {}
    const state = awsState(
      { region: "eu-west-1" },
      {
        now: () => new Date("2026-12-05T10:20:30.456Z"),
        run: async () => ({ code: 0, stdout: JSON.stringify({ AccessKeyId: "AKID", SecretAccessKey: "s3cret" }), stderr: "" }),
        fetch: async (_url, init) => ((seen = init.headers), { status: 200, text: async () => "{}" }),
      },
    )
    await state.get("x")
    const body = JSON.stringify({ TableName: "sbx-state", Key: { k: { S: "x" } }, ConsistentRead: true })
    const hash = (s: string) => createHash("sha256").update(s).digest("hex")
    const canonical = `POST\n/\n\ncontent-type:application/x-amz-json-1.0\nhost:dynamodb.eu-west-1.amazonaws.com\nx-amz-date:20261205T102030Z\nx-amz-target:DynamoDB_20120810.GetItem\n\ncontent-type;host;x-amz-date;x-amz-target\n${hash(body)}`
    const toSign = `AWS4-HMAC-SHA256\n20261205T102030Z\n20261205/eu-west-1/dynamodb/aws4_request\n${hash(canonical)}`
    let key: Buffer = createHmac("sha256", "AWS4s3cret").update("20261205").digest()
    for (const part of ["eu-west-1", "dynamodb", "aws4_request"]) key = createHmac("sha256", key).update(part).digest()
    expect(seen.authorization).toBe(`AWS4-HMAC-SHA256 Credential=AKID/20261205/eu-west-1/dynamodb/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=${createHmac("sha256", key).update(toSign).digest("hex")}`)
  })

  test("says what to do: no table yet, no sign-in, no aws CLI", async () => {
    const dynamo = fakeDynamo()
    const ok = async () => ({ code: 0, stdout: JSON.stringify(signedIn), stderr: "" })
    await expect(awsState({ region: "eu-west-1" }, { fetch: dynamo.fetch, run: ok }).get("x")).rejects.toThrow("there is no table sbx-state in eu-west-1. Make it once, as someone allowed to: sbx state setup")
    const out = awsState({ region: "eu-west-1" }, { fetch: dynamo.fetch, run: async () => ({ code: 255, stdout: "", stderr: "Error loading SSO Token: Token for work does not exist" }) })
    await expect(out.get("x")).rejects.toThrow("Error loading SSO Token: Token for work does not exist. Sign in to AWS with your default profile")
    const none = awsState({ region: "eu-west-1" }, { fetch: dynamo.fetch, run: async () => ({ code: -1, stdout: "", stderr: "spawn aws ENOENT" }) })
    await expect(none.get("x")).rejects.toThrow("it is reached with your AWS sign-in, through the aws CLI, which didn't start (spawn aws ENOENT)")
  })

  test("those that read the whole table at the same time share a read, which has every write made before they asked", async () => {
    const dynamo = fakeDynamo()
    dynamo.tables.set("sbx-state", new Map([["sandbox/a", "1"]]))
    const ok = async () => ({ code: 0, stdout: JSON.stringify(signedIn), stderr: "" })
    let hold: Promise<void> | undefined
    const reads: NonNullable<AwsStateOverrides["reads"]> = new Map()
    const of = (profile?: string) =>
      awsState({ region: "eu-west-1", ...(profile ? { profile } : {}) }, {
        run: ok,
        reads,
        fetch: async (url, init) => {
          // What is there is read first, and only the answer is late.
          const answer = await dynamo.fetch(url, init)
          if (init.headers["x-amz-target"]?.endsWith(".Scan")) await hold
          return answer
        },
      })
    const scans = () => dynamo.calls.filter((c) => c.action === "Scan").length
    let let_go = () => {}
    hold = new Promise((ready) => (let_go = ready))
    // One provider for each profile, all with one table.
    const [one, two, three] = [of(), of(), of()]
    const first = one.list("")
    while (scans() < 1) await Bun.sleep(1)
    await two.put("sandbox/b", "2")
    const later = [two.list(""), three.list(""), one.list("")]
    const other = of("other").list("")
    while (scans() < 2) await Bun.sleep(1)
    let_go()
    expect((await first).map((e) => e.key)).toEqual(["sandbox/a"])
    const lists = await Promise.all(later)
    for (const list of lists) expect(list.map((e) => e.key).sort()).toEqual(["sandbox/a", "sandbox/b"])
    expect(lists[0]).not.toBe(lists[1])
    await other
    // The first, one for the three that asked after the write, and the other sign-in's own.
    expect(scans()).toBe(3)
    // Nothing is kept: the next one reads again. A part of the table is read by itself.
    await one.list("")
    await one.list("sandbox/")
    expect(scans()).toBe(5)

    // One that fails is not handed to who asks later.
    const breaks = awsState({ region: "eu-west-1" }, { run: ok, reads: new Map(), fetch: ((n) => async (url, init) => (n++ ? dynamo.fetch(url, init) : { status: 400, text: async () => '{"__type":"ValidationException","message":"no"}' }))(0) })
    const failed = breaks.list("")
    const next = breaks.list("")
    await expect(failed).rejects.toThrow("ValidationException: no")
    expect(await next).toHaveLength(2)
  })

  test("asks for credentials again shortly before they run out", async () => {
    const dynamo = fakeDynamo()
    dynamo.tables.set("sbx-state", new Map())
    let now = new Date("2026-12-05T10:00:00Z")
    let asked = 0
    const state = awsState(
      { region: "eu-west-1" },
      { fetch: dynamo.fetch, now: () => now, run: async () => (asked++, { code: 0, stdout: JSON.stringify({ ...signedIn, Expiration: "2026-12-05T11:00:00Z" }), stderr: "" }) },
    )
    await state.get("a")
    await state.get("b")
    expect(asked).toBe(1)
    now = new Date("2026-12-05T10:59:30Z")
    await state.get("c")
    expect(asked).toBe(2)
  })

  test("transactWrite sends TransactWriteItems and returns false on ConditionalCheckFailed cancellation", async () => {
    const dynamo = fakeDynamo()
    dynamo.tables.set("sbx-state", new Map([["lock/api", '{"id":"l1"}'], ["gone/api", "{}"]]))
    const state = awsState(
      { region: "eu-west-1" },
      { fetch: dynamo.fetch, run: async () => ({ code: 0, stdout: JSON.stringify(signedIn), stderr: "" }) },
    )

    const ok = await state.transactWrite!([
      { op: "put", key: "sandbox/api", value: '{"rev":1}' },
      { op: "delete", key: "gone/api" },
      { op: "delete", key: "lock/api", ifValueEquals: '{"id":"l1"}' },
    ])
    expect(ok).toBe(true)
    expect(dynamo.tables.get("sbx-state")!.get("sandbox/api")).toBe('{"rev":1}')
    expect(dynamo.tables.get("sbx-state")!.has("gone/api")).toBe(false)
    expect(dynamo.tables.get("sbx-state")!.has("lock/api")).toBe(false)

    const call = dynamo.calls.find((c) => c.action === "TransactWriteItems")!
    expect(call.body.TransactItems).toEqual([
      { Put: { TableName: "sbx-state", Item: { k: { S: "sandbox/api" }, v: { S: '{"rev":1}' } } } },
      { Delete: { TableName: "sbx-state", Key: { k: { S: "gone/api" } } } },
      { Delete: { TableName: "sbx-state", Key: { k: { S: "lock/api" } }, ConditionExpression: "v = :expected", ExpressionAttributeValues: { ":expected": { S: '{"id":"l1"}' } } } },
    ])

    // Conditional lock mismatch -> returns false cleanly without writing sandbox/api
    dynamo.tables.get("sbx-state")!.set("lock/api", '{"id":"stolen"}')
    const conflict = await state.transactWrite!([
      { op: "put", key: "sandbox/api", value: '{"rev":2}' },
      { op: "delete", key: "lock/api", ifValueEquals: '{"id":"l1"}' },
    ])
    expect(conflict).toBe(false)
    expect(dynamo.tables.get("sbx-state")!.get("sandbox/api")).toBe('{"rev":1}')
    expect(dynamo.tables.get("sbx-state")!.get("lock/api")).toBe('{"id":"stolen"}')

    // Non-ConditionalCheckFailed TransactionCanceledException still throws
    const errState = awsState(
      { region: "eu-west-1" },
      {
        run: async () => ({ code: 0, stdout: JSON.stringify(signedIn), stderr: "" }),
        fetch: async () => ({
          status: 400,
          text: async () =>
            JSON.stringify({
              __type: "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
              message: "Transaction cancelled due to conflict",
              CancellationReasons: [{ Code: "TransactionConflict" }],
            }),
        }),
      },
    )
    await expect(errState.transactWrite!([{ op: "put", key: "k", value: "v" }])).rejects.toThrow("TransactionCanceledException")
  })
})

describe("aws: what goes wrong between", () => {
  const run = async () => ({ code: 0, stdout: JSON.stringify(signedIn), stderr: "" })
  const conflict = (type: string, reasons?: string[]) => ({ status: 400, text: async () => JSON.stringify({ __type: `com.amazonaws.dynamodb.v20120810#${type}`, message: "conflict", ...(reasons ? { CancellationReasons: reasons.map((Code) => ({ Code })) } : {}) }) })

  test("a call that never answers, or never ends its answer, fails in time; and is told to stop", async () => {
    let told = 0
    const hangs = awsState({ region: "eu-west-1" }, { run, timeoutMs: 50, fetch: (_url, init) => new Promise(() => init.signal?.addEventListener("abort", () => void told++)) })
    await expect(hangs.get("k")).rejects.toThrow("could not reach DynamoDB in eu-west-1 (it did not answer within 0.1s)")
    await expect(hangs.put("k", "v")).rejects.toThrow("(it did not answer within 0.1s): it may have been written all the same")
    expect(told).toBe(2)
    const half = awsState({ region: "eu-west-1" }, { run, timeoutMs: 50, fetch: async () => ({ status: 200, text: () => new Promise(() => {}) }) })
    await expect(half.list("")).rejects.toThrow("did not answer")
  }, 2_000)

  test("a write refused only because another was made of the same item at that moment is made again", async () => {
    const dynamo = fakeDynamo()
    dynamo.tables.set("sbx-state", new Map([["control/people", "p"]]))
    const first = [conflict("TransactionCanceledException", ["TransactionConflict", "None"]), conflict("TransactionConflictException"), conflict("TransactionCanceledException", ["None", "TransactionConflict"])]
    const state = awsState({ region: "eu-west-1" }, { run, fetch: async (url, init) => first.shift() ?? dynamo.fetch(url, init) })
    expect(await state.transactWrite!([{ op: "check", key: "control/people", ifValueEquals: "p" }, { op: "put", key: "a", value: "1" }])).toBe(true)
    first.push(conflict("TransactionConflictException"))
    expect(await state.put("b", "2")).toBe(true)
    expect([...dynamo.tables.get("sbx-state")!]).toEqual([["control/people", "p"], ["a", "1"], ["b", "2"]])
    // Refused for what it found: not made again, whatever else was going on.
    first.push(conflict("TransactionCanceledException", ["ConditionalCheckFailed", "TransactionConflict"]))
    expect(await state.transactWrite!([{ op: "check", key: "control/people", ifValueEquals: "p" }, { op: "put", key: "c", value: "3" }])).toBe(false)
    expect(await state.transactWrite!([{ op: "check", key: "control/people", ifValueEquals: "other" }, { op: "put", key: "c", value: "3" }])).toBe(false)
    expect(dynamo.tables.get("sbx-state")!.has("c")).toBe(false)
  })
})

test("a file: a check writes nothing, and holds the others to it", async () => {
  const state = fileState({ path: join(TMP, "check", "state.db") })
  await state.put("p", "1")
  expect(await state.transactWrite!([{ op: "put", key: "a", value: "x" }, { op: "check", key: "p", ifValueEquals: "2" }])).toBe(false)
  expect(await state.get("a")).toBeNull()
  expect(await state.transactWrite!([{ op: "put", key: "a", value: "x" }, { op: "check", key: "p", ifValueEquals: "1" }])).toBe(true)
  expect([await state.get("a"), await state.get("p")]).toEqual(["x", "1"])
})

// ---------------------------------------------------------------- Cloudflare: a D1 database

const fakeCloudflare = (token = "cf-token") => {
  const databases = new Map<string, { uuid: string; db: Database }>()
  const requests: string[] = []
  const answer = (status: number, body: unknown) => ({ status, text: async () => JSON.stringify(body) })
  const fetch = async (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => {
    const path = url.replace("https://api.cloudflare.com/client/v4/accounts/acct-1", "")
    requests.push(`${init.method} ${path}`)
    if (init.headers.authorization !== `Bearer ${token}`) return answer(403, { success: false, errors: [{ code: 10000, message: "Authentication error" }] })
    if (init.method === "GET" && path.startsWith("/d1/database?")) {
      const name = new URL(url).searchParams.get("name")!
      return answer(200, { success: true, result: [...databases].filter(([n]) => n.includes(name)).map(([n, d]) => ({ name: n, uuid: d.uuid })) })
    }
    if (init.method === "POST" && path === "/d1/database") {
      const { name } = JSON.parse(init.body!)
      databases.set(name, { uuid: `uuid-${databases.size + 1}`, db: new Database(":memory:") })
      return answer(200, { success: true, result: { uuid: databases.get(name)!.uuid, name } })
    }
    const query = path.match(/^\/d1\/database\/([^/]+)\/query$/)
    if (init.method === "POST" && query) {
      const found = [...databases.values()].find((d) => d.uuid === query[1])
      if (!found) return answer(404, { success: false, errors: [{ code: 7404, message: "database not found" }] })
      const { sql, params } = JSON.parse(init.body!)
      try {
        const statement = found.db.prepare(sql)
        if (/^\s*SELECT/i.test(sql)) return answer(200, { success: true, result: [{ results: statement.all(...params), success: true, meta: { changes: 0 } }] })
        const done = statement.run(...params)
        return answer(200, { success: true, result: [{ results: [], success: true, meta: { changes: done.changes } }] })
      } catch (cause) {
        return answer(400, { success: false, errors: [{ code: 7500, message: `${(cause as Error).message}: SQLITE_ERROR` }] })
      }
    }
    return answer(404, { success: false, errors: [{ message: `no route ${init.method} ${path}` }] })
  }
  return { databases, requests, fetch }
}

/** A secret provider that has one secret, and counts how often it is read. */
const holding = (fields: Record<string, string>) => {
  const counts = { reads: 0, forgotten: 0 }
  const from: SecretProvider = {
    kind: "secrets",
    name: "test",
    description: "the test vault",
    read: async () => (counts.reads++, fields),
    forget: () => void counts.forgotten++,
  }
  return { from, counts }
}

describe("cloudflare: a D1 database", () => {
  test("keeps what it is given as every state provider must, with the token from the secret provider", async () => {
    const cf = fakeCloudflare()
    const secrets = holding({ api_token: "cf-token" })
    const state = cloudflareState({ accountId: "acct-1", token: { from: secrets.from, name: "team/cloudflare" } }, { fetch: cf.fetch })
    expect(state.description).toBe("Cloudflare D1 database sbx-state")
    expect(await state.setup()).toEqual({ made: true, said: "made Cloudflare D1 database sbx-state in account acct-1" })
    expect(await state.setup()).toEqual({ made: false, said: "Cloudflare D1 database sbx-state is there already" })
    await behaves(state)
    expect(secrets.counts.reads).toBe(1)
    // The database is looked up by its name once, not before every query.
    expect(cf.requests.filter((r) => r.startsWith("GET")).length).toBe(4) // two setups, each looking and looking again after
  })

  test("a call that never answers fails in time, and the next one asks anew", async () => {
    const cf = fakeCloudflare()
    let up = false
    const state = cloudflareState({ accountId: "acct-1", token: { from: holding({ api_token: "cf-token" }).from, name: "t-hangs" } }, { timeoutMs: 50, fetch: (url, init) => (up ? cf.fetch(url, init) : new Promise(() => {})) })
    await expect(state.get("x")).rejects.toThrow("could not reach Cloudflare (it did not answer within 0.1s)")
    up = true
    await state.setup()
    expect(await state.get("x")).toBeNull()
  }, 2_000)

  test("lists by a prefix outside the basic range of Unicode (an emoji)", async () => {
    const cf = fakeCloudflare()
    const state = cloudflareState({ accountId: "acct-1", token: { from: holding({ api_token: "cf-token" }).from, name: "t" } }, { fetch: cf.fetch })
    await state.setup()
    await state.put("😀/1", "a")
    await state.put("é/1", "b")
    expect((await state.list("😀/")).map((e) => e.key)).toEqual(["😀/1"])
    expect((await state.list("é/")).map((e) => e.key)).toEqual(["é/1"])
  })

  test("a database whose name only starts the same is not taken for it", async () => {
    const cf = fakeCloudflare()
    const state = cloudflareState({ accountId: "acct-1", database: "sbx", token: { from: holding({ api_token: "cf-token" }).from, name: "t" } }, { fetch: cf.fetch })
    const other = cloudflareState({ accountId: "acct-1", database: "sbx-other", token: { from: holding({ api_token: "cf-token" }).from, name: "t" } }, { fetch: cf.fetch })
    await other.setup()
    await expect(state.get("x")).rejects.toThrow("there is no D1 database sbx in Cloudflare account acct-1. Make it once, as someone allowed to: sbx state setup")
  })

  test("says what to do: a refused token is read again next time; no table yet; no token in the secret", async () => {
    const cf = fakeCloudflare()
    const secrets = holding({ api_token: "old-token" })
    const state = cloudflareState({ accountId: "acct-1", token: { from: secrets.from, name: "team/cloudflare" } }, { fetch: cf.fetch })
    await expect(state.get("x")).rejects.toThrow('Cloudflare refused the API token in secret team/cloudflare in the test vault (Authentication error); it needs "D1: Edit" on account acct-1')
    await Bun.sleep(0)
    expect(secrets.counts.forgotten).toBe(1)

    const fine = cloudflareState({ accountId: "acct-1", token: { from: holding({ api_token: "cf-token" }).from, name: "t2" } }, { fetch: cf.fetch })
    cf.databases.set("sbx-state", { uuid: "uuid-x", db: new Database(":memory:") })
    await expect(fine.get("x")).rejects.toThrow("the D1 database sbx-state has no table sbx_state yet. Make it once: sbx state setup")

    const empty = cloudflareState({ accountId: "acct-1", token: { from: holding({ other: "x" }).from, name: "t3" } }, { fetch: cf.fetch })
    await expect(empty.get("x")).rejects.toThrow("secret t3 in the test vault should hold the Cloudflare API token as api_token; it has no api_token")
  })
})

// ---------------------------------------------------------------- a file, for one machine

describe("file: a SQLite file", () => {
  test("keeps what it is given as every state provider must, also between two that open it", async () => {
    const path = join(TMP, "shared", "state.db")
    await behaves(fileState({ path }))
    const other = fileState({ path })
    expect(await other.put("lock/api", "eli", { ifAbsent: true })).toBe(false)
    expect(await other.get("sandbox/api")).toBe('{"rev":2}')
  })
})

// ---------------------------------------------------------------- in config.toml

describe("[state] in config.toml", () => {
  const load = async (toml: string) => {
    writeFileSync(join(TMP, "config", "config.toml"), toml)
    const { tomlRoot } = await import("../src/core/toml.ts")
    return tomlRoot(join(TMP, "config", "config.toml"))
  }
  const BASE = '[profiles.team.modal]\nprofile = "t"\n[profiles.team.ssh]\nenabled = true\n'

  test("a profile with a state provider is shared; one without is not", async () => {
    expect((await load(BASE)).profile("team")).toMatchObject({ shared: false })
    expect((await load(BASE)).profile("team").state).toBeUndefined()
    const team = (await load(`${BASE}[profiles.team.state]\nprovider = "aws"\n`)).profile("team")
    expect(team.shared).toBe(true)
    expect(team.state!.description).toBe("DynamoDB table sbx-state (us-west-2)")
  })

  test("aws: the region is the secret provider's unless it says its own", async () => {
    const withSecrets = `${BASE}[profiles.team.secrets]\nregion = "eu-west-1"\n[profiles.team.state]\nprovider = "aws"\ntable = "acme-sbx"\n`
    expect((await load(withSecrets)).profile("team").state!.description).toBe("DynamoDB table acme-sbx (eu-west-1)")
    expect((await load(`${withSecrets}region = "ap-south-1"\n`)).profile("team").state!.description).toBe("DynamoDB table acme-sbx (ap-south-1)")
  })

  test("cloudflare: the account and the token's secret are needed, and the token is read through the secret provider", async () => {
    await expect(load(`${BASE}[profiles.team.state]\nprovider = "cloudflare"\n`).then((r) => r.profile("team"))).rejects.toThrow(
      'profile team: [state] provider = "cloudflare" needs the account: account_id = "<the Cloudflare account\'s id>"',
    )
    await expect(load(`${BASE}[profiles.team.state]\nprovider = "cloudflare"\naccount_id = "acct"\n`).then((r) => r.profile("team"))).rejects.toThrow(
      'profile team: [state] provider = "cloudflare" needs its API token: secret = "<a secret of the profile\'s secret provider, [secrets], with the field api_token>"',
    )
    const team = (await load(`${BASE}[profiles.team.state]\nprovider = "cloudflare"\naccount_id = "acct"\nsecret = "team/cloudflare"\n`)).profile("team")
    expect(team.state!.description).toBe("Cloudflare D1 database sbx-state")
  })

  test("shared = true from before state providers says what to write instead", async () => {
    await expect(load(`[profiles.team]\nshared = true\n${BASE}`).then((r) => r.profile("team"))).rejects.toThrow(
      'profile team: shared = true is now said by where the sandboxes are kept. In its place: [profiles.team.state] provider = "aws" (a DynamoDB table, with your AWS sign-in) or "cloudflare" (a D1 database), then `sbx state setup` once',
    )
    await expect(load(`${BASE}[profiles.team.state]\nprovider = "redis"\n`).then((r) => r.profile("team"))).rejects.toThrow('profile team: [state] provider is "aws", "cloudflare" or "file", not "redis"')
  })
})

describe("local SQLite Store WAL mode", () => {
  test("enables WAL+NORMAL, caches reads in RAM with PRAGMA data_version invalidation across Store instances", async () => {
    const path = join(TMP, "multi-store", "state.db")
    const [s1, s2] = [new Store(path), new Store(path)]
    try {
      expect((s1.db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode.toLowerCase()).toBe("wal")
      expect((s1.db.query("PRAGMA synchronous").get() as { synchronous: number }).synchronous).toBe(1)
      expect(s2.all()).toEqual([])
      s1.create("alpha", "team", null, null, "/work/alpha", { owner: "ada" })
      s1.plugin("alpha", "ssh").set({ port: 2222 })
      s1.local("alpha", "client").set({ paired: true })

      expect(s2.get("alpha")).toMatchObject({ name: "alpha", owner: "ada", plugins: { ssh: { port: 2222 } } })
      expect(s2.local("alpha", "client").get()).toEqual({ paired: true })

      s2.update("alpha", { status: "awake", instanceId: "i-1", snapshotHistory: ["s-0"] })
      s2.plugin("alpha", "s3").set({ ok: 1 })
      expect(s1.get("alpha")).toMatchObject({ status: "awake", instanceId: "i-1", snapshotHistory: ["s-0"], plugins: { ssh: { port: 2222 }, s3: { ok: 1 } } })

      s1.delete("alpha")
      expect(s2.get("alpha")).toBeNull()
      expect(s2.all()).toEqual([])
    } finally {
      s1.close()
      s2.close()
    }
  })

  test("singleWriter mode serves reads from RAM, preserves local_state on put(), and coalesces microtask writes", async () => {
    const path = join(TMP, "sw-store", "state.db")
    const [sw, reader] = [new Store(path, { singleWriter: true }), new Store(path)]
    try {
      const created = sw.create("zeta", "team", null, null, "/work/z", { owner: "bo" })
      sw.create("beta", "team", null, null, "/work/b", { owner: "ada" })
      sw.local("zeta", "client").set({ token: "secret-local" })
      sw.update("zeta", { status: "awake", instanceId: "i-z", rev: 1 })
      sw.put({ ...created, status: "awake", instanceId: "i-z2", rev: 2, plugins: { git: { clean: true } } })
      sw.delete("beta")

      // Immediate in-memory reads return sorted results and preserve local_state across put()
      expect(sw.all().map((s) => s.name)).toEqual(["zeta"])
      expect(sw.get("zeta")).toMatchObject({ status: "awake", instanceId: "i-z2", rev: 2, plugins: { git: { clean: true } } })
      expect(sw.local("zeta", "client").get()).toEqual({ token: "secret-local" })
      expect(sw.get("beta")).toBeNull()

      // Awaiting a microtask flushes the coalesced batch in one transaction to SQLite
      await Promise.resolve()
      expect(reader.all().map((s) => s.name)).toEqual(["zeta"])
      expect(reader.get("zeta")).toMatchObject({ instanceId: "i-z2", rev: 2, plugins: { git: { clean: true } } })
      expect(reader.local("zeta", "client").get()).toEqual({ token: "secret-local" })

      // Explicit close() flushes synchronous pending mutations before closing
      sw.update("zeta", { rev: 3 })
      sw.close()
      expect(reader.get("zeta")!.rev).toBe(3)
    } finally {
      sw.close()
      reader.close()
    }
  })

  test("non-singleWriter Store leaves cache untouched when SQLite write fails, and singleWriter logs flush errors", async () => {
    const s = new Store(":memory:")
    s.create("alpha", "team", null, null, "/work/a", { owner: "ada" })
    s.db.run(`create trigger fail_upd before update on sandboxes begin select raise(abort, 'disk full'); end;`)
    s.db.run(`create trigger fail_del before delete on sandboxes begin select raise(abort, 'locked'); end;`)
    expect(() => s.update("alpha", { status: "awake" })).toThrow("disk full")
    expect(s.get("alpha")?.status).toBe("new")
    expect(() => s.plugin("alpha", "p").set({ x: 1 })).toThrow("disk full")
    expect(s.plugin("alpha", "p").get()).toEqual({})
    expect(() => s.delete("alpha")).toThrow("locked")
    expect(s.get("alpha")).not.toBeNull()
    s.close()

    const sw = new Store(":memory:", { singleWriter: true })
    sw.db.run(`create trigger fail_sw before insert on sandboxes begin select raise(abort, 'sw err'); end;`)
    const writes: string[] = []
    const origWrite = process.stderr.write
    process.stderr.write = ((chunk: unknown) => {
      writes.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    try {
      sw.create("beta", "team", null, null, "/work/b")
      await Promise.resolve()
      expect(writes.some((w) => w.includes("state flush failed") && w.includes("sw err"))).toBe(true)
    } finally {
      process.stderr.write = origWrite
      try { sw.db.run(`drop trigger fail_sw`) } catch {}
      sw.close()
    }
  })
})

describe("direct EC2 IMDSv2 credential fetch (aws-sigv4.ts)", () => {
  test("fetches temporary IAM role credentials over IMDSv2 without spawning aws CLI, and skips IMDS for explicit profiles/containers/disabled flag (H2)", async () => {
    const hits: string[] = []
    let failImds = false
    const imds = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch: (request) => {
        const path = new URL(request.url).pathname
        hits.push(`${request.method} ${path}`)
        if (failImds) return new Response("unavailable", { status: 503 })
        if (request.method === "PUT" && path === "/latest/api/token") {
          expect(request.headers.get("x-aws-ec2-metadata-token-ttl-seconds")).toBe("21600")
          return new Response("imds-tok-123")
        }
        if (request.headers.get("x-aws-ec2-metadata-token") !== "imds-tok-123") return new Response("unauthorized", { status: 401 })
        if (request.method === "GET" && path === "/latest/meta-data/iam/security-credentials/") return new Response("sbx-control-role\n")
        if (request.method === "GET" && path === "/latest/meta-data/iam/security-credentials/sbx-control-role") {
          return new Response(JSON.stringify({ Code: "Success", AccessKeyId: "ASIAIMDS123", SecretAccessKey: "imds-secret", Token: "imds-session", Expiration: "2099-01-01T00:00:00Z" }))
        }
        return new Response("not found", { status: 404 })
      },
    })
    const keys = ["AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_EC2_METADATA_DISABLED"] as const
    const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]))
    for (const k of keys) delete process.env[k]
    try {
      const endpoint = `http://127.0.0.1:${imds.port}`
      let cliCalls = 0
      const execFn = async () => (cliCalls++, { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIDCLI", SecretAccessKey: "cli-secret" }), stderr: "" })
      expect(await exportAwsCredentials(undefined, execFn, { imdsEndpoint: endpoint })).toEqual({
        AccessKeyId: "ASIAIMDS123", SecretAccessKey: "imds-secret", SessionToken: "imds-session", Expiration: "2099-01-01T00:00:00Z",
      })
      expect(cliCalls).toBe(0)
      expect(hits).toEqual(["PUT /latest/api/token", "GET /latest/meta-data/iam/security-credentials/", "GET /latest/meta-data/iam/security-credentials/sbx-control-role"])

      // H2: AWS_DEFAULT_PROFILE, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI, and case-insensitive AWS_EC2_METADATA_DISABLED bypass IMDS.
      hits.length = 0
      for (const [envKey, val] of [["AWS_DEFAULT_PROFILE", "team-prof"], ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/abc"], ["AWS_EC2_METADATA_DISABLED", "TRUE"]] as const) {
        process.env[envKey] = val
        expect((await exportAwsCredentials(undefined, execFn, { imdsEndpoint: endpoint })).AccessKeyId).toBe("AKIDCLI")
        delete process.env[envKey]
      }
      expect([hits, cliCalls]).toEqual([[], 3])

      failImds = true
      expect(await fetchImdsCredentials({ endpoint })).toBeNull()
      expect(await exportAwsCredentials(undefined, execFn, { imdsEndpoint: endpoint })).toEqual({ AccessKeyId: "AKIDCLI", SecretAccessKey: "cli-secret" })
      expect(cliCalls).toBe(4)
    } finally {
      for (const k of keys) if (prev[k] !== undefined) process.env[k] = prev[k]; else delete process.env[k]
      imds.stop(true)
    }
  })
})

test("several sbx that are the first to use a new state file wait for each other: none finds it locked", async () => {
  const src = join(import.meta.dir, "../src")
  const opens = { "core/state.ts": "new m.Store(path)", "state/file.ts": "await m.fileState({ path }).list('')" }
  const failed = await Promise.all(
    Object.entries(opens).map(async ([module, open], at) => {
      const code = `const m = await import(${JSON.stringify(join(src, module))}); const path = ${JSON.stringify(join(TMP, `first-${at}.db`))}
console.log("ready"); await Bun.stdin.text(); ${open}`
      const all = Array.from({ length: 8 }, () => Bun.spawn([process.execPath, "-e", code], { stdin: "pipe", stdout: "pipe", stderr: "pipe" }))
      // All have loaded before any opens the file.
      await Promise.all(all.map(async (one) => (await one.stdout.getReader().read()).value))
      for (const one of all) one.stdin.end()
      return (await Promise.all(all.map(async (one) => ((await one.exited) ? await new Response(one.stderr).text() : "")))).filter(Boolean)
    }),
  )
  expect(failed).toEqual([[], []])
}, 60_000)
