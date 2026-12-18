/**
 * A DynamoDB table as a profile's state provider (see core/state-provider.ts): one item per key,
 * `k` the key and `v` the value, read with strongly consistent reads. Reached with whatever AWS
 * sign-in the `aws` CLI finds (AWS_PROFILE, SSO, `aws login`), the same one the AWS secret
 * provider reads with: the CLI hands over that sign-in's credentials once per command, and the
 * calls themselves are made here, signed, so that a command waits for one CLI start and not ten.
 *
 * On demand billing: a team's few dozen sandboxes cost nothing to speak of.
 */
import { AwsExportError, exportAwsCredentials, invalidateAwsCredentials, readAwsCaBundle, signAwsRequest } from "../core/aws-sigv4.ts"
import type { RunResult } from "../core/host.ts"
import type { StateProvider } from "../core/state-provider.ts"
import { signIn as signInHelp } from "../secrets/aws.ts"

export interface AwsStateOptions {
  /** The table. Default "sbx-state". */
  readonly table?: string
  /** Its region. Default "us-west-2". */
  readonly region?: string
  /** The AWS sign-in to use (a profile of the `aws` CLI), when it isn't the default one. */
  readonly profile?: string
}

interface Credentials {
  readonly AccessKeyId: string
  readonly SecretAccessKey: string
  readonly SessionToken?: string
  readonly Expiration?: string
}

/** Stand-ins for what it does on this machine and at AWS (tests). */
export interface AwsStateOverrides {
  readonly run?: (command: string, args: ReadonlyArray<string>, options?: { timeoutMs?: number }) => Promise<RunResult>
  readonly fetch?: (url: string, init: { method: string; headers: Record<string, string>; body: string; tls?: { readonly ca?: string } }) => Promise<{ status: number; text: () => Promise<string> }>
  readonly now?: () => Date
}

const lastLine = (text: string) => text.trim().split("\n").pop()?.slice(0, 300).replace(/\.$/, "") ?? ""

/** An AWS error by its short name: "ConditionalCheckFailedException". */
class AwsError extends Error {
  constructor(
    readonly type: string,
    message: string,
    readonly reasons?: ReadonlyArray<{ readonly Code?: string; readonly Message?: string }>,
  ) {
    super(message)
  }
}

export const awsState = (options: AwsStateOptions = {}, overrides: AwsStateOverrides = {}): StateProvider => {
  const table = options.table || "sbx-state"
  const region = options.region || "us-west-2"
  const customRun = overrides.run
  const send = overrides.fetch ?? ((url, init) => fetch(url, init))
  const now = overrides.now ?? (() => new Date())
  const description = `DynamoDB table ${table} (${region})`

  const formatExportError = (cause: unknown): Error => {
    if (!(cause instanceof AwsExportError)) return cause instanceof Error ? cause : new Error(String(cause))
    if (cause.timedOut) return new Error("the aws CLI did not answer within a minute")
    if (cause.code === -1) return new Error(`it is reached with your AWS sign-in, through the aws CLI, which didn't start (${lastLine(cause.stderr) || "is it installed?"})`)
    if (cause.code !== 0) return new Error(`${lastLine(cause.stderr) || `aws exited ${cause.code}`}. ${signInHelp(options.profile, cause.stderr)}`)
    return new Error(`the aws CLI gave no credentials. ${signInHelp(options.profile)}`)
  }

  let credentials: Promise<Credentials> | undefined
  const signIn = async (): Promise<Credentials> => {
    try {
      return await exportAwsCredentials(options.profile, customRun, { now, allowEnv: !customRun })
    } catch (cause) {
      throw formatExportError(cause)
    }
  }
  /** This command's credentials, asked for again shortly before they run out. */
  const current = async (): Promise<Credentials> => {
    if (!customRun) return signIn()
    if (credentials) {
      const known = await credentials.catch(() => undefined)
      if (known && (!known.Expiration || Date.parse(known.Expiration) - now().getTime() > 60_000)) return known
    }
    credentials = signIn()
    credentials.catch(() => (credentials = undefined))
    return credentials
  }

  /** One DynamoDB call, signed (Signature Version 4). */
  const call = async <A = Record<string, any>>(action: string, body: Record<string, unknown>): Promise<A> => {
    const creds = await current()
    const host = `dynamodb.${region}.amazonaws.com`
    const payload = JSON.stringify(body)
    const { headers } = signAwsRequest({
      method: "POST",
      url: `https://${host}/`,
      region,
      service: "dynamodb",
      credentials: creds,
      headers: {
        "content-type": "application/x-amz-json-1.0",
        "x-amz-target": `DynamoDB_20120810.${action}`,
      },
      body: payload,
      now: now(),
    })
    const ca = readAwsCaBundle()
    let response: { status: number; text: () => Promise<string> }
    try {
      response = await send(`https://${host}/`, {
        method: "POST",
        headers,
        body: payload,
        ...(ca ? { tls: { ca } } : {}),
      })
    } catch (cause) {
      throw new Error(`could not reach DynamoDB in ${region} (${cause instanceof Error ? cause.message : String(cause)})`)
    }
    const text = await response.text()
    let parsed: Record<string, any> = {}
    try {
      parsed = text ? JSON.parse(text) : {}
    } catch {
      parsed = {}
    }
    if (response.status === 200) return parsed as A
    const type = String(parsed.__type ?? "").split("#").pop() || `HTTP ${response.status}`
    const message = String(parsed.message ?? parsed.Message ?? "").replace(/\.$/, "")
    // Credentials that ran out in the middle of a command: ask for them again next time.
    if (/ExpiredToken|UnrecognizedClient|InvalidSignature/.test(type)) {
      if (customRun) credentials = undefined
      else invalidateAwsCredentials(options.profile)
    }
    throw new AwsError(type, message, Array.isArray(parsed.CancellationReasons) ? parsed.CancellationReasons : undefined)
  }

  /** What went wrong, and what to do about it, for people. */
  const said = (cause: unknown): Error => {
    if (!(cause instanceof AwsError)) return cause instanceof Error ? cause : new Error(String(cause))
    if (cause.type === "ResourceNotFoundException") return new Error(`there is no table ${table} in ${region}. Make it once, as someone allowed to: sbx state setup`)
    if (cause.type === "AccessDeniedException") return new Error(`your AWS sign-in may not use the table ${table} (${cause.message || cause.type})`)
    return new Error(`${cause.type}${cause.message ? `: ${cause.message}` : ""}`)
  }
  const use = async <A>(work: () => Promise<A>): Promise<A> => {
    try {
      return await work()
    } catch (cause) {
      throw said(cause)
    }
  }
  const itemKey = (key: string) => ({ k: { S: key } })

  return {
    kind: "state",
    name: "aws",
    description,
    list: (prefix) =>
      use(async () => {
        const found: Array<{ key: string; value: string }> = []
        let start: Record<string, unknown> | undefined
        do {
          const page = await call<{ Items?: Array<Record<string, { S?: string }>>; LastEvaluatedKey?: Record<string, unknown> }>("Scan", {
            TableName: table,
            ConsistentRead: true,
            ...(prefix ? { FilterExpression: "begins_with(k, :p)", ExpressionAttributeValues: { ":p": { S: prefix } } } : {}),
            ...(start ? { ExclusiveStartKey: start } : {}),
          })
          for (const item of page.Items ?? []) if (typeof item.k?.S === "string" && typeof item.v?.S === "string") found.push({ key: item.k.S, value: item.v.S })
          start = page.LastEvaluatedKey
        } while (start)
        return found
      }),
    get: (key) =>
      use(async () => {
        const out = await call<{ Item?: Record<string, { S?: string }> }>("GetItem", { TableName: table, Key: itemKey(key), ConsistentRead: true })
        return out.Item?.v?.S ?? null
      }),
    put: (key, value, opts) =>
      use(async () => {
        try {
          await call("PutItem", {
            TableName: table,
            Item: { ...itemKey(key), v: { S: value } },
            ...(opts?.ifAbsent ? { ConditionExpression: "attribute_not_exists(k)" } : {}),
            ...(opts?.ifValueEquals !== undefined ? { ConditionExpression: "v = :expected", ExpressionAttributeValues: { ":expected": { S: opts.ifValueEquals } } } : {}),
          })
          return true
        } catch (cause) {
          if (cause instanceof AwsError && cause.type === "ConditionalCheckFailedException") return false
          throw cause
        }
      }),
    delete: (key) => use(async () => void (await call("DeleteItem", { TableName: table, Key: itemKey(key) }))),
    transactWrite: (ops) =>
      use(async () => {
        if (!ops.length) return true
        try {
          await call("TransactWriteItems", {
            TransactItems: ops.map((item) =>
              item.op === "put"
                ? {
                    Put: {
                      TableName: table,
                      Item: { ...itemKey(item.key), v: { S: item.value } },
                      ...(item.ifAbsent ? { ConditionExpression: "attribute_not_exists(k)" } : {}),
                      ...(item.ifValueEquals !== undefined ? { ConditionExpression: "v = :expected", ExpressionAttributeValues: { ":expected": { S: item.ifValueEquals } } } : {}),
                    },
                  }
                : {
                    Delete: {
                      TableName: table,
                      Key: itemKey(item.key),
                      ...(item.ifValueEquals !== undefined
                        ? { ConditionExpression: "v = :expected", ExpressionAttributeValues: { ":expected": { S: item.ifValueEquals } } }
                        : {}),
                    },
                  },
            ),
          })
          return true
        } catch (cause) {
          if (cause instanceof AwsError) {
            if (cause.type === "ConditionalCheckFailedException") return false
            if (cause.type === "TransactionCanceledException" && cause.reasons?.some((r) => r.Code === "ConditionalCheckFailed")) {
              return false
            }
          }
          throw cause
        }
      }),
    setup: () =>
      use(async () => {
        const describe = () => call<{ Table: { TableStatus: string; KeySchema: Array<{ AttributeName: string; KeyType: string }> } }>("DescribeTable", { TableName: table })
        let made = false
        try {
          const there = await describe()
          const keys = there.Table.KeySchema.map((k) => `${k.AttributeName}:${k.KeyType}`).join(",")
          if (keys !== "k:HASH") throw new Error(`the table ${table} in ${region} is there, and its key is not the one sbx keeps (a string "k"); name another: [state] table`)
        } catch (cause) {
          if (!(cause instanceof AwsError && cause.type === "ResourceNotFoundException")) throw cause
          await call("CreateTable", {
            TableName: table,
            AttributeDefinitions: [{ AttributeName: "k", AttributeType: "S" }],
            KeySchema: [{ AttributeName: "k", KeyType: "HASH" }],
            BillingMode: "PAY_PER_REQUEST",
            Tags: [{ Key: "made-by", Value: "sbxctl" }],
          })
          made = true
        }
        // A new table takes a few seconds before it can be used.
        for (let i = 0; i < 60; i++) {
          if ((await describe()).Table.TableStatus === "ACTIVE") break
          await Bun.sleep(1000)
        }
        return { made, said: made ? `made ${description}` : `${description} is there already` }
      }),
  }
}
