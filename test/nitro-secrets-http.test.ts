import { describe, expect, test } from "bun:test"
import { createAwsServices } from "../src/providers/nitro/aws.ts"
import { resolveNitroOptions } from "../src/providers/nitro/index.ts"
import type { NitroTransport } from "../src/providers/nitro/types.ts"

interface Kept {
  value: string
  deleted: boolean
  tokens: Set<string>
}

const secretsManager = () => {
  const secrets = new Map<string, Kept>()
  const calls: string[] = []
  const reply = (status: number, body: unknown) => ({ status, headers: new Headers(), text: async () => JSON.stringify(body), body: null })
  const refuse = (type: string, message: string) => reply(400, { __type: type, Message: message })
  const handle = (action: string, input: Record<string, any>) => {
    calls.push(action)
    if (action === "PutSecretValue" || action === "CreateSecret") {
      if (typeof input.ClientRequestToken !== "string" || input.ClientRequestToken.length < 32) {
        return refuse("InvalidRequestException", "You must provide a ClientRequestToken value. We recommend a UUID-type value.")
      }
    }
    if (action === "PutSecretValue") {
      const kept = secrets.get(input.SecretId)
      if (!kept) return refuse("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
      if (kept.deleted) return refuse("InvalidRequestException", "You can't perform this operation on the secret because it was marked for deletion.")
      if (kept.tokens.has(input.ClientRequestToken)) return refuse("ResourceExistsException", "A version with this token already exists.")
      kept.tokens.add(input.ClientRequestToken)
      kept.value = input.SecretString
      return reply(200, { ARN: `arn:${input.SecretId}` })
    }
    if (action === "CreateSecret") {
      if (secrets.has(input.Name)) return refuse("ResourceExistsException", "The operation failed because the secret already exists.")
      secrets.set(input.Name, { value: input.SecretString, deleted: false, tokens: new Set([input.ClientRequestToken]) })
      return reply(200, { ARN: `arn:${input.Name}` })
    }
    if (action === "RestoreSecret") {
      const kept = secrets.get(input.SecretId)
      if (!kept) return refuse("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
      kept.deleted = false
      return reply(200, { ARN: `arn:${input.SecretId}` })
    }
    if (action === "GetSecretValue") {
      const kept = secrets.get(input.SecretId)
      if (!kept || kept.deleted) return refuse("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
      return reply(200, { SecretString: kept.value })
    }
    return refuse("UnknownOperationException", action)
  }
  const transport: NitroTransport = {
    exec: async (command, args) => {
      if (command === "aws" && args[0] === "configure") {
        return { code: 0, stdout: JSON.stringify({ AccessKeyId: "AKIAFAKE", SecretAccessKey: "sec", SessionToken: "tok" }), stderr: "" }
      }
      return { code: 1, stdout: "", stderr: `unexpected ${command} ${args.join(" ")}` }
    },
    sleep: async () => {},
    forward: async () => 0,
    fetch: async (url, init) => {
      if (!url.startsWith("https://secretsmanager.")) return reply(404, {})
      const target = new Headers(init?.headers).get("x-amz-target") ?? ""
      return handle(target.replace(/^secretsmanager\./, ""), JSON.parse(String(init?.body ?? "{}")))
    },
  }
  return { secrets, calls, transport }
}

describe("nitro secrets over signed HTTPS", () => {
  const services = (transport: NitroTransport) => createAwsServices(resolveNitroOptions({ region: "us-west-2", cluster: "sbx", app: "sbx" }), transport)

  test("a new secret is created, then a later value replaces it", async () => {
    const sm = secretsManager()
    const aws = services(sm.transport)
    await aws.putSecret("agent-grant-abc", { SPANDREL_AGENT_GRANT: "first" })
    expect(sm.calls).toEqual(["PutSecretValue", "CreateSecret"])
    expect(await aws.readSecret("agent-grant-abc")).toEqual({ SPANDREL_AGENT_GRANT: "first" })
    await aws.putSecret("agent-grant-abc", { SPANDREL_AGENT_GRANT: "second" })
    expect(await aws.readSecret("agent-grant-abc")).toEqual({ SPANDREL_AGENT_GRANT: "second" })
    expect(sm.calls).not.toContain("RestoreSecret")
  })

  test("a secret marked for deletion is restored and then written", async () => {
    const sm = secretsManager()
    sm.secrets.set("sbx/secret/agent-grant-old", { value: "{}", deleted: true, tokens: new Set() })
    const aws = services(sm.transport)
    await aws.putSecret("agent-grant-old", { SPANDREL_AGENT_GRANT: "back" })
    expect(sm.calls).toEqual(["PutSecretValue", "RestoreSecret", "PutSecretValue"])
    expect(await aws.readSecret("agent-grant-old")).toEqual({ SPANDREL_AGENT_GRANT: "back" })
  })
})
