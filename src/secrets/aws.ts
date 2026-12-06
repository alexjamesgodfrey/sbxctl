/**
 * AWS Secrets Manager as a profile's secret provider (see core/secrets.ts): a secret is one of
 * its secrets whose value is a JSON object of text fields, `{"token_id": "…", "token_secret": "…"}`.
 * Read through the `aws` CLI, with whatever AWS sign-in it finds (AWS_PROFILE, SSO, `aws login`).
 */
import { run as runLocal, type RunResult } from "../core/host.ts"
import type { SecretProvider } from "../core/secrets.ts"

export interface AwsSecretsOptions {
  /** Where the secrets are. Default "us-west-2". */
  readonly region?: string
  /** The AWS sign-in to read with (a profile of the `aws` CLI), when it isn't the default one. */
  readonly profile?: string
}

/** Stand-ins for what it does on this machine (tests). */
export interface SecretsOverrides {
  readonly run?: (command: string, args: ReadonlyArray<string>, options?: { timeoutMs?: number }) => Promise<RunResult>
}

const lastLine = (text: string) => text.trim().split("\n").pop()?.slice(0, 300).replace(/\.$/, "") ?? ""

export const awsSecrets = (options: AwsSecretsOptions = {}, overrides: SecretsOverrides = {}): SecretProvider => {
  const region = options.region || "us-west-2"
  const run = overrides.run ?? runLocal
  return {
    kind: "secrets",
    name: "aws",
    description: `AWS Secrets Manager (${region})`,
    read: async (secret) => {
      const args = ["secretsmanager", "get-secret-value", "--secret-id", secret, "--query", "SecretString", "--output", "text", "--region", region]
      const out = await run("aws", options.profile ? [...args, "--profile", options.profile] : args, { timeoutMs: 60_000 })
      if (out.timedOut) throw new Error("the aws CLI did not answer within a minute")
      if (out.code === -1) throw new Error(`it is read with the aws CLI, which didn't start (${lastLine(out.stderr) || "is it installed?"})`)
      if (out.code !== 0) throw new Error(`${lastLine(out.stderr) || `aws exited ${out.code}`}. ${signIn(options.profile, out.stderr)}`)
      let value: unknown
      try {
        value = JSON.parse(out.stdout)
      } catch {
        value = undefined
      }
      if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error('its value is not a JSON object of fields, like {"name": "value"}')
      return Object.fromEntries(Object.entries(value).filter((entry): entry is [string, string] => typeof entry[1] === "string"))
    },
  }
}

/**
 * What to do when the aws CLI could not read: sign in with the AWS profile that was used, or
 * name the one the person signs in with, once for every profile (`aws_profile` of their config).
 * `said` is what the aws CLI answered: a profile it does not have is to be made, not signed in to.
 */
export const signIn = (profile: string | undefined, said = "") =>
  profile && /config profile \(.*\) could not be found/i.test(said)
    ? `The aws CLI on this machine has no profile called ${profile}: make it (\`aws configure sso --profile ${profile}\`), or name the one you sign in with: \`sbx config aws-profile <yours>\``
    : profile
    ? `Sign in with the AWS profile ${profile} (\`aws sso login --profile ${profile}\`), or name the one you use: \`sbx config aws-profile <yours>\``
    : "Sign in to AWS with your default profile (`aws sso login`), or name the one you use: `sbx config aws-profile <yours>` (an AWS profile in ~/.aws/config)"
