/**
 * The host side of AWS access, through the local `aws` CLI.
 *
 * `sbx aws-setup` gives a profile AWS access with no stored keys. In the target account (reached
 * with a local AWS profile that can change IAM):
 *   1. register the provider's OIDC issuer, once per account;
 *   2. create or update the role, trusting only the edge sidecars of this profile's sandboxes
 *      (the provider says which identity-token subjects those are);
 *   3. attach the managed policies (default AdministratorAccess).
 * Idempotent: rerunning brings the trust policy and attachments back in line. A role keeps what
 * an earlier run wrote for another provider's issuer, so a profile can change its sandbox provider
 * and change back: run it once with each.
 *
 * `sbx secret aws` is the fallback: static keys of a local AWS profile, kept as a provider secret.
 */
import { run, type RunResult } from "../../core/host.ts"
import type { ProfileContext } from "../../core/plugin.ts"

/** Runs a local command. Tests replace it; nothing here reaches AWS any other way. */
export type Exec = (command: string, args: ReadonlyArray<string>) => Promise<RunResult>

export interface SidecarIdentity {
  readonly issuer: string
  readonly audience: string
  /** Identity-token subject patterns (`*` matches anything) that may assume the role. */
  readonly subjects: ReadonlyArray<string>
}

const DEFAULT_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"

const oneLine = (text: string) => text.trim().replace(/\s+/g, " ")

const failure = (args: ReadonlyArray<string>, out: RunResult) =>
  new Error(
    out.code === -1 && out.stderr.includes("ENOENT")
      ? "the aws CLI is not installed (or not on PATH)"
      : `aws ${args.slice(0, 2).join(" ")} failed: ${oneLine(out.stderr).slice(0, 300) || `exit ${out.code}`}`,
  )

const parse = (args: ReadonlyArray<string>, out: RunResult): Record<string, any> => {
  if (out.code !== 0) throw failure(args, out)
  if (!out.stdout.trim()) return {}
  try {
    return JSON.parse(out.stdout) as Record<string, any>
  } catch {
    throw new Error(`aws ${args.slice(0, 2).join(" ")} did not print JSON`)
  }
}

/** The issuer as IAM names it: its URL without the scheme. */
const issuerName = (issuer: string) => issuer.replace(/^https:\/\//, "").replace(/\/+$/, "")

/** The role's trust policy: only identity tokens of this issuer, for this audience and these subjects. */
export const trustPolicy = (account: string, identity: SidecarIdentity) => {
  const issuer = issuerName(identity.issuer)
  if (!identity.subjects.length) throw new Error("the provider named no sidecar identity to trust; refusing to write a role any of its tokens could assume")
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: SID,
        Effect: "Allow",
        Principal: { Federated: `arn:aws:iam::${account}:oidc-provider/${issuer}` },
        Action: "sts:AssumeRoleWithWebIdentity",
        Condition: {
          StringEquals: { [`${issuer}:aud`]: identity.audience },
          StringLike: { [`${issuer}:sub`]: [...identity.subjects] },
        },
      },
    ],
  }
}

const SID = "SbxEdgeSidecarsOnly"

/**
 * The statements an earlier `sbx aws-setup` wrote into a role's trust policy for other issuers
 * than `mine` (another sandbox provider the profile has used), renamed so that each has a Sid of
 * its own next to the new one.
 */
export const otherIssuers = (trust: unknown, mine: string): ReadonlyArray<Record<string, unknown>> => {
  const found = (trust as { Statement?: unknown } | null | undefined)?.Statement
  const statements = Array.isArray(found) ? found : found && typeof found === "object" ? [found] : []
  return statements
    .filter((s): s is Record<string, any> => {
      const federated = s?.Principal?.Federated
      return typeof s?.Sid === "string" && s.Sid.startsWith(SID) && typeof federated === "string" && federated !== mine && federated.includes(":oidc-provider/")
    })
    .map((s, i) => ({ ...s, Sid: `${SID}${i + 2}` }))
}

export interface RoleSetup {
  /** Local AWS profile with IAM admin in the target account. */
  readonly awsProfile: string
  readonly roleName: string
  /** Managed policies to attach; none means AdministratorAccess. */
  readonly policyArns?: ReadonlyArray<string>
}

/** Create or update the role the profile's edge sidecars assume. Returns its ARN. */
export const setupRole = async (ctx: ProfileContext, options: RoleSetup, exec: Exec = run): Promise<{ readonly account: string; readonly roleArn: string; readonly created: boolean }> => {
  const { roleName } = options
  const policyArns = options.policyArns?.length ? options.policyArns : [DEFAULT_POLICY]
  const call = (...args: string[]) => exec("aws", [...args, "--profile", options.awsProfile, "--output", "json"])
  const aws = async (...args: string[]) => parse(args, await call(...args))
  const purpose = `Key=purpose,Value=sbx-${ctx.provider.name}-sandboxes`

  const caller = await aws("sts", "get-caller-identity")
  const account = String(caller.Account)
  const identity = await ctx.provider.identity("edge")
  const issuer = issuerName(identity.issuer)
  const mine = trustPolicy(account, identity)
  const oidcArn = `arn:aws:iam::${account}:oidc-provider/${issuer}`
  ctx.say(`AWS account ${account} as ${caller.Arn}; ${identity.account}`)

  const registered = (await aws("iam", "list-open-id-connect-providers")).OpenIDConnectProviderList as ReadonlyArray<{ Arn: string }> | undefined
  const known = registered?.some((p) => p.Arn === oidcArn) ?? false
  if (known) {
    ctx.say(`OIDC provider ${issuer} already registered`)
  } else {
    await aws("iam", "create-open-id-connect-provider", "--url", `https://${issuer}`, "--client-id-list", identity.audience, "--tags", purpose)
    ctx.say(`registered OIDC provider ${issuer}`)
  }

  const existing = await call("iam", "get-role", "--role-name", roleName)
  if (existing.code !== 0 && !existing.stderr.includes("NoSuchEntity")) throw failure(["iam", "get-role"], existing)
  // An issuer that was registered for something else may not take this audience yet. Adding one
  // it already has changes nothing.
  if (known) await aws("iam", "add-client-id-to-open-id-connect-provider", "--open-id-connect-provider-arn", oidcArn, "--client-id", identity.audience)
  let roleArn: string
  if (existing.code === 0) {
    const role = parse(["iam", "get-role"], existing).Role as { Arn: string; AssumeRolePolicyDocument?: unknown }
    roleArn = String(role.Arn)
    // The CLI prints the document decoded; anything else is left out rather than guessed at.
    const kept = otherIssuers(typeof role.AssumeRolePolicyDocument === "object" ? role.AssumeRolePolicyDocument : null, oidcArn)
    await aws("iam", "update-assume-role-policy", "--role-name", roleName, "--policy-document", JSON.stringify({ ...mine, Statement: [...mine.Statement, ...kept] }))
    ctx.say(`role ${roleName} exists; trust policy brought up to date${kept.length ? ` (it still trusts ${kept.map((s) => String((s.Principal as { Federated: string }).Federated).split(":oidc-provider/")[1]).join(", ")} too)` : ""}`)
  } else {
    const made = await aws(
      "iam", "create-role", "--role-name", roleName, "--max-session-duration", "3600", "--assume-role-policy-document", JSON.stringify(mine),
      "--description", `sbx profile ${ctx.profile.base}: ${ctx.provider.description}, app ${ctx.provider.app}`,
      "--tags", purpose, `Key=sbx-profile,Value=${ctx.profile.base}`,
    )
    roleArn = String(made.Role.Arn)
    ctx.say(`created role ${roleName}`)
  }

  for (const arn of policyArns) await aws("iam", "attach-role-policy", "--role-name", roleName, "--policy-arn", arn)
  ctx.say(`attached ${policyArns.map((arn) => arn.split("/").pop()).join(", ")}`)
  return { account, roleArn, created: existing.code !== 0 }
}

/** A local AWS profile's keys, as the edge sidecar reads them from its environment. */
export const staticKeys = async (awsProfile: string, exec: Exec = run): Promise<Record<string, string>> => {
  const args = ["configure", "export-credentials", "--profile", awsProfile, "--format", "process"]
  const exported = parse(args, await exec("aws", args))
  if (typeof exported.AccessKeyId !== "string" || typeof exported.SecretAccessKey !== "string") throw new Error(`AWS profile ${awsProfile} has no access key to export`)
  return {
    AWS_ACCESS_KEY_ID: exported.AccessKeyId,
    AWS_SECRET_ACCESS_KEY: exported.SecretAccessKey,
    ...(typeof exported.SessionToken === "string" && exported.SessionToken ? { AWS_SESSION_TOKEN: exported.SessionToken } : {}),
  }
}
