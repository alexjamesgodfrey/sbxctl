/**
 * AWS without credentials in the sandbox. A sidecar container ("edge", see edge/edge.py)
 * terminates TLS for the intercepted domains (*.amazonaws.com) with a private, name-constrained
 * CA and re-signs every SigV4 request with real credentials. It gets them by assuming an IAM role
 * with the identity token the provider gives it (`sbx aws-setup`; no key is stored anywhere) or,
 * without a role, from static keys in a provider secret (`sbx secret aws`).
 *
 * Inside the sandbox a name-service module (nss_sbx.c) and /etc/hosts entries point AWS hostnames
 * at the sidecar, the CA's certificate is in the system trust store (`sbx init`), and the
 * environment holds placeholder keys only.
 *
 * With `{person}` in the role (`arn:aws:iam::1:role/sbx-{person}`), each person's sandboxes act as
 * their own role, with no provider identity either: the edge asks the control plane for the
 * sandbox's identity token (audience sts.amazonaws.com, ES256) and trades it at STS
 * (AssumeRoleWithWebIdentity) for its maker's role. A sandbox acts as its maker only: everyone in
 * it has sudo, so nothing tells people apart there, and a visitor's own role would be the maker's
 * agents' to use. The account of someone let in signs with the visitor placeholder
 * (VISITOR_AKID), which the edge refuses, saying so.
 *
 * The edge also holds other services' tokens for the sandbox, got by token exchange
 * (`ctx.registry.edge.exchanges`, EdgeExchange): it asks the control plane for the sandbox's
 * identity token with a token of its own (SBX_EDGE_TOKEN, use "edge"; the sandbox never sees it),
 * trades it at the service for a short-lived token, and puts that on the sandbox's requests there.
 */
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { run } from "../../core/host.ts"
import { fileStep } from "../../core/image.ts"
import type { Capability, EdgeExchange, Finding, ImageSpec, ImageStep, PluginCommand, ProfileContext, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import { EDGE_USE, signSandboxToken } from "../../control/sandbox-token.ts"
import { generateCa, permittedDomains, uncovered } from "./ca.ts"
import edge from "./edge/edge.py" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }
import personScript from "./guest/person.sh" with { type: "text" }
import nss from "./nss_sbx.c" with { type: "text" }
import { setupRole, staticKeys, type Exec } from "./setup.ts"
import { fitName } from "../../core/names.ts"
import { account } from "../../core/shared.ts"

export interface AwsOptions {
  /** An IAM role that trusts the provider's sidecar identity (`sbx aws-setup`). No stored keys.
   * With `{person}` (and optionally `{profile}`) in it, a role per person: each person's sandboxes
   * act as their role, assumed with the control plane's identity of the sandbox (the profile
   * must be served by one); a sandbox acts as its maker only. */
  readonly roleArn?: string
  /** Whose identity the role is assumed with: "provider" (the default, the sidecar's identity from
   * the provider, as `sbx aws-setup` makes the role trust) or "control-plane": the control
   * plane's identity of the sandbox's maker (`sub` `sbx:<person>:<profile>/<sandbox>`), as a role
   * per person is, for one role the profile's sandboxes share. Implied by {person} in the role. */
  readonly identity?: "provider" | "control-plane"
  /** Without a role: the provider secret holding static keys (`sbx secret aws`). */
  readonly secret?: string
  readonly region?: string
  /** Domains whose requests go through the edge. */
  readonly intercept?: ReadonlyArray<string>
  /** The provider secret holding the edge CA's key and certificate (`sbx init`). */
  readonly caSecret?: string
  /** Memory for the edge sidecar, in MiB. */
  readonly memoryMiB?: number
  /** Amazon Bedrock with the profile's AWS credentials. Off unless asked for: an agent that is not
   * signed in would otherwise find the credentials and run its models on the team's account. */
  readonly bedrock?: boolean
  /** false: the edge without AWS (no role, no keys, no AWS domains, nothing re-signed), for other
   * services' tokens by exchange alone. It does nothing in a profile that has no exchange. */
  readonly access?: boolean
}

// Static Go binaries (terraform providers, etc.) skip NSS, so common endpoints also go in /etc/hosts.
const AWS_REGIONAL = [
  "sts", "s3", "ec2", "ecr", "api.ecr", "ecs", "eks", "lambda", "logs", "monitoring", "events", "states",
  "dynamodb", "sqs", "sns", "kms", "secretsmanager", "ssm", "rds", "elasticloadbalancing", "autoscaling",
  "application-autoscaling", "cloudformation", "batch", "athena", "glue", "elasticfilesystem", "codebuild",
  "apigateway", "acm", "servicediscovery", "bedrock", "bedrock-runtime", "api.sagemaker", "runtime.sagemaker",
  "oidc", "portal.sso", "sso", "xray", "email",
]
const AWS_GLOBAL = [
  "sts.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com", "route53.amazonaws.com", "cloudfront.amazonaws.com",
  "organizations.us-east-1.amazonaws.com",
]

export const awsStaticHosts = (region: string): string[] => [...AWS_GLOBAL, ...AWS_REGIONAL.map((service) => `${service}.${region}.amazonaws.com`)]

// The edge CA is in the system bundle; AWS SDKs and Python's requests use their own unless told.
const CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

const EDGE_IMAGE: ImageSpec = {
  base: "python:3.12-slim-trixie",
  steps: [
    { id: "edge-packages", order: 10, commands: ["RUN python3 -m pip install --no-cache-dir 'aiohttp>=3.10' 'cryptography>=43'"] },
    fileStep("edge", 20, [{ path: "/opt/sbx/edge.py", content: edge }]),
  ],
}

/** What the account of someone let in to another's sandbox signs AWS requests with, with a role
 * per person: the edge refuses it (guest/person.sh, edge.py and the node proxy have the same). */
export const VISITOR_AKID = "AKIASBXVISITOR000000"

/** A role ARN with `{person}`: one role per person. Only {person} and {profile} may be in it. */
export const rolePerPerson = (roleArn: string | undefined): boolean => {
  // A plain role is taken as it is, as before.
  if (!roleArn || !/[{}]/.test(roleArn)) return false
  const left = roleArn.replace(/\{person\}|\{profile\}/g, "")
  if (/[{}]/.test(left)) throw new Error(`aws.role_arn ${JSON.stringify(roleArn)}: only {person} and {profile} can be filled in`)
  if (!/^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/{}-]+$/.test(roleArn)) throw new Error(`aws.role_arn ${JSON.stringify(roleArn)} is not an IAM role ARN`)
  return roleArn.includes("{person}")
}

/** The profile's edge CA certificate on the broker host. Its key exists only in the provider secret. */
export const caCertificatePath = (ctx: ProfileContext) => join(ctx.profile.providerDir, "edge-ca.crt")

/** The domains the edge handles: the profile's AWS ones and what other plugins ask for. */
const edgeDomains = (ctx: ProfileContext, intercept: ReadonlyArray<string>) =>
  [...new Set([...intercept, ...ctx.registry.edge.domains, ...ctx.registry.edge.exchanges.flatMap((one) => one.domains)])]

/** Those, and with the one store of sandbox secrets the domains whose headers the edge adds: what
 * its CA must sign for. */
const caDomains = async (ctx: ProfileContext, intercept: ReadonlyArray<string>) =>
  [...new Set([...edgeDomains(ctx, intercept), ...((ctx.profile.secretStore && (await ctx.registry.edge.headerDomains?.())) || [])])]

/** The exchanges plugins asked for, checked: one id each, https endpoints, domains that are names. */
const exchangesOf = (ctx: ProfileContext): EdgeExchange[] => {
  const seen = new Set<string>()
  return ctx.registry.edge.exchanges.map((one) => {
    const refuse = (why: string): never => {
      throw new Error(`profile ${ctx.profile.base}: the edge exchange ${JSON.stringify(one.id)} ${why}`)
    }
    if (!/^[a-z0-9][a-z0-9_-]*$/.test(one.id ?? "")) refuse("needs an id of lowercase letters, digits, _ and -")
    if (seen.has(one.id)) refuse("is asked for twice")
    seen.add(one.id)
    if (!one.domains?.length || one.domains.some((d) => !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(d) || d.includes(".."))) refuse(`has domains that are not host names: ${JSON.stringify(one.domains)}`)
    if (!/^https:\/\//.test(one.tokenEndpoint ?? "")) refuse(`needs an https token endpoint, not ${JSON.stringify(one.tokenEndpoint)}`)
    if (!one.audience) refuse("needs an audience")
    if (one.format !== undefined && !one.format.includes("{token}")) refuse(`has a format without {token}: ${JSON.stringify(one.format)}`)
    if (one.resource !== undefined && !/^[\x21-\x7e]{1,200}$/.test(one.resource)) refuse(`has a resource that is not one word of printable characters: ${JSON.stringify(one.resource)}`)
    if (one.basicUser !== undefined) {
      if (!/^[\x21-\x39\x3b-\x7e]{1,100}$/.test(one.basicUser)) refuse(`has a basicUser that is not one word without ":": ${JSON.stringify(one.basicUser)}`)
      if ((one.header ?? "Authorization").toLowerCase() !== "authorization") refuse("has a basicUser, which is for the Authorization header only")
    }
    return {
      id: one.id,
      domains: one.domains.map((d) => d.toLowerCase().replace(/^\.+|\.+$/g, "")),
      tokenEndpoint: one.tokenEndpoint,
      audience: one.audience,
      header: one.header ?? "Authorization",
      format: one.format ?? "Bearer {token}",
      ...(one.resource !== undefined ? { resource: one.resource } : {}),
      ...(one.basicUser !== undefined ? { basicUser: one.basicUser } : {}),
      ...(one.personOnly ? { personOnly: true } : {}),
    }
  })
}

/** How long an edge token is good for: as long as the provider lets the instance run. */
const edgeTtl = (ctx: ProfileContext) => (ctx.provider.lifetimeLimit === false ? 7 * 86_400 : Math.max(ctx.settings.timeoutHours, 24) * 3600 + 3600)

/** An edge token for `person` in this sandbox (control/sandbox-token.ts, use "edge"). */
const edgeToken = (ctx: SandboxContext, person: string, bootId: string) =>
  signSandboxToken({ profile: ctx.profile.name, sandbox: ctx.sandbox.name, owner: person, bootId, use: EDGE_USE, ttlSeconds: edgeTtl(ctx) })

/** What the edge needs for its exchanges, a role per person and the one store of sandbox secrets:
 * the exchanges, its own token and where it asks for the sandbox's identity. */
const exchangeEnv = (ctx: SandboxContext, perPerson: boolean): Record<string, string> => {
  // A sandbox made for a delegator acts as no person: no person's own token (personOnly).
  const exchanges = exchangesOf(ctx)
    .filter((one) => !(one.personOnly && ctx.sandbox.delegated))
    .map(({ personOnly: _, ...one }) => one)
  const store = ctx.profile.secretStore !== undefined
  if (!exchanges.length && !perPerson && !store) return {}
  const url = ctx.profile.sandboxUrl
  if (!url) {
    const who = [...exchanges.map((one) => one.id), ...(perPerson ? ["a role per person (aws.role_arn with {person})"] : []), ...(store ? ["the one store of sandbox secrets ([sandbox_secrets] store)"] : [])]
    throw new Error(`profile ${ctx.profile.base}: ${who.join(", ")} ${who.length > 1 ? "need" : "needs"} the sandbox's identity from a control plane, and this profile has none (its sandboxes are made from this machine): use it through \`sbx serve\`, or set [control] sandbox_url`)
  }
  // The maker's: a sandbox acts as its maker only.
  const token = ctx.planning ? "<the edge's token for this boot>" : edgeToken(ctx, ctx.sandbox.owner ? account(ctx.sandbox.owner) : "", randomBytes(12).toString("hex"))
  return {
    ...(exchanges.length ? { SBX_EDGE_EXCHANGES: JSON.stringify(exchanges) } : {}),
    SBX_EDGE_TOKEN: token,
    SBX_IDENTITY_URL: `${url}/v1/sandbox/identity-token`,
  }
}

/** `aws`, with the runner of local commands (the `aws` CLI) given: tests pass a fake. */
export const awsWith = (options: AwsOptions, exec: Exec): SandboxPlugin => {
  const access = options.access !== false
  const roleArn = access ? options.roleArn || undefined : undefined
  // A role per person: the maker's, with the control plane's identity of the sandbox, never the
  // provider's; so no sidecar identity is needed.
  // With the control plane's identity of the sandbox's maker: a role per person, or one role the
  // profile's sandboxes share whose trust names the profile (`identity = "control-plane"`).
  const perPerson = rolePerPerson(roleArn) || (roleArn !== undefined && options.identity === "control-plane")
  const roleFor = (ctx: ProfileContext) => roleArn?.replaceAll("{profile}", ctx.profile.base)
  const secret = options.secret ?? "sbx-aws"
  const region = options.region ?? "us-west-2"
  const intercept = access ? (options.intercept ?? ["amazonaws.com"]) : []
  const caSecret = options.caSecret ?? "sbx-edge-ca"
  const memoryMiB = options.memoryMiB ?? 512
  // Without AWS the edge is there only for exchanges, which a profile may not have: what it needs
  // is checked when it has one (needsEdge).
  const requires: Capability[] = access ? ["sidecars", "secrets", ...(roleArn && !perPerson ? (["sidecars.identity"] as const) : [])] : []
  /** Whether this profile has an edge at all: always with AWS; without, only for an exchange, or
   * to add what the one store of sandbox secrets keeps. */
  const active = (ctx: ProfileContext) => access || ctx.registry.edge.exchanges.length > 0 || ctx.profile.secretStore !== undefined
  const needsEdge = (ctx: ProfileContext) => {
    const missing = (["sidecars", "secrets"] as const).filter((c) => !ctx.provider.capabilities.has(c))
    if (missing.length) {
      throw new Error(`profile ${ctx.profile.base}: ${ctx.registry.edge.exchanges.map((one) => one.id).join(", ")} ${ctx.registry.edge.exchanges.length > 1 ? "need" : "needs"} the edge, a sidecar the ${ctx.provider.name} provider can't run (it has no ${missing.join(" or ")})`)
    }
  }

  /** The CA certificate, from this machine, else read once from the provider secret and kept. */
  const caCertificate = async (ctx: ProfileContext): Promise<string | undefined> => {
    const path = caCertificatePath(ctx)
    // With the one store of sandbox secrets every provider's edge uses the store's CA (another
    // profile may have rotated it there): this machine's copy of its certificate follows it.
    // Where the store can't be read (a person's machine), the copy is what there is.
    if (ctx.profile.secretStore) {
      const kept = await ctx.provider.readSecret(caSecret).then((values) => values.SBX_CA_CERT, () => undefined)
      if (kept?.includes("BEGIN CERTIFICATE")) {
        if (!existsSync(path) || readFileSync(path, "utf8") !== kept) {
          mkdirSync(dirname(path), { recursive: true })
          writeFileSync(path, kept)
        }
        return path
      }
    }
    if (existsSync(path)) return path
    if (!(await ctx.provider.hasSecret(caSecret))) return undefined
    ctx.say(`reading the edge CA certificate of ${ctx.profile.base} from ${ctx.provider.description} (once on this machine)`)
    const certificate = (await ctx.provider.readSecret(caSecret)).SBX_CA_CERT
    if (!certificate?.includes("BEGIN CERTIFICATE")) throw new Error(`${caSecret} holds no CA certificate`)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, certificate)
    return path
  }

  /** The edge's domains the profile's CA can't sign for: one made before a plugin added them. */
  const notCovered = async (ctx: ProfileContext, certificate: string): Promise<string[]> => {
    try {
      return uncovered(permittedDomains(readFileSync(certificate, "utf8")), await caDomains(ctx, intercept))
    } catch {
      return []
    }
  }
  const rotate = (ctx: ProfileContext, missing: ReadonlyArray<string>) =>
    `profile ${ctx.profile.base}'s edge CA can't sign for ${missing.join(", ")} (it was made before a plugin added ${missing.length > 1 ? "them" : "it"} to the edge), so TLS to ${missing.length > 1 ? "those hosts" : "that host"} would fail in its sandboxes: run \`sbx init --rotate-ca ${ctx.profile.flags}\``

  return {
    id: "aws",
    kind: "credential",
    requires,

    // With the one store of sandbox secrets the edge also adds the headers of rules with a secret:
    // its CA must sign for their hosts too, which the engine asks of it.
    register: (ctx) => {
      ctx.registry.edge.uncovered = (domains) => {
        const path = caCertificatePath(ctx)
        if (!existsSync(path)) return []
        try {
          return uncovered(permittedDomains(readFileSync(path, "utf8")), domains)
        } catch {
          return []
        }
      }
    },

    // A machine that never made the CA (a teammate's) reads its certificate from the provider
    // secret once: the image and every boot need it.
    preflight: async (ctx) => {
      if (!active(ctx)) return
      if (!access) needsEdge(ctx)
      await caCertificate(ctx)
    },
    doctor: async (ctx): Promise<Finding[]> => {
      if (!active(ctx)) return []
      const at = ctx.profile.flags
      const hasCa = await ctx.provider.hasSecret(caSecret)
      const certificate = hasCa ? await caCertificate(ctx).catch(() => undefined) : undefined
      const missing = certificate ? await notCovered(ctx, certificate) : []
      const findings: Finding[] = [
        !hasCa
          ? { level: "fix", label: "edge CA", fix: `sbx init ${at}` }
          : missing.length
            ? { level: "fix", label: `edge CA (does not cover ${missing.join(", ")})`, fix: `sbx init --rotate-ca ${at}` }
            : { level: "ok", label: "edge CA" },
      ]
      // The one store of sandbox secrets: where they are, and what an edge fetches them from.
      if (ctx.profile.secretStore) {
        findings.push(
          ctx.profile.sandboxUrl
            ? { level: "ok", label: `sandbox secrets: one store, ${ctx.profile.secretStore}; each edge fetches its own from ${ctx.profile.sandboxUrl}` }
            : { level: "fix", label: `sandbox secrets: one store, ${ctx.profile.secretStore}`, fix: "an edge fetches its secrets from a control plane, and this profile has none its sandboxes reach: use it through `sbx serve`, or set [control] sandbox_url" },
        )
      }
      if (!access) return findings
      if (perPerson && !ctx.profile.sandboxUrl) findings.push({ level: "fix", label: `AWS role per person (${roleFor(ctx)})`, fix: "a role per person needs the profile served by a control plane (`sbx serve`, or [control] sandbox_url): the edge gets each person's identity from it" })
      else if (perPerson) findings.push({ level: "ok", label: `AWS role per person: ${roleFor(ctx)!.split(":role/").pop()}` })
      else if (roleArn) findings.push({ level: "ok", label: `AWS role ${roleArn.split("/").pop()}` })
      else if (await ctx.provider.hasSecret(secret)) findings.push({ level: "ok", label: "AWS static keys secret" })
      else findings.push({ level: "fix", label: "AWS static keys secret", fix: `sbx aws-setup ${at} --aws-profile …   (a role, no stored keys; or static keys: sbx secret aws ${at} --aws-profile …)` })
      return findings
    },

    commands: [
      {
        name: "init",
        summary: "create the profile's edge CA (its key is stored only as a provider secret)",
        // Its names are the edge's domains, which a control plane's own plugins add to (an edge
        // token exchange): through one, it makes the CA where those plugins are loaded.
        remote: true,
        options: { "rotate-ca": { type: "boolean", description: "replace the CA the profile already has" } },
        run: async (ctx, { values }) => {
          const path = caCertificatePath(ctx)
          // Whether there is a CA, and what it signs for, is the secret's to say, not this
          // machine's copy of its certificate: another machine (a replaced server), another
          // provider of the profile (their own directories) or another profile (the same
          // [edge] ca_secret, which every profile of a control plane may share) may have made or
          // rotated it, and a CA made here over it would cover only this profile's names.
          const kept = await ctx.provider.hasSecret(caSecret)
          const readKept = async () => {
            const certificate = (await ctx.provider.readSecret(caSecret)).SBX_CA_CERT
            if (!certificate?.includes("BEGIN CERTIFICATE")) throw new Error(`${caSecret} holds no CA certificate`)
            return certificate
          }
          let current: string | undefined
          if (kept && ctx.profile.secretStore) {
            // With the one store it is always read: never rotated blind.
            current = await readKept().catch((cause: unknown) => {
              throw new Error(`profile ${ctx.profile.base}'s edge CA (${caSecret}) is in ${ctx.profile.secretStore}, and could not be read to see what it signs for (${cause instanceof Error ? cause.message : String(cause)}): run \`sbx init\` where the store is read (the control plane), not over it`)
            })
          } else if (kept) {
            current = await readKept().catch(() => (existsSync(path) ? readFileSync(path, "utf8") : undefined))
          } else if (!ctx.profile.secretStore && existsSync(path)) {
            current = readFileSync(path, "utf8")
          }
          const rotating = kept || current !== undefined
          if (rotating && values["rotate-ca"] !== true) {
            // This machine's copy follows the secret's.
            if (current && current !== (existsSync(path) ? readFileSync(path, "utf8") : undefined)) {
              mkdirSync(dirname(path), { recursive: true })
              writeFileSync(path, current)
            }
            ctx.say(`edge CA for ${ctx.profile.base} exists (${ctx.profile.secretStore ?? ctx.provider.description} secret ${caSecret}); --rotate-ca to replace it`)
            return
          }
          // A new one signs for every name the old one did, too: the CA may be another profile's
          // as well (the same [edge] ca_secret), whose names this profile does not know.
          let before: string[] = []
          try {
            before = current ? [...(permittedDomains(current) ?? [])] : []
          } catch {
            // One whose names can't be read: only this profile's.
          }
          if (rotating && !current) ctx.say(`warning: the names ${caSecret} signed for could not be read: the new CA signs for this profile's only`)
          const ca = await generateCa([...new Set([...before, ...(await caDomains(ctx, intercept))])])
          await ctx.provider.putSecret(caSecret, { SBX_CA_KEY: ca.key, SBX_CA_CERT: ca.certificate })
          mkdirSync(dirname(path), { recursive: true })
          writeFileSync(path, ca.certificate)
          ctx.say(`edge CA certificate at ${path}; the private key exists only in ${ctx.profile.secretStore ?? `${ctx.provider.description}`} secret ${caSecret}`)
          // The edge uses the new CA from its next start, and a sandbox trusts it from its next boot.
          if (rotating) ctx.say("sandboxes that are awake keep working with the old CA until they sleep; each picks the new one up on its next wake")
        },
      },
      ...(access
        ? ([
      {
        name: "aws-setup",
        summary: "create or update the profile's AWS role (assumed with the sidecar's identity; no stored keys)",
        options: {
          "aws-profile": { type: "string", description: "local AWS profile with IAM admin in the target account (required)" },
          "policy-arn": { type: "string", multiple: true, description: "managed policy to attach (repeatable; default AdministratorAccess)" },
          "role-name": { type: "string", description: "default: the configured role, else sbx-<profile>" },
        },
        run: async (ctx, { values }) => {
          const awsProfile = values["aws-profile"]
          if (typeof awsProfile !== "string" || !awsProfile) throw new Error("`sbx aws-setup` needs --aws-profile (a local AWS profile with IAM admin in the target account)")
          if (perPerson) {
            throw new Error(`profile ${ctx.profile.base} has a role per person (${roleArn}): each is made in IAM, trusting the control plane's issuer for that person's subject (sbx:<person>:*); \`sbx aws-setup\` makes one role for a profile, not these`)
          }
          if (!ctx.provider.capabilities.has("sidecars.identity")) {
            throw new Error(`the ${ctx.provider.name} provider gives sidecars no identity a role could trust; use static keys instead (sbx secret aws)`)
          }
          const given = values["role-name"]
          const roleName = typeof given === "string" && given ? given : (roleArn?.split("/").pop() ?? fitName(`sbx-${ctx.profile.base}`, 64))
          const policyArns = Array.isArray(values["policy-arn"]) ? (values["policy-arn"] as string[]) : []
          const role = await setupRole(ctx, { awsProfile, roleName, policyArns }, exec)
          if (role.roleArn === roleArn) {
            ctx.say(`profile ${ctx.profile.base} already uses ${role.roleArn}`)
            return
          }
          console.log(
            `\nSet the role in profile ${ctx.profile.base}'s configuration:\n\n` +
              `  config.toml        [profiles.${ctx.profile.base}.aws]\n` +
              `                     role_arn = "${role.roleArn}"\n` +
              `  sbxctl.config.ts   aws({ roleArn: "${role.roleArn}" })\n`,
          )
        },
      },
      {
        name: "secret aws",
        summary: "store a local AWS profile's static keys (prefer `aws-setup`: a role, no stored keys)",
        options: { "aws-profile": { type: "string", description: "local AWS profile to read the keys from (required)" } },
        run: async (ctx, { values }) => {
          const awsProfile = values["aws-profile"]
          if (typeof awsProfile !== "string" || !awsProfile) throw new Error("`sbx secret aws` needs --aws-profile")
          const keys = await staticKeys(awsProfile, exec)
          if (keys.AWS_SESSION_TOKEN) ctx.say("warning: these are session credentials and will expire; prefer `sbx aws-setup` (a role, no keys)")
          await ctx.provider.putSecret(secret, keys)
          ctx.say(`stored the keys of AWS profile ${awsProfile} as ${ctx.provider.description} secret ${secret} (${Object.keys(keys).join(", ")})`)
          if (roleArn) ctx.say(`note: profile ${ctx.profile.base} uses the role ${roleArn.split("/").pop()}; these keys are only used without one`)
        },
      },
          ] satisfies PluginCommand[])
        : []),
    ],

    image: (ctx) => {
      if (!active(ctx)) return []
      const steps: ImageStep[] = [
        // Name-service module that points intercepted domains at the edge sidecar (see nss_sbx.c).
        fileStep("aws-nss", 60, [{ path: "/opt/sbx/nss_sbx.c", content: nss }], [
          "RUN gcc -shared -fPIC -O2 -Wall -o /usr/lib/$(uname -m)-linux-gnu/libnss_sbx.so.2 /opt/sbx/nss_sbx.c",
          "RUN sed -i -E 's/^hosts:.*/hosts:          files sbx dns/' /etc/nsswitch.conf",
        ]),
      ]
      const certificate = caCertificatePath(ctx)
      if (existsSync(certificate)) {
        steps.push(fileStep("aws-edge-ca", 90, [{ path: "/usr/local/share/ca-certificates/sbx-edge.crt", content: readFileSync(certificate, "utf8") }], ["RUN update-ca-certificates"]))
      }
      return steps
    },

    sandbox: async (ctx) => {
      if (!active(ctx)) return {}
      if (!access) needsEdge(ctx)
      // A first boot builds the image; without the certificate it would trust no edge, for good.
      if (ctx.sandbox.firstBoot && !ctx.planning && !(await caCertificate(ctx))) {
        throw new Error(`profile ${ctx.profile.base} has no edge CA on ${ctx.provider.description} yet: run \`sbx init ${ctx.profile.flags}\` first`)
      }
      // A CA that can't sign for every domain of the edge: a new sandbox is refused, a wake told.
      if (!ctx.planning && existsSync(caCertificatePath(ctx))) {
        let missing: string[] = []
        try {
          missing = uncovered(permittedDomains(readFileSync(caCertificatePath(ctx), "utf8")), edgeDomains(ctx, intercept))
        } catch {
          // A certificate whose names can't be read constrains nothing that is known here.
        }
        if (missing.length && ctx.sandbox.firstBoot) throw new Error(rotate(ctx, missing))
        if (missing.length) ctx.say(`warning: ${rotate(ctx, missing)}`)
      }
      // On Nitro the node proxy is the edge, and static keys are given to it when it is told of the
      // sandbox: with the one store, it fetches only what it adds to requests itself.
      if (ctx.profile.secretStore && access && !roleArn && ctx.provider.name === "nitro") {
        throw new Error(`profile ${ctx.profile.base}: with [sandbox_secrets] store, Nitro's edge takes AWS access from a role only (aws.role_arn), not from static keys (${secret})`)
      }
      const domains = edgeDomains(ctx, intercept)
      const more: string[] = []
      for (const ask of ctx.registry.edge.secrets) more.push(...(await ask(ctx.sandbox, ctx.planning)))
      return {
        // Placeholders: the edge re-signs what is signed with them. No real key is ever here.
        env: {
          ...(access
            ? {
                AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00",
                AWS_SECRET_ACCESS_KEY: "sbx-placeholder-not-a-real-secret",
                AWS_REGION: region,
                AWS_DEFAULT_REGION: region,
                AWS_CA_BUNDLE: CA_BUNDLE,
              }
            : {}),
          REQUESTS_CA_BUNDLE: CA_BUNDLE,
          SSL_CERT_FILE: CA_BUNDLE,
        },
        sidecars: [
          {
            name: "edge",
            image: EDGE_IMAGE,
            command: ["python3", "/opt/sbx/edge.py"],
            env: {
              SBX_INTERCEPT: domains.join(","),
              ...(ctx.registry.edge.domains.length ? { SBX_GITHUB_DOMAINS: ctx.registry.edge.domains.join(",") } : {}),
              SBX_NAME: ctx.sandbox.name,
              // Whose sandbox it is: the only person whose credentials the edge ever holds.
              SBX_EDGE_OWNER: account(ctx.sandbox.owner || account()),
              // Without AWS: no AWS credentials at all, and nothing signed with them.
              ...(access ? { AWS_REGION: region, ...(options.bedrock ? {} : { SBX_AWS_DENY: "bedrock" }) } : { SBX_AWS_OFF: "1" }),
              // With a role, the sidecar trades its own identity token for short-lived credentials;
              // with one per person, the control plane's identity of the sandbox for each person.
              // A sandbox made for a delegator acts as no person: no one's role (the edge answers
              // that it has no AWS access).
              ...(perPerson ? (ctx.sandbox.delegated ? {} : { SBX_AWS_ROLE_PER_PERSON: roleFor(ctx)! }) : roleArn ? { AWS_ROLE_ARN: roleFor(ctx)! } : {}),
              // Other services' tokens, by token exchange with the sandbox's identity.
              ...exchangeEnv(ctx, perPerson),
              // With the one store: which of the secrets it fetches holds its CA.
              ...(ctx.profile.secretStore ? { SBX_CA_SECRET: caSecret } : {}),
            },
            secrets: [...new Set([caSecret, ...(roleArn || !access ? [] : [secret]), ...more])],
            identityToken: roleArn !== undefined && !perPerson,
            memoryMiB,
            // Where the edge listens for the sandbox: TLS, for the intercepted domains.
            ports: [443],
          },
        ],
      }
    },

    guest: async (ctx) => !active(ctx) ? {} : ({
      env: { ...(access ? {} : { SBX_AWS_OFF: "1" }), ...(perPerson ? { SBX_AWS_OWNER: account(ctx.sandbox.owner || account()) } : {}), SBX_INTERCEPT: edgeDomains(ctx, intercept).join(","), SBX_EDGE_HOSTS: [...new Set([...(access ? awsStaticHosts(region) : []), ...ctx.registry.edge.hosts, ...ctx.registry.edge.exchanges.flatMap((one) => one.domains)])].join(" ") },
      // Also given at boot, not only baked into the image: a sandbox whose snapshot predates the
      // plugin, or a rotated CA, is brought up to date by the boot step.
      files: [
        { path: "/run/sbx/aws/nss_sbx.c", content: nss },
        // A role per person: anyone else let in signs with the visitor placeholder.
        ...(perPerson ? [{ path: "/run/sbx/person.d/aws.sh", content: personScript }] : []),
        ...((ctx.planning ? existsSync(caCertificatePath(ctx)) : await caCertificate(ctx).catch(() => undefined)) ? [{ path: "/run/sbx/aws/edge-ca.crt", content: readFileSync(caCertificatePath(ctx), "utf8") }] : []),
      ],
      steps: [
        { kind: "boot", order: 10, name: "aws", script: boot },
        { kind: "off", name: "aws", script: off },
      ],
    }),
  }
}

export const aws = (options: AwsOptions = {}): SandboxPlugin => awsWith(options, run)

/**
 * Exchanges set in the configuration ([edge.exchanges.NAME]) rather than by a plugin: each is an
 * EdgeExchange, registered for the edge as a plugin's would be.
 */
export const edgeExchanges = (table: Readonly<Record<string, Readonly<Record<string, unknown>>>>): SandboxPlugin => {
  const list: EdgeExchange[] = Object.entries(table).map(([id, one]) => {
    const known = new Set(["domains", "token_endpoint", "audience", "header", "format", "resource", "basic_user"])
    const extra = Object.keys(one ?? {}).filter((k) => !known.has(k))
    if (extra.length) throw new Error(`${id}: ${extra.join(", ")} ${extra.length > 1 ? "are not settings" : "is not a setting"} of an exchange (domains, token_endpoint, audience, header, format, resource, basic_user)`)
    const str = (k: string) => (typeof one[k] === "string" ? (one[k] as string) : undefined)
    if (!Array.isArray(one.domains) || one.domains.some((d) => typeof d !== "string")) throw new Error(`${id}: domains is a list of host names`)
    return {
      id,
      domains: one.domains as string[],
      tokenEndpoint: str("token_endpoint") ?? "",
      audience: str("audience") ?? "",
      ...(str("header") ? { header: str("header")! } : {}),
      ...(str("format") ? { format: str("format")! } : {}),
      ...(str("resource") ? { resource: str("resource")! } : {}),
      ...(str("basic_user") ? { basicUser: str("basic_user")! } : {}),
    }
  })
  return {
    id: "edge-exchanges",
    kind: "credential",
    register: (ctx) => {
      ctx.registry.edge.exchanges.push(...list)
      ctx.registry.edge.hosts.push(...list.flatMap((one) => one.domains))
    },
  }
}
