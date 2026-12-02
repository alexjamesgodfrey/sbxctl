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
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { run } from "../../core/host.ts"
import { fileStep } from "../../core/image.ts"
import type { Capability, Finding, ImageSpec, ImageStep, ProfileContext, WorkspacePlugin } from "../../core/plugin.ts"
import { generateCa } from "./ca.ts"
import edge from "./edge/edge.py" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import off from "./guest/off.sh" with { type: "text" }
import nss from "./nss_sbx.c" with { type: "text" }
import { setupRole, staticKeys, type Exec } from "./setup.ts"

export interface AwsOptions {
  /** An IAM role that trusts the provider's sidecar identity (`sbx aws-setup`). No stored keys. */
  readonly roleArn?: string
  /** Without a role: the provider secret holding static keys (`sbx secret aws`). */
  readonly secret?: string
  readonly region?: string
  /** Domains whose requests go through the edge. */
  readonly intercept?: ReadonlyArray<string>
  /** The provider secret holding the edge CA's key and certificate (`sbx init`). */
  readonly caSecret?: string
  /** Memory for the edge sidecar, in MiB. */
  readonly memoryMiB?: number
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
  base: "python:3.12-slim-bookworm",
  steps: [
    { id: "edge-packages", order: 10, commands: ["RUN python3 -m pip install --no-cache-dir 'aiohttp>=3.10' 'cryptography>=43'"] },
    fileStep("edge", 20, [{ path: "/opt/sbx/edge.py", content: edge }]),
  ],
}

/** The profile's edge CA certificate on the broker host. Its key exists only in the provider secret. */
export const caCertificatePath = (ctx: ProfileContext) => join(ctx.profile.dir, "edge-ca.crt")

/** `aws`, with the runner of local commands (the `aws` CLI) given: tests pass a fake. */
export const awsWith = (options: AwsOptions, exec: Exec): WorkspacePlugin => {
  const roleArn = options.roleArn || undefined
  const secret = options.secret ?? "sbx-aws"
  const region = options.region ?? "us-west-2"
  const intercept = options.intercept ?? ["amazonaws.com"]
  const caSecret = options.caSecret ?? "sbx-edge-ca"
  const memoryMiB = options.memoryMiB ?? 512
  const requires: Capability[] = ["sidecars", "secrets", ...(roleArn ? (["sidecars.identity"] as const) : [])]

  return {
    id: "aws",
    kind: "credential",
    requires,

    doctor: async (ctx): Promise<Finding[]> => {
      const name = ctx.profile.name
      const findings: Finding[] = [
        existsSync(caCertificatePath(ctx)) && (await ctx.provider.hasSecret(caSecret))
          ? { level: "ok", label: "edge CA" }
          : { level: "fix", label: "edge CA", fix: `sbx init -p ${name}` },
      ]
      if (roleArn) findings.push({ level: "ok", label: `AWS role ${roleArn.split("/").pop()}` })
      else if (await ctx.provider.hasSecret(secret)) findings.push({ level: "ok", label: "AWS static keys secret" })
      else findings.push({ level: "fix", label: "AWS static keys secret", fix: `sbx aws-setup -p ${name} --aws-profile …   (a role, no stored keys; or static keys: sbx secret aws -p ${name} --aws-profile …)` })
      return findings
    },

    commands: [
      {
        name: "init",
        summary: "create the profile's edge CA (its key is stored only as a provider secret)",
        options: { "rotate-ca": { type: "boolean", description: "replace the CA the profile already has" } },
        run: async (ctx, { values }) => {
          const path = caCertificatePath(ctx)
          const rotating = existsSync(path)
          if (rotating && values["rotate-ca"] !== true) {
            ctx.say(`edge CA for ${ctx.profile.name} exists (${path}); --rotate-ca to replace it`)
            return
          }
          const ca = await generateCa(intercept)
          await ctx.provider.putSecret(caSecret, { SBX_CA_KEY: ca.key, SBX_CA_CERT: ca.certificate })
          mkdirSync(dirname(path), { recursive: true })
          writeFileSync(path, ca.certificate)
          ctx.say(`edge CA certificate at ${path}; the private key exists only in ${ctx.provider.description} secret ${caSecret}`)
          // The edge uses the new CA from its next start, and a workspace trusts it from its next boot.
          if (rotating) ctx.say("workspaces that are awake keep working with the old CA until they sleep; each picks the new one up on its next wake")
        },
      },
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
          if (!ctx.provider.capabilities.has("sidecars.identity")) {
            throw new Error(`the ${ctx.provider.name} provider gives sidecars no identity a role could trust; use static keys instead (sbx secret aws)`)
          }
          const given = values["role-name"]
          const roleName = typeof given === "string" && given ? given : (roleArn?.split("/").pop() ?? `sbx-${ctx.profile.name}`)
          const policyArns = Array.isArray(values["policy-arn"]) ? (values["policy-arn"] as string[]) : []
          const role = await setupRole(ctx, { awsProfile, roleName, policyArns }, exec)
          if (role.roleArn === roleArn) {
            ctx.say(`profile ${ctx.profile.name} already uses ${role.roleArn}`)
            return
          }
          console.log(
            `\nSet the role in profile ${ctx.profile.name}'s configuration:\n\n` +
              `  config.toml        [profiles.${ctx.profile.name}.aws]\n` +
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
          if (roleArn) ctx.say(`note: profile ${ctx.profile.name} uses the role ${roleArn.split("/").pop()}; these keys are only used without one`)
        },
      },
    ],

    image: (ctx) => {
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

    sandbox: (ctx) => {
      // A first boot builds the image; without the certificate it would trust no edge, for good.
      if (ctx.workspace.firstBoot && !ctx.planning && !existsSync(caCertificatePath(ctx))) {
        throw new Error(`profile ${ctx.profile.name} has no edge CA yet: run \`sbx init -p ${ctx.profile.name}\` first`)
      }
      return {
        // Placeholders: the edge re-signs what is signed with them. No real key is ever here.
        env: {
          AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00",
          AWS_SECRET_ACCESS_KEY: "sbx-placeholder-not-a-real-secret",
          AWS_REGION: region,
          AWS_DEFAULT_REGION: region,
          AWS_CA_BUNDLE: CA_BUNDLE,
          REQUESTS_CA_BUNDLE: CA_BUNDLE,
          SSL_CERT_FILE: CA_BUNDLE,
        },
        sidecars: [
          {
            name: "edge",
            image: EDGE_IMAGE,
            command: ["python3", "/opt/sbx/edge.py"],
            env: {
              SBX_INTERCEPT: intercept.join(","),
              SBX_NAME: ctx.workspace.name,
              AWS_REGION: region,
              // With a role, the sidecar trades its own identity token for short-lived credentials.
              ...(roleArn ? { AWS_ROLE_ARN: roleArn } : {}),
            },
            secrets: roleArn ? [caSecret] : [caSecret, secret],
            identityToken: roleArn !== undefined,
            memoryMiB,
          },
        ],
      }
    },

    guest: (ctx) => ({
      env: { SBX_INTERCEPT: intercept.join(","), SBX_EDGE_HOSTS: awsStaticHosts(region).join(" ") },
      // Also given at boot, not only baked into the image: a workspace whose snapshot predates the
      // plugin, or a rotated CA, is brought up to date by the boot step.
      files: [
        { path: "/run/sbx/aws/nss_sbx.c", content: nss },
        ...(existsSync(caCertificatePath(ctx)) ? [{ path: "/run/sbx/aws/edge-ca.crt", content: readFileSync(caCertificatePath(ctx), "utf8") }] : []),
      ],
      steps: [
        { kind: "boot", order: 10, name: "aws", script: boot },
        { kind: "off", name: "aws", script: off },
      ],
    }),
  }
}

export const aws = (options: AwsOptions = {}): WorkspacePlugin => awsWith(options, run)
