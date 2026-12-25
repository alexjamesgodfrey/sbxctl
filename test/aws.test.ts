/**
 * The AWS plugin. Nothing here reaches a provider or AWS: the profile context is a fake whose
 * provider records calls, the `aws` CLI is a fake with a little IAM state, and profile
 * directories are temporary. Only `openssl` is real, making and checking throwaway CAs.
 */
import { afterAll, describe, expect, spyOn, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { createPrivateKey, createPublicKey, X509Certificate } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parseArgs } from "node:util"
import { run, type RunResult } from "../src/core/host.ts"
import type { Awaitable, Capability, CommandContext, Finding, ProfileContext, SandboxContext, SandboxPlugin } from "../src/core/plugin.ts"
import { constrainedDomains, generateCa, permittedDomains, uncovered } from "../src/plugins/aws/ca.ts"
import { aws, awsStaticHosts, awsWith, edgeExchanges, rolePerPerson, VISITOR_AKID, type AwsOptions } from "../src/plugins/aws/index.ts"
import { trustPolicy, type Exec } from "../src/plugins/aws/setup.ts"
import { account } from "../src/core/shared.ts"
import { github } from "../src/plugins/github/index.ts"
import { verifySandboxToken } from "../src/control/sandbox-token.ts"

const scratch = mkdtempSync(join(tmpdir(), "sbx-aws-test-"))
// CA generation works in the system's temporary directory. Give it one of our own, so that what
// it leaves behind shows, with a name full of what an openssl config file treats specially.
const systemTmp = process.env.TMPDIR
const temp = join(scratch, `tmp $HOME \${x} #hash "double" 'single' back\\slash [section] = ;`)
mkdirSync(temp)
process.env.TMPDIR = temp
afterAll(() => {
  if (systemTmp === undefined) delete process.env.TMPDIR
  else process.env.TMPDIR = systemTmp
  rmSync(scratch, { recursive: true, force: true })
})
let counter = 0
const emptyDir = () => {
  const dir = join(scratch, `dir-${++counter}`)
  mkdirSync(dir)
  return dir
}

const EKS_CASES: ReadonlyArray<readonly [host: string, intercepted: boolean]> = [
  ["sts.amazonaws.com.", true],
  ["sts.amazonaws.com", true],
  ["bucket.s3.us-west-2.amazonaws.com", true],
  ["eks.us-west-2.amazonaws.com", true],
  ["eks-fips.us-west-2.amazonaws.com", true],
  ["oidc.eks.us-west-2.amazonaws.com", true],
  ["eks.amazonaws.com", true],
  ["noteks.amazonaws.com", true],
  ["api.github.com", true],
  ["131ef0b40f71f0a30f6d9c39080652de.gr7.us-west-2.eks.amazonaws.com", false],
  ["131EF0B40F71F0A30F6D9C39080652DE.GR7.US-WEST-2.EKS.AMAZONAWS.COM.", false],
  ["abcd1234.gr7.cn-north-1.eks.amazonaws.com.cn", false],
  ["example.com", false],
]

const ROLE = "arn:aws:iam::123456789012:role/teams/sbx-acme-dev"
const IDENTITY = {
  issuer: "oidc.example.com",
  audience: "sts.example",
  account: "Fake account acme (ac-123)",
  subjects: ["fake:account_id:ac-123:environment_name:dev:app_name:sbx:sandbox_name:sbx-*:container_name:edge:container_id:*"],
}

/** A profile whose provider only records what it is asked to do. */
const fakeProfile = (options: { dir?: string; secrets?: string[]; capabilities?: Capability[]; putSecret?: () => Promise<void> } = {}) => {
  const said: string[] = []
  const put: Array<{ name: string; values: Record<string, string> }> = []
  const identityOf: string[] = []
  const secrets = new Set(options.secrets ?? [])
  const dir = options.dir ?? join(emptyDir(), "profiles", "work")
  const ctx: ProfileContext = {
    profile: { name: "work", base: "work", dir, providerDir: dir, flags: "-p work" },
    settings: {
      cpu: 4, memoryMiB: 8192, timeoutHours: 24, idleMinutes: 30, keepSnapshots: 2,
      git: { name: "", email: "" }, welcome: { enabled: false, prompt: "" }, repos: [], repoPanes: {}, image: [], ports: [], preview: {},
    },
    provider: {
      name: "fake",
      description: "Fake acme/dev",
      app: "sbx",
      capabilities: new Set(options.capabilities ?? ["sidecars", "sidecars.identity", "secrets"]),
      hasSecret: async (name) => secrets.has(name),
      putSecret:
        options.putSecret ??
        (async (name, values) => {
          put.push({ name, values: { ...values } })
          secrets.add(name)
        }),
      readSecret: async () => {
        throw new Error("readSecret is not used by the aws plugin")
      },
      identity: async (sidecar) => {
        identityOf.push(sidecar)
        return IDENTITY
      },
    },
    registry: { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } },
    say: (message) => void said.push(message),
  }
  return { ctx, said, put, identityOf }
}

const sandboxOf = (ctx: ProfileContext, flags: { firstBoot?: boolean; planning?: boolean } = {}): SandboxContext => ({
  ...ctx,
  sandbox: { name: "api", repo: null, branch: null, workdir: "/work/work", repos: [], extraRepos: [], firstBoot: flags.firstBoot ?? false, kind: "dev", owner: "" },
  state: { get: () => ({}), set: () => {} },
  local: { get: () => ({}), set: () => {} },
  planning: flags.planning ?? false,
})

const noCommands: Exec = async (command, args) => {
  throw new Error(`unexpected local command: ${command} ${args.join(" ")}`)
}
const plugin = (options: AwsOptions = {}, exec: Exec = noCommands) => awsWith(options, exec)
const plain = async <A>(value: Awaitable<A>) => (await value) as A

/** Run a plugin command the way the CLI does: its declared options parse the arguments. */
const invoke = async (p: SandboxPlugin, name: string, argv: string[], ctx: ProfileContext) => {
  // No command here builds an image or makes a throwaway sandbox.
  const full = { ...ctx, open: async () => null } as unknown as CommandContext
  const command = p.commands!.find((c) => c.name === name)!
  const args = parseArgs({ args: argv, options: { ...command.options }, allowPositionals: true, strict: true })
  return plain(command.run(full, { values: args.values, positionals: args.positionals }))
}

/** The `aws` CLI with just enough IAM behind it. Records every call. */
const fakeAwsCli = (state: { oidcProviders?: string[]; roles?: Record<string, { Arn: string; trust?: unknown }>; credentials?: Record<string, string>; denyGetRole?: boolean } = {}) => {
  const account = "123456789012"
  const oidcProviders = state.oidcProviders ?? []
  const roles = state.roles ?? {}
  const attached: Array<{ role: string; policy: string }> = []
  const calls: string[][] = []
  const ok = (value?: unknown): RunResult => ({ code: 0, stdout: value === undefined ? "" : JSON.stringify(value), stderr: "" })
  const exec: Exec = async (command, args) => {
    if (command !== "aws") throw new Error(`unexpected local command: ${command}`)
    calls.push([...args])
    const option = (name: string) => args[args.indexOf(name) + 1]!
    const operation = `${args[0]} ${args[1]}`
    if (operation === "configure export-credentials") {
      return state.credentials ? ok({ Version: 1, ...state.credentials }) : { code: 253, stdout: "", stderr: "\nThe config profile (nobody) could not be found\n" }
    }
    if (option("--profile") !== "admin" || option("--output") !== "json") return { code: 252, stdout: "", stderr: "expected --profile admin --output json" }
    switch (operation) {
      case "sts get-caller-identity":
        return ok({ UserId: "AIDAEXAMPLE", Account: account, Arn: `arn:aws:iam::${account}:user/admin` })
      case "iam list-open-id-connect-providers":
        return ok({ OpenIDConnectProviderList: oidcProviders.map((Arn) => ({ Arn })) })
      case "iam add-client-id-to-open-id-connect-provider":
        return oidcProviders.includes(option("--open-id-connect-provider-arn")) ? ok() : { code: 254, stdout: "", stderr: "\nAn error occurred (NoSuchEntity)\n" }
      case "iam create-open-id-connect-provider":
        oidcProviders.push(`arn:aws:iam::${account}:oidc-provider/${option("--url").replace("https://", "")}`)
        return ok({ OpenIDConnectProviderArn: oidcProviders.at(-1) })
      case "iam get-role": {
        if (state.denyGetRole) return { code: 254, stdout: "", stderr: "\nAn error occurred (AccessDenied) when calling the GetRole operation: not allowed\n" }
        const role = roles[option("--role-name")]
        return role ? ok({ Role: { RoleName: option("--role-name"), Arn: role.Arn, ...(role.trust ? { AssumeRolePolicyDocument: role.trust } : {}) } }) : { code: 254, stdout: "", stderr: "\nAn error occurred (NoSuchEntity) when calling the GetRole operation: The role cannot be found.\n" }
      }
      case "iam create-role": {
        const Arn = `arn:aws:iam::${account}:role/${option("--role-name")}`
        roles[option("--role-name")] = { Arn, trust: JSON.parse(option("--assume-role-policy-document")) }
        return ok({ Role: { RoleName: option("--role-name"), Arn } })
      }
      case "iam update-assume-role-policy":
        roles[option("--role-name")]!.trust = JSON.parse(option("--policy-document"))
        return ok()
      case "iam attach-role-policy":
        attached.push({ role: option("--role-name"), policy: option("--policy-arn") })
        return ok()
      default:
        return { code: 252, stdout: "", stderr: `the fake aws CLI does not know: ${args.join(" ")}` }
    }
  }
  return { exec, calls, roles, oidcProviders, attached, operations: () => calls.map((c) => `${c[0]} ${c[1]}`) }
}

const expectedTrust = (subjects: ReadonlyArray<string>) => ({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "SbxEdgeSidecarsOnly",
      Effect: "Allow",
      Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/oidc.example.com" },
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: { "oidc.example.com:aud": "sts.example" },
        StringLike: { "oidc.example.com:sub": [...subjects] },
      },
    },
  ],
})

// ---------------------------------------------------------------- the plugin's contributions

describe("the plugin", () => {
  test("is a credential plugin that needs sidecars and secrets, and sidecar identity only for a role", () => {
    const withKeys = aws()
    expect(withKeys.id).toBe("aws")
    expect(withKeys.kind).toBe("credential")
    expect(withKeys.requires).toEqual(["sidecars", "secrets"])
    expect(aws({ roleArn: ROLE }).requires).toEqual(["sidecars", "secrets", "sidecars.identity"])
    expect(aws({ roleArn: "" }).requires).toEqual(["sidecars", "secrets"])
  })

  test("static hosts: the global endpoints, then every regional service in the region", () => {
    const hosts = awsStaticHosts("eu-central-1")
    expect(hosts.slice(0, 6)).toEqual([
      "sts.amazonaws.com", "s3.amazonaws.com", "iam.amazonaws.com", "route53.amazonaws.com", "cloudfront.amazonaws.com", "organizations.us-east-1.amazonaws.com",
    ])
    expect(hosts.slice(6, 9)).toEqual(["sts.eu-central-1.amazonaws.com", "s3.eu-central-1.amazonaws.com", "ec2.eu-central-1.amazonaws.com"])
    for (const host of ["api.ecr.eu-central-1.amazonaws.com", "secretsmanager.eu-central-1.amazonaws.com", "bedrock-runtime.eu-central-1.amazonaws.com", "portal.sso.eu-central-1.amazonaws.com", "email.eu-central-1.amazonaws.com"]) {
      expect(hosts).toContain(host)
    }
    expect(hosts).toHaveLength(46)
    expect(new Set(hosts).size).toBe(46)
    expect(hosts.slice(6).every((h) => h.endsWith(".eu-central-1.amazonaws.com"))).toBe(true)
  })

  test("sandbox with a role: placeholder keys, and an edge sidecar that has only the CA secret and its identity", async () => {
    const { ctx } = fakeProfile()
    const part = await plain(plugin({ roleArn: ROLE, region: "eu-west-1", memoryMiB: 768 }).sandbox!(sandboxOf(ctx)))
    expect(part.env).toEqual({
      AWS_ACCESS_KEY_ID: "AKIASBXPLACEHOLDER00",
      AWS_SECRET_ACCESS_KEY: "sbx-placeholder-not-a-real-secret",
      AWS_REGION: "eu-west-1",
      AWS_DEFAULT_REGION: "eu-west-1",
      AWS_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
      REQUESTS_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
      SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
    })
    expect(part.egress).toBeUndefined()
    expect(part.sidecars).toHaveLength(1)
    const edge = part.sidecars![0]!
    expect(edge.name).toBe("edge")
    expect(edge.command).toEqual(["python3", "/opt/sbx/edge.py"])
    expect(edge.env).toEqual({ SBX_INTERCEPT: "amazonaws.com", SBX_NAME: "api", SBX_EDGE_OWNER: expect.any(String), AWS_REGION: "eu-west-1", SBX_AWS_DENY: "bedrock", AWS_ROLE_ARN: ROLE })
    expect(edge.secrets).toEqual(["sbx-edge-ca"])
    expect(edge.identityToken).toBe(true)
    expect(edge.memoryMiB).toBe(768)
  })

  test("sandbox without a role: the sidecar gets the static keys secret and no identity token", async () => {
    const { ctx } = fakeProfile()
    const part = await plain(plugin({ secret: "my-keys", caSecret: "my-ca", intercept: ["amazonaws.com", "example.org"] }).sandbox!(sandboxOf(ctx)))
    expect(part.env!.AWS_REGION).toBe("us-west-2")
    expect(Object.keys(part.env!).sort()).toEqual(["AWS_ACCESS_KEY_ID", "AWS_CA_BUNDLE", "AWS_DEFAULT_REGION", "AWS_REGION", "AWS_SECRET_ACCESS_KEY", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"])
    const edge = part.sidecars![0]!
    expect(edge.env).toEqual({ SBX_INTERCEPT: "amazonaws.com,example.org", SBX_NAME: "api", SBX_EDGE_OWNER: expect.any(String), AWS_REGION: "us-west-2", SBX_AWS_DENY: "bedrock" })
    expect(edge.secrets).toEqual(["my-ca", "my-keys"])
    expect(edge.identityToken).toBe(false)
    expect(edge.memoryMiB).toBe(512)
  })

  test("Amazon Bedrock only where asked for: the edge refuses it otherwise", async () => {
    const { ctx } = fakeProfile()
    const off = await plain(plugin({}).sandbox!(sandboxOf(ctx)))
    expect(off.sidecars![0]!.env!.SBX_AWS_DENY).toBe("bedrock")
    const on = await plain(plugin({ bedrock: true }).sandbox!(sandboxOf(ctx)))
    expect(on.sidecars![0]!.env!.SBX_AWS_DENY).toBeUndefined()
    // The edge's own rule: by the service a request is signed for, or the host it is sent to.
    const check = Bun.spawnSync(["python3", "-c", `
import importlib.util, os, sys
os.environ["SBX_AWS_DENY"] = "bedrock"
spec = importlib.util.spec_from_file_location("edge", sys.argv[1])
src = open(sys.argv[1]).read()
start = src.index("DENY = ")
ns = {"os": os}
exec(src[start:src.index("def intercepted")], ns)
d = ns["denied"]
print([d("bedrock-runtime.us-west-2.amazonaws.com"), d("bedrock.us-west-2.amazonaws.com"), d("x.amazonaws.com", "bedrock"), d("s3.us-west-2.amazonaws.com", "s3"), d("bedrockish.example.com")])
`, join(import.meta.dir, "../src/plugins/aws/edge/edge.py")])
    expect(check.stdout.toString().trim()).toBe("[True, True, True, False, False]")
  })

  test("the edge image is python with aiohttp, cryptography and edge.py", async () => {
    const { ctx } = fakeProfile()
    const { image } = (await plain(plugin().sandbox!(sandboxOf(ctx)))).sidecars![0]!
    expect(image.base).toBe("python:3.12-slim-trixie")
    const commands = [...image.steps].sort((a, b) => a.order - b.order).flatMap((s) => s.commands)
    expect(commands).toHaveLength(2)
    // The version specifiers are quoted: a bare `>` would be a shell redirection.
    expect(commands[0]).toMatch(/^RUN python3 -m pip install .*'aiohttp>=3\.10' 'cryptography>=43'$/)
    const written = /^RUN mkdir -p '\/opt\/sbx' && echo (\S+) \| base64 -d > '\/opt\/sbx\/edge\.py'$/.exec(commands[1]!)
    expect(Buffer.from(written![1]!, "base64").toString()).toBe(readFileSync(join(import.meta.dir, "../src/plugins/aws/edge/edge.py"), "utf8"))
  })

  test("a first boot is refused without the CA certificate (its image would never trust the edge); a plan is not", async () => {
    const { ctx } = fakeProfile()
    const p = plugin({ roleArn: ROLE })
    expect(() => p.sandbox!(sandboxOf(ctx, { firstBoot: true }))).toThrow("sbx init -p work")
    expect((await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true, planning: true })))).sidecars).toHaveLength(1)
    expect((await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: false })))).sidecars).toHaveLength(1)
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), "certificate\n")
    expect((await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true })))).sidecars).toHaveLength(1)
  })

  test("guest: what to intercept, the static hosts, and the boot and off steps", async () => {
    const { ctx } = fakeProfile()
    const guest = await plain(plugin({ region: "ap-south-1", intercept: ["amazonaws.com", "example.org"] }).guest!(sandboxOf(ctx)))
    expect(guest.env).toEqual({ SBX_INTERCEPT: "amazonaws.com,example.org", SBX_EDGE_HOSTS: awsStaticHosts("ap-south-1").join(" ") })
    expect(guest.secretEnv).toBeUndefined()
    expect(guest.steps).toEqual([
      { kind: "boot", order: 10, name: "aws", script: readFileSync(join(import.meta.dir, "../src/plugins/aws/guest/boot.sh"), "utf8") },
      { kind: "off", name: "aws", script: readFileSync(join(import.meta.dir, "../src/plugins/aws/guest/off.sh"), "utf8") },
    ])
  })

  test("exchanges: their domains go through the edge, which gets them, its own token and where to ask for the sandbox's identity", async () => {
    const { ctx } = fakeProfile()
    const served: ProfileContext = { ...ctx, profile: { ...ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    served.registry.edge.domains.push("github.com")
    served.registry.edge.exchanges.push({ id: "acme", domains: ["acme.test", "auth.acme.test"], tokenEndpoint: "https://auth.acme.test/v1/agents/token-exchange", audience: "https://auth.acme.test" })
    const p = plugin({ region: "us-west-2" })
    const edge = (await plain(p.sandbox!({ ...sandboxOf(served), sandbox: { ...sandboxOf(served).sandbox, owner: "ada" } }))).sidecars![0]!
    expect(edge.env!.SBX_INTERCEPT).toBe("amazonaws.com,github.com,acme.test,auth.acme.test")
    // Only the plugins' GitHub domains are GitHub's.
    expect(edge.env!.SBX_GITHUB_DOMAINS).toBe("github.com")
    expect(JSON.parse(edge.env!.SBX_EDGE_EXCHANGES!)).toEqual([
      { id: "acme", domains: ["acme.test", "auth.acme.test"], tokenEndpoint: "https://auth.acme.test/v1/agents/token-exchange", audience: "https://auth.acme.test", header: "Authorization", format: "Bearer {token}" },
    ])
    expect(edge.env!.SBX_IDENTITY_URL).toBe("https://sbx.example.com/v1/sandbox/identity-token")
    const claims = verifySandboxToken(edge.env!.SBX_EDGE_TOKEN!)
    expect(claims).toMatchObject({ profile: "work", sandbox: "api", owner: "ada", use: "edge" })
    // The sandbox resolves them to the edge, and is given no token.
    const guest = await plain(p.guest!(sandboxOf(served)))
    expect(guest.env!.SBX_INTERCEPT).toBe("amazonaws.com,github.com,acme.test,auth.acme.test")
    expect(guest.env!.SBX_EDGE_HOSTS!.split(" ")).toEqual(expect.arrayContaining(["acme.test", "auth.acme.test"]))
    expect(JSON.stringify(guest)).not.toContain(edge.env!.SBX_EDGE_TOKEN!)
    // A plan holds no real token.
    expect((await plain(p.sandbox!(sandboxOf(served, { planning: true })))).sidecars![0]!.env!.SBX_EDGE_TOKEN).toBe("<the edge's token for this boot>")
  })

  test("github.secret with {person}: doctor and the token are the person's own, by their name", async () => {
    const own = `p.${account()}.github`
    const gh = github({ secret: "p.{person}.github" })
    expect(await plain(gh.doctor!(fakeProfile({ secrets: [own] }).ctx))).toEqual([{ level: "ok", label: "GitHub token" }])
    const without = await plain(gh.doctor!(fakeProfile({ secrets: ["p.{person}.github"] }).ctx))
    expect(without).toMatchObject([{ level: "fix", label: "GitHub token", fix: expect.stringContaining("sbx secret set github ") }])
  })

  test("GitHub from an identity broker: an exchange with resource and basicUser, and no secret of anyone's", async () => {
    const { ctx } = fakeProfile()
    const served: ProfileContext = { ...ctx, profile: { ...ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    const gh = github({ broker: { tokenEndpoint: "https://auth.example.com/oauth2/token", audience: "https://auth.example.com" } })
    expect(gh.requires).toEqual(["sidecars"])
    gh.register!(served)
    expect(served.registry.edge.exchanges).toEqual([
      { id: "github", domains: ["github.com", "githubusercontent.com"], tokenEndpoint: "https://auth.example.com/oauth2/token", audience: "https://auth.example.com", resource: "github", basicUser: "x-access-token", personOnly: true },
    ])
    // Nothing kept: no person's secret, no store path, and GitHub's domains are the exchange's, not the swap's.
    expect(served.registry.edge.secrets).toEqual([])
    expect(served.registry.personSecrets ?? []).toEqual([])
    expect(served.registry.edge.domains).toEqual([])
    expect(served.registry.edge.hosts).toContain("api.github.com")
    const sbx = { ...sandboxOf(served), sandbox: { ...sandboxOf(served).sandbox, owner: "ada" } }
    const edge = (await plain(plugin({ region: "us-west-2" }).sandbox!(sbx))).sidecars![0]!
    expect(edge.env!.SBX_GITHUB_DOMAINS).toBeUndefined()
    expect(edge.env!.SBX_INTERCEPT).toBe("amazonaws.com,github.com,githubusercontent.com")
    expect(JSON.parse(edge.env!.SBX_EDGE_EXCHANGES!)).toEqual([
      { id: "github", domains: ["github.com", "githubusercontent.com"], tokenEndpoint: "https://auth.example.com/oauth2/token", audience: "https://auth.example.com", header: "Authorization", format: "Bearer {token}", resource: "github", basicUser: "x-access-token" },
    ])
    expect(edge.secrets).toEqual(["sbx-edge-ca", "sbx-aws"])
    // A sandbox made for a delegator acts as no person: no broker exchange for it at all.
    const delegated = { ...sbx, sandbox: { ...sbx.sandbox, delegated: "acme-ci" } }
    const dEdge = (await plain(plugin({ region: "us-west-2" }).sandbox!(delegated))).sidecars![0]!
    expect(dEdge.env!.SBX_EDGE_EXCHANGES).toBeUndefined()
    expect(dEdge.env!.SBX_EDGE_TOKEN).toBeUndefined()
    // Another exchange still goes to it; only the person's is left out.
    const both: ProfileContext = { ...served, registry: { ...served.registry, edge: { ...served.registry.edge, exchanges: [...served.registry.edge.exchanges, { id: "acme", domains: ["api.acme.test"], tokenEndpoint: "https://auth.acme.test/t", audience: "a" }] } } }
    const dBoth = (await plain(plugin({ region: "us-west-2" }).sandbox!({ ...delegated, ...both, sandbox: delegated.sandbox }))).sidecars![0]!
    expect(JSON.parse(dBoth.env!.SBX_EDGE_EXCHANGES!).map((one: { id: string }) => one.id)).toEqual(["acme"])
    // Inside, the same placeholders as without a broker.
    expect((await plain(gh.sandbox!(sbx))).env).toEqual({ GH_TOKEN: "sbx-gh-ada" })
    // The doctor says where GitHub comes from, and that nothing is kept.
    const said = await plain(gh.doctor!(served))
    expect(said).toEqual([{ level: "ok", label: expect.stringContaining("from the identity broker at https://auth.example.com (no token kept") }])
    expect((await plain(gh.doctor!(ctx)))[0]!.level).toBe("fix")
    // An exchange's resource and basicUser are checked.
    const bad: ProfileContext = { ...served, registry: { ...served.registry, edge: { ...served.registry.edge, exchanges: [{ ...served.registry.edge.exchanges[0]!, header: "X-Token" }] } } }
    await expect(plain(plugin().sandbox!(sandboxOf(bad)))).rejects.toThrow(/basicUser, which is for the Authorization header only/)
  })

  test("exchanges need a control plane, and are checked", async () => {
    const { ctx } = fakeProfile()
    ctx.registry.edge.exchanges.push({ id: "acme", domains: ["acme.test"], tokenEndpoint: "https://auth.acme.test/x", audience: "a" })
    await expect(plain(plugin().sandbox!(sandboxOf(ctx)))).rejects.toThrow(/control plane/)
    const served: ProfileContext = { ...ctx, profile: { ...ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    served.registry.edge.exchanges[0] = { id: "acme", domains: ["acme.test"], tokenEndpoint: "http://auth.acme.test/x", audience: "a" }
    await expect(plain(plugin().sandbox!(sandboxOf(served)))).rejects.toThrow(/https token endpoint/)
    served.registry.edge.exchanges[0] = { id: "acme", domains: ["acme.test"], tokenEndpoint: "https://auth.acme.test/x", audience: "a" }
    served.registry.edge.exchanges.push(served.registry.edge.exchanges[0])
    await expect(plain(plugin().sandbox!(sandboxOf(served)))).rejects.toThrow(/twice/)
    // Without any, nothing of them.
    const { ctx: plainCtx } = fakeProfile()
    expect(Object.keys((await plain(plugin().sandbox!(sandboxOf({ ...plainCtx, profile: { ...plainCtx.profile, sandboxUrl: "https://sbx.example.com" } })))).sidecars![0]!.env!)).not.toContain("SBX_EDGE_TOKEN")
  })

  test("image: the name-service module, and the CA certificate once the profile has one", () => {
    const { ctx } = fakeProfile()
    const before = plugin().image!(ctx)
    expect(before).toHaveLength(1)
    expect(before[0]!.order).toBe(60)
    const [write, ...build] = before[0]!.commands
    const source = /^RUN mkdir -p '\/opt\/sbx' && echo (\S+) \| base64 -d > '\/opt\/sbx\/nss_sbx\.c'$/.exec(write!)
    expect(Buffer.from(source![1]!, "base64").toString()).toBe(readFileSync(join(import.meta.dir, "../src/plugins/aws/nss_sbx.c"), "utf8"))
    expect(build).toEqual([
      "RUN gcc -shared -fPIC -O2 -Wall -o /usr/lib/$(uname -m)-linux-gnu/libnss_sbx.so.2 /opt/sbx/nss_sbx.c",
      "RUN sed -i -E 's/^hosts:.*/hosts:          files sbx dns/' /etc/nsswitch.conf",
    ])

    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n")
    const after = plugin().image!(ctx)
    expect(after).toHaveLength(2)
    expect(after[0]).toEqual(before[0]!)
    expect(after[1]!.order).toBe(90)
    expect(new Set(after.map((s) => s.id)).size).toBe(2)
    const [install, trust] = after[1]!.commands
    const certificate = /^RUN mkdir -p '\/usr\/local\/share\/ca-certificates' && echo (\S+) \| base64 -d > '\/usr\/local\/share\/ca-certificates\/sbx-edge\.crt'$/.exec(install!)
    expect(Buffer.from(certificate![1]!, "base64").toString()).toBe("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n")
    expect(trust).toBe("RUN update-ca-certificates")
  })

  test("edge.py intercepted() excludes EKS cluster Kubernetes API endpoints while keeping AWS EKS control-plane APIs intercepted", () => {
    const hosts = EKS_CASES.map(([h]) => h)
    const check = spawnSync(
      "python3",
      [
        "-c",
        `import base64, json, os, re, sys
os.environ["SBX_INTERCEPT"] = "amazonaws.com,github.com"
src = open(sys.argv[1]).read()
ns = {"os": os, "re": re, "json": json, "base64": base64}
exec(src[src.index("INTERCEPT = "):src.index("def my_ip")], ns)
print(json.dumps({h: ns["intercepted"](h) for h in json.loads(sys.argv[2])}))`,
        join(import.meta.dir, "../src/plugins/aws/edge/edge.py"),
        JSON.stringify(hosts),
      ],
      { encoding: "utf8" },
    )
    expect({ status: check.status, stderr: check.stderr }).toEqual({ status: 0, stderr: "" })
    expect(JSON.parse(check.stdout)).toEqual(Object.fromEntries(EKS_CASES))
  })

  test("boot.sh checks syntax, writes EKS cluster exclusions to /run/sbx/nss, and rebuilds libnss_sbx atomically when stale", () => {
    const bootPath = join(import.meta.dir, "../src/plugins/aws/guest/boot.sh")
    const syntax = spawnSync("bash", ["-n", bootPath], { encoding: "utf8" })
    expect({ status: syntax.status, stderr: syntax.stderr }).toEqual({ status: 0, stderr: "" })
    const bootSrc = readFileSync(bootPath, "utf8")
    for (const t of ["cmp -s /run/sbx/aws/nss_sbx.c /opt/sbx/nss_sbx.c", 'mv -f "${AWS_NSS}.tmp" "$AWS_NSS"', "!.eks.amazonaws.com", "!.eks.amazonaws.com.cn", "openssl s_client -connect", "BEGIN CERTIFICATE", "edge-ca.live"]) {
      expect(bootSrc).toContain(t)
    }
    expect(bootSrc).not.toContain("curl http://$EDGE_IP:443")

    // Exercise the relocated NSS setup section in an isolated temp root without touching host files.
    const root = emptyDir()
    const runSbx = join(root, "run-sbx")
    const optSbx = join(root, "opt-sbx")
    const usrLib = join(root, "usr-lib")
    const binDir = join(root, "bin")
    const etcHosts = join(root, "hosts")
    const etcNsswitch = join(root, "nsswitch.conf")
    mkdirSync(join(runSbx, "aws"), { recursive: true })
    mkdirSync(optSbx, { recursive: true })
    mkdirSync(usrLib, { recursive: true })
    mkdirSync(binDir, { recursive: true })
    writeFileSync(etcHosts, "127.0.0.1 localhost\n172.20.99.9 edge\n")
    writeFileSync(etcNsswitch, "hosts:          files dns\n")
    writeFileSync(join(runSbx, "aws", "nss_sbx.c"), "/* v2 */\n")
    writeFileSync(join(optSbx, "nss_sbx.c"), "/* v1 */\n")
    writeFileSync(join(binDir, "gcc"), "#!/usr/bin/env bash\nout=''\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && { out=\"$2\"; shift 2; continue; }; shift; done\necho built > \"$out\"\n", { mode: 0o755 })
    writeFileSync(
      join(binDir, "getent"),
      "#!/usr/bin/env bash\ncase \"$1:$2\" in\n  hosts:edge) echo '172.20.99.9 edge' ;;\n  ahostsv4:sts.amazonaws.com) echo '172.20.99.9 STREAM sts.amazonaws.com' ;;\n  *) exit 2 ;;\nesac\n",
      { mode: 0o755 },
    )

    const preamble = bootSrc.slice(0, bootSrc.indexOf("mkdir -p /run/sbx/bg"))
    const relocated = preamble
      .replaceAll('AWS_NSS="/usr/lib/$(uname -m)-linux-gnu/libnss_sbx.so.2"', `AWS_NSS="${usrLib}/libnss_sbx.so.2"`)
      .replaceAll("/run/sbx", runSbx)
      .replaceAll("/opt/sbx", optSbx)
      .replaceAll("/etc/hosts", etcHosts)
      .replaceAll("/etc/nsswitch.conf", etcNsswitch)
    for (const hostPath of ["/run/sbx", "/opt/sbx", "/etc/hosts", "/etc/nsswitch.conf", "/usr/lib"]) {
      expect(relocated.split("\n").filter((l) => !l.trimStart().startsWith("#") && l.includes(hostPath))).toEqual([])
    }

    const res = spawnSync("bash", ["-euo", "pipefail", "-c", `fail() { echo "FAIL:$1" >&2; exit 1; }\n${relocated}\n_aws_write_nss`], {
      encoding: "utf8",
      env: { PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_INTERCEPT: "amazonaws.com,github.com" },
    })
    expect({ status: res.status, stderr: res.stderr }).toEqual({ status: 0, stderr: "" })
    expect(readFileSync(join(usrLib, "libnss_sbx.so.2"), "utf8")).toBe("built\n")
    expect(existsSync(join(usrLib, "libnss_sbx.so.2.tmp"))).toBe(false)
    expect(readFileSync(join(optSbx, "nss_sbx.c"), "utf8")).toBe("/* v2 */\n")
    expect(readFileSync(etcNsswitch, "utf8")).toBe("hosts:          files sbx dns\n")
    expect(readFileSync(join(runSbx, "nss"), "utf8")).toBe("172.20.99.9\n!.eks.amazonaws.com\n!.eks.amazonaws.com.cn\namazonaws.com\ngithub.com\n")
    expect(bootSrc.indexOf("_aws_write_nss", bootSrc.indexOf("mkdir -p /run/sbx/bg"))).toBeGreaterThan(0)
  })

  test("edge.py compiles cleanly, binds _EARLY_SOCK only as __main__, and passes it to web.SockSite", () => {
    const edgePath = join(import.meta.dir, "../src/plugins/aws/edge/edge.py")
    const pyCheck = spawnSync("python3", ["-m", "py_compile", edgePath], { encoding: "utf8" })
    expect({ status: pyCheck.status, stderr: pyCheck.stderr }).toEqual({ status: 0, stderr: "" })
    const edgeSrc = readFileSync(edgePath, "utf8")
    expect(edgeSrc).toContain('if __name__ == "__main__":')
    expect(edgeSrc).toContain("_EARLY_SOCK")
    expect(edgeSrc).toContain("web.SockSite(runner, _EARLY_SOCK")
    expect(edgeSrc.indexOf("await gw.start()")).toBeLessThan(edgeSrc.indexOf("web.SockSite(runner, _EARLY_SOCK"))
  })
})

describe.skipIf(process.platform !== "linux" || !Bun.which("gcc"))("libnss_sbx (src/plugins/aws/nss_sbx.c)", () => {
  test("excludes !.eks.amazonaws.com and !.eks.amazonaws.com.cn while keeping AWS EKS control-plane APIs intercepted and honoring !exclusions", () => {
    const dir = emptyDir()
    const cfgPath = join(dir, "nss.cfg")
    const harnessPath = join(dir, "test_nss.c")
    const binPath = join(dir, "test_nss")
    const nssDir = join(import.meta.dir, "../src/plugins/aws")

    writeFileSync(
      harnessPath,
      `
#include <arpa/inet.h>
#include <netdb.h>
#include <nss.h>
#include <stdio.h>
#include "nss_sbx.c"

static const char *st_name(enum nss_status st) {
    if (st == NSS_STATUS_SUCCESS) return "SUCCESS";
    if (st == NSS_STATUS_NOTFOUND) return "NOTFOUND";
    if (st == NSS_STATUS_UNAVAIL) return "UNAVAIL";
    return "OTHER";
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        char buf4[1024], buf3[1024];
        struct gaih_addrtuple *pat = NULL;
        struct hostent he;
        int err = 0, herr = 0;
        enum nss_status s4 = _nss_sbx_gethostbyname4_r(argv[i], &pat, buf4, sizeof buf4, &err, &herr, NULL);
        char ip4[INET_ADDRSTRLEN] = "-";
        if (s4 == NSS_STATUS_SUCCESS && pat) inet_ntop(AF_INET, pat->addr, ip4, sizeof ip4);

        enum nss_status s3 = _nss_sbx_gethostbyname3_r(argv[i], AF_INET, &he, buf3, sizeof buf3, &err, &herr, NULL, NULL);
        char ip3[INET_ADDRSTRLEN] = "-";
        if (s3 == NSS_STATUS_SUCCESS && he.h_addr_list && he.h_addr_list[0]) inet_ntop(AF_INET, he.h_addr_list[0], ip3, sizeof ip3);

        printf("%s|%s|%s|%s|%s\\n", argv[i], st_name(s4), ip4, st_name(s3), ip3);
    }
    return 0;
}
`,
    )

    const compile = spawnSync("gcc", ["-O2", "-Wall", "-Wextra", "-Werror", `-I${nssDir}`, `-DNSS_SBX_CFG=${JSON.stringify(cfgPath)}`, "-o", binPath, harnessPath], {
      encoding: "utf8",
      env: { ...process.env, TMPDIR: dir },
    })
    expect({ status: compile.status, stderr: compile.stderr }).toEqual({ status: 0, stderr: "" })

    const runLookup = (hosts: string[]) => {
      const out = spawnSync(binPath, hosts, { encoding: "utf8" })
      expect({ status: out.status, stderr: out.stderr }).toEqual({ status: 0, stderr: "" })
      return Object.fromEntries(
        out.stdout
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((line) => {
            const [host, s4, ip4, s3, ip3] = line.split("|")
            expect(s4).toBe(s3!)
            expect(ip4).toBe(ip3!)
            return [host!, `${s4}:${ip4}`]
          }),
      )
    }

    // 1. Missing config -> UNAVAIL (fall through to DNS)
    expect(runLookup(["sts.amazonaws.com"])).toEqual({ "sts.amazonaws.com": "UNAVAIL:-" })

    // 2. Normal AWS/GitHub interception + !.eks.amazonaws.com(.cn) exclusions
    writeFileSync(cfgPath, "172.20.47.12\namazonaws.com\ngithub.com\n!.eks.amazonaws.com\n!.eks.amazonaws.com.cn\n")
    expect(runLookup(EKS_CASES.map(([h]) => h))).toEqual(
      Object.fromEntries(EKS_CASES.map(([h, ok]) => [h, ok ? "SUCCESS:172.20.47.12" : "NOTFOUND:-"])),
    )

    // 3. !domain excludes exact + subdomains regardless of line order
    writeFileSync(cfgPath, "172.20.47.12\n!exact.example.org\nexample.org\n")
    expect(runLookup(["exact.example.org", "sub.exact.example.org", "other.example.org"])).toEqual({
      "exact.example.org": "NOTFOUND:-",
      "sub.exact.example.org": "NOTFOUND:-",
      "other.example.org": "SUCCESS:172.20.47.12",
    })
  })
})

// ---------------------------------------------------------------- doctor

describe("doctor", () => {
  const withCertificate = (secrets: string[]) => {
    const profile = fakeProfile({ secrets })
    mkdirSync(profile.ctx.profile.dir, { recursive: true })
    writeFileSync(join(profile.ctx.profile.dir, "edge-ca.crt"), "certificate\n")
    return profile.ctx
  }

  test("the edge CA is the provider secret; a machine without its certificate reads it from there", async () => {
    const fix: Finding = { level: "fix", label: "edge CA", fix: "sbx init -p work" }
    const p = plugin({ roleArn: ROLE })
    expect((await plain(p.doctor!(fakeProfile().ctx)))[0]).toEqual(fix)
    expect((await plain(p.doctor!(fakeProfile({ secrets: ["sbx-edge-ca"] }).ctx)))[0]).toEqual({ level: "ok", label: "edge CA" })
    expect((await plain(p.doctor!(withCertificate([]))))[0]).toEqual(fix)
    expect((await plain(p.doctor!(withCertificate(["other-ca"]))))[0]).toEqual(fix)
    expect((await plain(p.doctor!(withCertificate(["sbx-edge-ca"]))))[0]).toEqual({ level: "ok", label: "edge CA" })
    expect((await plain(plugin({ roleArn: ROLE, caSecret: "other-ca" }).doctor!(withCertificate(["other-ca"]))))[0]).toEqual({ level: "ok", label: "edge CA" })
  })

  test("a role is named by the last part of its ARN", async () => {
    const findings = await plain(plugin({ roleArn: ROLE }).doctor!(withCertificate(["sbx-edge-ca"])))
    expect(findings).toEqual([{ level: "ok", label: "edge CA" }, { level: "ok", label: "AWS role sbx-acme-dev" }])
  })

  test("without a role, the static keys secret must exist", async () => {
    expect(await plain(plugin().doctor!(withCertificate(["sbx-edge-ca", "sbx-aws"])))).toEqual([{ level: "ok", label: "edge CA" }, { level: "ok", label: "AWS static keys secret" }])
    const missing = (await plain(plugin().doctor!(withCertificate(["sbx-edge-ca"]))))[1]!
    expect(missing.level).toBe("fix")
    expect(missing.label).toBe("AWS static keys secret")
    expect(missing.fix).toContain("sbx aws-setup -p work --aws-profile")
    expect(missing.fix).toContain("sbx secret aws -p work --aws-profile")
  })
})

// ---------------------------------------------------------------- exchanges and the CA

describe("an edge whose domains grow", () => {
  const ACME = { id: "acme", domains: ["auth.acme.test"], tokenEndpoint: "https://auth.acme.test/token", audience: "https://auth.acme.test" }
  const served = (secrets: string[] = ["sbx-edge-ca"]) => {
    const made = fakeProfile({ secrets })
    const ctx: ProfileContext = { ...made.ctx, profile: { ...made.ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    return { ...made, ctx }
  }

  test("init makes a CA that covers the exchanges' domains", async () => {
    const { ctx, put } = served([])
    ctx.registry.edge.exchanges.push(ACME)
    await invoke(plugin(), "init", [], ctx)
    expect(permittedDomains(put[0]!.values.SBX_CA_CERT!)).toEqual(["amazonaws.com", "auth.acme.test"])
  })

  test("a CA made before them: a new sandbox is refused, a wake is told, and doctor says to rotate it", async () => {
    const { ctx, said } = served()
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com"])).certificate)
    ctx.registry.edge.exchanges.push(ACME)
    const p = plugin()
    await expect(plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true })))).rejects.toThrow("profile work's edge CA can't sign for auth.acme.test (it was made before a plugin added it to the edge), so TLS to that host would fail in its sandboxes: run `sbx init --rotate-ca -p work`")
    await plain(p.sandbox!(sandboxOf(ctx)))
    expect(said.join("\n")).toContain("warning: profile work's edge CA can't sign for auth.acme.test")
    expect((await plain(p.doctor!(ctx)))[0]).toEqual({ level: "fix", label: "edge CA (does not cover auth.acme.test)", fix: "sbx init --rotate-ca -p work" })
    // Once rotated, all is well.
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com", "acme.test"])).certificate)
    expect((await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true })))).sidecars).toHaveLength(1)
    expect((await plain(p.doctor!(ctx)))[0]).toEqual({ level: "ok", label: "edge CA" })
  })

  test("rotating keeps every name the old CA signed for (another profile's), and adds this one's", async () => {
    const { ctx, put } = served()
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com", "other.example"])).certificate)
    ctx.registry.edge.exchanges.push(ACME)
    await invoke(plugin(), "init", ["--rotate-ca"], ctx)
    expect(permittedDomains(put[0]!.values.SBX_CA_CERT!)!.sort()).toEqual(["amazonaws.com", "auth.acme.test", "other.example"])
  })

  test("with the one store, this machine's certificate follows the store's CA (rotated by another profile)", async () => {
    const { ctx, said } = served()
    const rotated = (await generateCa(["amazonaws.com", "acme.test"])).certificate
    const stored: ProfileContext = { ...ctx, profile: { ...ctx.profile, secretStore: "the test's store" }, provider: { ...ctx.provider, readSecret: async () => ({ SBX_CA_CERT: rotated, SBX_CA_KEY: "k" }) } }
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com"])).certificate)
    stored.registry.edge.exchanges.push(ACME)
    const p = plugin()
    expect((await plain(p.doctor!(stored))).find((f) => f.label.startsWith("edge CA"))).toEqual({ level: "ok", label: "edge CA" })
    expect(readFileSync(join(ctx.profile.dir, "edge-ca.crt"), "utf8")).toBe(rotated)
    // Where the store can't be read (a person's machine), the copy here is what there is.
    const unread: ProfileContext = { ...stored, provider: { ...stored.provider, readSecret: async () => { throw new Error("through the control plane") } } }
    expect((await plain(p.doctor!(unread))).find((f) => f.label.startsWith("edge CA"))).toEqual({ level: "ok", label: "edge CA" })
    void said
  })

  test("the permitted names are read from the certificate; one without a constraint covers all", async () => {
    const { certificate } = await generateCa(["amazonaws.com", "github.com"])
    expect(permittedDomains(certificate)).toEqual(["amazonaws.com", "github.com"])
    expect(uncovered(["amazonaws.com", "github.com"], ["sts.amazonaws.com", "github.com", "api.github.com.evil.example", "x.acme.test"])).toEqual(["api.github.com.evil.example", "x.acme.test"])
    expect(uncovered(null, ["anything.example"])).toEqual([])
  })

  test("no one let in is given an identity at the edge: a sandbox acts as its maker only", () => {
    // Everyone in a sandbox has sudo, so nothing at the edge tells people apart: a visitor's own
    // identity there would be the maker's agents' to use. There is nothing to give the edge.
    expect(plugin().admit).toBeUndefined()
    expect(plugin({ roleArn: "arn:aws:iam::123456789012:role/{person}-dev" }).admit).toBeUndefined()
  })

  test("exchanges set in the configuration ([edge.exchanges.NAME]) are registered like a plugin's, and checked", () => {
    const { ctx } = served()
    edgeExchanges({ acme: { domains: ["api.acme.test"], token_endpoint: "https://auth.acme.test/token", audience: "https://auth.acme.test", format: "Token {token}" } }).register!(ctx)
    expect(ctx.registry.edge.exchanges).toEqual([{ id: "acme", domains: ["api.acme.test"], tokenEndpoint: "https://auth.acme.test/token", audience: "https://auth.acme.test", format: "Token {token}" }])
    expect(ctx.registry.edge.hosts).toContain("api.acme.test")
    expect(() => edgeExchanges({ acme: { domains: "api.acme.test" } })).toThrow("acme: domains is a list of host names")
    expect(() => edgeExchanges({ acme: { domains: ["a.test"], tokenendpoint: "x" } })).toThrow("acme: tokenendpoint is not a setting of an exchange")
    const more = served().ctx
    edgeExchanges({ gh: { domains: ["github.com"], token_endpoint: "https://auth.acme.test/token", audience: "a", resource: "github", basic_user: "x-access-token" } }).register!(more)
    expect(more.registry.edge.exchanges[0]).toMatchObject({ resource: "github", basicUser: "x-access-token" })
  })
})

// ---------------------------------------------------------------- init

describe("init", () => {
  test("stores the CA's key and certificate as the provider secret and writes only the certificate to the profile", async () => {
    const { ctx, put, said } = fakeProfile()
    expect(existsSync(ctx.profile.dir)).toBe(false)
    await invoke(plugin({ intercept: ["amazonaws.com", "example.org"], caSecret: "my-ca" }), "init", [], ctx)

    expect(put).toHaveLength(1)
    expect(put[0]!.name).toBe("my-ca")
    expect(Object.keys(put[0]!.values).sort()).toEqual(["SBX_CA_CERT", "SBX_CA_KEY"])
    const { SBX_CA_KEY: key, SBX_CA_CERT: certificate } = put[0]!.values as { SBX_CA_KEY: string; SBX_CA_CERT: string }
    expect(key).toStartWith("-----BEGIN PRIVATE KEY-----\n")
    expect(new X509Certificate(certificate).checkPrivateKey(createPrivateKey(key))).toBe(true)

    expect(readdirSync(ctx.profile.dir)).toEqual(["edge-ca.crt"])
    expect(readFileSync(join(ctx.profile.dir, "edge-ca.crt"), "utf8")).toBe(certificate)
    const text = (await run("openssl", ["x509", "-noout", "-text", "-in", join(ctx.profile.dir, "edge-ca.crt")])).stdout
    expect(text).toMatch(/X509v3 Name Constraints: critical\s+Permitted:\s+DNS:amazonaws\.com\s+DNS:example\.org\s/)
    expect(said.join("\n")).toContain(join(ctx.profile.dir, "edge-ca.crt"))
    expect(said.join("\n")).not.toContain("PRIVATE KEY")
  })

  test("refuses to replace an existing CA without --rotate-ca, and replaces it with", async () => {
    const { ctx, put, said } = fakeProfile()
    const p = plugin()
    const path = join(ctx.profile.dir, "edge-ca.crt")
    await invoke(p, "init", [], ctx)
    const first = readFileSync(path, "utf8")
    expect(put).toHaveLength(1)

    said.length = 0
    await invoke(p, "init", [], ctx)
    expect(put).toHaveLength(1)
    expect(readFileSync(path, "utf8")).toBe(first)
    expect(said).toHaveLength(1)
    expect(said[0]).toContain("--rotate-ca")

    await invoke(p, "init", ["--rotate-ca"], ctx)
    expect(put).toHaveLength(2)
    expect(put[1]!.name).toBe("sbx-edge-ca")
    const second = readFileSync(path, "utf8")
    expect(second).not.toBe(first)
    expect(second).toBe(put[1]!.values.SBX_CA_CERT!)
    expect(put[1]!.values.SBX_CA_KEY).not.toBe(put[0]!.values.SBX_CA_KEY)
    expect(said.join("\n")).toContain("old CA")
  })

  /** A profile with the one store, whose CA secret is `held` (as the store has it). */
  const withStore = async (held: Record<string, string> | null, readFails = false) => {
    const made = fakeProfile({ secrets: held ? ["sbx-edge-ca"] : [] })
    const ctx: ProfileContext = {
      ...made.ctx,
      profile: { ...made.ctx.profile, secretStore: "the test's store" },
      provider: {
        ...made.ctx.provider,
        readSecret: async () => {
          if (readFails || !held) throw new Error("not read here")
          return held
        },
      },
    }
    return { ...made, ctx }
  }

  test("with the one store, a CA there is never made over: not from a machine with no copy, nor from another provider's directory", async () => {
    const theirs = await generateCa(["amazonaws.com", "other.example"])
    const { ctx, put, said } = await withStore({ SBX_CA_KEY: theirs.key, SBX_CA_CERT: theirs.certificate })
    expect(existsSync(join(ctx.profile.dir, "edge-ca.crt"))).toBe(false)
    await invoke(plugin(), "init", [], ctx)
    expect(put).toHaveLength(0)
    expect(said.join("\n")).toContain("--rotate-ca")
    // This machine's copy is the store's.
    expect(readFileSync(join(ctx.profile.dir, "edge-ca.crt"), "utf8")).toBe(theirs.certificate)
  })

  test("with the one store, rotating starts from the store's names, never a stale copy here", async () => {
    const theirs = await generateCa(["amazonaws.com", "other.example", "later.example"])
    const { ctx, put } = await withStore({ SBX_CA_KEY: theirs.key, SBX_CA_CERT: theirs.certificate })
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com", "stale.example"])).certificate)
    ctx.registry.edge.exchanges.push({ id: "acme", domains: ["auth.acme.test"], tokenEndpoint: "https://auth.acme.test/token", audience: "https://auth.acme.test" })
    await invoke(plugin(), "init", ["--rotate-ca"], ctx)
    expect(permittedDomains(put[0]!.values.SBX_CA_CERT!)!.sort()).toEqual(["amazonaws.com", "auth.acme.test", "later.example", "other.example"])
  })

  test("with the one store, a CA there that can't be read is not rotated blind", async () => {
    const { ctx, put } = await withStore({ SBX_CA_CERT: "x" }, true)
    await expect(invoke(plugin(), "init", ["--rotate-ca"], ctx)).rejects.toThrow("could not be read to see what it signs for")
    expect(put).toHaveLength(0)
  })

  test("with the one store and no CA in it, one is made, whatever copy this machine has", async () => {
    const { ctx, put } = await withStore(null)
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["amazonaws.com", "stale.example"])).certificate)
    await invoke(plugin(), "init", [], ctx)
    expect(put).toHaveLength(1)
    expect(permittedDomains(put[0]!.values.SBX_CA_CERT!)).toEqual(["amazonaws.com"])
  })

  test("without the store, a CA the provider keeps is not made over from a machine with no copy", async () => {
    const { ctx, put, said } = fakeProfile({ secrets: ["sbx-edge-ca"] })
    await invoke(plugin(), "init", [], ctx)
    expect(put).toHaveLength(0)
    expect(said.join("\n")).toContain("--rotate-ca")
  })

  test("writes no certificate when the provider did not take the secret", async () => {
    const { ctx } = fakeProfile({ putSecret: async () => Promise.reject(new Error("provider is down")) })
    await expect(invoke(plugin(), "init", [], ctx)).rejects.toThrow("provider is down")
    expect(existsSync(join(ctx.profile.dir, "edge-ca.crt"))).toBe(false)
  })
})

// ---------------------------------------------------------------- aws-setup

describe("aws-setup", () => {
  const quiet = async (work: () => Promise<unknown>) => {
    const log = spyOn(console, "log").mockImplementation(() => {})
    try {
      await work()
      return log.mock.calls.map((c) => c.join(" ")).join("\n")
    } finally {
      log.mockRestore()
    }
  }

  test("the trust policy allows exactly the provider's subjects, for its issuer and audience", () => {
    expect(trustPolicy("123456789012", IDENTITY)).toEqual(expectedTrust(IDENTITY.subjects))
    const both = [`${IDENTITY.subjects[0]!.split(":sandbox_name:")[0]}:sandbox_id:*`, IDENTITY.subjects[0]!]
    expect(trustPolicy("123456789012", { ...IDENTITY, subjects: both }).Statement[0]!.Condition.StringLike).toEqual({ "oidc.example.com:sub": both })
    expect(trustPolicy("123456789012", { ...IDENTITY, issuer: "https://oidc.example.com/" })).toEqual(expectedTrust(IDENTITY.subjects))
    expect(() => trustPolicy("123456789012", { ...IDENTITY, subjects: [] })).toThrow("refusing")
  })

  test("a new account: registers the issuer, creates the role with the trust policy, attaches AdministratorAccess", async () => {
    const { ctx, said, identityOf, put } = fakeProfile()
    const cli = fakeAwsCli()
    const printed = await quiet(() => invoke(plugin({}, cli.exec), "aws-setup", ["--aws-profile", "admin"], ctx))

    expect(identityOf).toEqual(["edge"])
    expect(cli.operations()).toEqual([
      "sts get-caller-identity", "iam list-open-id-connect-providers", "iam create-open-id-connect-provider", "iam get-role", "iam create-role", "iam attach-role-policy",
    ])
    expect(cli.calls.every((c) => c.slice(-4).join(" ") === "--profile admin --output json")).toBe(true)
    expect(cli.calls[2]).toEqual([
      "iam", "create-open-id-connect-provider", "--url", "https://oidc.example.com", "--client-id-list", "sts.example", "--tags", "Key=purpose,Value=sbx-fake-sandboxes",
      "--profile", "admin", "--output", "json",
    ])
    expect(cli.oidcProviders).toEqual(["arn:aws:iam::123456789012:oidc-provider/oidc.example.com"])

    // No role is configured, so it is named after the profile.
    expect(Object.keys(cli.roles)).toEqual(["sbx-work"])
    expect(cli.roles["sbx-work"]!.trust).toEqual(expectedTrust(IDENTITY.subjects))
    const create = cli.calls[4]!
    expect(create.slice(0, 6)).toEqual(["iam", "create-role", "--role-name", "sbx-work", "--max-session-duration", "3600"])
    expect(create[create.indexOf("--description") + 1]).toBe("sbx profile work: Fake acme/dev, app sbx")
    expect(create.slice(create.indexOf("--tags") + 1, create.indexOf("--tags") + 3)).toEqual(["Key=purpose,Value=sbx-fake-sandboxes", "Key=sbx-profile,Value=work"])
    expect(cli.attached).toEqual([{ role: "sbx-work", policy: "arn:aws:iam::aws:policy/AdministratorAccess" }])

    expect(said.join("\n")).toContain("AWS account 123456789012 as arn:aws:iam::123456789012:user/admin; Fake account acme (ac-123)")
    expect(said.join("\n")).toContain("created role sbx-work")
    expect(printed).toContain('role_arn = "arn:aws:iam::123456789012:role/sbx-work"')
    expect(printed).toContain("[profiles.work.aws]")
    expect(put).toEqual([])
  })

  test("an existing role: keeps its name from the configured ARN and only brings the trust policy and attachments in line", async () => {
    const { ctx, said } = fakeProfile()
    const stale = { Version: "2012-10-17", Statement: [] }
    const cli = fakeAwsCli({
      oidcProviders: ["arn:aws:iam::123456789012:oidc-provider/oidc.example.com"],
      roles: { "sbx-acme-dev": { Arn: ROLE, trust: stale } },
    })
    const printed = await quiet(() =>
      invoke(plugin({ roleArn: ROLE }, cli.exec), "aws-setup", ["--aws-profile", "admin", "--policy-arn", "arn:aws:iam::aws:policy/ReadOnlyAccess", "--policy-arn", "arn:aws:iam::123456789012:policy/deploy"], ctx),
    )

    expect(cli.operations()).toEqual([
      "sts get-caller-identity", "iam list-open-id-connect-providers", "iam get-role", "iam add-client-id-to-open-id-connect-provider", "iam update-assume-role-policy", "iam attach-role-policy", "iam attach-role-policy",
    ])
    expect(cli.roles["sbx-acme-dev"]!.trust).toEqual(expectedTrust(IDENTITY.subjects))
    expect(cli.attached).toEqual([
      { role: "sbx-acme-dev", policy: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
      { role: "sbx-acme-dev", policy: "arn:aws:iam::123456789012:policy/deploy" },
    ])
    expect(said.join("\n")).toContain("OIDC provider oidc.example.com already registered")
    expect(said.join("\n")).toContain("role sbx-acme-dev exists; trust policy brought up to date")
    expect(said.join("\n")).toContain("attached ReadOnlyAccess, deploy")
    // Already configured: nothing to add to the configuration.
    expect(said.join("\n")).toContain(`already uses ${ROLE}`)
    expect(printed).toBe("")
  })

  test("a role that an earlier run set up for another provider keeps trusting that one too: a profile can change provider and back", async () => {
    const { ctx, said } = fakeProfile()
    const modal = {
      Sid: "SbxEdgeSidecarsOnly", Effect: "Allow", Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/oidc.modal.com" }, Action: "sts:AssumeRoleWithWebIdentity",
      Condition: { StringEquals: { "oidc.modal.com:aud": "oidc.modal.com" }, StringLike: { "oidc.modal.com:sub": ["modal:workspace_id:w:*"] } },
    }
    // Not sbx's own: a statement someone added by hand is not carried over, as before.
    const byHand = { Sid: "Mine", Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "sts:AssumeRole" }
    const cli = fakeAwsCli({
      oidcProviders: ["arn:aws:iam::123456789012:oidc-provider/oidc.example.com"],
      roles: { "sbx-acme-dev": { Arn: ROLE, trust: { Version: "2012-10-17", Statement: [modal, byHand] } } },
    })
    await quiet(() => invoke(plugin({ roleArn: ROLE }, cli.exec), "aws-setup", ["--aws-profile", "admin"], ctx))
    expect(cli.roles["sbx-acme-dev"]!.trust).toEqual({ ...expectedTrust(IDENTITY.subjects), Statement: [...expectedTrust(IDENTITY.subjects).Statement, { ...modal, Sid: "SbxEdgeSidecarsOnly2" }] })
    expect(said.join("\n")).toContain("role sbx-acme-dev exists; trust policy brought up to date (it still trusts oidc.modal.com too)")

    // Run again with the same provider: its own statement is replaced, not doubled.
    await quiet(() => invoke(plugin({ roleArn: ROLE }, cli.exec), "aws-setup", ["--aws-profile", "admin"], ctx))
    expect((cli.roles["sbx-acme-dev"]!.trust as { Statement: unknown[] }).Statement).toHaveLength(2)
  })

  test("--role-name wins over the configured role and the profile's default", async () => {
    const { ctx } = fakeProfile()
    const cli = fakeAwsCli()
    await quiet(() => invoke(plugin({ roleArn: ROLE }, cli.exec), "aws-setup", ["--aws-profile", "admin", "--role-name", "custom"], ctx))
    expect(Object.keys(cli.roles)).toEqual(["custom"])
    expect(cli.attached).toEqual([{ role: "custom", policy: "arn:aws:iam::aws:policy/AdministratorAccess" }])
  })

  test("changes nothing when it cannot tell whether the role exists, or when its inputs are missing", async () => {
    const denied = fakeAwsCli({ oidcProviders: ["arn:aws:iam::123456789012:oidc-provider/oidc.example.com"], denyGetRole: true })
    await expect(invoke(plugin({}, denied.exec), "aws-setup", ["--aws-profile", "admin"], fakeProfile().ctx)).rejects.toThrow("aws iam get-role failed: An error occurred (AccessDenied)")
    expect(denied.operations()).toEqual(["sts get-caller-identity", "iam list-open-id-connect-providers", "iam get-role"])

    const untouched = fakeAwsCli()
    await expect(invoke(plugin({}, untouched.exec), "aws-setup", [], fakeProfile().ctx)).rejects.toThrow("--aws-profile")
    await expect(invoke(plugin({}, untouched.exec), "aws-setup", ["--aws-profile", "admin"], fakeProfile({ capabilities: ["sidecars", "secrets"] }).ctx)).rejects.toThrow("no identity")
    expect(untouched.calls).toEqual([])

    const missing: Exec = async () => ({ code: -1, stdout: "", stderr: "Error: spawn aws ENOENT" })
    await expect(invoke(plugin({}, missing), "aws-setup", ["--aws-profile", "admin"], fakeProfile().ctx)).rejects.toThrow("aws CLI is not installed")
  })
})

// ---------------------------------------------------------------- secret aws

describe("secret aws", () => {
  test("stores a local profile's static keys as the provider secret", async () => {
    const { ctx, put, said } = fakeProfile()
    const cli = fakeAwsCli({ credentials: { AccessKeyId: "AKIAEXAMPLEEXAMPLE00", SecretAccessKey: "not-a-real-secret-value" } })
    await invoke(plugin({ secret: "my-keys" }, cli.exec), "secret aws", ["--aws-profile", "dev"], ctx)
    expect(cli.calls).toEqual([["configure", "export-credentials", "--profile", "dev", "--format", "process"]])
    expect(put).toEqual([{ name: "my-keys", values: { AWS_ACCESS_KEY_ID: "AKIAEXAMPLEEXAMPLE00", AWS_SECRET_ACCESS_KEY: "not-a-real-secret-value" } }])
    expect(said.join("\n")).not.toContain("not-a-real-secret-value")
    expect(said.join("\n")).not.toContain("warning")
  })

  test("warns that session credentials expire, and keeps their token", async () => {
    const { ctx, put, said } = fakeProfile()
    const cli = fakeAwsCli({ credentials: { AccessKeyId: "ASIAEXAMPLEEXAMPLE00", SecretAccessKey: "not-a-real-secret-value", SessionToken: "not-a-real-token", Expiration: "2030-01-01T00:00:00+00:00" } })
    await invoke(plugin({}, cli.exec), "secret aws", ["--aws-profile", "dev"], ctx)
    expect(put).toEqual([{ name: "sbx-aws", values: { AWS_ACCESS_KEY_ID: "ASIAEXAMPLEEXAMPLE00", AWS_SECRET_ACCESS_KEY: "not-a-real-secret-value", AWS_SESSION_TOKEN: "not-a-real-token" } }])
    expect(said[0]).toContain("session credentials")
  })

  test("stores nothing without --aws-profile or when the aws CLI fails", async () => {
    const { ctx, put } = fakeProfile()
    const cli = fakeAwsCli()
    await expect(invoke(plugin({}, cli.exec), "secret aws", [], ctx)).rejects.toThrow("--aws-profile")
    expect(cli.calls).toEqual([])
    await expect(invoke(plugin({}, cli.exec), "secret aws", ["--aws-profile", "nobody"], ctx)).rejects.toThrow("aws configure export-credentials failed: The config profile (nobody) could not be found")
    expect(put).toEqual([])
  })
})

// ---------------------------------------------------------------- the CA

// The openssl on PATH, and macOS's own (LibreSSL) where that is another one.
const opensslBuilds = [...new Set([Bun.which("openssl") ?? "openssl", ...(existsSync("/usr/bin/openssl") ? ["/usr/bin/openssl"] : [])])]

describe.each(opensslBuilds)("the edge CA, made with %s", (openssl) => {
  const now = new Date("2026-01-15T10:20:30Z")
  let made: ReturnType<typeof generateCa> | undefined
  const theCa = () => (made ??= generateCa(["amazonaws.com", "Example.org."], { openssl, now }))
  const saved = async () => {
    const ca = await theCa()
    const dir = emptyDir()
    writeFileSync(join(dir, "ca.crt"), ca.certificate)
    writeFileSync(join(dir, "ca.key"), ca.key, { mode: 0o600 })
    return { ca, dir }
  }
  const mustRun = async (args: string[]) => {
    const out = await run(openssl, args)
    if (out.code !== 0) throw new Error(`${openssl} ${args.join(" ")}: ${out.stderr}`)
    return out
  }

  test("is a ten-year CA for leaf certificates, critically name-constrained to the intercepted domains", async () => {
    const { ca, dir } = await saved()
    expect(ca.certificate).toStartWith("-----BEGIN CERTIFICATE-----\n")
    expect(ca.certificate).toEndWith("-----END CERTIFICATE-----\n")
    const text = (await mustRun(["x509", "-noout", "-text", "-in", join(dir, "ca.crt")])).stdout
    expect(text).toMatch(/X509v3 Name Constraints: critical\s+Permitted:\s+DNS:amazonaws\.com\s+DNS:example\.org\s/)
    expect(text).toMatch(/X509v3 Basic Constraints: critical\s+CA:TRUE, pathlen:0\s/)
    expect(text).toMatch(/X509v3 Key Usage: critical\s+Digital Signature, Certificate Sign, CRL Sign\s/)
    expect(text).toMatch(/X509v3 Subject Key Identifier:/)
    // Those four extensions and no other.
    expect(text.match(/X509v3 (?!extensions)[^\n]+:/g)).toHaveLength(4)
    expect(text).toMatch(/Signature Algorithm: ecdsa-with-SHA256/)
    expect(text).toMatch(/Version: 3 /)

    const certificate = new X509Certificate(ca.certificate)
    expect(certificate.subject).toBe("CN=sbx edge CA")
    expect(certificate.issuer).toBe("CN=sbx edge CA")
    expect(certificate.ca).toBe(true)
    // From the day before `now`, for 3651 days.
    expect(new Date(certificate.validFrom).toISOString()).toBe("2026-01-14T10:20:30.000Z")
    expect(new Date(certificate.validTo).toISOString()).toBe("2036-01-13T10:20:30.000Z")
    expect(certificate.verify(certificate.publicKey)).toBe(true)
  })

  test("has an EC P-256 key in PKCS#8 that matches the certificate", async () => {
    const { ca, dir } = await saved()
    expect(ca.key).toStartWith("-----BEGIN PRIVATE KEY-----\n")
    const key = createPrivateKey(ca.key)
    expect(key.asymmetricKeyType).toBe("ec")
    expect(key.asymmetricKeyDetails?.namedCurve).toBe("prime256v1")
    const certificate = new X509Certificate(ca.certificate)
    expect(certificate.checkPrivateKey(key)).toBe(true)
    const spki = (k: ReturnType<typeof createPublicKey>) => Buffer.from(k.export({ type: "spki", format: "der" })).toString("base64")
    expect(spki(certificate.publicKey)).toBe(spki(createPublicKey(key)))
    // And as openssl sees them.
    const fromCertificate = (await mustRun(["x509", "-noout", "-pubkey", "-in", join(dir, "ca.crt")])).stdout
    const fromKey = (await mustRun(["pkey", "-pubout", "-in", join(dir, "ca.key")])).stdout
    expect(fromCertificate).toContain("BEGIN PUBLIC KEY")
    expect(fromKey.trim()).toBe(fromCertificate.trim())
  })

  test("signs for an intercepted host and is not accepted for any other", async () => {
    const { dir } = await saved()
    const leaf = async (host: string) => {
      const base = join(dir, host)
      writeFileSync(`${base}.cnf`, `[req]\ndistinguished_name = name\nprompt = no\n[name]\nCN = ${host}\n[leaf]\nsubjectAltName = DNS:${host}\nbasicConstraints = critical, CA:FALSE\n`)
      await mustRun(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", `${base}.key`])
      await mustRun(["req", "-new", "-sha256", "-config", `${base}.cnf`, "-key", `${base}.key`, "-out", `${base}.csr`])
      await mustRun([
        "x509", "-req", "-sha256", "-days", "2", "-in", `${base}.csr`, "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-set_serial", "1",
        "-extfile", `${base}.cnf`, "-extensions", "leaf", "-out", `${base}.crt`,
      ])
      const out = await run(openssl, ["verify", "-CAfile", join(dir, "ca.crt"), `${base}.crt`])
      return `${out.stdout}${out.stderr}`
    }
    expect(await leaf("s3.us-west-2.amazonaws.com")).toMatch(/: OK/)
    const refused = await leaf("login.example.com")
    expect(refused).not.toMatch(/: OK/)
    expect(refused).toMatch(/permitted subtree violation/)
  })

  test("is new every time and leaves nothing behind", async () => {
    const first = await theCa()
    const second = await generateCa(["amazonaws.com"], { openssl })
    expect(second.key).not.toBe(first.key)
    const serials = [first, second].map((ca) => new X509Certificate(ca.certificate).serialNumber)
    expect(serials[0]).not.toBe(serials[1])
    for (const serial of serials) expect(serial).toMatch(/^[0-9A-F]{2,40}$/)
    // Without a date given, it is valid from yesterday for ten years.
    const certificate = new X509Certificate(second.certificate)
    expect(Math.abs(Date.now() - 86_400_000 - new Date(certificate.validFrom).getTime())).toBeLessThan(120_000)
    expect(new Date(certificate.validTo).getTime() - new Date(certificate.validFrom).getTime()).toBe(3651 * 86_400_000)
    expect(readdirSync(temp)).toEqual([])
  })
})

describe("the edge CA's domains", () => {
  test("are normalized, and anything that would not constrain the CA is refused", async () => {
    expect(constrainedDomains([".AmazonAWS.com", "amazonaws.com", " example.org. "])).toEqual(["amazonaws.com", "example.org"])
    expect(() => constrainedDomains([])).toThrow("at least one domain")
    for (const bad of ["", "com", "*.amazonaws.com", "amazonaws.com, permitted;DNS:example.com", "a b.com", "exa$mple.com", "-bad.example.com", "example.com\nkeyUsage = critical"]) {
      expect(() => constrainedDomains(["amazonaws.com", bad])).toThrow("not a domain")
    }
    await expect(generateCa([])).rejects.toThrow("at least one domain")
  })

  test("a missing openssl is reported, and nothing is left behind", async () => {
    await expect(generateCa(["amazonaws.com"], { openssl: join(scratch, "no-such-openssl") })).rejects.toThrow("needs openssl")
    expect(readdirSync(temp)).toEqual([])
  })
})

// ---------------------------------------------------------------- an edge without AWS

describe("an edge without AWS (exchanges only)", () => {
  const SVC = { id: "svc", domains: ["api.svc.test"], tokenEndpoint: "https://auth.svc.test/token", audience: "https://auth.svc.test" }
  const served = (capabilities?: Capability[]) => {
    const made = fakeProfile({ secrets: ["sbx-edge-ca"], ...(capabilities ? { capabilities } : {}) })
    const ctx: ProfileContext = { ...made.ctx, profile: { ...made.ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    return { ...made, ctx }
  }

  test("does nothing in a profile with no exchange, and needs nothing of the provider then", async () => {
    const { ctx } = served([])
    const p = plugin({ access: false })
    expect(p.requires).toEqual([])
    expect(p.commands!.map((c) => c.name)).toEqual(["init"])
    await plain(p.preflight!(ctx))
    expect(await plain(p.doctor!(ctx))).toEqual([])
    expect(await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true })))).toEqual({})
    expect(await plain(p.guest!(sandboxOf(ctx)))).toEqual({})
    expect(await plain(p.image!(ctx))).toEqual([])
  })

  test("with one: an edge with no AWS role, keys, domains or doctor fix", async () => {
    const { ctx } = served()
    mkdirSync(ctx.profile.dir, { recursive: true })
    writeFileSync(join(ctx.profile.dir, "edge-ca.crt"), (await generateCa(["api.svc.test"])).certificate)
    ctx.registry.edge.exchanges.push(SVC)
    const p = plugin({ access: false, roleArn: "arn:aws:iam::1:role/ignored" })
    const spec = await plain(p.sandbox!(sandboxOf(ctx, { firstBoot: true })))
    expect(Object.keys(spec.env!).filter((k) => k.startsWith("AWS_"))).toEqual([])
    const edge = spec.sidecars![0]!
    expect(edge.env!.SBX_AWS_OFF).toBe("1")
    expect(edge.env!.SBX_INTERCEPT).toBe("api.svc.test")
    expect(edge.env).not.toHaveProperty("AWS_ROLE_ARN")
    expect(edge.env).not.toHaveProperty("SBX_AWS_DENY")
    expect(edge.secrets).toEqual(["sbx-edge-ca"])
    expect(edge.identityToken).toBe(false)
    expect(JSON.parse(edge.env!.SBX_EDGE_EXCHANGES!)[0].id).toBe("svc")
    expect(await plain(p.doctor!(ctx))).toEqual([{ level: "ok", label: "edge CA" }])
    const guest = await plain(p.guest!(sandboxOf(ctx)))
    expect(guest.env!.SBX_EDGE_HOSTS).toBe("api.svc.test")
    // The sandbox's boot checks the edge with one of its own names, not an AWS one.
    expect(guest.env!.SBX_AWS_OFF).toBe("1")
  })

  test("boot.sh with no AWS: checks the edge with the first name it intercepts, never an AWS one", () => {
    const bootSrc = readFileSync(join(import.meta.dir, "../src/plugins/aws/guest/boot.sh"), "utf8")
    const root = emptyDir()
    const binDir = join(root, "bin")
    mkdirSync(binDir, { recursive: true })
    // The edge answers for the services' names; AWS names resolve as they would without an edge.
    writeFileSync(
      join(binDir, "getent"),
      "#!/usr/bin/env bash\ncase \"$1:$2\" in\n  hosts:edge) echo '172.20.99.9 edge' ;;\n  ahostsv4:api.svc.test) echo '172.20.99.9 STREAM api.svc.test' ;;\n  ahostsv4:sts.amazonaws.com) echo '32.1.2.3 STREAM sts.amazonaws.com' ;;\n  *) exit 2 ;;\nesac\n",
      { mode: 0o755 },
    )
    const start = bootSrc.indexOf("# The name the boot checks the edge with")
    const probe = bootSrc.slice(start, bootSrc.indexOf("_aws_write_nss() {"))
    const check = bootSrc.slice(bootSrc.indexOf('  got=$(getent ahostsv4 "$EDGE_PROBE"'), bootSrc.indexOf('  echo "[sbx] ${SBX_AWS_OFF'))
    const run = (env: Record<string, string>) =>
      spawnSync("bash", ["-euo", "pipefail", "-c", `fail() { echo "FAIL:$1" >&2; exit 1; }\nEDGE_IP=172.20.99.9\n${probe}\n${check}\necho "$EDGE_PROBE"`], {
        encoding: "utf8",
        env: { PATH: `${binDir}:${process.env.PATH ?? ""}`, ...env },
      })
    const off = run({ SBX_AWS_OFF: "1", SBX_INTERCEPT: "!.eks.amazonaws.com,.api.svc.test,other.test" })
    expect({ status: off.status, out: off.stdout.trim(), err: off.stderr }).toEqual({ status: 0, out: "api.svc.test", err: "" })
    // With AWS, the AWS name is the one checked: here it isn't the edge's, which fails as before.
    const on = run({ SBX_INTERCEPT: "amazonaws.com,api.svc.test" })
    expect(on.status).toBe(1)
    expect(on.stderr).toContain("FAIL:sts.amazonaws.com does not resolve to the edge (32.1.2.3 != 172.20.99.9)")

    // No AWS and nothing intercepted (an edge only for the one store's secrets): nothing goes
    // through it, so the boot neither checks a name nor fails.
    const runDir = join(root, "run-sbx")
    mkdirSync(runDir, { recursive: true })
    const hosts = join(root, "hosts")
    writeFileSync(hosts, "127.0.0.1 localhost\n")
    const fn = bootSrc.slice(bootSrc.indexOf("_aws_write_nss() {"), bootSrc.indexOf("mkdir -p /run/sbx/bg")).replaceAll("/run/sbx", runDir).replaceAll("/etc/hosts", hosts)
    const none = spawnSync("bash", ["-euo", "pipefail", "-c", `fail() { echo "FAIL:$1" >&2; exit 1; }\n${probe}\n${fn}\n_aws_write_nss\necho "none=$EDGE_NONE"`], {
      encoding: "utf8",
      env: { PATH: `${binDir}:${process.env.PATH ?? ""}`, SBX_AWS_OFF: "1", SBX_INTERCEPT: "!.eks.amazonaws.com" },
    })
    expect({ status: none.status, err: none.stderr }).toEqual({ status: 0, err: "" })
    expect(none.stdout).toContain("the edge intercepts no names: nothing goes through it")
    expect(none.stdout).toContain("none=1")
    // It does not wait for the edge's name either: one that is late, or gone, fails no boot.
    expect(existsSync(join(runDir, "nss"))).toBe(false)
    expect(bootSrc).toContain('[ -n "$EDGE_NONE" ] && exit 0')
  })

  test("with one, on a provider that can't run the edge: refused, saying why", async () => {
    const { ctx } = served([])
    ctx.registry.edge.exchanges.push(SVC)
    const p = plugin({ access: false })
    await expect(plain(p.preflight!(ctx))).rejects.toThrow("profile work: svc needs the edge, a sidecar the fake provider can't run (it has no sidecars or secrets)")
  })
})

describe("a role per person (aws.role_arn with {person})", () => {
  const TEMPLATE = "arn:aws:iam::123456789012:role/people/{person}-{profile}"
  const served = (capabilities: Capability[] = ["sidecars", "secrets"]) => {
    const made = fakeProfile({ secrets: ["sbx-edge-ca"], capabilities })
    const ctx: ProfileContext = { ...made.ctx, profile: { ...made.ctx.profile, sandboxUrl: "https://sbx.example.com" } }
    return { ...made, ctx }
  }
  const ownedBy = (ctx: ProfileContext, owner: string) => ({ ...sandboxOf(ctx), sandbox: { ...sandboxOf(ctx).sandbox, owner } })

  test("the template: only {person} and {profile}, in an IAM role ARN; a plain role is as before", () => {
    expect(rolePerPerson(undefined)).toBe(false)
    expect(rolePerPerson(ROLE)).toBe(false)
    expect(rolePerPerson(TEMPLATE)).toBe(true)
    expect(rolePerPerson("arn:aws:iam::123456789012:role/sbx-{profile}")).toBe(false)
    expect(() => rolePerPerson("arn:aws:iam::123456789012:role/{who}")).toThrow(/only \{person\} and \{profile\}/)
    expect(() => rolePerPerson("arn:aws:s3:::bucket/{person}")).toThrow(/not an IAM role ARN/)
    expect(() => plugin({ roleArn: "arn:aws:iam::123456789012:role/{who}" })).toThrow(/only \{person\}/)
  })

  test("one shared role with the control plane's identity: no sidecar identity, the maker's sessions, nothing for a delegator", async () => {
    const { ctx } = served()
    const shared = "arn:aws:iam::123456789012:role/sbx-profiles/{profile}"
    const p = plugin({ roleArn: shared, identity: "control-plane" })
    expect(p.requires).toEqual(["sidecars", "secrets"])
    const edge = (await plain(p.sandbox!(ownedBy(ctx, "ada")))).sidecars![0]!
    expect(edge.env!.SBX_AWS_ROLE_PER_PERSON).toBe("arn:aws:iam::123456789012:role/sbx-profiles/work")
    expect(edge.env).not.toHaveProperty("AWS_ROLE_ARN")
    expect(edge.identityToken).toBe(false)
    expect(edge.env!.SBX_IDENTITY_URL).toBe("https://sbx.example.com/v1/sandbox/identity-token")
    const delegated = await plain(p.sandbox!({ ...ownedBy(ctx, "ada"), sandbox: { ...ownedBy(ctx, "ada").sandbox, delegated: "acme-pages" } }))
    expect(delegated.sidecars![0]!.env).not.toHaveProperty("SBX_AWS_ROLE_PER_PERSON")
    // The default stays the provider's identity.
    const provider = await plain(plugin({ roleArn: shared }).sandbox!(sandboxOf(fakeProfile({ secrets: ["sbx-edge-ca"] }).ctx)))
    expect(provider.sidecars![0]!.identityToken).toBe(true)
    expect(provider.sidecars![0]!.env!.AWS_ROLE_ARN).toBe("arn:aws:iam::123456789012:role/sbx-profiles/work")
  })

  test("the visitor placeholder is the same everywhere (edge.py, the node proxy, person.sh)", () => {
    expect(VISITOR_AKID).toBe("AKIASBXVISITOR000000")
    expect(VISITOR_AKID).toHaveLength(20)
    expect(readFileSync(join(import.meta.dir, "../src/plugins/aws/edge/edge.py"), "utf8")).toContain(`VISITOR_AKID = "${VISITOR_AKID}"`)
    expect(readFileSync(join(import.meta.dir, "../src/providers/nitro/guest/daemons/src/node_proxy/aws_maker.rs"), "utf8")).toContain(`VISITOR_AKID: &str = "${VISITOR_AKID}"`)
    expect(readFileSync(join(import.meta.dir, "../src/plugins/aws/guest/person.sh"), "utf8")).toContain(VISITOR_AKID)
  })

  test("needs no sidecar identity: the edge gets each person's role, with the profile filled in, and the control plane's identity", async () => {
    const { ctx } = served()
    const p = plugin({ roleArn: TEMPLATE, region: "eu-west-1" })
    expect(p.requires).toEqual(["sidecars", "secrets"])
    const spec = await plain(p.sandbox!(ownedBy(ctx, "ada")))
    // What the sandbox itself runs signs with the sandbox's placeholder: the maker's.
    expect(spec.env!.AWS_ACCESS_KEY_ID).toBe("AKIASBXPLACEHOLDER00")
    const edge = spec.sidecars![0]!
    expect(edge.env!.SBX_AWS_ROLE_PER_PERSON).toBe("arn:aws:iam::123456789012:role/people/{person}-work")
    expect(edge.env).not.toHaveProperty("AWS_ROLE_ARN")
    expect(edge.env).not.toHaveProperty("SBX_EDGE_EXCHANGES")
    expect(edge.env!.SBX_IDENTITY_URL).toBe("https://sbx.example.com/v1/sandbox/identity-token")
    expect(verifySandboxToken(edge.env!.SBX_EDGE_TOKEN!)).toMatchObject({ profile: "work", sandbox: "api", owner: "ada", use: "edge" })
    expect(edge.identityToken).toBe(false)
    expect(edge.secrets).toEqual(["sbx-edge-ca"])
    expect(edge.env!.SBX_EDGE_OWNER).toBe("ada")
    // Made for a delegator: no one's role, whatever its owner is called.
    const delegated = await plain(p.sandbox!({ ...ownedBy(ctx, "ada"), sandbox: { ...ownedBy(ctx, "ada").sandbox, delegated: "acme-pages" } }))
    expect(delegated.sidecars![0]!.env).not.toHaveProperty("SBX_AWS_ROLE_PER_PERSON")
    expect(delegated.sidecars![0]!.env).not.toHaveProperty("AWS_ROLE_ARN")
    // A plain role with {profile} gets it filled in, and still needs the sidecar's identity.
    const plainRole = await plain(plugin({ roleArn: "arn:aws:iam::123456789012:role/sbx-{profile}" }).sandbox!(sandboxOf(fakeProfile({ secrets: ["sbx-edge-ca"] }).ctx)))
    expect(plainRole.sidecars![0]!.env!.AWS_ROLE_ARN).toBe("arn:aws:iam::123456789012:role/sbx-work")
    expect(plainRole.sidecars![0]!.identityToken).toBe(true)
  })

  test("needs a control plane, and doctor says so; aws-setup won't make one role for it", async () => {
    const { ctx } = fakeProfile({ secrets: ["sbx-edge-ca"], capabilities: ["sidecars", "secrets"] })
    const p = plugin({ roleArn: TEMPLATE })
    await expect(plain(p.sandbox!(ownedBy(ctx, "ada")))).rejects.toThrow(/a role per person .* needs the sandbox's identity from a control plane/)
    const findings = await plain(p.doctor!(ctx))
    expect(findings.find((f) => f.label.startsWith("AWS role per person"))).toMatchObject({ level: "fix" })
    const ok = await plain(p.doctor!(served().ctx))
    expect(ok.find((f) => f.label.startsWith("AWS role per person"))).toEqual({ level: "ok", label: "AWS role per person: people/{person}-work" })
    await expect(invoke(p, "aws-setup", ["--aws-profile", "admin"], served().ctx)).rejects.toThrow(/role per person/)
  })

  test("someone let in to another's sandbox signs with the visitor placeholder; the maker's account as the sandbox (guest person.d/aws.sh)", async () => {
    const { ctx } = served()
    const guest = await plain(plugin({ roleArn: TEMPLATE }).guest!(ownedBy(ctx, "ada")))
    expect(guest.env!.SBX_AWS_OWNER).toBe("ada")
    const file = guest.files!.find((f) => f.path === "/run/sbx/person.d/aws.sh")!
    expect(file).toBeDefined()
    // A plain role: no such script, everyone acts as the profile's role.
    const plainGuest = await plain(plugin({ roleArn: ROLE }).guest!(sandboxOf(fakeProfile({ secrets: ["sbx-edge-ca"] }).ctx)))
    expect(plainGuest.files!.map((f) => f.path)).not.toContain("/run/sbx/person.d/aws.sh")
    expect(plainGuest.env).not.toHaveProperty("SBX_AWS_OWNER")
    // Run it as ssh's person.sh sources it, against a scratch people directory.
    const root = emptyDir()
    mkdirSync(join(root, "people"), { recursive: true })
    const run = (person: string) => {
      writeFileSync(join(root, "people", `${person}.env`), `GH_TOKEN=sbx-gh-${person}\nAWS_ACCESS_KEY_ID=old\n`)
      const script = file.content.replaceAll("/run/sbx/ssh/people", join(root, "people"))
      const r = spawnSync("bash", ["-euc", `person=${person}; home=/home/${person}; SBX_AWS_OWNER=ada\n${script}`], { encoding: "utf8" })
      expect({ status: r.status, stderr: r.stderr }).toEqual({ status: 0, stderr: "" })
      return readFileSync(join(root, "people", `${person}.env`), "utf8")
    }
    const visitor = run("bo")
    expect(visitor).toContain(`AWS_ACCESS_KEY_ID=${VISITOR_AKID}\n`)
    expect(visitor).toContain("GH_TOKEN=sbx-gh-bo")
    expect(visitor).not.toContain("AWS_ACCESS_KEY_ID=old")
    // The maker's own account is left as it is (the sandbox's placeholder, theirs).
    expect(run("ada")).toBe("GH_TOKEN=sbx-gh-ada\nAWS_ACCESS_KEY_ID=old\n")
  })
})
