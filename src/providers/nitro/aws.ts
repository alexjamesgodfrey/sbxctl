/**
 * Shared AWS services for the Nitro provider:
 * - Secrets Manager (`secrets` capability + per-boot ephemeral secrets)
 * - SSM Parameter Store (`registry` capability — `kv` with atomic `ifAbsent` locks)
 * - STS caller identity
 * - Connect token HS256 JWT signing (`connectTokens` capability)
 * - Ephemeral EC P-256 CA generation for host/sidecar egress proxies
 */
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto"
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { EgressRule } from "../../core/plugin.ts"
import { SbxError, type SandboxProviderShape } from "../../core/provider.ts"
import { shortMessage, type NitroTransport, type ResolvedNitroConfig } from "./types.ts"

export interface AwsExecOptions {
  readonly input?: string
  readonly cliInputJson?: string
  readonly timeoutMs?: number
}

export interface AwsServices {
  readonly awsJson: <A = Record<string, any>>(args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<A>
  readonly awsText: (args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<string>
  readonly accountId: () => Promise<{ readonly account: string; readonly arn: string }>
  readonly kv: {
    readonly list: (prefix: string) => Promise<ReadonlyArray<{ readonly key: string; readonly value: string }>>
    readonly get: (key: string) => Promise<string | null>
    readonly put: (key: string, value: string, options?: { readonly ifAbsent?: boolean }) => Promise<boolean>
    readonly delete: (key: string) => Promise<void>
  }
  readonly hasSecret: (name: string) => Promise<boolean>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  readonly readSecret: (name: string) => Promise<Readonly<Record<string, string>>>
  readonly deleteSecretNow: (secretId: string) => Promise<void>
  readonly putEphemeralSecret: (secretId: string, payload: string) => Promise<string>
  readonly secretArn: (name: string) => Promise<string>
  readonly resolveEgressRoutes: (rules: ReadonlyArray<EgressRule>) => Promise<Record<string, ReadonlyArray<readonly [string, string]>>>
  readonly ensureConnectSigningKey: () => Promise<string>
  readonly signConnectToken: (target: string, port: number, metadata: string, ttlSeconds?: number) => Promise<string>
  readonly ensureSnapshotBucket: (bucketName: string) => Promise<string>
  readonly presignS3Url: (method: "GET" | "PUT", bucket: string, key: string, expiresSeconds?: number) => Promise<string>
  readonly s3HeadObject: (bucket: string, key: string) => Promise<boolean>
  readonly s3CopyObject: (bucket: string, sourceKey: string, destKey: string) => Promise<void>
  readonly s3DeleteObject: (bucket: string, key: string) => Promise<void>
}

export interface CaPair {
  readonly caKey: string
  readonly caCert: string
}

const b64u = (buf: Buffer | string) => Buffer.from(buf).toString("base64url")

/** Generate an ephemeral EC P-256 CA key + self-signed certificate using OpenSSL. */
export const generateEphemeralCa = (commonName = "sbx-nitro egress proxy"): CaPair => {
  const dir = mkdtempSync(join(tmpdir(), "sbx-nitro-ca-"))
  try {
    const keyPath = join(dir, "ca.key")
    const certPath = join(dir, "ca.crt")
    const out = spawnSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "30",
        "-subj", `/CN=${commonName}`,
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-addext", "authorityKeyIdentifier=keyid:always,issuer",
      ],
      { encoding: "utf8" },
    )
    if (out.status === 0) {
      return { caKey: readFileSync(keyPath, "utf8"), caCert: readFileSync(certPath, "utf8") }
    }
    // Fallback minimal keypair error if openssl isn't installed locally
    const fallback = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    void fallback
    throw new SbxError({ message: `generating ephemeral egress CA failed: ${(out.stderr || out.error?.message || "").trim().slice(0, 300)}` })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

export const createAwsServices = (config: ResolvedNitroConfig, transport: NitroTransport): AwsServices => {
  const baseArgs = (json = true) => [
    "--region",
    config.region,
    ...(config.awsProfile ? ["--profile", config.awsProfile] : []),
    ...(json ? ["--output", "json"] : ["--output", "text"]),
  ]

  const awsRaw = async (args: ReadonlyArray<string>, options: AwsExecOptions & { json?: boolean } = {}) => {
    let tempDir: string | undefined
    const inputArgs: string[] = []
    if (options.cliInputJson !== undefined) {
      tempDir = mkdtempSync(join(tmpdir(), "sbx-aws-"))
      const filePath = join(tempDir, "input.json")
      writeFileSync(filePath, options.cliInputJson, { mode: 0o600 })
      inputArgs.push("--cli-input-json", `file://${filePath}`)
    }
    try {
      const full = [...args, ...inputArgs, ...baseArgs(options.json ?? true)]
      const res = await transport.exec("aws", full, {
        ...(options.input !== undefined ? { input: options.input } : {}),
        timeoutMs: options.timeoutMs ?? 60_000,
      })
      if (res.code === -1 && res.stderr.includes("ENOENT")) {
        throw new SbxError({ message: "the aws CLI is not installed (or not on PATH)" })
      }
      return res
    } finally {
      if (tempDir) rmSync(tempDir, { recursive: true, force: true })
    }
  }

  const formatAwsError = (args: ReadonlyArray<string>, stderr: string, code: number) => {
    const line = stderr.trim().split("\n").map((l) => l.trim()).filter(Boolean).join(" ").slice(0, 300) || `exit ${code}`
    if (/Unable to locate credentials|ExpiredToken|AuthFailure|InvalidClientTokenId|AccessDenied/i.test(stderr)) {
      return new SbxError({
        message: `aws ${args.slice(0, 2).join(" ")} failed (${line}). Sign in to AWS first (aws login, SSO, or AWS_PROFILE)`,
      })
    }
    return new SbxError({ message: `aws ${args.slice(0, 2).join(" ")} failed: ${line}` })
  }

  const awsJson = async <A = Record<string, any>>(args: ReadonlyArray<string>, options?: AwsExecOptions): Promise<A> => {
    const res = await awsRaw(args, { ...options, json: true })
    if (res.code !== 0) throw formatAwsError(args, res.stderr, res.code)
    if (!res.stdout.trim()) return {} as A
    try {
      return JSON.parse(res.stdout) as A
    } catch {
      throw new SbxError({ message: `aws ${args.slice(0, 2).join(" ")} did not print JSON` })
    }
  }

  const awsText = async (args: ReadonlyArray<string>, options?: AwsExecOptions): Promise<string> => {
    const res = await awsRaw(args, { ...options, json: false })
    if (res.code !== 0) throw formatAwsError(args, res.stderr, res.code)
    return res.stdout.trim()
  }

  let callerPromise: Promise<{ readonly account: string; readonly arn: string }> | undefined
  const accountId = () =>
    (callerPromise ??= awsJson<{ Account: string; Arn: string }>(["sts", "get-caller-identity"])
      .then((out) => ({ account: String(out.Account), arn: String(out.Arn) }))
      .catch((cause) => {
        callerPromise = undefined
        throw cause
      }))

  // ---------------------------------------------------------------- Secrets Manager

  const secretId = (name: string) => `${config.appPrefix}/secret/${name}`

  const describeSecret = async (id: string) => {
    const res = await awsRaw(["secretsmanager", "describe-secret", "--secret-id", id], { json: true })
    if (res.code !== 0) {
      if (/ResourceNotFoundException/.test(res.stderr)) return null
      throw formatAwsError(["secretsmanager", "describe-secret"], res.stderr, res.code)
    }
    return JSON.parse(res.stdout) as { ARN: string; DeletedDate?: unknown }
  }

  const hasSecret = async (name: string): Promise<boolean> => {
    const info = await describeSecret(secretId(name))
    return Boolean(info && !info.DeletedDate)
  }

  const upsertSecretString = async (id: string, secretString: string, tags: ReadonlyArray<string>): Promise<string> => {
    const payload = JSON.stringify({ SecretId: id, SecretString: secretString })
    const put = await awsRaw(["secretsmanager", "put-secret-value"], { json: true, cliInputJson: payload })
    if (put.code === 0) return (JSON.parse(put.stdout) as { ARN?: string }).ARN ?? id
    if (/marked for deletion|InvalidRequestException/.test(put.stderr)) {
      await awsJson(["secretsmanager", "restore-secret", "--secret-id", id])
      const retry = await awsJson<{ ARN?: string }>(["secretsmanager", "put-secret-value"], { cliInputJson: payload })
      return retry.ARN ?? id
    }
    if (!/ResourceNotFoundException/.test(put.stderr)) {
      throw formatAwsError(["secretsmanager", "put-secret-value"], put.stderr, put.code)
    }
    const createPayload = JSON.stringify({
      Name: id,
      SecretString: secretString,
      Tags: tags.map((t) => {
        const [Key, Value] = t.split("=")
        return { Key: Key!, Value: Value! }
      }),
    })
    const created = await awsRaw(["secretsmanager", "create-secret"], { json: true, cliInputJson: createPayload })
    if (created.code === 0) return (JSON.parse(created.stdout) as { ARN?: string }).ARN ?? id
    if (/ResourceExistsException/.test(created.stderr)) {
      const retry = await awsJson<{ ARN?: string }>(["secretsmanager", "put-secret-value"], { cliInputJson: payload })
      return retry.ARN ?? id
    }
    throw formatAwsError(["secretsmanager", "create-secret"], created.stderr, created.code)
  }

  const putSecret = async (name: string, values: Readonly<Record<string, string>>) => {
    await upsertSecretString(secretId(name), JSON.stringify(values), [`sbxctl:app=${config.app}`, "sbxctl:kind=secret"])
  }

  const readSecret = async (name: string): Promise<Readonly<Record<string, string>>> => {
    const id = secretId(name)
    const res = await awsRaw(["secretsmanager", "get-secret-value", "--secret-id", id], { json: true })
    if (res.code !== 0) {
      if (/ResourceNotFoundException/.test(res.stderr)) {
        throw new SbxError({ message: `${config.description} has no secret named ${name}` })
      }
      throw formatAwsError(["secretsmanager", "get-secret-value"], res.stderr, res.code)
    }
    const parsed = JSON.parse(res.stdout) as { SecretString?: string }
    try {
      const obj = JSON.parse(parsed.SecretString ?? "{}") as unknown
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        throw new Error("not a JSON object")
      }
      return obj as Readonly<Record<string, string>>
    } catch {
      throw new SbxError({ message: `AWS secret ${id} does not contain a JSON object` })
    }
  }

  const secretArn = async (name: string): Promise<string> => {
    const info = await describeSecret(secretId(name))
    if (!info || info.DeletedDate) {
      throw new SbxError({ message: `${config.description} has no secret named ${name}` })
    }
    return info.ARN
  }

  const putEphemeralSecret = (id: string, payload: string) =>
    upsertSecretString(id, payload, [`sbxctl:app=${config.app}`, "sbxctl:kind=ephemeral"])

  const deleteSecretNow = async (id: string) => {
    const res = await awsRaw(["secretsmanager", "delete-secret", "--secret-id", id, "--force-delete-without-recovery"], { json: true })
    if (res.code !== 0 && !/ResourceNotFoundException/.test(res.stderr)) {
      throw formatAwsError(["secretsmanager", "delete-secret"], res.stderr, res.code)
    }
  }

  const resolveEgressRoutes = async (rules: ReadonlyArray<EgressRule>) => {
    const byDomain = new Map<string, Array<readonly [string, string]>>()
    for (const rule of rules) {
      const values = rule.secret ? await readSecret(rule.secret) : {}
      const headers = Object.entries(rule.headers).map(([headerName, rawValue]) => {
        const filled = rawValue.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, key: string) => {
          if (values[key] === undefined) {
            throw new SbxError({
              message: `the egress rule for ${rule.domain} uses $${key}, which ${rule.secret ? `the secret ${rule.secret} doesn't have` : "needs a secret"}`,
            })
          }
          return values[key]!
        })
        return [headerName, filled] as const
      })
      const domain = rule.domain.toLowerCase()
      byDomain.set(domain, [...(byDomain.get(domain) ?? []), ...headers])
    }
    return Object.fromEntries(byDomain)
  }

  // ---------------------------------------------------------------- SSM Parameter Store (registry KV)

  const kvPrefix = `/sbx/${config.app}/kv/`
  const paramName = (key: string) => `${kvPrefix}${key.replace(/^\/+/, "")}`

  const kv: SandboxProviderShape["kv"] extends infer T
    ? {
        readonly list: (prefix: string) => Promise<ReadonlyArray<{ readonly key: string; readonly value: string }>>
        readonly get: (key: string) => Promise<string | null>
        readonly put: (key: string, value: string, options?: { readonly ifAbsent?: boolean }) => Promise<boolean>
        readonly delete: (key: string) => Promise<void>
      }
    : never = {
    list: async (prefix) => {
      const found: Array<{ key: string; value: string }> = []
      let nextToken: string | undefined
      do {
        const args = ["ssm", "get-parameters-by-path", "--path", kvPrefix, "--recursive"]
        if (nextToken) args.push("--next-token", nextToken)
        const page = await awsJson<{ Parameters?: ReadonlyArray<{ Name: string; Value: string }>; NextToken?: string }>(args)
        for (const p of page.Parameters ?? []) {
          const key = p.Name.startsWith(kvPrefix) ? p.Name.slice(kvPrefix.length) : p.Name
          if (key.startsWith(prefix)) found.push({ key, value: p.Value })
        }
        nextToken = page.NextToken
      } while (nextToken)
      return found
    },
    get: async (key) => {
      const res = await awsRaw(["ssm", "get-parameter", "--name", paramName(key)], { json: true })
      if (res.code !== 0) {
        if (/ParameterNotFound/.test(res.stderr)) return null
        throw formatAwsError(["ssm", "get-parameter"], res.stderr, res.code)
      }
      return (JSON.parse(res.stdout) as { Parameter?: { Value?: string } }).Parameter?.Value ?? null
    },
    put: async (key, value, options) => {
      const tier = Buffer.byteLength(value, "utf8") > 4096 ? "Advanced" : "Standard"
      const args = [
        "ssm", "put-parameter",
        "--name", paramName(key),
        "--type", "String",
        "--tier", tier,
        "--value", value,
        ...(options?.ifAbsent ? [] : ["--overwrite"]),
      ]
      const res = await awsRaw(args, { json: true })
      if (res.code === 0) return true
      if (options?.ifAbsent && /ParameterAlreadyExists/.test(res.stderr)) return false
      throw formatAwsError(["ssm", "put-parameter"], res.stderr, res.code)
    },
    delete: async (key) => {
      const res = await awsRaw(["ssm", "delete-parameter", "--name", paramName(key)], { json: true })
      if (res.code !== 0 && !/ParameterNotFound/.test(res.stderr)) {
        throw formatAwsError(["ssm", "delete-parameter"], res.stderr, res.code)
      }
    },
  }

  // ---------------------------------------------------------------- Connect token HS256 JWT

  let connectKeyPromise: Promise<string> | undefined
  const connectKeySecretId = `${config.appPrefix}/connect-key`

  const ensureConnectSigningKey = () =>
    (connectKeyPromise ??= (async () => {
      const existing = await awsRaw(["secretsmanager", "get-secret-value", "--secret-id", connectKeySecretId], { json: true })
      if (existing.code === 0) {
        const str = (JSON.parse(existing.stdout) as { SecretString?: string }).SecretString ?? ""
        try {
          const parsed = JSON.parse(str) as { secret_hex?: string }
          if (parsed.secret_hex) return parsed.secret_hex
        } catch {
          if (/^[0-9a-f]{32,}$/i.test(str.trim())) return str.trim()
        }
      } else if (!/ResourceNotFoundException/.test(existing.stderr)) {
        throw formatAwsError(["secretsmanager", "get-secret-value"], existing.stderr, existing.code)
      }

      const generated = randomBytes(32).toString("hex")
      const createPayload = JSON.stringify({
        Name: connectKeySecretId,
        SecretString: JSON.stringify({ secret_hex: generated }),
        Tags: [{ Key: "sbxctl:app", Value: config.app }, { Key: "sbxctl:kind", Value: "connect-key" }],
      })
      const created = await awsRaw(["secretsmanager", "create-secret"], { json: true, cliInputJson: createPayload })
      if (created.code === 0) return generated
      if (/ResourceExistsException/.test(created.stderr)) {
        const reread = await awsJson<{ SecretString: string }>(["secretsmanager", "get-secret-value", "--secret-id", connectKeySecretId])
        const parsed = JSON.parse(reread.SecretString) as { secret_hex: string }
        return parsed.secret_hex
      }
      throw formatAwsError(["secretsmanager", "create-secret"], created.stderr, created.code)
    })().catch((cause) => {
      connectKeyPromise = undefined
      throw cause
    }))

  const signConnectToken = async (target: string, port: number, metadata: string, ttlSeconds = 3600): Promise<string> => {
    const secretHex = await ensureConnectSigningKey()
    const now = Math.floor(Date.now() / 1000)
    const header = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }))
    const payload = b64u(JSON.stringify({ iat: now, exp: now + ttlSeconds, target, port, metadata }))
    const sig = b64u(createHmac("sha256", Buffer.from(secretHex, "hex")).update(`${header}.${payload}`).digest())
    return `${header}.${payload}.${sig}`
  }

  // ---------------------------------------------------------------- S3 snapshots & SigV4 presigning

  const ensuredBuckets = new Set<string>()
  const awsEncode = (value: string, encodeSlash = true) =>
    encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`).replace(/%2F/gi, encodeSlash ? "%2F" : "/")
  const sha256Hex = (data: string) => createHash("sha256").update(data, "utf8").digest("hex")
  const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data, "utf8").digest()

  const ensureSnapshotBucket = async (bucketName: string): Promise<string> => {
    if (ensuredBuckets.has(bucketName)) return bucketName
    const head = await awsRaw(["s3api", "head-bucket", "--bucket", bucketName], { json: true })
    if (head.code !== 0) {
      if (!/404|Not Found|NoSuchBucket/i.test(head.stderr)) {
        throw formatAwsError(["s3api", "head-bucket"], head.stderr, head.code)
      }
      const createArgs = [
        "s3api", "create-bucket", "--bucket", bucketName,
        ...(config.region !== "us-east-1" ? ["--create-bucket-configuration", `LocationConstraint=${config.region}`] : []),
      ]
      const created = await awsRaw(createArgs, { json: true })
      if (created.code !== 0 && !/BucketAlreadyOwnedByYou/i.test(created.stderr)) {
        throw formatAwsError(["s3api", "create-bucket"], created.stderr, created.code)
      }
      await awsJson([
        "s3api", "put-public-access-block", "--bucket", bucketName,
        "--public-access-block-configuration", "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
      ])
    }
    ensuredBuckets.add(bucketName)
    return bucketName
  }

  const presignS3Url = async (method: "GET" | "PUT", bucket: string, key: string, expiresSeconds = 900): Promise<string> => {
    const res = await transport.exec(
      "aws",
      ["configure", "export-credentials", "--format", "process", ...(config.awsProfile ? ["--profile", config.awsProfile] : [])],
      { timeoutMs: 30_000 },
    )
    if (res.code !== 0) {
      throw formatAwsError(["configure", "export-credentials"], res.stderr, res.code)
    }
    const creds = JSON.parse(res.stdout) as { AccessKeyId?: string; SecretAccessKey?: string; SessionToken?: string }
    if (!creds.AccessKeyId || !creds.SecretAccessKey) {
      throw new SbxError({ message: "aws configure export-credentials did not return AccessKeyId/SecretAccessKey" })
    }
    const now = new Date()
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "")
    const dateStamp = amzDate.slice(0, 8)
    const credentialScope = `${dateStamp}/${config.region}/s3/aws4_request`
    const host = `${bucket}.s3.${config.region}.amazonaws.com`
    const canonicalUri = `/${key.replace(/^\/+/, "").split("/").map((s) => awsEncode(s, true)).join("/")}`
    const ttl = Math.max(60, Math.min(43_200, Math.floor(expiresSeconds)))
    const params: Array<[string, string]> = [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${creds.AccessKeyId}/${credentialScope}`],
      ["X-Amz-Date", amzDate],
      ["X-Amz-Expires", String(ttl)],
      ...(creds.SessionToken ? [["X-Amz-Security-Token", creds.SessionToken] as [string, string]] : []),
      ["X-Amz-SignedHeaders", "host"],
    ]
    const canonicalQuery = params
      .map(([k, v]) => [awsEncode(k, true), awsEncode(v, true)] as const)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${k}=${v}`)
      .join("&")
    const canonicalRequest = `${method}\n${canonicalUri}\n${canonicalQuery}\nhost:${host}\n\nhost\nUNSIGNED-PAYLOAD`
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`
    const kDate = hmac(`AWS4${creds.SecretAccessKey}`, dateStamp)
    const kRegion = hmac(kDate, config.region)
    const kService = hmac(kRegion, "s3")
    const kSigning = hmac(kService, "aws4_request")
    const signature = hmac(kSigning, stringToSign).toString("hex")
    return `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`
  }

  const s3HeadObject = async (bucket: string, key: string): Promise<boolean> => {
    const res = await awsRaw(["s3api", "head-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code === 0) return true
    if (/404|Not Found|NoSuchKey/i.test(res.stderr)) return false
    throw formatAwsError(["s3api", "head-object"], res.stderr, res.code)
  }

  const s3CopyObject = async (bucket: string, sourceKey: string, destKey: string): Promise<void> => {
    const copySource = `${bucket}/${sourceKey.replace(/^\/+/, "").split("/").map((s) => awsEncode(s, true)).join("/")}`
    await awsJson(["s3api", "copy-object", "--bucket", bucket, "--copy-source", copySource, "--key", destKey])
  }

  const s3DeleteObject = async (bucket: string, key: string): Promise<void> => {
    const res = await awsRaw(["s3api", "delete-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code !== 0 && !/404|NoSuchKey|Not Found/i.test(res.stderr)) {
      throw formatAwsError(["s3api", "delete-object"], res.stderr, res.code)
    }
  }

  return {
    awsJson,
    awsText,
    accountId,
    kv,
    hasSecret,
    putSecret,
    readSecret,
    deleteSecretNow,
    putEphemeralSecret,
    secretArn,
    resolveEgressRoutes,
    ensureConnectSigningKey,
    signConnectToken,
    ensureSnapshotBucket,
    presignS3Url,
    s3HeadObject,
    s3CopyObject,
    s3DeleteObject,
  }
}

export const asSafeMessage = shortMessage
