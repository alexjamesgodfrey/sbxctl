/**
 * What the provider keeps in the AWS account itself, as Modal keeps it in a workspace: named
 * secrets in Secrets Manager and S3 snapshots/manifests. They are data, made and removed as sbx is
 * used; nothing here is setup.
 *
 * Uses direct AWS SigV4 HTTPS calls (`src/core/aws-sigv4.ts`) whenever `transport.fetch` is
 * available and no custom endpoint/CA override is set, falling back to the `aws` CLI otherwise.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import {
  awsEndpointDomain,
  AwsExportError,
  awsStateDir,
  canUseDirectAwsHttp,
  exportAwsCredentials,
  invalidateAwsCredentials,
  presignEksToken,
  presignS3GetUrl,
  readAwsCaBundle,
  readDiskCache,
  rfc3986,
  signAwsRequest,
  writeDiskCache,
  type AwsCredentials,
} from "../../core/aws-sigv4.ts"
import type { EgressRule } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import { defaultNitroTransport, type ExitRecord, type NitroConfig, type NitroTransport, type SnapshotManifest } from "./types.ts"

export interface AwsExecOptions {
  readonly input?: string
  readonly cliInputJson?: string
  readonly timeoutMs?: number
}

export interface AwsClusterInfo {
  readonly status?: string
  readonly version?: string
  readonly endpoint?: string
  readonly certificateAuthority?: { readonly data?: string }
  readonly identity?: { readonly oidc?: { readonly issuer?: string } }
}

export interface AwsServices {
  /** Run the aws CLI and parse what it prints. Fails with what AWS said. */
  readonly awsJson: <A = Record<string, any>>(args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<A>
  readonly awsText: (args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<string>
  readonly accountId: () => Promise<{ readonly account: string; readonly arn: string }>
  readonly describeCluster: (clusterName: string) => Promise<AwsClusterInfo>
  readonly eksToken: (clusterName: string, options?: { readonly forceRefresh?: boolean }) => Promise<string>
  readonly describeEcrRepo: (repoName: string) => Promise<void>
  readonly hasEcrImage: (repoName: string, tag: string) => Promise<boolean>
  readonly ecrLoginPassword: () => Promise<string>
  readonly snapshotBucket: () => Promise<string>
  readonly hasBucket: (bucket: string) => Promise<boolean>
  readonly readSnapshotManifest: (
    bucket: string,
    id: string,
    options?: { readonly bypassCache?: boolean; readonly maxAgeMs?: number },
  ) => Promise<SnapshotManifest | null>
  readonly presignS3Get?: (bucket: string, key: string, expiresSeconds?: number) => Promise<string | null>
  readonly deleteS3Snapshot: (bucket: string, id: string) => Promise<void>
  readonly readExitRecord: (bucket: string, pod: string, boot: string) => Promise<ExitRecord | null>
  readonly deleteExitRecord: (bucket: string, pod: string, boot: string) => Promise<void>
  readonly hasPodIdentity: (cluster: string, namespace: string, serviceAccount: string) => Promise<"ok" | "missing" | { readonly unknown: string }>
  readonly hasSecret: (name: string) => Promise<boolean>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  readonly readSecret: (name: string) => Promise<Readonly<Record<string, string>>>
  /** Each egress rule's headers with its secret's values filled in, by domain. */
  readonly resolveEgressRoutes: (rules: ReadonlyArray<EgressRule>) => Promise<Record<string, ReadonlyArray<readonly [string, string]>>>
}

export interface CaPair {
  readonly caKey: string
  readonly caCert: string
  /** OpenSSL `-subject_hash` (8 lowercase hex chars) so `launch.sh` skips `python3`+`openssl`. */
  readonly caHash: string
}

const derLen = (len: number): Buffer => {
  if (len < 0x80) return Buffer.from([len])
  const bytes: number[] = []
  let n = len
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
const derTag = (tag: number, content: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLen(content.length), content])
const derSeq = (...items: Buffer[]) => derTag(0x30, Buffer.concat(items))
const derSet = (...items: Buffer[]) => derTag(0x31, Buffer.concat(items))
const derInt = (bytes: Buffer): Buffer => {
  let i = 0
  while (i < bytes.length - 1 && bytes[i] === 0 && (bytes[i + 1]! & 0x80) === 0) i++
  const sliced = bytes.subarray(i)
  return derTag(0x02, sliced[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), sliced]) : sliced)
}
const derOid = (oid: string): Buffer => {
  const parts = oid.split(".").map(Number)
  const out = [parts[0]! * 40 + parts[1]!]
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!
    const enc = [v & 0x7f]
    while (v >= 0x80) {
      v >>= 7
      enc.unshift((v & 0x7f) | 0x80)
    }
    out.push(...enc)
  }
  return derTag(0x06, Buffer.from(out))
}
const derBitString = (bytes: Buffer, unusedBits = 0) => derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]))
const derOctet = (bytes: Buffer) => derTag(0x04, bytes)
const derUtf8 = (value: string) => derTag(0x0c, Buffer.from(value, "utf8"))
const derTime = (d: Date): Buffer => {
  const pad = (n: number) => String(n).padStart(2, "0")
  const y = d.getUTCFullYear()
  const rest = `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  return y >= 1950 && y < 2050 ? derTag(0x17, Buffer.from(`${pad(y % 100)}${rest}`, "ascii")) : derTag(0x18, Buffer.from(`${y}${rest}`, "ascii"))
}
const derExt = (oid: string, critical: boolean, value: Buffer) =>
  derSeq(derOid(oid), ...(critical ? [derTag(0x01, Buffer.from([0xff]))] : []), derOctet(value))

/**
 * Compute OpenSSL `x509 -noout -subject_hash` for a single-CN (`/CN=<commonName>`) subject,
 * matching OpenSSL's `asn1_string_canon` (ASCII-only `[A-Z]` lowercase + ASCII whitespace collapse).
 */
export const x509SubjectHash = (commonName: string): string => {
  const canonical = commonName
    .replace(/^[ \t\r\n\f\v]+|[ \t\r\n\f\v]+$/g, "")
    .replace(/[ \t\r\n\f\v]+/g, " ")
    .replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32))
  const rdn = derSet(derSeq(derOid("2.5.4.3"), derUtf8(canonical)))
  return createHash("sha1").update(rdn).digest().readUInt32LE(0).toString(16).padStart(8, "0")
}

/** Generate an ephemeral EC P-256 CA key + self-signed X.509 v3 certificate in-process via `node:crypto` (~1ms). */
export const generateEphemeralCa = (commonName = "sbx-nitro egress proxy"): CaPair => {
  try {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer
    // Last 65 bytes of prime256v1 SPKI are the uncompressed EC point (0x04 || X || Y).
    const ski = createHash("sha1").update(spki.subarray(spki.length - 65)).digest()

    const serial = randomBytes(16)
    serial[0] = (serial[0]! & 0x7f) | 0x01
    const algId = derSeq(derOid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
    const subject = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8(commonName))))
    const now = Date.now()
    const validity = derSeq(derTime(new Date(now - 60_000)), derTime(new Date(now + 30 * 86_400_000)))
    const extensions = derTag(
      0xa3,
      derSeq(
        derExt("2.5.29.19", true, derSeq(derTag(0x01, Buffer.from([0xff])), derInt(Buffer.from([0])))), // basicConstraints=critical,CA:TRUE,pathlen:0
        derExt("2.5.29.15", true, derBitString(Buffer.from([0x04]), 2)), // keyUsage=critical,keyCertSign
        derExt("2.5.29.14", false, derOctet(ski)), // subjectKeyIdentifier=hash
        derExt("2.5.29.35", false, derSeq(derTag(0x80, ski))), // authorityKeyIdentifier=keyid:always
      ),
    )

    const tbs = derSeq(derTag(0xa0, derInt(Buffer.from([2]))), derInt(serial), algId, subject, validity, subject, spki, extensions)
    const signature = sign("sha256", tbs, privateKey)
    const certDer = derSeq(tbs, algId, derBitString(signature, 0))
    const pemBody = certDer.toString("base64").match(/.{1,64}/g)!.join("\n")
    return {
      caKey: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
      caCert: `-----BEGIN CERTIFICATE-----\n${pemBody}\n-----END CERTIFICATE-----\n`,
      caHash: x509SubjectHash(commonName),
    }
  } catch (cause) {
    throw new SbxError({ message: `generating ephemeral egress CA failed: ${cause instanceof Error ? cause.message : String(cause)}`, cause })
  }
}

/** Generate an ephemeral EC P-256 CA key + self-signed certificate asynchronously (~1ms in-process). */
export const generateEphemeralCaAsync = async (commonName = "sbx-nitro egress proxy"): Promise<CaPair> => generateEphemeralCa(commonName)

const UNSUPPORTED_EXPORT_RE = /Unknown options|Invalid choice|usage:\s*aws/i
const RETRYABLE_CRED_ERR_RE = /ExpiredToken|InvalidClientTokenId|SignatureDoesNotMatch|UnrecognizedClient|InvalidSignature/i

type AwsHttpResponse =
  | { readonly ok: true; readonly status: number; readonly text: string }
  | { readonly ok: false; readonly status: number; readonly errType: string; readonly errMessage: string; readonly text: string }

export const createAwsServices = (config: NitroConfig, transport: NitroTransport): AwsServices => {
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
    // What to do about it, where that is known: a `fix` in `sbx doctor` is read as the next step.
    if (/config profile \(.*\) could not be found/i.test(stderr)) {
      return new SbxError({
        message: `the aws CLI on this machine has no profile called ${config.awsProfile}: make it (\`aws configure sso --profile ${config.awsProfile}\`, or \`aws configure --profile ${config.awsProfile}\`), or name the one you sign in with: \`sbx config aws-profile <yours>\` (or [nitro] aws_profile, where the profile names its own)`,
      })
    }
    if (
      /Unable to locate credentials|ExpiredToken|Token has expired|sso login|AuthFailure|InvalidClientTokenId|Error loading SSO|SSO.*expired|No credentials|TokenRetrievalError|failed to refresh cached credentials/i.test(
        stderr,
      )
    ) {
      return new SbxError({
        message: `sign in to AWS first${config.awsProfile ? ` (\`aws sso login --profile ${config.awsProfile}\`, or however ${config.awsProfile} signs in)` : " (`aws sso login`, or name the profile you sign in with: `sbx config aws-profile <yours>`)"}: aws ${args.slice(0, 2).join(" ")} said: ${line}`,
      })
    }
    if (/AccessDenied|not authorized/i.test(stderr)) {
      return new SbxError({ message: `this AWS identity may not do that (aws ${args.slice(0, 2).join(" ")}): ${line}` })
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

  // ---------------------------------------------------------------- direct SigV4 HTTP

  const domain = awsEndpointDomain(config.region)
  const isDefaultExec = transport.exec === defaultNitroTransport.exec
  let cliOnly = false
  let localCreds: Promise<AwsCredentials> | undefined

  const canHttp = () => Boolean(transport.fetch) && canUseDirectAwsHttp() && !cliOnly

  const loadCredentials = async (forceRefresh = false): Promise<AwsCredentials | null> => {
    if (forceRefresh) {
      if (isDefaultExec) invalidateAwsCredentials(config.awsProfile)
      localCreds = undefined
    }
    try {
      if (isDefaultExec) {
        return await exportAwsCredentials(config.awsProfile)
      }
      if (localCreds) {
        const known = await localCreds.catch(() => undefined)
        if (known && (!known.Expiration || Date.parse(known.Expiration) - Date.now() > 60_000)) return known
        localCreds = undefined
      }
      const loading = exportAwsCredentials(
        config.awsProfile,
        (cmd, args, opts) => transport.exec(cmd, args, opts),
        { allowEnv: false },
      ).catch((cause) => {
        if (localCreds === loading) localCreds = undefined
        throw cause
      })
      localCreds = loading
      return await loading
    } catch (cause) {
      if (cause instanceof AwsExportError) {
        if (cause.code === -1 && cause.stderr.includes("ENOENT")) {
          throw new SbxError({ message: "the aws CLI is not installed (or not on PATH)" })
        }
        if (UNSUPPORTED_EXPORT_RE.test(cause.stderr)) {
          cliOnly = true
          return null
        }
        throw formatAwsError(["configure", "export-credentials"], cause.stderr || cause.message, cause.code)
      }
      throw cause
    }
  }

  const parseHttpError = (status: number, raw: string, headerType: string | null) => {
    let errType = headerType?.split("#").pop()?.split(":")[0] ?? ""
    let errMessage = ""
    try {
      const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const rawType = typeof parsed.__type === "string" ? parsed.__type : typeof parsed.code === "string" ? parsed.code : typeof parsed.Code === "string" ? parsed.Code : ""
      if (rawType) errType = rawType.split("#").pop()?.split(":")[0] ?? errType
      errMessage = String(parsed.message ?? parsed.Message ?? "")
    } catch {
      const codeMatch = /<Code>([^<]+)<\/Code>/i.exec(raw)
      const msgMatch = /<Message>([^<]+)<\/Message>/i.exec(raw)
      if (codeMatch?.[1]) errType = codeMatch[1]
      if (msgMatch?.[1]) errMessage = msgMatch[1]
      if (!errMessage && raw.trim()) errMessage = raw.trim().slice(0, 300)
    }
    return { errType: errType || `HTTP ${status}`, errMessage }
  }

  const awsHttp = async (
    service: string,
    cliLabel: ReadonlyArray<string>,
    opts: { readonly method: string; readonly url: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly timeoutMs?: number },
    retried = false,
  ): Promise<AwsHttpResponse | null> => {
    const creds = await loadCredentials(false)
    if (!creds) return null
    const signed = signAwsRequest({
      method: opts.method,
      url: opts.url,
      region: config.region,
      service,
      credentials: creds,
      ...(opts.headers ? { headers: opts.headers } : {}),
      ...(opts.body !== undefined ? { body: opts.body } : {}),
    })
    const ca = readAwsCaBundle()
    let res: Awaited<ReturnType<NonNullable<NitroTransport["fetch"]>>>
    try {
      res = await transport.fetch!(signed.url, {
        method: opts.method,
        headers: signed.headers,
        ...(opts.body !== undefined ? { body: opts.body } : {}),
        ...(ca ? { ca } : {}),
        timeoutMs: opts.timeoutMs ?? 60_000,
      })
    } catch (cause) {
      throw new SbxError({ message: `aws ${cliLabel.join(" ")} failed: ${cause instanceof Error ? cause.message : String(cause)}`, cause })
    }
    const text = await res.text()
    if (res.status >= 200 && res.status < 300) return { ok: true, status: res.status, text }
    const { errType, errMessage } = parseHttpError(res.status, text, res.headers.get("x-amzn-errortype"))
    if (!retried && RETRYABLE_CRED_ERR_RE.test(errType)) {
      await loadCredentials(true)
      return awsHttp(service, cliLabel, opts, true)
    }
    return { ok: false, status: res.status, errType, errMessage, text }
  }

  const awsHttpJsonTarget = async <A = Record<string, any>>(
    service: string,
    host: string,
    targetPrefix: string,
    action: string,
    body: Record<string, unknown>,
    cliLabel: ReadonlyArray<string>,
  ): Promise<{ readonly fallback: true } | { readonly fallback: false; readonly res: AwsHttpResponse; readonly data?: A }> => {
    const res = await awsHttp(service, cliLabel, {
      method: "POST",
      url: `https://${host}/`,
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `${targetPrefix}.${action}` },
      body: JSON.stringify(body),
    })
    if (!res) return { fallback: true }
    if (!res.ok) return { fallback: false, res }
    return { fallback: false, res, data: (res.text.trim() ? JSON.parse(res.text) : {}) as A }
  }

  const throwHttpError = (cliLabel: ReadonlyArray<string>, res: Extract<AwsHttpResponse, { ok: false }>): never => {
    throw formatAwsError(cliLabel, `${res.errType}${res.errMessage ? `: ${res.errMessage}` : ""}`, res.status)
  }

  // ---------------------------------------------------------------- STS / EKS / ECR

  const ACCOUNT_CACHE_TTL_MS = 3_600_000
  const accountCachePath = (accessKeyId: string) =>
    join(awsStateDir(), `aws-account-${createHash("sha256").update(`${config.region}\0${accessKeyId}`).digest("hex").slice(0, 16)}.json`)

  let callerPromise: Promise<{ readonly account: string; readonly arn: string }> | undefined
  const fetchAccountId = async (): Promise<{ readonly account: string; readonly arn: string }> => {
    if (canHttp()) {
      if (isDefaultExec) {
        const creds = await loadCredentials(false)
        if (creds) {
          const cached = readDiskCache<{ readonly account?: string; readonly arn?: string; readonly cachedAt?: number }>(accountCachePath(creds.AccessKeyId))
          if (cached?.account && cached?.arn && typeof cached.cachedAt === "number" && Date.now() - cached.cachedAt < ACCOUNT_CACHE_TTL_MS) {
            return { account: String(cached.account), arn: String(cached.arn) }
          }
        }
      }
      const res = await awsHttp("sts", ["sts", "get-caller-identity"], {
        method: "POST",
        url: `https://sts.${config.region}.${domain}/`,
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: "Action=GetCallerIdentity&Version=2011-06-15",
      })
      if (res) {
        if (!res.ok) throwHttpError(["sts", "get-caller-identity"], res)
        let identity: { readonly account: string; readonly arn: string } | undefined
        try {
          const parsed = JSON.parse(res.text) as { GetCallerIdentityResponse?: { GetCallerIdentityResult?: { Account?: string; Arn?: string } } }
          const result = parsed.GetCallerIdentityResponse?.GetCallerIdentityResult
          if (result?.Account && result?.Arn) identity = { account: String(result.Account), arn: String(result.Arn) }
        } catch {
          // XML fallback
        }
        if (!identity) {
          const acct = /<Account>([^<]+)<\/Account>/.exec(res.text)?.[1]
          const arn = /<Arn>([^<]+)<\/Arn>/.exec(res.text)?.[1]
          if (acct && arn) identity = { account: acct, arn }
        }
        if (identity) {
          if (isDefaultExec) {
            const activeCreds = await loadCredentials(false).catch(() => null)
            if (activeCreds) writeDiskCache(accountCachePath(activeCreds.AccessKeyId), { ...identity, cachedAt: Date.now() })
          }
          return identity
        }
        throw new SbxError({ message: "aws sts get-caller-identity returned unexpected response" })
      }
    }
    const out = await awsJson<{ Account: string; Arn: string }>(["sts", "get-caller-identity"])
    return { account: String(out.Account), arn: String(out.Arn) }
  }

  const accountId = () =>
    (callerPromise ??= fetchAccountId().catch((cause) => {
      callerPromise = undefined
      throw cause
    }))

  const clusterCache = new Map<string, Promise<AwsClusterInfo>>()
  const describeCluster = (clusterName: string): Promise<AwsClusterInfo> => {
    const cached = clusterCache.get(clusterName)
    if (cached) return cached
    const work = (async () => {
      if (canHttp()) {
        const res = await awsHttp("eks", ["eks", "describe-cluster"], {
          method: "GET",
          url: `https://eks.${config.region}.${domain}/clusters/${rfc3986(clusterName)}`,
        })
        if (res) {
          if (!res.ok) throwHttpError(["eks", "describe-cluster"], res)
          const parsed = JSON.parse(res.text) as { cluster?: AwsClusterInfo }
          return parsed.cluster ?? {}
        }
      }
      const out = await awsJson<{ cluster?: AwsClusterInfo }>(["eks", "describe-cluster", "--name", clusterName])
      return out.cluster ?? {}
    })().catch((cause) => {
      if (clusterCache.get(clusterName) === work) clusterCache.delete(clusterName)
      throw cause
    })
    clusterCache.set(clusterName, work)
    return work
  }

  const eksToken = async (clusterName: string, options: { readonly forceRefresh?: boolean } = {}): Promise<string> => {
    if (canHttp()) {
      const creds = await loadCredentials(options.forceRefresh)
      if (creds) return presignEksToken({ cluster: clusterName, region: config.region, credentials: creds })
    }
    const made = await awsJson<{ status?: { token?: string } }>(["eks", "get-token", "--cluster-name", clusterName])
    if (!made.status?.token) throw new SbxError({ message: `aws eks get-token gave no token for ${clusterName}` })
    return made.status.token
  }

  const ecrHost = `api.ecr.${config.region}.${domain}`
  const describeEcrRepo = async (repoName: string): Promise<void> => {
    if (canHttp()) {
      const got = await awsHttpJsonTarget("ecr", ecrHost, "AmazonEC2ContainerRegistry_V20150921", "DescribeRepositories", { repositoryNames: [repoName] }, [
        "ecr",
        "describe-repositories",
      ])
      if (!got.fallback) {
        if (!got.res.ok) throwHttpError(["ecr", "describe-repositories"], got.res)
        return
      }
    }
    await awsJson(["ecr", "describe-repositories", "--repository-names", repoName])
  }

  const hasEcrImage = async (repoName: string, tag: string): Promise<boolean> => {
    if (canHttp()) {
      const got = await awsHttpJsonTarget(
        "ecr",
        ecrHost,
        "AmazonEC2ContainerRegistry_V20150921",
        "DescribeImages",
        { repositoryName: repoName, imageIds: [{ imageTag: tag }] },
        ["ecr", "describe-images"],
      )
      if (!got.fallback) {
        if (got.res.ok) return true
        if (got.res.errType === "ImageNotFoundException") return false
        if (got.res.errType === "RepositoryNotFoundException") {
          throw new SbxError({ message: `${config.description} has no ECR repository ${repoName}: it is part of the setup (\`sbx doctor\`)` })
        }
        throwHttpError(["ecr", "describe-images"], got.res)
      }
    }
    return awsJson(["ecr", "describe-images", "--repository-name", repoName, "--image-ids", `imageTag=${tag}`]).then(
      () => true,
      (cause: unknown) => {
        const message = cause instanceof Error ? cause.message : String(cause)
        if (/ImageNotFoundException/.test(message)) return false
        if (/RepositoryNotFoundException/.test(message)) {
          throw new SbxError({ message: `${config.description} has no ECR repository ${repoName}: it is part of the setup (\`sbx doctor\`)` })
        }
        throw cause
      },
    )
  }

  const ecrLoginPassword = async (): Promise<string> => {
    if (canHttp()) {
      const got = await awsHttpJsonTarget<{ authorizationData?: Array<{ authorizationToken?: string }> }>(
        "ecr",
        ecrHost,
        "AmazonEC2ContainerRegistry_V20150921",
        "GetAuthorizationToken",
        {},
        ["ecr", "get-login-password"],
      )
      if (!got.fallback) {
        if (!got.res.ok) throwHttpError(["ecr", "get-login-password"], got.res)
        const tokenB64 = got.data?.authorizationData?.[0]?.authorizationToken
        if (!tokenB64) throw new SbxError({ message: "aws ecr GetAuthorizationToken returned no authorization token" })
        const decoded = Buffer.from(tokenB64, "base64").toString("utf8")
        return decoded.startsWith("AWS:") ? decoded.slice(4) : decoded
      }
    }
    return awsText(["ecr", "get-login-password"])
  }

  // ---------------------------------------------------------------- S3 snapshots & Pod Identity

  const s3Url = (bucket: string, key = "") => {
    const encodedKey = key ? key.split("/").map(rfc3986).join("/") : ""
    return bucket.includes(".")
      ? `https://s3.${config.region}.${domain}/${rfc3986(bucket)}${encodedKey ? `/${encodedKey}` : ""}`
      : `https://${bucket}.s3.${config.region}.${domain}/${encodedKey}`
  }

  const snapshotBucket = async (): Promise<string> => {
    if (config.snapshotBucket) return config.snapshotBucket
    const { account } = await accountId()
    return `${config.prefix}-snapshots-${account}-${config.region}`
  }

  const hasBucket = async (bucket: string): Promise<boolean> => {
    if (canHttp()) {
      const res = await awsHttp("s3", ["s3api", "head-bucket"], { method: "HEAD", url: s3Url(bucket) })
      if (res) {
        if (res.ok) return true
        if (res.status === 404 || /NoSuchBucket|NotFound/i.test(res.errType)) return false
        throwHttpError(["s3api", "head-bucket"], res)
      }
    }
    const res = await awsRaw(["s3api", "head-bucket", "--bucket", bucket], { json: true })
    if (res.code === 0) return true
    if (/404|Not Found|NoSuchBucket/i.test(res.stderr)) return false
    throw formatAwsError(["s3api", "head-bucket"], res.stderr, res.code)
  }

  const s3GetJson = async <A>(bucket: string, key: string): Promise<A | null> => {
    let rawText: string
    if (canHttp()) {
      const res = await awsHttp("s3", ["s3", "cp"], { method: "GET", url: s3Url(bucket, key) })
      if (res) {
        if (!res.ok) {
          if (res.status === 404 || /NoSuchKey|NoSuchBucket|NotFound/i.test(res.errType)) return null
          throwHttpError(["s3", "cp"], res)
        }
        rawText = res.text
      } else {
        const cliRes = await awsRaw(["s3", "cp", `s3://${bucket}/${key}`, "-", "--only-show-errors"], { json: false })
        if (cliRes.code !== 0) {
          if (/404|NoSuchKey|does not exist|Not Found/i.test(cliRes.stderr)) return null
          throw formatAwsError(["s3", "cp"], cliRes.stderr, cliRes.code)
        }
        rawText = cliRes.stdout
      }
    } else {
      const cliRes = await awsRaw(["s3", "cp", `s3://${bucket}/${key}`, "-", "--only-show-errors"], { json: false })
      if (cliRes.code !== 0) {
        if (/404|NoSuchKey|does not exist|Not Found/i.test(cliRes.stderr)) return null
        throw formatAwsError(["s3", "cp"], cliRes.stderr, cliRes.code)
      }
      rawText = cliRes.stdout
    }
    try {
      return JSON.parse(rawText) as A
    } catch {
      throw new SbxError({ message: `S3 object s3://${bucket}/${key} does not contain valid JSON` })
    }
  }

  const s3DeleteObject = async (bucket: string, key: string): Promise<void> => {
    if (canHttp()) {
      const res = await awsHttp("s3", ["s3api", "delete-object"], { method: "DELETE", url: s3Url(bucket, key) })
      if (res) {
        if (res.ok || res.status === 404 || /NoSuchKey|NoSuchBucket|NotFound/i.test(res.errType)) return
        throwHttpError(["s3api", "delete-object"], res)
      }
    }
    const res = await awsRaw(["s3api", "delete-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code !== 0 && !/404|NoSuchKey|Not Found/i.test(res.stderr)) {
      throw formatAwsError(["s3api", "delete-object"], res.stderr, res.code)
    }
  }

  const s3PutEmpty = async (bucket: string, key: string): Promise<void> => {
    if (canHttp()) {
      const res = await awsHttp("s3", ["s3api", "put-object"], { method: "PUT", url: s3Url(bucket, key), body: "" })
      if (res) {
        if (!res.ok) throwHttpError(["s3api", "put-object"], res)
        return
      }
    }
    const res = await awsRaw(["s3api", "put-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code !== 0) throw formatAwsError(["s3api", "put-object"], res.stderr, res.code)
  }

  const s3HeadObject = async (bucket: string, key: string): Promise<boolean> => {
    if (canHttp()) {
      const res = await awsHttp("s3", ["s3api", "head-object"], { method: "HEAD", url: s3Url(bucket, key) })
      if (res) {
        if (res.ok) return true
        if (res.status === 404 || /NoSuchKey|NoSuchBucket|NotFound/i.test(res.errType)) return false
        throwHttpError(["s3api", "head-object"], res)
      }
    }
    const res = await awsRaw(["s3api", "head-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code === 0) return true
    if (/404|NoSuchKey|NoSuchBucket|Not Found/i.test(res.stderr)) return false
    throw formatAwsError(["s3api", "head-object"], res.stderr, res.code)
  }

  const s3HasPrefix = async (bucket: string, prefix: string): Promise<boolean> => {
    if (canHttp()) {
      const url = `${s3Url(bucket)}?list-type=2&max-keys=1&prefix=${rfc3986(prefix)}`
      const res = await awsHttp("s3", ["s3api", "list-objects-v2"], { method: "GET", url })
      if (res) {
        if (!res.ok) {
          if (res.status === 404 || /NoSuchBucket|NotFound/i.test(res.errType)) return false
          throwHttpError(["s3api", "list-objects-v2"], res)
        }
        return /<Contents>/i.test(res.text)
      }
    }
    const res = await awsRaw(["s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--max-keys", "1"], { json: true })
    if (res.code !== 0) {
      if (/404|NoSuchBucket|Not Found/i.test(res.stderr)) return false
      throw formatAwsError(["s3api", "list-objects-v2"], res.stderr, res.code)
    }
    try {
      const parsed = JSON.parse(res.stdout || "{}") as { Contents?: ReadonlyArray<unknown> }
      return (parsed.Contents?.length ?? 0) > 0
    } catch {
      throw new SbxError({ message: "aws s3api list-objects-v2 did not print JSON" })
    }
  }

  const MANIFEST_MEM_TTL_MS = 5 * 60_000
  const MANIFEST_DISK_TTL_MS = 60 * 60_000
  const MANIFEST_CACHE_MAX = 512
  const manifestCache = new Map<string, { readonly manifest: SnapshotManifest; readonly expiresAt: number; readonly fetchedAt: number }>()
  const manifestCachePath = (bucket: string, id: string) =>
    join(awsStateDir(), `manifest-${createHash("sha256").update(`${config.region}\0${bucket}\0${id}`).digest("hex").slice(0, 20)}.json`)

  const setManifestCache = (memKey: string, manifest: SnapshotManifest, nowMs: number, fetchedAt = nowMs) => {
    manifestCache.delete(memKey)
    if (manifestCache.size >= MANIFEST_CACHE_MAX) {
      const oldest = manifestCache.keys().next().value
      if (oldest !== undefined) manifestCache.delete(oldest)
    }
    manifestCache.set(memKey, { manifest, expiresAt: nowMs + MANIFEST_MEM_TTL_MS, fetchedAt })
  }

  const invalidateManifestCache = (bucket: string, id: string) => {
    manifestCache.delete(`${bucket}\0${id}`)
    if (isDefaultExec) {
      try {
        rmSync(manifestCachePath(bucket, id), { force: true })
      } catch {
        // ignore
      }
    }
  }

  const readSnapshotManifest = async (
    bucket: string,
    id: string,
    options?: { readonly bypassCache?: boolean; readonly maxAgeMs?: number },
  ): Promise<SnapshotManifest | null> => {
    const memKey = `${bucket}\0${id}`
    const nowMs = Date.now()
    const maxAgeMs = options?.maxAgeMs
    if (!options?.bypassCache) {
      const fromMem = manifestCache.get(memKey)
      if (fromMem) {
        if (fromMem.expiresAt > nowMs) {
          if (maxAgeMs === undefined || nowMs - fromMem.fetchedAt <= maxAgeMs) {
            manifestCache.delete(memKey)
            manifestCache.set(memKey, fromMem)
            return fromMem.manifest
          }
        } else {
          manifestCache.delete(memKey)
        }
      }
      if (isDefaultExec) {
        const cached = readDiskCache<{ readonly manifest?: SnapshotManifest; readonly cachedAt?: number }>(manifestCachePath(bucket, id))
        if (
          cached?.manifest?.id === id &&
          typeof cached.cachedAt === "number" &&
          nowMs - cached.cachedAt < MANIFEST_DISK_TTL_MS &&
          (maxAgeMs === undefined || nowMs - cached.cachedAt <= maxAgeMs)
        ) {
          setManifestCache(memKey, cached.manifest, nowMs, cached.cachedAt)
          return cached.manifest
        }
      }
    }
    const manifest = await s3GetJson<SnapshotManifest>(bucket, `snapshots/${id}.json`)
    if (manifest && manifest.id === id) {
      setManifestCache(memKey, manifest, nowMs, nowMs)
      if (isDefaultExec) writeDiskCache(manifestCachePath(bucket, id), { manifest, cachedAt: nowMs })
    } else if (options?.bypassCache || maxAgeMs !== undefined) {
      invalidateManifestCache(bucket, id)
    }
    return manifest
  }

  const presignS3Get = async (bucket: string, key: string, expiresSeconds = 300): Promise<string | null> => {
    if (!canHttp()) return null
    const creds = await loadCredentials(false).catch(() => null)
    if (!creds) return null
    return presignS3GetUrl({ bucket, key, region: config.region, credentials: creds, expiresSeconds, domain })
  }

  /** Delete an S3 snapshot, deferring via a tombstone while younger delta/docker snapshots still depend on it. */
  const deleteS3Snapshot = async (bucket: string, id: string): Promise<void> => {
    const deleted = new Set<string>()
    const visiting = new Set<string>()
    const readManifestSafe = async (targetId: string): Promise<SnapshotManifest | null> => {
      try {
        return await readSnapshotManifest(bucket, targetId)
      } catch (cause) {
        if (!(cause instanceof SbxError && cause.message.includes("does not contain valid JSON"))) throw cause
        return null
      }
    }
    const deleteOne = async (targetId: string): Promise<void> => {
      if (deleted.has(targetId) || visiting.has(targetId)) return
      visiting.add(targetId)
      try {
        const [manifest, hasRefs] = await Promise.all([readManifestSafe(targetId), s3HasPrefix(bucket, `refs/${targetId}/`)])
        if (hasRefs) {
          await s3PutEmpty(bucket, `tombstones/${targetId}`)
          return
        }
        const deletions: Array<Promise<void>> = [
          s3DeleteObject(bucket, `snapshots/${targetId}.json`),
          s3DeleteObject(bucket, `tombstones/${targetId}`),
        ]
        if (manifest?.dataKey) {
          deletions.push(s3DeleteObject(bucket, manifest.dataKey))
        } else {
          deletions.push(s3DeleteObject(bucket, `snapshots/${targetId}.tar.zst`), s3DeleteObject(bucket, `snapshots/${targetId}.tar.gz`))
        }
        if (manifest?.dockerKey) {
          if (!manifest.dockerOwner || manifest.dockerOwner === targetId) {
            deletions.push(s3DeleteObject(bucket, manifest.dockerKey))
          }
        } else if (!manifest) {
          deletions.push(
            s3DeleteObject(bucket, `snapshots/${targetId}.docker.tar.zst`),
            s3DeleteObject(bucket, `snapshots/${targetId}.docker.tar.gz`),
          )
        }
        await Promise.all(deletions)
        invalidateManifestCache(bucket, targetId)
        deleted.add(targetId)

        const deps: string[] = []
        const seenDeps = new Set<string>()
        const addDep = (depId: string | undefined) => {
          if (depId && depId !== targetId && !seenDeps.has(depId)) {
            seenDeps.add(depId)
            deps.push(depId)
          }
        }
        addDep(manifest?.base?.id)
        addDep(manifest?.dockerOwner)
        await Promise.all(deps.map((dep) => s3DeleteObject(bucket, `refs/${dep}/${targetId}`)))
        for (const dep of deps) {
          if (!deleted.has(dep) && (await s3HeadObject(bucket, `tombstones/${dep}`))) await deleteOne(dep)
        }
      } finally {
        visiting.delete(targetId)
      }
    }
    await deleteOne(id)
  }

  const readExitRecord = (bucket: string, pod: string, boot: string): Promise<ExitRecord | null> =>
    s3GetJson<ExitRecord>(bucket, `exits/${pod}/${boot}.json`)

  const deleteExitRecord = (bucket: string, pod: string, boot: string): Promise<void> =>
    s3DeleteObject(bucket, `exits/${pod}/${boot}.json`)

  const hasPodIdentity = async (
    cluster: string,
    namespace: string,
    serviceAccount: string,
  ): Promise<"ok" | "missing" | { readonly unknown: string }> => {
    if (canHttp()) {
      try {
        const url = `https://eks.${config.region}.${domain}/clusters/${rfc3986(cluster)}/pod-identity-associations?namespace=${rfc3986(namespace)}&serviceAccount=${rfc3986(serviceAccount)}`
        const res = await awsHttp("eks", ["eks", "list-pod-identity-associations"], { method: "GET", url })
        if (res) {
          if (!res.ok) {
            return { unknown: `${res.errType}${res.errMessage ? `: ${res.errMessage}` : ""}`.slice(0, 200) }
          }
          const parsed = JSON.parse(res.text || "{}") as { associations?: ReadonlyArray<unknown> }
          return (parsed.associations?.length ?? 0) > 0 ? "ok" : "missing"
        }
      } catch (cause) {
        const msg = cause instanceof Error ? cause.message : String(cause)
        return { unknown: msg.slice(0, 200) }
      }
    }
    const res = await awsRaw(
      ["eks", "list-pod-identity-associations", "--cluster-name", cluster, "--namespace", namespace, "--service-account", serviceAccount],
      { json: true },
    )
    if (res.code !== 0) {
      const line = res.stderr.trim().split("\n").map((l) => l.trim()).filter(Boolean).join(" ").slice(0, 200)
      return { unknown: line || `exit ${res.code}` }
    }
    try {
      const parsed = JSON.parse(res.stdout) as { associations?: ReadonlyArray<unknown> }
      return (parsed.associations?.length ?? 0) > 0 ? "ok" : "missing"
    } catch {
      return { unknown: "aws eks list-pod-identity-associations did not print JSON" }
    }
  }

  // ---------------------------------------------------------------- Secrets Manager

  const smHost = `secretsmanager.${config.region}.${domain}`
  const secretId = (name: string) => `${config.prefix}/secret/${name}`
  const SECRET_CACHE_TTL_MS = 5 * 60_000
  const secretCache = new Map<string, { readonly value: Promise<Readonly<Record<string, string>>>; readonly expiresAt: number }>()

  const describeSecret = async (id: string): Promise<{ ARN: string; DeletedDate?: unknown } | null> => {
    if (canHttp()) {
      const got = await awsHttpJsonTarget<{ ARN: string; DeletedDate?: unknown }>("secretsmanager", smHost, "secretsmanager", "DescribeSecret", { SecretId: id }, [
        "secretsmanager",
        "describe-secret",
      ])
      if (!got.fallback) {
        if (got.res.ok) return got.data ?? null
        if (got.res.errType === "ResourceNotFoundException") return null
        throwHttpError(["secretsmanager", "describe-secret"], got.res)
      }
    }
    const res = await awsRaw(["secretsmanager", "describe-secret", "--secret-id", id], { json: true })
    if (res.code !== 0) {
      if (/ResourceNotFoundException/.test(res.stderr)) return null
      throw formatAwsError(["secretsmanager", "describe-secret"], res.stderr, res.code)
    }
    return JSON.parse(res.stdout) as { ARN: string; DeletedDate?: unknown }
  }

  const hasSecret = async (name: string): Promise<boolean> => {
    const info = await describeSecret(secretId(name))
    const present = Boolean(info && !info.DeletedDate)
    if (!present) secretCache.delete(name)
    return present
  }

  const upsertSecretString = async (id: string, secretString: string, tags: ReadonlyArray<string>): Promise<string> => {
    const parsedTags = tags.map((t) => {
      const [Key, Value] = t.split("=")
      return { Key: Key!, Value: Value! }
    })
    if (canHttp()) {
      const putHttp = await awsHttpJsonTarget<{ ARN?: string }>(
        "secretsmanager",
        smHost,
        "secretsmanager",
        "PutSecretValue",
        { SecretId: id, SecretString: secretString },
        ["secretsmanager", "put-secret-value"],
      )
      if (!putHttp.fallback) {
        if (putHttp.res.ok) return putHttp.data?.ARN ?? id
        const res = putHttp.res
        if (res.errType === "InvalidRequestException" || /marked for deletion/i.test(res.errMessage)) {
          const restored = await awsHttpJsonTarget("secretsmanager", smHost, "secretsmanager", "RestoreSecret", { SecretId: id }, ["secretsmanager", "restore-secret"])
          if (!restored.fallback && !restored.res.ok) throwHttpError(["secretsmanager", "restore-secret"], restored.res)
          const retry = await awsHttpJsonTarget<{ ARN?: string }>(
            "secretsmanager",
            smHost,
            "secretsmanager",
            "PutSecretValue",
            { SecretId: id, SecretString: secretString },
            ["secretsmanager", "put-secret-value"],
          )
          if (!retry.fallback) {
            if (!retry.res.ok) throwHttpError(["secretsmanager", "put-secret-value"], retry.res)
            return retry.data?.ARN ?? id
          }
        } else if (res.errType === "ResourceNotFoundException") {
          const created = await awsHttpJsonTarget<{ ARN?: string }>(
            "secretsmanager",
            smHost,
            "secretsmanager",
            "CreateSecret",
            { Name: id, SecretString: secretString, Tags: parsedTags },
            ["secretsmanager", "create-secret"],
          )
          if (!created.fallback) {
            if (created.res.ok) return created.data?.ARN ?? id
            if (created.res.errType === "ResourceExistsException") {
              const retry = await awsHttpJsonTarget<{ ARN?: string }>(
                "secretsmanager",
                smHost,
                "secretsmanager",
                "PutSecretValue",
                { SecretId: id, SecretString: secretString },
                ["secretsmanager", "put-secret-value"],
              )
              if (!retry.fallback) {
                if (!retry.res.ok) throwHttpError(["secretsmanager", "put-secret-value"], retry.res)
                return retry.data?.ARN ?? id
              }
            } else {
              throwHttpError(["secretsmanager", "create-secret"], created.res)
            }
          }
        } else {
          throwHttpError(["secretsmanager", "put-secret-value"], res)
        }
      }
    }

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
    const createPayload = JSON.stringify({ Name: id, SecretString: secretString, Tags: parsedTags })
    const created = await awsRaw(["secretsmanager", "create-secret"], { json: true, cliInputJson: createPayload })
    if (created.code === 0) return (JSON.parse(created.stdout) as { ARN?: string }).ARN ?? id
    if (/ResourceExistsException/.test(created.stderr)) {
      const retry = await awsJson<{ ARN?: string }>(["secretsmanager", "put-secret-value"], { cliInputJson: payload })
      return retry.ARN ?? id
    }
    throw formatAwsError(["secretsmanager", "create-secret"], created.stderr, created.code)
  }

  const putSecret = async (name: string, values: Readonly<Record<string, string>>) => {
    secretCache.delete(name)
    await upsertSecretString(secretId(name), JSON.stringify(values), [`sbxctl:app=${config.app}`, "sbxctl:kind=secret"])
  }

  const readSecretUncached = async (name: string): Promise<Readonly<Record<string, string>>> => {
    const id = secretId(name)
    let secretString: string | undefined
    let usedHttp = false
    if (canHttp()) {
      const got = await awsHttpJsonTarget<{ SecretString?: string }>("secretsmanager", smHost, "secretsmanager", "GetSecretValue", { SecretId: id }, [
        "secretsmanager",
        "get-secret-value",
      ])
      if (!got.fallback) {
        usedHttp = true
        if (!got.res.ok) {
          if (got.res.errType === "ResourceNotFoundException") {
            throw new SbxError({ message: `${config.description} has no secret named ${name}` })
          }
          throwHttpError(["secretsmanager", "get-secret-value"], got.res)
        }
        secretString = got.data?.SecretString
      }
    }
    if (!usedHttp) {
      const res = await awsRaw(["secretsmanager", "get-secret-value", "--secret-id", id], { json: true })
      if (res.code !== 0) {
        if (/ResourceNotFoundException/.test(res.stderr)) {
          throw new SbxError({ message: `${config.description} has no secret named ${name}` })
        }
        throw formatAwsError(["secretsmanager", "get-secret-value"], res.stderr, res.code)
      }
      secretString = (JSON.parse(res.stdout) as { SecretString?: string }).SecretString
    }
    try {
      const obj = JSON.parse(secretString ?? "{}") as unknown
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
        throw new Error("not a JSON object")
      }
      return obj as Readonly<Record<string, string>>
    } catch {
      throw new SbxError({ message: `AWS secret ${id} does not contain a JSON object` })
    }
  }

  const readSecret = (name: string): Promise<Readonly<Record<string, string>>> => {
    const nowMs = Date.now()
    const existing = secretCache.get(name)
    if (existing && existing.expiresAt > nowMs) return existing.value
    if (existing) secretCache.delete(name)
    const value = readSecretUncached(name).catch((cause) => {
      if (secretCache.get(name)?.value === value) secretCache.delete(name)
      throw cause
    })
    secretCache.set(name, { value, expiresAt: nowMs + SECRET_CACHE_TTL_MS })
    return value
  }

  const resolveEgressRoutes = async (rules: ReadonlyArray<EgressRule>) => {
    const uniqueSecrets = [...new Set(rules.map((r) => r.secret).filter((s): s is string => Boolean(s)))]
    const loaded = new Map(await Promise.all(uniqueSecrets.map(async (s) => [s, await readSecret(s)] as const)))
    const byDomain = new Map<string, Array<readonly [string, string]>>()
    for (const rule of rules) {
      const values = rule.secret ? (loaded.get(rule.secret) ?? {}) : {}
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
      const domainName = rule.domain.toLowerCase()
      byDomain.set(domainName, [...(byDomain.get(domainName) ?? []), ...headers])
    }
    return Object.fromEntries(byDomain)
  }

  return {
    awsJson,
    awsText,
    accountId,
    describeCluster,
    eksToken,
    describeEcrRepo,
    hasEcrImage,
    ecrLoginPassword,
    snapshotBucket,
    hasBucket,
    readSnapshotManifest,
    presignS3Get,
    deleteS3Snapshot,
    readExitRecord,
    deleteExitRecord,
    hasPodIdentity,
    hasSecret,
    putSecret,
    readSecret,
    resolveEgressRoutes,
  }
}
