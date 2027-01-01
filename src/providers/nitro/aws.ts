/**
 * What the provider keeps in the AWS account itself: Secrets Manager secrets and S3 snapshots/manifests.
 * Uses direct AWS SigV4 HTTPS calls (`src/core/aws-sigv4.ts`) when `transport.fetch` is available,
 * falling back to the `aws` CLI otherwise.
 */
import { createHash, randomUUID } from "node:crypto"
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
  rfc3986,
  signAwsRequest,
  type AwsCredentials,
} from "../../core/aws-sigv4.ts"
import type { EgressRule } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import { defaultNitroTransport, type ExitRecord, type NitroConfig, type NitroTransport, type SnapshotManifest } from "./types.ts"
import { readTtlJson, writeTtlJson } from "./util.ts"
import { generateSelfSignedCa, x509SubjectHash, type CaPair } from "./x509.ts"

export { x509SubjectHash, type CaPair }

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
  readonly hasS3Object?: (bucket: string, key: string) => Promise<boolean>
  readonly readSnapshotManifest: (bucket: string, id: string, options?: { readonly bypassCache?: boolean; readonly maxAgeMs?: number }) => Promise<SnapshotManifest | null>
  readonly presignS3Get?: (bucket: string, key: string, expiresSeconds?: number) => Promise<string | null>
  readonly deleteS3Snapshot: (bucket: string, id: string) => Promise<void>
  readonly readExitRecord: (bucket: string, pod: string, boot: string) => Promise<ExitRecord | null>
  readonly deleteExitRecord: (bucket: string, pod: string, boot: string) => Promise<void>
  readonly hasPodIdentity: (cluster: string, namespace: string, serviceAccount: string) => Promise<"ok" | "missing" | { readonly unknown: string }>
  readonly hasSecret: (name: string) => Promise<boolean>
  readonly putSecret: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  readonly deleteSecret: (name: string) => Promise<boolean>
  readonly readSecret: (name: string) => Promise<Readonly<Record<string, string>>>
  /** The names of the profile's secrets (under `<prefix>/secret/`). */
  readonly listSecrets: () => Promise<ReadonlyArray<string>>
  readonly resolveEgressRoutes: (rules: ReadonlyArray<EgressRule>) => Promise<Record<string, ReadonlyArray<readonly [string, string]>>>
}

export const generateEphemeralCa = (commonName = "sbx-nitro egress proxy"): CaPair => {
  try {
    return generateSelfSignedCa(commonName, { validityDays: 30 })
  } catch (cause) {
    throw new SbxError({ message: `generating ephemeral egress CA failed: ${cause instanceof Error ? cause.message : String(cause)}`, cause })
  }
}

const UNSUPPORTED_EXPORT_RE = /Unknown options|Invalid choice|usage:\s*aws/i
const RETRYABLE_CRED_ERR_RE = /ExpiredToken|InvalidClientTokenId|SignatureDoesNotMatch|UnrecognizedClient|InvalidSignature/i
const isS3NotFound = (status: number | undefined, text: string) => status === 404 || /404|NoSuchKey|NoSuchBucket|does not exist|Not ?Found/i.test(text)

type AwsCallResult<A = Record<string, any>> =
  | { readonly ok: true; readonly data: A; readonly text: string }
  | { readonly ok: false; readonly status?: number; readonly errText: string; readonly err: () => SbxError }

export const createAwsServices = (config: NitroConfig, transport: NitroTransport): AwsServices => {
  const baseArgs = (json = true) => ["--region", config.region, ...(config.awsProfile ? ["--profile", config.awsProfile] : []), "--output", json ? "json" : "text"]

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
      const res = await transport.exec("aws", [...args, ...inputArgs, ...baseArgs(options.json ?? true)], {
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
    if (/config profile \(.*\) could not be found/i.test(stderr)) {
      return new SbxError({ message: `the aws CLI on this machine has no profile called ${config.awsProfile}: make it (\`aws configure sso --profile ${config.awsProfile}\`, or \`aws configure --profile ${config.awsProfile}\`), or name the one you sign in with: \`sbx config aws-profile <yours>\` (or [nitro] aws_profile, where the profile names its own)` })
    }
    if (/Unable to locate credentials|ExpiredToken|Token has expired|sso login|AuthFailure|InvalidClientTokenId|Error loading SSO|SSO.*expired|No credentials|TokenRetrievalError|failed to refresh cached credentials/i.test(stderr)) {
      return new SbxError({ message: `sign in to AWS first${config.awsProfile ? ` (\`aws sso login --profile ${config.awsProfile}\`, or however ${config.awsProfile} signs in)` : " (`aws sso login`, or name the profile you sign in with: `sbx config aws-profile <yours>`)"}: aws ${args.slice(0, 2).join(" ")} said: ${line}` })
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
    try { return JSON.parse(res.stdout) as A } catch { throw new SbxError({ message: `aws ${args.slice(0, 2).join(" ")} did not print JSON` }) }
  }

  const awsText = async (args: ReadonlyArray<string>, options?: AwsExecOptions): Promise<string> => {
    const res = await awsRaw(args, { ...options, json: false })
    if (res.code !== 0) throw formatAwsError(args, res.stderr, res.code)
    return res.stdout.trim()
  }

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
      if (isDefaultExec) return await exportAwsCredentials(config.awsProfile)
      if (localCreds) {
        const known = await localCreds.catch(() => undefined)
        if (known && (!known.Expiration || Date.parse(known.Expiration) - Date.now() > 60_000)) return known
        localCreds = undefined
      }
      const loading = exportAwsCredentials(config.awsProfile, (c, a, o) => transport.exec(c, a, o), { allowEnv: false }).catch((cause) => {
        if (localCreds === loading) localCreds = undefined
        throw cause
      })
      localCreds = loading
      return await loading
    } catch (cause) {
      if (cause instanceof AwsExportError) {
        if (cause.code === -1 && cause.stderr.includes("ENOENT")) throw new SbxError({ message: "the aws CLI is not installed (or not on PATH)" })
        if (UNSUPPORTED_EXPORT_RE.test(cause.stderr)) { cliOnly = true; return null }
        throw formatAwsError(["configure", "export-credentials"], cause.stderr || cause.message, cause.code)
      }
      throw cause
    }
  }

  const parseHttpError = (status: number, raw: string, headerType: string | null) => {
    let errType = headerType?.split("#").pop()?.split(":")[0] ?? ""
    let errMessage = ""
    try {
      const p = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const rawType = typeof p.__type === "string" ? p.__type : typeof p.code === "string" ? p.code : typeof p.Code === "string" ? p.Code : ""
      if (rawType) errType = rawType.split("#").pop()?.split(":")[0] ?? errType
      errMessage = String(p.message ?? p.Message ?? "")
    } catch {
      errType = /<Code>([^<]+)<\/Code>/i.exec(raw)?.[1] ?? errType
      errMessage = /<Message>([^<]+)<\/Message>/i.exec(raw)?.[1] ?? (raw.trim().slice(0, 300) || "")
    }
    return { errType: errType || `HTTP ${status}`, errMessage }
  }

  const awsHttp = async (
    service: string,
    cliLabel: ReadonlyArray<string>,
    opts: { readonly method: string; readonly url: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly timeoutMs?: number },
    retried = false,
  ) => {
    const creds = await loadCredentials(false)
    if (!creds) return null
    const signed = signAwsRequest({ method: opts.method, url: opts.url, region: config.region, service, credentials: creds, ...(opts.headers ? { headers: opts.headers } : {}), ...(opts.body !== undefined ? { body: opts.body } : {}) })
    const ca = readAwsCaBundle()
    let res: Awaited<ReturnType<NonNullable<NitroTransport["fetch"]>>>
    try {
      res = await transport.fetch!(signed.url, { method: opts.method, headers: signed.headers, ...(opts.body !== undefined ? { body: opts.body } : {}), ...(ca ? { ca } : {}), timeoutMs: opts.timeoutMs ?? 60_000 })
    } catch (cause) {
      throw new SbxError({ message: `aws ${cliLabel.join(" ")} failed: ${cause instanceof Error ? cause.message : String(cause)}`, cause })
    }
    const text = await res.text()
    if (res.status >= 200 && res.status < 300) return { ok: true as const, status: res.status, text }
    const { errType, errMessage } = parseHttpError(res.status, text, res.headers.get("x-amzn-errortype"))
    if (!retried && RETRYABLE_CRED_ERR_RE.test(errType)) {
      await loadCredentials(true)
      return awsHttp(service, cliLabel, opts, true)
    }
    return { ok: false as const, status: res.status, errType, errMessage, text }
  }

  /** Unified AWS JSON-target RPC (ECR, Secrets Manager) with transparent CLI fallback. */
  const jsonTargetCall = async <A = Record<string, any>>(
    service: string,
    host: string,
    targetPrefix: string,
    action: string,
    body: Record<string, unknown>,
    cliArgs: ReadonlyArray<string>,
    opts?: { readonly cliInput?: string },
  ): Promise<AwsCallResult<A>> => {
    const cliLabel = cliArgs.slice(0, 2)
    if (canHttp()) {
      const res = await awsHttp(service, cliLabel, {
        method: "POST",
        url: `https://${host}/`,
        headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `${targetPrefix}.${action}` },
        body: JSON.stringify(body),
      })
      if (res) {
        if (res.ok) return { ok: true, data: (res.text.trim() ? JSON.parse(res.text) : {}) as A, text: res.text }
        const msg = `${res.errType}${res.errMessage ? `: ${res.errMessage}` : ""}`
        return { ok: false, status: res.status, errText: msg, err: () => formatAwsError(cliLabel, msg, res.status) }
      }
    }
    const cliRes = await awsRaw(cliArgs, { json: true, ...(opts?.cliInput !== undefined ? { cliInputJson: opts.cliInput } : {}) })
    if (cliRes.code === 0) return { ok: true, data: (cliRes.stdout.trim() ? JSON.parse(cliRes.stdout) : {}) as A, text: cliRes.stdout }
    return { ok: false, errText: cliRes.stderr, err: () => formatAwsError(cliLabel, cliRes.stderr, cliRes.code) }
  }

  const ACCOUNT_CACHE_TTL_MS = 3_600_000
  const accountCachePath = (accessKeyId: string) =>
    join(awsStateDir(), `aws-account-${createHash("sha256").update(`${config.region}\0${accessKeyId}`).digest("hex").slice(0, 16)}.json`)

  let callerPromise: Promise<{ readonly account: string; readonly arn: string }> | undefined
  const fetchAccountId = async () => {
    if (canHttp()) {
      const creds = isDefaultExec ? await loadCredentials(false) : null
      const hit = creds ? readTtlJson<{ account: string; arn: string }>(true, accountCachePath(creds.AccessKeyId), ACCOUNT_CACHE_TTL_MS) : null
      if (hit?.value.account && hit?.value.arn) return hit.value
      const res = await awsHttp("sts", ["sts", "get-caller-identity"], {
        method: "POST",
        url: `https://sts.${config.region}.${domain}/`,
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body: "Action=GetCallerIdentity&Version=2011-06-15",
      })
      if (res) {
        if (!res.ok) throw formatAwsError(["sts", "get-caller-identity"], `${res.errType}: ${res.errMessage}`, res.status)
        let identity: { account: string; arn: string } | undefined
        try {
          const r = JSON.parse(res.text)?.GetCallerIdentityResponse?.GetCallerIdentityResult
          if (r?.Account && r?.Arn) identity = { account: String(r.Account), arn: String(r.Arn) }
        } catch {}
        if (!identity) {
          const acct = /<Account>([^<]+)<\/Account>/.exec(res.text)?.[1]
          const arn = /<Arn>([^<]+)<\/Arn>/.exec(res.text)?.[1]
          if (acct && arn) identity = { account: acct, arn }
        }
        if (!identity) throw new SbxError({ message: "aws sts get-caller-identity returned unexpected response" })
        const activeCreds = isDefaultExec ? await loadCredentials(false).catch(() => null) : null
        if (activeCreds) writeTtlJson(true, accountCachePath(activeCreds.AccessKeyId), identity)
        return identity
      }
    }
    const out = await awsJson<{ Account: string; Arn: string }>(["sts", "get-caller-identity"])
    return { account: String(out.Account), arn: String(out.Arn) }
  }
  const accountId = () => (callerPromise ??= fetchAccountId().catch((c) => { callerPromise = undefined; throw c }))

  const clusterCache = new Map<string, Promise<AwsClusterInfo>>()
  const describeCluster = (clusterName: string): Promise<AwsClusterInfo> => {
    const cached = clusterCache.get(clusterName)
    if (cached) return cached
    const work = (async () => {
      if (canHttp()) {
        const res = await awsHttp("eks", ["eks", "describe-cluster"], { method: "GET", url: `https://eks.${config.region}.${domain}/clusters/${rfc3986(clusterName)}` })
        if (res) {
          if (!res.ok) throw formatAwsError(["eks", "describe-cluster"], `${res.errType}: ${res.errMessage}`, res.status)
          return (JSON.parse(res.text) as { cluster?: AwsClusterInfo }).cluster ?? {}
        }
      }
      return (await awsJson<{ cluster?: AwsClusterInfo }>(["eks", "describe-cluster", "--name", clusterName])).cluster ?? {}
    })().catch((c) => { if (clusterCache.get(clusterName) === work) clusterCache.delete(clusterName); throw c })
    clusterCache.set(clusterName, work)
    return work
  }

  const eksToken = async (clusterName: string, options: { readonly forceRefresh?: boolean } = {}) => {
    if (canHttp()) {
      const creds = await loadCredentials(options.forceRefresh)
      if (creds) return presignEksToken({ cluster: clusterName, region: config.region, credentials: creds })
    }
    const made = await awsJson<{ status?: { token?: string } }>(["eks", "get-token", "--cluster-name", clusterName])
    if (!made.status?.token) throw new SbxError({ message: `aws eks get-token gave no token for ${clusterName}` })
    return made.status.token
  }

  const ecrHost = `api.ecr.${config.region}.${domain}`
  const ecrCall = <A = Record<string, any>>(action: string, body: Record<string, unknown>, cliArgs: ReadonlyArray<string>) =>
    jsonTargetCall<A>("ecr", ecrHost, "AmazonEC2ContainerRegistry_V20150921", action, body, cliArgs)

  const describeEcrRepo = async (repoName: string) => {
    const res = await ecrCall("DescribeRepositories", { repositoryNames: [repoName] }, ["ecr", "describe-repositories", "--repository-names", repoName])
    if (!res.ok) throw res.err()
  }

  const hasEcrImage = async (repoName: string, tag: string) => {
    const res = await ecrCall("DescribeImages", { repositoryName: repoName, imageIds: [{ imageTag: tag }] }, ["ecr", "describe-images", "--repository-name", repoName, "--image-ids", `imageTag=${tag}`])
    if (res.ok) return true
    if (/ImageNotFoundException/.test(res.errText)) return false
    if (/RepositoryNotFoundException/.test(res.errText)) {
      throw new SbxError({ message: `${config.description} has no ECR repository ${repoName}: it is part of the setup (\`sbx doctor\`)` })
    }
    throw res.err()
  }

  const ecrLoginPassword = async () => {
    if (canHttp()) {
      const res = await ecrCall<{ authorizationData?: Array<{ authorizationToken?: string }> }>("GetAuthorizationToken", {}, ["ecr", "get-login-password"])
      if (!res.ok) throw res.err()
      const b64 = res.data?.authorizationData?.[0]?.authorizationToken
      if (!b64) throw new SbxError({ message: "aws ecr GetAuthorizationToken returned no authorization token" })
      const decoded = Buffer.from(b64, "base64").toString("utf8")
      return decoded.startsWith("AWS:") ? decoded.slice(4) : decoded
    }
    return awsText(["ecr", "get-login-password"])
  }

  const s3Url = (bucket: string, key = "") => {
    const ek = key ? key.split("/").map(rfc3986).join("/") : ""
    return bucket.includes(".") ? `https://s3.${config.region}.${domain}/${rfc3986(bucket)}${ek ? `/${ek}` : ""}` : `https://${bucket}.s3.${config.region}.${domain}/${ek}`
  }

  const s3Op = async (
    method: string,
    url: string,
    cliArgs: ReadonlyArray<string>,
    opts: { readonly json?: boolean; readonly body?: string } = {},
  ): Promise<AwsCallResult<string>> => {
    const cliLabel = cliArgs.slice(0, 2)
    if (canHttp()) {
      const res = await awsHttp("s3", cliLabel, { method, url, ...(opts.body !== undefined ? { body: opts.body } : {}) })
      if (res) {
        if (res.ok) return { ok: true, data: res.text, text: res.text }
        const msg = `${res.errType}${res.errMessage ? `: ${res.errMessage}` : ""}`
        return { ok: false, status: res.status, errText: msg, err: () => formatAwsError(cliLabel, msg, res.status) }
      }
    }
    const cliRes = await awsRaw(cliArgs, { json: opts.json ?? true })
    if (cliRes.code === 0) return { ok: true, data: cliRes.stdout, text: cliRes.stdout }
    return { ok: false, errText: cliRes.stderr, err: () => formatAwsError(cliLabel, cliRes.stderr, cliRes.code) }
  }

  const s3GetJson = async <A>(bucket: string, key: string): Promise<A | null> => {
    const res = await s3Op("GET", s3Url(bucket, key), ["s3", "cp", `s3://${bucket}/${key}`, "-", "--only-show-errors"], { json: false })
    if (!res.ok) {
      if (isS3NotFound(res.status, res.errText)) return null
      throw res.err()
    }
    try { return JSON.parse(res.text) as A } catch { throw new SbxError({ message: `S3 object s3://${bucket}/${key} does not contain valid JSON` }) }
  }

  const s3HeadLike = async (url: string, cliArgs: ReadonlyArray<string>) => {
    const res = await s3Op("HEAD", url, cliArgs)
    if (res.ok) return true
    if (isS3NotFound(res.status, res.errText)) return false
    throw res.err()
  }

  const s3DeleteObject = async (bucket: string, key: string) => {
    const res = await s3Op("DELETE", s3Url(bucket, key), ["s3api", "delete-object", "--bucket", bucket, "--key", key])
    if (!res.ok && !isS3NotFound(res.status, res.errText)) throw res.err()
  }

  const s3PutEmpty = async (bucket: string, key: string) => {
    const res = await s3Op("PUT", s3Url(bucket, key), ["s3api", "put-object", "--bucket", bucket, "--key", key], { body: "" })
    if (!res.ok) throw res.err()
  }

  const s3HasPrefix = async (bucket: string, prefix: string) => {
    const res = await s3Op(
      "GET",
      `${s3Url(bucket)}?list-type=2&max-keys=1&prefix=${rfc3986(prefix)}`,
      ["s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--max-keys", "1"],
    )
    if (!res.ok) {
      if (isS3NotFound(res.status, res.errText)) return false
      throw res.err()
    }
    return res.text.trimStart().startsWith("<") ? /<Contents>/i.test(res.text) : (JSON.parse(res.text || "{}").Contents?.length ?? 0) > 0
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
      if (fromMem && fromMem.expiresAt > nowMs && (maxAgeMs === undefined || nowMs - fromMem.fetchedAt <= maxAgeMs)) {
        manifestCache.delete(memKey)
        manifestCache.set(memKey, fromMem)
        return fromMem.manifest
      }
      manifestCache.delete(memKey)
      const disk = readTtlJson<SnapshotManifest>(isDefaultExec, manifestCachePath(bucket, id), MANIFEST_DISK_TTL_MS, maxAgeMs, nowMs)
      if (disk?.value.id === id) {
        setManifestCache(memKey, disk.value, nowMs, disk.cachedAt)
        return disk.value
      }
    }
    const manifest = await s3GetJson<SnapshotManifest>(bucket, `snapshots/${id}.json`)
    if (manifest?.id === id) {
      setManifestCache(memKey, manifest, nowMs, nowMs)
      writeTtlJson(isDefaultExec, manifestCachePath(bucket, id), manifest, nowMs)
    } else if (options?.bypassCache || maxAgeMs !== undefined) {
      manifestCache.delete(memKey)
      if (isDefaultExec) try { rmSync(manifestCachePath(bucket, id), { force: true }) } catch {}
    }
    return manifest
  }

  const deleteS3Snapshot = async (bucket: string, id: string): Promise<void> => {
    const [deleted, visiting] = [new Set<string>(), new Set<string>()]
    const readManifestSafe = async (targetId: string) => {
      try { return await readSnapshotManifest(bucket, targetId) }
      catch (c) { if (!(c instanceof SbxError && c.message.includes("does not contain valid JSON"))) throw c; return null }
    }
    const deleteOne = async (targetId: string): Promise<void> => {
      if (deleted.has(targetId) || visiting.has(targetId)) return
      visiting.add(targetId)
      try {
        const [manifest, hasRefs] = await Promise.all([readManifestSafe(targetId), s3HasPrefix(bucket, `refs/${targetId}/`)])
        if (hasRefs) { await s3PutEmpty(bucket, `tombstones/${targetId}`); return }
        const deletions = [
          s3DeleteObject(bucket, `snapshots/${targetId}.json`),
          s3DeleteObject(bucket, `tombstones/${targetId}`),
          ...(manifest?.dataKey
            ? [s3DeleteObject(bucket, manifest.dataKey)]
            : ["rafs", "tar.zst", "tar.gz"].map((ext) => s3DeleteObject(bucket, `snapshots/${targetId}.${ext}`))),
          ...(manifest?.dockerKey
            ? !manifest.dockerOwner || manifest.dockerOwner === targetId ? [s3DeleteObject(bucket, manifest.dockerKey)] : []
            : !manifest ? ["tar.zst", "tar.gz"].map((ext) => s3DeleteObject(bucket, `snapshots/${targetId}.docker.${ext}`)) : []),
        ]
        await Promise.all(deletions)
        manifestCache.delete(`${bucket}\0${targetId}`)
        if (isDefaultExec) try { rmSync(manifestCachePath(bucket, targetId), { force: true }) } catch {}
        deleted.add(targetId)
        const deps = [...new Set([manifest?.base?.id, manifest?.dockerOwner].filter((d): d is string => Boolean(d && d !== targetId)))]
        await Promise.all(deps.map((dep) => s3DeleteObject(bucket, `refs/${dep}/${targetId}`)))
        for (const dep of deps) {
          if (!deleted.has(dep) && (await s3HeadLike(s3Url(bucket, `tombstones/${dep}`), ["s3api", "head-object", "--bucket", bucket, "--key", `tombstones/${dep}`]))) {
            await deleteOne(dep)
          }
        }
      } finally { visiting.delete(targetId) }
    }
    await deleteOne(id)
  }

  const hasPodIdentity = async (cluster: string, namespace: string, serviceAccount: string): Promise<"ok" | "missing" | { readonly unknown: string }> => {
    if (canHttp()) {
      try {
        const url = `https://eks.${config.region}.${domain}/clusters/${rfc3986(cluster)}/pod-identity-associations?namespace=${rfc3986(namespace)}&serviceAccount=${rfc3986(serviceAccount)}`
        const res = await awsHttp("eks", ["eks", "list-pod-identity-associations"], { method: "GET", url })
        if (res) {
          if (!res.ok) return { unknown: `${res.errType}${res.errMessage ? `: ${res.errMessage}` : ""}`.slice(0, 200) }
          return (JSON.parse(res.text || "{}").associations?.length ?? 0) > 0 ? "ok" : "missing"
        }
      } catch (c) {
        return { unknown: (c instanceof Error ? c.message : String(c)).slice(0, 200) }
      }
    }
    const res = await awsRaw(["eks", "list-pod-identity-associations", "--cluster-name", cluster, "--namespace", namespace, "--service-account", serviceAccount], { json: true })
    if (res.code !== 0) return { unknown: res.stderr.trim().split("\n").map((l) => l.trim()).filter(Boolean).join(" ").slice(0, 200) || `exit ${res.code}` }
    try { return (JSON.parse(res.stdout).associations?.length ?? 0) > 0 ? "ok" : "missing" } catch { return { unknown: "aws eks list-pod-identity-associations did not print JSON" } }
  }

  const smHost = `secretsmanager.${config.region}.${domain}`
  const secretId = (name: string) => `${config.prefix}/secret/${name}`
  const SECRET_CACHE_TTL_MS = 5 * 60_000
  const secretCache = new Map<string, { readonly value: Promise<Readonly<Record<string, string>>>; readonly expiresAt: number }>()
  const smCall = <A = Record<string, any>>(action: string, body: Record<string, unknown>, cliArgs: ReadonlyArray<string>, cliInput?: string) =>
    jsonTargetCall<A>("secretsmanager", smHost, "secretsmanager", action, body, cliArgs, ...(cliInput !== undefined ? [{ cliInput }] : []))

  const describeSecret = async (id: string) => {
    const res = await smCall<{ ARN: string; DeletedDate?: unknown }>("DescribeSecret", { SecretId: id }, ["secretsmanager", "describe-secret", "--secret-id", id])
    if (res.ok) return res.data
    if (/ResourceNotFoundException/.test(res.errText)) return null
    throw res.err()
  }

  const putSecret = async (name: string, values: Readonly<Record<string, string>>) => {
    secretCache.delete(name)
    const id = secretId(name)
    const secretString = JSON.stringify(values)
    const putValue = () => {
      const body = { SecretId: id, SecretString: secretString, ClientRequestToken: randomUUID() }
      return smCall("PutSecretValue", body, ["secretsmanager", "put-secret-value"], JSON.stringify(body))
    }
    const put = await putValue()
    if (put.ok) return
    if (/marked for deletion/i.test(put.errText)) {
      const r = await smCall("RestoreSecret", { SecretId: id }, ["secretsmanager", "restore-secret", "--secret-id", id])
      if (!r.ok) throw r.err()
    } else if (/ResourceNotFoundException/.test(put.errText)) {
      const cBody = { Name: id, SecretString: secretString, ClientRequestToken: randomUUID(), Tags: [{ Key: "sbxctl:app", Value: config.app }, { Key: "sbxctl:kind", Value: "secret" }] }
      const cr = await smCall("CreateSecret", cBody, ["secretsmanager", "create-secret"], JSON.stringify(cBody))
      if (cr.ok) return
      if (!/ResourceExistsException/.test(cr.errText)) throw cr.err()
    } else {
      throw put.err()
    }
    const retry = await putValue()
    if (!retry.ok) throw retry.err()
  }

  const deleteSecret = async (name: string) => {
    secretCache.delete(name)
    const id = secretId(name)
    const info = await describeSecret(id)
    if (!info || info.DeletedDate) return false
    const req = { SecretId: id, RecoveryWindowInDays: 7 }
    const res = await smCall("DeleteSecret", req, ["secretsmanager", "delete-secret"], JSON.stringify(req))
    if (res.ok) return true
    if (/ResourceNotFoundException/.test(res.errText)) return false
    throw res.err()
  }

  const readSecretUncached = async (name: string): Promise<Readonly<Record<string, string>>> => {
    const id = secretId(name)
    const res = await smCall<{ SecretString?: string }>("GetSecretValue", { SecretId: id }, ["secretsmanager", "get-secret-value", "--secret-id", id])
    if (!res.ok) {
      if (/ResourceNotFoundException/.test(res.errText)) throw new SbxError({ message: `${config.description} has no secret named ${name}` })
      throw res.err()
    }
    try {
      const obj = JSON.parse(res.data.SecretString ?? "{}") as unknown
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("not object")
      return obj as Readonly<Record<string, string>>
    } catch {
      throw new SbxError({ message: `AWS secret ${id} does not contain a JSON object` })
    }
  }

  const readSecret = (name: string) => {
    const now = Date.now()
    const existing = secretCache.get(name)
    if (existing && existing.expiresAt > now) return existing.value
    const value = readSecretUncached(name).catch((c) => { if (secretCache.get(name)?.value === value) secretCache.delete(name); throw c })
    secretCache.set(name, { value, expiresAt: now + SECRET_CACHE_TTL_MS })
    return value
  }

  const listSecrets = async () => {
    const base = `${config.prefix}/secret/`
    const names: string[] = []
    let token: string | undefined
    do {
      const body = { MaxResults: 100, Filters: [{ Key: "name", Values: [base] }], ...(token ? { NextToken: token } : {}) }
      const res = await smCall<{ SecretList?: Array<{ Name?: string; DeletedDate?: unknown }>; NextToken?: string }>("ListSecrets", body, ["secretsmanager", "list-secrets"], JSON.stringify(body))
      if (!res.ok) throw res.err()
      for (const one of res.data.SecretList ?? []) if (!one.DeletedDate && one.Name?.startsWith(base)) names.push(one.Name.slice(base.length))
      token = res.data.NextToken
    } while (token)
    return names.sort()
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
    snapshotBucket: async () => config.snapshotBucket ?? `${config.prefix}-snapshots-${(await accountId()).account}-${config.region}`,
    hasBucket: (bucket) => s3HeadLike(s3Url(bucket), ["s3api", "head-bucket", "--bucket", bucket]),
    hasS3Object: (bucket, key) => s3HeadLike(s3Url(bucket, key), ["s3api", "head-object", "--bucket", bucket, "--key", key]),
    readSnapshotManifest,
    presignS3Get: async (bucket, key, expiresSeconds = 300) => {
      const creds = canHttp() ? await loadCredentials(false).catch(() => null) : null
      return creds ? presignS3GetUrl({ bucket, key, region: config.region, credentials: creds, expiresSeconds, domain }) : null
    },
    deleteS3Snapshot,
    readExitRecord: (bucket, pod, boot) => s3GetJson<ExitRecord>(bucket, `exits/${pod}/${boot}.json`),
    deleteExitRecord: (bucket, pod, boot) => s3DeleteObject(bucket, `exits/${pod}/${boot}.json`),
    hasPodIdentity,
    hasSecret: async (name) => {
      const info = await describeSecret(secretId(name))
      const ok = Boolean(info && !info.DeletedDate)
      if (!ok) secretCache.delete(name)
      return ok
    },
    putSecret,
    deleteSecret,
    readSecret,
    listSecrets,
    resolveEgressRoutes: async (rules) => {
      const loaded = new Map(await Promise.all([...new Set(rules.map((r) => r.secret).filter((s): s is string => Boolean(s)))].map(async (s) => [s, await readSecret(s)] as const)))
      const byDomain = new Map<string, Array<readonly [string, string]>>()
      for (const rule of rules) {
        const vals = rule.secret ? (loaded.get(rule.secret) ?? {}) : {}
        const headers = Object.entries(rule.headers).map(([h, raw]) => [
          h,
          raw.replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (_, k: string) => {
            if (vals[k] === undefined) throw new SbxError({ message: `the egress rule for ${rule.domain} uses $${k}, which ${rule.secret ? `the secret ${rule.secret} doesn't have` : "needs a secret"}` })
            return vals[k]!
          }),
        ] as const)
        const d = rule.domain.toLowerCase()
        byDomain.set(d, [...(byDomain.get(d) ?? []), ...headers])
      }
      return Object.fromEntries(byDomain)
    },
  }
}
