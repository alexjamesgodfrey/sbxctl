/**
 * What the provider keeps in the AWS account itself, as Modal keeps it in a workspace: named
 * secrets in Secrets Manager. They are data, made and removed as sbx is used; nothing here is setup.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { EgressRule } from "../../core/plugin.ts"
import { SbxError } from "../../core/provider.ts"
import type { ExitRecord, NitroConfig, NitroTransport, SnapshotManifest } from "./types.ts"

export interface AwsExecOptions {
  readonly input?: string
  readonly cliInputJson?: string
  readonly timeoutMs?: number
}

export interface AwsServices {
  /** Run the aws CLI and parse what it prints. Fails with what AWS said. */
  readonly awsJson: <A = Record<string, any>>(args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<A>
  readonly awsText: (args: ReadonlyArray<string>, options?: AwsExecOptions) => Promise<string>
  readonly accountId: () => Promise<{ readonly account: string; readonly arn: string }>
  readonly snapshotBucket: () => Promise<string>
  readonly hasBucket: (bucket: string) => Promise<boolean>
  readonly readSnapshotManifest: (bucket: string, id: string) => Promise<SnapshotManifest | null>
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
}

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
    throw new SbxError({ message: `generating ephemeral egress CA failed: ${(out.stderr || out.error?.message || "").trim().slice(0, 300)}` })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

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
    if (/Unable to locate credentials|ExpiredToken|Token has expired|sso login|AuthFailure|InvalidClientTokenId/i.test(stderr)) {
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

  let callerPromise: Promise<{ readonly account: string; readonly arn: string }> | undefined
  const accountId = () =>
    (callerPromise ??= awsJson<{ Account: string; Arn: string }>(["sts", "get-caller-identity"])
      .then((out) => ({ account: String(out.Account), arn: String(out.Arn) }))
      .catch((cause) => {
        callerPromise = undefined
        throw cause
      }))

  // ---------------------------------------------------------------- S3 snapshots & Pod Identity

  const snapshotBucket = async (): Promise<string> => {
    if (config.snapshotBucket) return config.snapshotBucket
    const { account } = await accountId()
    return `${config.prefix}-snapshots-${account}-${config.region}`
  }

  const hasBucket = async (bucket: string): Promise<boolean> => {
    const res = await awsRaw(["s3api", "head-bucket", "--bucket", bucket], { json: true })
    if (res.code === 0) return true
    if (/404|Not Found|NoSuchBucket/i.test(res.stderr)) return false
    throw formatAwsError(["s3api", "head-bucket"], res.stderr, res.code)
  }

  const s3GetJson = async <A>(bucket: string, key: string): Promise<A | null> => {
    const res = await awsRaw(["s3", "cp", `s3://${bucket}/${key}`, "-", "--only-show-errors"], { json: false })
    if (res.code !== 0) {
      if (/404|NoSuchKey|does not exist|Not Found/i.test(res.stderr)) return null
      throw formatAwsError(["s3", "cp"], res.stderr, res.code)
    }
    try {
      return JSON.parse(res.stdout) as A
    } catch {
      throw new SbxError({ message: `S3 object s3://${bucket}/${key} does not contain valid JSON` })
    }
  }

  const s3DeleteObject = async (bucket: string, key: string): Promise<void> => {
    const res = await awsRaw(["s3api", "delete-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code !== 0 && !/404|NoSuchKey|Not Found/i.test(res.stderr)) {
      throw formatAwsError(["s3api", "delete-object"], res.stderr, res.code)
    }
  }

  const s3PutEmpty = async (bucket: string, key: string): Promise<void> => {
    const res = await awsRaw(["s3api", "put-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code !== 0) throw formatAwsError(["s3api", "put-object"], res.stderr, res.code)
  }

  const s3HeadObject = async (bucket: string, key: string): Promise<boolean> => {
    const res = await awsRaw(["s3api", "head-object", "--bucket", bucket, "--key", key], { json: true })
    if (res.code === 0) return true
    if (/404|NoSuchKey|NoSuchBucket|Not Found/i.test(res.stderr)) return false
    throw formatAwsError(["s3api", "head-object"], res.stderr, res.code)
  }

  const s3HasPrefix = async (bucket: string, prefix: string): Promise<boolean> => {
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

  const readSnapshotManifest = (bucket: string, id: string): Promise<SnapshotManifest | null> =>
    s3GetJson<SnapshotManifest>(bucket, `snapshots/${id}.json`)

  /** Delete an S3 snapshot, deferring via a tombstone while younger delta/docker snapshots still depend on it. */
  const deleteS3Snapshot = async (bucket: string, id: string): Promise<void> => {
    const deleted = new Set<string>()
    const visiting = new Set<string>()
    const deleteOne = async (targetId: string): Promise<void> => {
      if (deleted.has(targetId) || visiting.has(targetId)) return
      visiting.add(targetId)
      try {
        let manifest: SnapshotManifest | null = null
        try {
          manifest = await readSnapshotManifest(bucket, targetId)
        } catch (cause) {
          if (!(cause instanceof SbxError && cause.message.includes("does not contain valid JSON"))) throw cause
        }
        if (await s3HasPrefix(bucket, `refs/${targetId}/`)) {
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
        deleted.add(targetId)

        const deps: string[] = []
        const seenDeps = new Set<string>()
        const addDep = (depId: string | undefined) => {
          if (depId && depId !== targetId && !seenDeps.has(depId)) {
            seenDeps.add(depId)
            deps.push(depId)
          }
        }
        // Traverse youngest ancestors first so multi-level tombstones cascade down cleanly.
        for (const ancestor of [...(manifest?.ancestors ?? [])].reverse()) addDep(ancestor.id)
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

  const secretId = (name: string) => `${config.prefix}/secret/${name}`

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

  return {
    awsJson,
    awsText,
    accountId,
    snapshotBucket,
    hasBucket,
    readSnapshotManifest,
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
