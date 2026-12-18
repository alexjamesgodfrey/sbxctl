/**
 * The one store of a profile's sandbox secrets (`[sandbox_secrets] store`): where every secret a
 * sandbox uses is kept (a person's GitHub token, `p.<person>.NAME`, a header rule's secret, the
 * edge's CA), in place of a copy with each sandbox provider.
 *
 * Without it, each provider keeps its own copy (a Modal secret, an AWS secret `sbx/secret/NAME`
 * for Nitro) and gives it to the sandbox's edge itself, so whoever can read the provider's secrets
 * can read them. With it, the control plane is the only one that reads or writes the store, and a
 * sandbox's edge asks the control plane for what its sandbox needs when it starts
 * (`POST /v1/sandbox/secrets`, control/sandbox-secrets.ts), keeping it in memory only.
 *
 * Built in: AWS Secrets Manager, a secret per name under a prefix (`sbx/store/NAME`), its value
 * the JSON object of the secret's keys. Read and written with the credentials of the machine it
 * runs on: a control plane's own role.
 */
import { randomUUID } from "node:crypto"
import { Effect, Layer } from "effect"
import { awsEndpointDomain, exportAwsCredentials, invalidateAwsCredentials, signAwsRequest, type AwsCredentials } from "../core/aws-sigv4.ts"
import { SandboxProvider, SbxError, type ProviderDefinition, type SandboxProviderShape } from "../core/provider.ts"

/** The one store of a profile's sandbox secrets. */
export interface SandboxSecretStore {
  readonly kind: "sandbox-secrets"
  /** "aws". */
  readonly name: string
  /** For people: "AWS Secrets Manager (us-west-2), under sbx/store/". */
  readonly description: string
  readonly has: (name: string) => Promise<boolean>
  /** The secret's keys, or null when there is none of that name. */
  readonly read: (name: string) => Promise<Readonly<Record<string, string>> | null>
  readonly put: (name: string, values: Readonly<Record<string, string>>) => Promise<void>
  /** True when there was one to take away. */
  readonly remove: (name: string) => Promise<boolean>
  /** The names it keeps (for `sbx secret migrate`). */
  readonly list: () => Promise<ReadonlyArray<string>>
  /** Read it anew next time: something else may have changed it. */
  readonly forget?: (name: string) => void
}

/** A secret's name, as sbx names them: letters, digits, `-`, `_` and `.`. */
export const SECRET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$/

/** The key of a secret that says when what it holds runs out (an ISO time): not itself secret,
 * so the control plane says it (`sbx doctor`, `sbx github token`). */
export const EXPIRES_KEY = "EXPIRES_AT"

export interface AwsSecretStoreOptions {
  readonly region: string
  /** What each secret's name in Secrets Manager starts with. Default "sbx/store/". */
  readonly prefix?: string
  /** The AWS sign-in it uses, when not the machine's own (a profile of the aws CLI). */
  readonly profile?: string
}

/** Stand-ins (tests). */
export interface AwsSecretStoreOverrides {
  readonly fetch?: (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ status: number; text: () => Promise<string> }>
  readonly credentials?: () => Promise<AwsCredentials>
  /** How long a read is kept before it is read again, in ms (default 20 s). */
  readonly cacheMs?: number
}

export const DEFAULT_STORE_PREFIX = "sbx/store/"

/** AWS Secrets Manager as the one store, under `prefix`. */
export const awsSecretStore = (options: AwsSecretStoreOptions, overrides: AwsSecretStoreOverrides = {}): SandboxSecretStore => {
  const region = options.region || "us-west-2"
  const prefix = options.prefix ?? DEFAULT_STORE_PREFIX
  if (prefix && !/^[A-Za-z0-9/_+=.@-]{1,200}$/.test(prefix)) throw new Error(`sandbox_secrets.prefix ${JSON.stringify(prefix)} has characters a Secrets Manager name can't have`)
  const endpoint = `https://secretsmanager.${region}.${awsEndpointDomain(region)}/`
  const doFetch = overrides.fetch ?? ((url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(30_000) }))
  const credentials = overrides.credentials ?? (() => exportAwsCredentials(options.profile))
  const cacheMs = overrides.cacheMs ?? 20_000
  const known = new Map<string, { readonly at: number; readonly value: Promise<Readonly<Record<string, string>> | null> }>()
  const id = (name: string) => {
    if (!SECRET_NAME_RE.test(name)) throw new SbxError({ message: `a secret's name is letters, digits, dashes, dots and underscores, not ${JSON.stringify(name)}` })
    return `${prefix}${name}`
  }

  const call = async <A>(action: string, body: Record<string, unknown>, retried = false): Promise<{ ok: true; data: A } | { ok: false; type: string; message: string }> => {
    const payload = JSON.stringify(body)
    const signed = signAwsRequest({
      method: "POST",
      url: endpoint,
      region,
      service: "secretsmanager",
      credentials: await credentials(),
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `secretsmanager.${action}` },
      body: payload,
    })
    let res: { status: number; text: () => Promise<string> }
    try {
      res = await doFetch(signed.url, { method: "POST", headers: signed.headers, body: payload })
    } catch (cause) {
      throw new SbxError({ message: `the store of sandbox secrets (${description}) did not answer: ${cause instanceof Error ? cause.message : String(cause)}`, cause })
    }
    const text = await res.text()
    if (res.status >= 200 && res.status < 300) return { ok: true, data: (text ? JSON.parse(text) : {}) as A }
    let type = `HTTP ${res.status}`
    let message = ""
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>
      type = String(parsed.__type ?? type).split("#").pop() ?? type
      message = String(parsed.message ?? parsed.Message ?? "")
    } catch {
      message = text.slice(0, 200)
    }
    if (!retried && /ExpiredToken|InvalidSignature|UnrecognizedClient/i.test(type) && !overrides.credentials) {
      invalidateAwsCredentials(options.profile)
      return call(action, body, true)
    }
    return { ok: false, type, message }
  }
  const refused = (what: string, answer: { type: string; message: string }) =>
    new SbxError({
      message: `${what} in ${description}: ${answer.type}${answer.message ? `: ${answer.message}` : ""}${/AccessDenied/i.test(answer.type) ? ` (the machine that keeps sandbox secrets, a control plane, must be allowed secretsmanager on ${prefix}*)` : ""}`,
    })

  const readUncached = async (name: string) => {
    const answer = await call<{ SecretString?: string }>("GetSecretValue", { SecretId: id(name) })
    if (!answer.ok) {
      if (/ResourceNotFound/.test(answer.type) || /marked for deletion/i.test(answer.message)) return null
      if (/InvalidRequest/.test(answer.type) && /deleted|deletion/i.test(answer.message)) return null
      throw refused(`reading ${name}`, answer)
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(answer.data.SecretString ?? "{}")
    } catch {
      parsed = undefined
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new SbxError({ message: `${prefix}${name} in ${description} is not a JSON object of keys` })
    return Object.fromEntries(Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === "string"))
  }
  const read = (name: string) => {
    const now = Date.now()
    const held = known.get(name)
    if (held && now - held.at < cacheMs) return held.value
    const value = readUncached(name)
    known.set(name, { at: now, value })
    value.catch(() => known.get(name)?.value === value && known.delete(name))
    return value
  }

  const put = async (name: string, values: Readonly<Record<string, string>>) => {
    known.delete(name)
    const secretString = JSON.stringify(values)
    const putValue = () => call("PutSecretValue", { SecretId: id(name), SecretString: secretString, ClientRequestToken: randomUUID() })
    let answer = await putValue()
    if (answer.ok) return
    if (/marked for deletion|scheduled for deletion/i.test(answer.message)) {
      const restored = await call("RestoreSecret", { SecretId: id(name) })
      if (!restored.ok) throw refused(`keeping ${name}`, restored)
    } else if (/ResourceNotFound/.test(answer.type)) {
      const created = await call("CreateSecret", {
        Name: id(name),
        SecretString: secretString,
        ClientRequestToken: randomUUID(),
        Description: "an sbx sandbox secret, read only by its control plane",
        Tags: [{ Key: "sbxctl:kind", Value: "sandbox-secret" }],
      })
      if (created.ok) return
      if (!/ResourceExists/.test(created.type)) throw refused(`keeping ${name}`, created)
    } else {
      throw refused(`keeping ${name}`, answer)
    }
    answer = await putValue()
    if (!answer.ok) throw refused(`keeping ${name}`, answer)
  }

  const remove = async (name: string) => {
    known.delete(name)
    const answer = await call("DeleteSecret", { SecretId: id(name), RecoveryWindowInDays: 7 })
    if (answer.ok) return true
    if (/ResourceNotFound/.test(answer.type)) return false
    if (/InvalidRequest/.test(answer.type) && /deletion|deleted/i.test(answer.message)) return false
    throw refused(`taking ${name} away`, answer)
  }

  const list = async () => {
    const names: string[] = []
    let token: string | undefined
    do {
      const answer = await call<{ SecretList?: Array<{ Name?: string; DeletedDate?: unknown }>; NextToken?: string }>("ListSecrets", {
        MaxResults: 100,
        ...(prefix ? { Filters: [{ Key: "name", Values: [prefix] }] } : {}),
        ...(token ? { NextToken: token } : {}),
      })
      if (!answer.ok) throw refused("listing secrets", answer)
      for (const one of answer.data.SecretList ?? []) {
        if (one.DeletedDate || !one.Name?.startsWith(prefix)) continue
        const name = one.Name.slice(prefix.length)
        if (SECRET_NAME_RE.test(name)) names.push(name)
      }
      token = answer.data.NextToken
    } while (token)
    return names.sort()
  }

  const description = `AWS Secrets Manager (${region}), under ${prefix || "no prefix"}`
  return {
    kind: "sandbox-secrets",
    name: "aws",
    description,
    has: async (name) => (await read(name)) !== null,
    read,
    put,
    remove,
    list,
    forget: (name) => void known.delete(name),
  }
}

const text = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))
const attempt = <A>(what: string, use: () => Promise<A>) =>
  Effect.tryPromise({ try: use, catch: (cause) => (cause instanceof SbxError ? cause : new SbxError({ message: `${what}: ${text(cause)}`, cause })) })

/**
 * `inner`, with its sandbox secrets kept in `store` and nowhere else: what is written, looked for,
 * read or taken away is the store's, and the provider is never given one. What the provider kept
 * before is still reachable as `providerCopies`, for `sbx secret migrate` alone.
 */
export const withSecretStore = (given: ProviderDefinition, store: SandboxSecretStore): ProviderDefinition => {
  // One that already has a store (a profile built on another's) gets this one in its place.
  const inner = given.unstored ?? given
  return {
    ...inner,
    unstored: inner,
    layer: Layer.effect(
      SandboxProvider,
      Effect.gen(function* () {
        const provider = yield* SandboxProvider
        const { listSecrets, hasSecret, readSecret, deleteSecret } = provider
        const service: SandboxProviderShape = {
          ...provider,
          // The store is what keeps a sandbox's secrets: a provider without any of its own has them.
          capabilities: new Set([...provider.capabilities, "secrets"]),
          hasSecret: (name) => attempt(`secret ${name}`, () => store.has(name)),
          putSecret: (name, values) => attempt(`secret ${name}`, () => store.put(name, values)),
          deleteSecret: (name) => attempt(`removing secret ${name}`, () => store.remove(name)),
          readSecret: (name) =>
            attempt(`reading secret ${name}`, async () => {
              const found = await store.read(name)
              if (!found) throw new SbxError({ message: `${store.description} has no secret named ${name}` })
              return found
            }),
          describeSecret: (name) =>
            attempt(`secret ${name}`, async () => {
              const found = await store.read(name)
              return found ? { has: true, ...(found[EXPIRES_KEY] ? { expires: found[EXPIRES_KEY] } : {}) } : { has: false }
            }),
          secretStore: store,
          providerCopies: {
            description: provider.description,
            ...(listSecrets ? { list: listSecrets } : {}),
            has: hasSecret,
            read: readSecret,
            ...(deleteSecret ? { remove: deleteSecret } : {}),
          },
        }
        return service
      }),
    ).pipe(Layer.provide(inner.layer)),
  }
}
