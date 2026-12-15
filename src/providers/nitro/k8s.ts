/**
 * Direct Kubernetes HTTPS REST + Watch client for the `nitro` provider's own kubeconfig
 * (`ownKubeconfig` + `tokenFile`).
 */
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import type { AwsServices } from "./aws.ts"
import type { NitroExecWs, NitroExecWsResult, NitroFetch, NitroFetchResponse, NitroPortForwardWs, NitroPortForwardWsResult } from "./types.ts"
import { readStreamLines, sleepAbortable, type KubeObject } from "./util.ts"

export type { KubeObject } from "./util.ts"

export class KubeStatusError extends Error {
  readonly status: number
  readonly reason: string
  constructor(message: string, status: number, reason = "") {
    super(message)
    this.name = "KubeStatusError"
    this.status = status
    this.reason = reason
  }
}

export type WatchEvent =
  | { readonly type: "INITIAL"; readonly items: ReadonlyArray<KubeObject> }
  | { readonly type: "ADDED" | "MODIFIED" | "DELETED"; readonly object: KubeObject }

export interface K8sClientOptions {
  readonly cluster: string
  readonly namespace: string
  readonly ownKubeconfig: string
  readonly tokenFile: string
  readonly tokenKeptMs: number
  readonly aws: AwsServices
  readonly fetch: NitroFetch
  readonly execWs?: NitroExecWs
  readonly portForwardWs?: NitroPortForwardWs
}

interface ResourceSpec {
  readonly prefix: string
  readonly plural: string
  readonly namespaced: boolean
}

const RESOURCES: Readonly<Record<string, ResourceSpec>> = Object.fromEntries(
  (
    [
      ["/api/v1", "pods", true, ["pod", "pods"]],
      ["/api/v1", "persistentvolumeclaims", true, ["pvc", "persistentvolumeclaim", "persistentvolumeclaims"]],
      ["/api/v1", "services", true, ["service", "services"]],
      ["/api/v1", "secrets", true, ["secret", "secrets"]],
      ["/api/v1", "configmaps", true, ["configmap", "configmaps"]],
      ["/api/v1", "serviceaccounts", true, ["serviceaccount", "serviceaccounts"]],
      ["/api/v1", "nodes", false, ["node", "nodes"]],
      ["/api/v1", "namespaces", false, ["namespace", "namespaces"]],
      ["/apis/networking.k8s.io/v1", "networkpolicies", true, ["networkpolicy", "networkpolicies"]],
      ["/apis/node.k8s.io/v1", "runtimeclasses", false, ["runtimeclass", "runtimeclasses"]],
      ["/apis/storage.k8s.io/v1", "storageclasses", false, ["storageclass", "storageclasses"]],
      ["/apis/scheduling.k8s.io/v1", "priorityclasses", false, ["priorityclass", "priorityclasses"]],
      ["/apis/karpenter.sh/v1", "nodepools", false, ["nodepool", "nodepools", "nodepools.karpenter.sh"]],
    ] as const
  ).flatMap(([prefix, plural, namespaced, aliases]) => aliases.map((a) => [a, { prefix, plural, namespaced }])),
)

const NO_DELETE_COLLECTION = new Set(["services"])
const MUTABLE_APPLY_KINDS = new Set(["service", "secret", "configmap", "networkpolicy"])

const writeAtomicPrivate = (path: string, content: string) => {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}`
  writeFileSync(tmp, content, { mode: 0o600 })
  renameSync(tmp, path)
}

export const createKubeAuth = (options: {
  readonly cluster: string
  readonly ownKubeconfig: string
  readonly tokenFile: string
  readonly tokenKeptMs: number
  readonly aws: AwsServices
}) => {
  let endpointPromise: Promise<{ readonly endpoint: string; readonly caPem: string }> | undefined
  let cachedToken: { readonly token: string; readonly mtimeMs: number } | undefined
  let signingIn: Promise<string> | undefined

  const writeKubeconfig = async () => {
    const cluster = await options.aws.describeCluster(options.cluster)
    if (!cluster.endpoint || !cluster.certificateAuthority?.data) {
      throw new Error(`EKS cluster ${options.cluster} has no address yet`)
    }
    writeAtomicPrivate(
      options.ownKubeconfig,
      JSON.stringify({
        apiVersion: "v1",
        kind: "Config",
        "current-context": "sbx",
        clusters: [{ name: "sbx", cluster: { server: cluster.endpoint, "certificate-authority-data": cluster.certificateAuthority.data } }],
        users: [{ name: "sbx", user: { tokenFile: options.tokenFile } }],
        contexts: [{ context: { cluster: "sbx", user: "sbx" }, name: "sbx" }],
      }),
    )
    return {
      endpoint: cluster.endpoint.replace(/\/+$/, ""),
      caPem: Buffer.from(cluster.certificateAuthority.data, "base64").toString("utf8"),
    }
  }

  const ensureEndpoint = () =>
    (endpointPromise ??= (async () => {
      if (existsSync(options.ownKubeconfig)) {
        try {
          const parsed = JSON.parse(readFileSync(options.ownKubeconfig, "utf8")) as { clusters?: Array<{ cluster?: { server?: string; "certificate-authority-data"?: string } }> }
          const c = parsed.clusters?.[0]?.cluster
          if (c?.server && c["certificate-authority-data"]) {
            return { endpoint: c.server.replace(/\/+$/, ""), caPem: Buffer.from(c["certificate-authority-data"], "base64").toString("utf8") }
          }
        } catch {}
      }
      return writeKubeconfig()
    })().catch((cause) => {
      endpointPromise = undefined
      throw cause
    }))

  const tokenAt = () => (existsSync(options.tokenFile) ? statSync(options.tokenFile).mtimeMs : 0)
  const isFresh = (mtimeMs: number, refusedAt?: number) =>
    mtimeMs > 0 && (refusedAt === undefined ? Date.now() - mtimeMs < options.tokenKeptMs : mtimeMs > refusedAt)

  const signIn = async (refusedAt?: number): Promise<string> => {
    if (cachedToken && isFresh(cachedToken.mtimeMs, refusedAt)) return cachedToken.token
    if (refusedAt !== undefined && cachedToken && cachedToken.mtimeMs <= refusedAt) cachedToken = undefined
    if (signingIn) await signingIn.catch(() => undefined)
    if (cachedToken && isFresh(cachedToken.mtimeMs, refusedAt)) return cachedToken.token
    const diskAt = tokenAt()
    if (isFresh(diskAt, refusedAt)) {
      try {
        const kept = readFileSync(options.tokenFile, "utf8").trim()
        if (kept) { cachedToken = { token: kept, mtimeMs: diskAt }; return kept }
      } catch {}
    }
    return (signingIn ??= (async () => {
      await ensureEndpoint()
      const token = await options.aws.eksToken(options.cluster, { forceRefresh: refusedAt !== undefined })
      writeAtomicPrivate(options.tokenFile, token)
      cachedToken = { token, mtimeMs: Math.max(tokenAt() || Date.now(), (refusedAt ?? 0) + 1) }
      return token
    })().finally(() => {
      signingIn = undefined
    }))
  }

  return {
    writeKubeconfig,
    ensureEndpoint,
    signIn,
    tokenAt,
    currentTokenAt: () => cachedToken?.mtimeMs ?? tokenAt(),
    clearToken: () => { cachedToken = undefined },
  }
}

export const createK8sClient = (options: K8sClientOptions) => {
  const auth = createKubeAuth(options)
  const resourceOf = (kind: string): ResourceSpec => {
    const found = RESOURCES[kind.toLowerCase()]
    if (!found) throw new Error(`unsupported Kubernetes resource kind: ${kind}`)
    return found
  }
  const resourcePath = (kind: string, name?: string, namespace?: string): string => {
    const spec = resourceOf(kind)
    const ns = namespace ?? options.namespace
    const base = spec.namespaced ? `${spec.prefix}/namespaces/${encodeURIComponent(ns)}/${spec.plural}` : `${spec.prefix}/${spec.plural}`
    return name ? `${base}/${encodeURIComponent(name)}` : base
  }
  const queryFor = (opts: { readonly labelSelector?: string; readonly fieldSelector?: string }) => {
    const params = new URLSearchParams()
    if (opts.labelSelector) params.set("labelSelector", opts.labelSelector)
    if (opts.fieldSelector) params.set("fieldSelector", opts.fieldSelector)
    const qs = params.toString()
    return qs ? `?${qs}` : ""
  }

  const rawRequest = async (
    method: string,
    path: string,
    opts: { readonly headers?: Readonly<Record<string, string>>; readonly body?: string; readonly signal?: AbortSignal; readonly timeoutMs?: number } = {},
    refusedAt?: number,
  ): Promise<NitroFetchResponse> => {
    const [{ endpoint, caPem }, token] = await Promise.all([auth.ensureEndpoint(), auth.signIn(refusedAt)])
    const usedAt = auth.currentTokenAt()
    const res = await options.fetch(`${endpoint}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, accept: "application/json", ...(opts.headers ?? {}) },
      ...(opts.body !== undefined ? { body: opts.body } : {}),
      ca: caPem,
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
    })
    if (res.status === 401 && refusedAt === undefined) {
      await res.text().catch(() => "")
      return rawRequest(method, path, opts, usedAt)
    }
    return res
  }

  const parseStatusError = async (res: NitroFetchResponse, fallback: string): Promise<KubeStatusError> => {
    const raw = await res.text().catch(() => "")
    try {
      const p = JSON.parse(raw) as { message?: string; reason?: string }
      return new KubeStatusError(p.message || `${fallback} (HTTP ${res.status})`, res.status, p.reason ?? "")
    } catch {
      return new KubeStatusError(raw.trim().slice(0, 300) || `${fallback} (HTTP ${res.status})`, res.status)
    }
  }

  const jsonRequest = async <T = KubeObject>(
    method: string,
    path: string,
    label: string,
    opts: { readonly headers?: Readonly<Record<string, string>>; readonly body?: string } = {},
  ): Promise<T> => {
    const res = await rawRequest(method, path, { ...opts, timeoutMs: 60_000 })
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, label)
    return JSON.parse(await res.text()) as T
  }

  const get = async (kind: string, name: string, namespace?: string): Promise<KubeObject | null> => {
    const res = await rawRequest("GET", resourcePath(kind, name, namespace), { timeoutMs: 60_000 })
    if (res.status === 404) { await res.text().catch(() => ""); return null }
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `getting ${kind} ${name}`)
    return JSON.parse(await res.text()) as KubeObject
  }

  const list = async (
    kind: string,
    opts: { readonly labelSelector?: string; readonly fieldSelector?: string; readonly namespace?: string } = {},
  ): Promise<{ readonly items: KubeObject[]; readonly resourceVersion: string }> => {
    const body = await jsonRequest<{ items?: KubeObject[]; metadata?: { resourceVersion?: string } }>(
      "GET",
      `${resourcePath(kind, undefined, opts.namespace)}${queryFor(opts)}`,
      `listing ${kind}`,
    )
    return { items: body.items ?? [], resourceVersion: String(body.metadata?.resourceVersion ?? "") }
  }

  const createOrApply = async (object: KubeObject): Promise<KubeObject> => {
    const kind = String(object.kind ?? "").toLowerCase()
    const name = String(object.metadata?.name ?? "")
    const objNs = (object.metadata?.namespace as string | undefined) ?? options.namespace
    const body = JSON.stringify(object)
    const created = await rawRequest("POST", resourcePath(kind, undefined, objNs), {
      headers: { "content-type": "application/json" },
      body,
      timeoutMs: 60_000,
    })
    if (created.status >= 200 && created.status < 300) return JSON.parse(await created.text()) as KubeObject
    if (created.status === 409 && MUTABLE_APPLY_KINDS.has(kind)) {
      await created.text().catch(() => "")
      return jsonRequest("PATCH", `${resourcePath(kind, name, objNs)}?fieldManager=sbxctl&force=true`, `applying ${kind} ${name}`, {
        headers: { "content-type": "application/apply-patch+yaml" },
        body,
      })
    }
    throw await parseStatusError(created, `creating ${kind} ${name}`)
  }

  const patchAnnotations = (kind: string, name: string, annotations: Readonly<Record<string, string | null>>, namespace?: string) =>
    jsonRequest("PATCH", resourcePath(kind, name, namespace), `annotating ${kind} ${name}`, {
      headers: { "content-type": "application/merge-patch+json" },
      body: JSON.stringify({ metadata: { annotations } }),
    })

  const patchJson = (kind: string, name: string, ops: ReadonlyArray<Record<string, unknown>>, namespace?: string) =>
    jsonRequest("PATCH", resourcePath(kind, name, namespace), `patching ${kind} ${name}`, {
      headers: { "content-type": "application/json-patch+json" },
      body: JSON.stringify(ops),
    })

  const watch = async <T>(
    kind: string,
    opts: {
      readonly labelSelector?: string
      readonly fieldSelector?: string
      readonly namespace?: string
      readonly signal?: AbortSignal
      readonly initial?: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string }
    },
    onEvent: (event: WatchEvent) => T | undefined,
    timeoutMs: number,
  ): Promise<T | undefined> => {
    const deadline = Date.now() + timeoutMs
    let seeded = opts.initial?.resourceVersion ? opts.initial : undefined
    let lastRv = seeded?.resourceVersion
    let initialSent = false
    let errorBackoffMs = 200
    const recordRv = (obj: KubeObject | undefined) => {
      const rv = obj?.metadata?.resourceVersion
      if (rv !== undefined && rv !== null && String(rv)) lastRv = String(rv)
    }

    while (Date.now() < deadline && !opts.signal?.aborted) {
      if (!initialSent || lastRv === undefined) {
        const initial = seeded ?? (await list(kind, opts))
        seeded = undefined
        if (initial.resourceVersion) lastRv = initial.resourceVersion
        initialSent = true
        const immediate = onEvent({ type: "INITIAL", items: initial.items })
        if (immediate !== undefined) return immediate
      }

      const remainingMs = deadline - Date.now()
      if (remainingMs <= 0 || opts.signal?.aborted) break
      const params = new URLSearchParams({
        watch: "true",
        allowWatchBookmarks: "true",
        timeoutSeconds: String(Math.max(1, Math.min(60, Math.ceil(remainingMs / 1000)))),
      })
      if (lastRv) params.set("resourceVersion", lastRv)
      if (opts.labelSelector) params.set("labelSelector", opts.labelSelector)
      if (opts.fieldSelector) params.set("fieldSelector", opts.fieldSelector)

      const ac = new AbortController()
      const onOuterAbort = () => ac.abort()
      opts.signal?.addEventListener("abort", onOuterAbort, { once: true })
      const timer = setTimeout(() => ac.abort(), remainingMs)
      timer.unref?.()
      let needRelistBackoff = false
      try {
        const res = await rawRequest("GET", `${resourcePath(kind, undefined, opts.namespace)}?${params}`, { signal: ac.signal })
        if (res.status === 410) {
          await res.text().catch(() => "")
          lastRv = undefined
          initialSent = false
          needRelistBackoff = true
        } else if (res.status < 200 || res.status >= 300) {
          throw await parseStatusError(res, `watching ${kind}`)
        } else if (res.body) {
          let sawDataEvent = false
          let reWatch = false
          let matched: { readonly value: T } | undefined
          const streamStartedAt = Date.now()
          await readStreamLines(res.body, (line) => {
            let ev: { type?: string; object?: KubeObject }
            try { ev = JSON.parse(line) } catch { return }
            if (ev.type === "ERROR") {
              const code = Number(ev.object?.code)
              const reason = String(ev.object?.reason ?? "")
              if (code === 401 || code === 403) {
                if (code === 401) auth.clearToken()
                throw new KubeStatusError(String(ev.object?.message || `watching ${kind} failed (HTTP ${code})`), code, reason)
              }
              if (code === 410 || reason === "Expired") { lastRv = undefined; initialSent = false }
              needRelistBackoff = true
              reWatch = true
              return true
            }
            if ((ev.type === "BOOKMARK" || ev.type === "ADDED" || ev.type === "MODIFIED" || ev.type === "DELETED") && ev.object) {
              sawDataEvent = true
              recordRv(ev.object)
              errorBackoffMs = 200
              if (ev.type !== "BOOKMARK") {
                const out = onEvent({ type: ev.type, object: ev.object })
                if (out !== undefined) { matched = { value: out }; return true }
              }
            }
          })
          if (matched) return matched.value
          if (!reWatch && !needRelistBackoff) {
            if (!sawDataEvent && Date.now() - streamStartedAt < 2_000) needRelistBackoff = true
            else errorBackoffMs = 200
          }
        } else {
          needRelistBackoff = true
        }
      } catch (cause) {
        if (!ac.signal.aborted) throw cause
      } finally {
        opts.signal?.removeEventListener("abort", onOuterAbort)
        clearTimeout(timer)
        ac.abort()
      }
      if (needRelistBackoff && !opts.signal?.aborted) {
        const waitMs = Math.min(errorBackoffMs, Math.max(0, deadline - Date.now()))
        if (waitMs > 0) await sleepAbortable(waitMs, opts.signal)
        errorBackoffMs = Math.min(5_000, errorBackoffMs * 2)
      }
    }
    return undefined
  }

  const deleteOne = async (
    kind: string,
    name: string,
    opts: { readonly wait?: boolean; readonly timeoutMs?: number; readonly ignoreNotFound?: boolean; readonly namespace?: string } = {},
  ): Promise<void> => {
    const res = await rawRequest("DELETE", resourcePath(kind, name, opts.namespace), { timeoutMs: 60_000 })
    if (res.status === 404) {
      await res.text().catch(() => "")
      if (opts.ignoreNotFound) return
      throw new KubeStatusError(`${kind} "${name}" not found`, 404, "NotFound")
    }
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `deleting ${kind} ${name}`)
    const raw = await res.text().catch(() => "")
    if (!opts.wait) return
    let initial: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string } | undefined
    try {
      const parsed = JSON.parse(raw) as KubeObject
      if (parsed.kind === "Status" && parsed.status === "Success") return
      if (parsed.metadata?.deletionTimestamp && parsed.metadata?.resourceVersion) {
        initial = { items: [parsed], resourceVersion: String(parsed.metadata.resourceVersion) }
      }
    } catch {}
    const gone = await watch(
      kind,
      { fieldSelector: `metadata.name=${name}`, ...(opts.namespace ? { namespace: opts.namespace } : {}), ...(initial ? { initial } : {}) },
      (ev) => (ev.type === "INITIAL" ? (ev.items.length === 0 ? true : undefined) : ev.type === "DELETED" ? true : undefined),
      opts.timeoutMs ?? 120_000,
    )
    if (!gone) throw new Error(`timed out waiting for ${kind} ${name} to be removed`)
  }

  const deleteBySelector = async (
    kind: string,
    labelSelector: string,
    opts: { readonly wait?: boolean; readonly timeoutMs?: number; readonly namespace?: string } = {},
  ): Promise<void> => {
    const spec = resourceOf(kind)
    const fallbackIndividual = async () => {
      const { items } = await list(kind, { labelSelector, ...(opts.namespace ? { namespace: opts.namespace } : {}) })
      await Promise.all(items.map((item) => deleteOne(kind, String(item.metadata.name), { ignoreNotFound: true, ...(opts.namespace ? { namespace: opts.namespace } : {}) })))
      return items.length
    }
    let deletedCount: number | undefined
    let deletedInitial: { readonly items: ReadonlyArray<KubeObject>; readonly resourceVersion: string } | undefined
    if (NO_DELETE_COLLECTION.has(spec.plural)) {
      deletedCount = await fallbackIndividual()
    } else {
      const res = await rawRequest("DELETE", `${resourcePath(kind, undefined, opts.namespace)}${queryFor({ labelSelector })}`, { timeoutMs: 60_000 })
      if (res.status === 405) {
        await res.text().catch(() => "")
        deletedCount = await fallbackIndividual()
      } else if (res.status < 200 || res.status >= 300) {
        throw await parseStatusError(res, `deleting ${kind} matching ${labelSelector}`)
      } else {
        try {
          const parsed = JSON.parse(await res.text().catch(() => "")) as { items?: KubeObject[]; metadata?: { resourceVersion?: string } }
          if (Array.isArray(parsed.items)) {
            deletedCount = parsed.items.length
            if (parsed.metadata?.resourceVersion) deletedInitial = { items: parsed.items, resourceVersion: String(parsed.metadata.resourceVersion) }
          }
        } catch {}
      }
    }
    if (!opts.wait || deletedCount === 0) return
    const remaining = new Set<string>()
    const gone = await watch(
      kind,
      { labelSelector, ...(opts.namespace ? { namespace: opts.namespace } : {}), ...(deletedInitial ? { initial: deletedInitial } : {}) },
      (ev) => {
        if (ev.type === "INITIAL") {
          remaining.clear()
          for (const item of ev.items) remaining.add(String(item.metadata?.name ?? ""))
          return remaining.size === 0 ? true : undefined
        }
        const n = String(ev.object.metadata?.name ?? "")
        if (ev.type === "DELETED") remaining.delete(n)
        else if (n) remaining.add(n)
        return remaining.size === 0 ? true : undefined
      },
      opts.timeoutMs ?? 180_000,
    )
    if (!gone) throw new Error(`timed out waiting for ${kind} matching ${labelSelector} to stop`)
  }

  const wsUrlAndAuth = async (path: string, refusedAt?: number) => {
    const [{ endpoint, caPem }, token] = await Promise.all([auth.ensureEndpoint(), auth.signIn(refusedAt)])
    return {
      url: `${endpoint.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")}${path}`,
      headers: { authorization: `Bearer ${token}` },
      ca: caPem,
      usedAt: auth.currentTokenAt(),
    }
  }

  const execWs = options.execWs
  const exec = execWs
    ? (pod: string, container: string, command: ReadonlyArray<string>, opts: { readonly stdin?: string; readonly timeoutMs?: number; readonly onStdout?: (text: string) => void } = {}) => {
        const params = new URLSearchParams({ container, stdout: "true", stderr: "true" })
        if (opts.stdin !== undefined) params.set("stdin", "true")
        for (const arg of command) params.append("command", arg)
        const path = `/api/v1/namespaces/${encodeURIComponent(options.namespace)}/pods/${encodeURIComponent(pod)}/exec?${params}`
        const runExec = async (refusedAt?: number): Promise<NitroExecWsResult> => {
          const { url, headers, ca, usedAt } = await wsUrlAndAuth(path, refusedAt)
          const res = await execWs(url, {
            headers,
            ca,
            ...(opts.stdin !== undefined ? { stdin: opts.stdin } : {}),
            ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
            ...(opts.onStdout ? { onStdout: opts.onStdout } : {}),
          })
          return res.upgradeStatus === 401 && refusedAt === undefined ? runExec(usedAt) : res
        }
        return runExec()
      }
    : undefined

  const portForwardWs = options.portForwardWs
  const portForward = portForwardWs
    ? (pod: string, port: number, opts: { readonly namespace?: string; readonly timeoutMs?: number } = {}) => {
        const path = `/api/v1/namespaces/${encodeURIComponent(opts.namespace || options.namespace)}/pods/${encodeURIComponent(pod)}/portforward?ports=${encodeURIComponent(String(port))}`
        const runPf = async (refusedAt?: number): Promise<NitroPortForwardWsResult> => {
          let lastUsedAt = refusedAt
          let connRefusedAt = refusedAt
          const res = await portForwardWs(async (retry) => {
            const conn = await wsUrlAndAuth(path, retry?.upgradeStatus === 401 ? lastUsedAt : connRefusedAt)
            connRefusedAt = undefined
            lastUsedAt = conn.usedAt
            return { url: conn.url, headers: conn.headers, ca: conn.ca }
          }, opts)
          return res.upgradeStatus === 401 && refusedAt === undefined ? runPf(lastUsedAt) : res
        }
        return runPf()
      }
    : undefined

  return {
    writeKubeconfig: auth.writeKubeconfig,
    ensureEndpoint: auth.ensureEndpoint,
    signIn: auth.signIn,
    tokenAt: auth.tokenAt,
    get,
    list,
    createOrApply,
    patchAnnotations,
    patchJson,
    watch,
    deleteOne,
    deleteBySelector,
    ...(exec ? { exec } : {}),
    ...(portForward ? { portForward } : {}),
  }
}

export type K8sClient = ReturnType<typeof createK8sClient>
