/**
 * Direct Kubernetes HTTPS REST + Watch client for the `nitro` provider's own kubeconfig
 * (`ownKubeconfig` + `tokenFile`), avoiding per-call `kubectl` process startup (~200-400 ms) and
 * `1s` polling loops during pod creation, deletion, and exit settlement.
 *
 * Interactive streams (`kubectl exec`, `kubectl port-forward`) and user-supplied kubeconfigs
 * (`config.kubeconfig` / `config.kubeContext`) continue to use `kubectl`.
 */
import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import type { AwsServices } from "./aws.ts"
import type { NitroExecWs, NitroExecWsResult, NitroFetch, NitroFetchResponse, NitroPortForwardWs, NitroPortForwardWsResult } from "./types.ts"

export type KubeObject = Record<string, any>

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

const RESOURCES: Readonly<Record<string, ResourceSpec>> = {
  pod: { prefix: "/api/v1", plural: "pods", namespaced: true },
  pods: { prefix: "/api/v1", plural: "pods", namespaced: true },
  pvc: { prefix: "/api/v1", plural: "persistentvolumeclaims", namespaced: true },
  persistentvolumeclaim: { prefix: "/api/v1", plural: "persistentvolumeclaims", namespaced: true },
  persistentvolumeclaims: { prefix: "/api/v1", plural: "persistentvolumeclaims", namespaced: true },
  service: { prefix: "/api/v1", plural: "services", namespaced: true },
  services: { prefix: "/api/v1", plural: "services", namespaced: true },
  secret: { prefix: "/api/v1", plural: "secrets", namespaced: true },
  secrets: { prefix: "/api/v1", plural: "secrets", namespaced: true },
  configmap: { prefix: "/api/v1", plural: "configmaps", namespaced: true },
  configmaps: { prefix: "/api/v1", plural: "configmaps", namespaced: true },
  serviceaccount: { prefix: "/api/v1", plural: "serviceaccounts", namespaced: true },
  serviceaccounts: { prefix: "/api/v1", plural: "serviceaccounts", namespaced: true },
  node: { prefix: "/api/v1", plural: "nodes", namespaced: false },
  nodes: { prefix: "/api/v1", plural: "nodes", namespaced: false },
  namespace: { prefix: "/api/v1", plural: "namespaces", namespaced: false },
  namespaces: { prefix: "/api/v1", plural: "namespaces", namespaced: false },
  networkpolicy: { prefix: "/apis/networking.k8s.io/v1", plural: "networkpolicies", namespaced: true },
  networkpolicies: { prefix: "/apis/networking.k8s.io/v1", plural: "networkpolicies", namespaced: true },
  runtimeclass: { prefix: "/apis/node.k8s.io/v1", plural: "runtimeclasses", namespaced: false },
  runtimeclasses: { prefix: "/apis/node.k8s.io/v1", plural: "runtimeclasses", namespaced: false },
  storageclass: { prefix: "/apis/storage.k8s.io/v1", plural: "storageclasses", namespaced: false },
  storageclasses: { prefix: "/apis/storage.k8s.io/v1", plural: "storageclasses", namespaced: false },
  priorityclass: { prefix: "/apis/scheduling.k8s.io/v1", plural: "priorityclasses", namespaced: false },
  priorityclasses: { prefix: "/apis/scheduling.k8s.io/v1", plural: "priorityclasses", namespaced: false },
  nodepool: { prefix: "/apis/karpenter.sh/v1", plural: "nodepools", namespaced: false },
  nodepools: { prefix: "/apis/karpenter.sh/v1", plural: "nodepools", namespaced: false },
  "nodepools.karpenter.sh": { prefix: "/apis/karpenter.sh/v1", plural: "nodepools", namespaced: false },
}

// Kubernetes Services do not implement deletecollection; list + individual deletes are required.
const NO_DELETE_COLLECTION = new Set(["services"])
const MUTABLE_APPLY_KINDS = new Set(["service", "secret", "configmap", "networkpolicy"])

export const createK8sClient = (options: K8sClientOptions) => {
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

  let endpointPromise: Promise<{ readonly endpoint: string; readonly caPem: string }> | undefined
  const writeKubeconfig = async (): Promise<{ readonly endpoint: string; readonly caPem: string }> => {
    const cluster = await options.aws.describeCluster(options.cluster)
    if (!cluster.endpoint || !cluster.certificateAuthority?.data) {
      throw new Error(`EKS cluster ${options.cluster} has no address yet`)
    }
    const dir = dirname(options.ownKubeconfig)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const kubeconfig = {
      apiVersion: "v1",
      kind: "Config",
      "current-context": "sbx",
      clusters: [{ name: "sbx", cluster: { server: cluster.endpoint, "certificate-authority-data": cluster.certificateAuthority.data } }],
      users: [{ name: "sbx", user: { tokenFile: options.tokenFile } }],
      contexts: [{ context: { cluster: "sbx", user: "sbx" }, name: "sbx" }],
    }
    const tmp = `${options.ownKubeconfig}.${process.pid}.${randomBytes(4).toString("hex")}`
    writeFileSync(tmp, JSON.stringify(kubeconfig), { mode: 0o600 })
    renameSync(tmp, options.ownKubeconfig)
    return {
      endpoint: cluster.endpoint.replace(/\/+$/, ""),
      caPem: Buffer.from(cluster.certificateAuthority.data, "base64").toString("utf8"),
    }
  }

  const ensureEndpoint = (): Promise<{ readonly endpoint: string; readonly caPem: string }> => {
    if (endpointPromise) return endpointPromise
    const loading = (async () => {
      if (existsSync(options.ownKubeconfig)) {
        try {
          const parsed = JSON.parse(readFileSync(options.ownKubeconfig, "utf8")) as {
            clusters?: Array<{ cluster?: { server?: string; "certificate-authority-data"?: string } }>
          }
          const c = parsed.clusters?.[0]?.cluster
          if (c?.server && c["certificate-authority-data"]) {
            return {
              endpoint: c.server.replace(/\/+$/, ""),
              caPem: Buffer.from(c["certificate-authority-data"], "base64").toString("utf8"),
            }
          }
        } catch {
          // Re-fetch from EKS if local kubeconfig is malformed.
        }
      }
      return writeKubeconfig()
    })().catch((cause) => {
      if (endpointPromise === loading) endpointPromise = undefined
      throw cause
    })
    endpointPromise = loading
    return loading
  }

  const tokenAt = () => (existsSync(options.tokenFile) ? statSync(options.tokenFile).mtimeMs : 0)
  let cachedToken: { readonly token: string; readonly mtimeMs: number } | undefined
  let signingIn: Promise<string> | undefined

  const isCachedGood = (refusedAt?: number) => {
    if (!cachedToken) return false
    return refusedAt === undefined ? Date.now() - cachedToken.mtimeMs < options.tokenKeptMs : cachedToken.mtimeMs > refusedAt
  }

  const signIn = async (refusedAt?: number): Promise<string> => {
    if (isCachedGood(refusedAt)) return cachedToken!.token
    if (refusedAt !== undefined && cachedToken && cachedToken.mtimeMs <= refusedAt) {
      cachedToken = undefined
    }
    const readKept = () => {
      try {
        return readFileSync(options.tokenFile, "utf8").trim()
      } catch {
        return ""
      }
    }
    if (signingIn) await signingIn.catch(() => undefined)
    if (isCachedGood(refusedAt)) return cachedToken!.token
    const diskAt = tokenAt()
    const diskGood = refusedAt === undefined ? Date.now() - diskAt < options.tokenKeptMs : diskAt > refusedAt
    if (diskGood) {
      const kept = readKept()
      if (kept) {
        cachedToken = { token: kept, mtimeMs: diskAt }
        return kept
      }
    }
    return (signingIn ??= (async () => {
      await ensureEndpoint()
      const token = await options.aws.eksToken(options.cluster, { forceRefresh: refusedAt !== undefined })
      mkdirSync(dirname(options.tokenFile), { recursive: true, mode: 0o700 })
      const tmp = `${options.tokenFile}.${process.pid}.${randomBytes(4).toString("hex")}`
      writeFileSync(tmp, token, { mode: 0o600 })
      renameSync(tmp, options.tokenFile)
      const writtenAt = Math.max(tokenAt() || Date.now(), (refusedAt ?? 0) + 1)
      cachedToken = { token, mtimeMs: writtenAt }
      return token
    })().finally(() => {
      signingIn = undefined
    }))
  }

  const currentTokenAt = () => cachedToken?.mtimeMs ?? tokenAt()

  const isKubeApi401 = (raw: string): boolean => {
    try {
      const parsed = JSON.parse(raw) as { kind?: unknown; reason?: unknown; message?: unknown; error?: unknown }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false
      if (parsed.kind === "Status" || parsed.reason === "Unauthorized") return true
      return typeof parsed.message === "string" && /unauthorized/i.test(parsed.message) && parsed.error === undefined
    } catch {
      return false
    }
  }

  const rawRequest = async (
    method: string,
    path: string,
    opts: {
      readonly headers?: Readonly<Record<string, string>>
      readonly body?: string
      readonly signal?: AbortSignal
      readonly timeoutMs?: number
      readonly proxied?: boolean
    } = {},
    refusedAt?: number,
  ): Promise<NitroFetchResponse> => {
    const [{ endpoint, caPem }, token] = await Promise.all([ensureEndpoint(), signIn(refusedAt)])
    const usedAt = currentTokenAt()
    const res = await options.fetch(`${endpoint}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/json",
        ...(opts.headers ?? {}),
      },
      ...(opts.body !== undefined ? { body: opts.body } : {}),
      ca: caPem,
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
    })
    if (res.status === 401 && refusedAt === undefined) {
      const body = await res.text().catch(() => "")
      if (opts.proxied && !isKubeApi401(body)) {
        return { status: res.status, headers: res.headers, text: async () => body, body: null }
      }
      return rawRequest(method, path, opts, usedAt)
    }
    return res
  }

  const parseStatusError = async (res: NitroFetchResponse, fallback: string): Promise<KubeStatusError> => {
    const raw = await res.text().catch(() => "")
    try {
      const parsed = JSON.parse(raw) as { message?: string; reason?: string }
      return new KubeStatusError(parsed.message || `${fallback} (HTTP ${res.status})`, res.status, parsed.reason ?? "")
    } catch {
      return new KubeStatusError(raw.trim().slice(0, 300) || `${fallback} (HTTP ${res.status})`, res.status)
    }
  }

  const get = async (kind: string, name: string, namespace?: string): Promise<KubeObject | null> => {
    const res = await rawRequest("GET", resourcePath(kind, name, namespace), { timeoutMs: 60_000 })
    if (res.status === 404) {
      await res.text().catch(() => "")
      return null
    }
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `getting ${kind} ${name}`)
    return JSON.parse(await res.text()) as KubeObject
  }

  const queryFor = (opts: { readonly labelSelector?: string; readonly fieldSelector?: string }) => {
    const params = new URLSearchParams()
    if (opts.labelSelector) params.set("labelSelector", opts.labelSelector)
    if (opts.fieldSelector) params.set("fieldSelector", opts.fieldSelector)
    const qs = params.toString()
    return qs ? `?${qs}` : ""
  }

  const list = async (
    kind: string,
    opts: { readonly labelSelector?: string; readonly fieldSelector?: string; readonly namespace?: string } = {},
  ): Promise<{ readonly items: KubeObject[]; readonly resourceVersion: string }> => {
    const res = await rawRequest("GET", `${resourcePath(kind, undefined, opts.namespace)}${queryFor(opts)}`, { timeoutMs: 60_000 })
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `listing ${kind}`)
    const body = JSON.parse(await res.text()) as { items?: KubeObject[]; metadata?: { resourceVersion?: string } }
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
    if (created.status >= 200 && created.status < 300) {
      return JSON.parse(await created.text()) as KubeObject
    }
    if (created.status === 409 && MUTABLE_APPLY_KINDS.has(kind)) {
      await created.text().catch(() => "")
      const patched = await rawRequest("PATCH", `${resourcePath(kind, name, objNs)}?fieldManager=sbxctl&force=true`, {
        headers: { "content-type": "application/apply-patch+yaml" },
        body,
        timeoutMs: 60_000,
      })
      if (patched.status >= 200 && patched.status < 300) {
        return JSON.parse(await patched.text()) as KubeObject
      }
      throw await parseStatusError(patched, `applying ${kind} ${name}`)
    }
    throw await parseStatusError(created, `creating ${kind} ${name}`)
  }

  const patchAnnotations = async (kind: string, name: string, annotations: Readonly<Record<string, string | null>>, namespace?: string): Promise<KubeObject> => {
    const res = await rawRequest("PATCH", resourcePath(kind, name, namespace), {
      headers: { "content-type": "application/merge-patch+json" },
      body: JSON.stringify({ metadata: { annotations } }),
      timeoutMs: 60_000,
    })
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `annotating ${kind} ${name}`)
    return JSON.parse(await res.text()) as KubeObject
  }

  const patchJson = async (kind: string, name: string, ops: ReadonlyArray<Record<string, unknown>>, namespace?: string): Promise<KubeObject> => {
    const res = await rawRequest("PATCH", resourcePath(kind, name, namespace), {
      headers: { "content-type": "application/json-patch+json" },
      body: JSON.stringify(ops),
      timeoutMs: 60_000,
    })
    if (res.status < 200 || res.status >= 300) throw await parseStatusError(res, `patching ${kind} ${name}`)
    return JSON.parse(await res.text()) as KubeObject
  }

  const sleepWait = (ms: number, signal?: AbortSignal): Promise<void> =>
    new Promise((resolve) => {
      if (signal?.aborted) return resolve()
      const onAbort = () => {
        clearTimeout(t)
        resolve()
      }
      const t = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort)
        resolve()
      }, ms)
      t.unref?.()
      signal?.addEventListener("abort", onAbort, { once: true })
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
      const watchSeconds = Math.max(1, Math.min(60, Math.ceil(remainingMs / 1000)))
      const params = new URLSearchParams()
      params.set("watch", "true")
      params.set("allowWatchBookmarks", "true")
      if (lastRv) params.set("resourceVersion", lastRv)
      params.set("timeoutSeconds", String(watchSeconds))
      if (opts.labelSelector) params.set("labelSelector", opts.labelSelector)
      if (opts.fieldSelector) params.set("fieldSelector", opts.fieldSelector)

      const ac = new AbortController()
      const onOuterAbort = () => ac.abort()
      opts.signal?.addEventListener("abort", onOuterAbort, { once: true })
      const timer = setTimeout(() => ac.abort(), remainingMs)
      timer.unref?.()
      let reader: ReturnType<NonNullable<NitroFetchResponse["body"]>["getReader"]> | undefined
      let needRelistBackoff = false
      try {
        const res = await rawRequest("GET", `${resourcePath(kind, undefined, opts.namespace)}?${params.toString()}`, { signal: ac.signal })
        if (res.status === 410) {
          await res.text().catch(() => "")
          lastRv = undefined
          initialSent = false
          needRelistBackoff = true
        } else if (res.status < 200 || res.status >= 300) {
          throw await parseStatusError(res, `watching ${kind}`)
        } else if (res.body) {
          const streamReader = res.body.getReader()
          reader = streamReader
          const decoder = new TextDecoder("utf-8")
          let buf = ""
          let reWatch = false
          let sawDataEvent = false
          const streamStartedAt = Date.now()
          const handleParsed = (ev: { type?: string; object?: KubeObject }): T | "error_410" | "error" | undefined => {
            if (ev.type === "ERROR") {
              const code = Number(ev.object?.code)
              const reason = String(ev.object?.reason ?? "")
              if (code === 401 || code === 403) {
                if (code === 401) cachedToken = undefined
                throw new KubeStatusError(String(ev.object?.message || `watching ${kind} failed (HTTP ${code})`), code, reason)
              }
              return code === 410 || reason === "Expired" ? "error_410" : "error"
            }
            if (ev.type === "BOOKMARK" && ev.object) {
              sawDataEvent = true
              recordRv(ev.object)
              errorBackoffMs = 200
              return undefined
            }
            if ((ev.type === "ADDED" || ev.type === "MODIFIED" || ev.type === "DELETED") && ev.object) {
              sawDataEvent = true
              recordRv(ev.object)
              errorBackoffMs = 200
              return onEvent({ type: ev.type, object: ev.object })
            }
            return undefined
          }
          while (!reWatch) {
            const { value, done } = await streamReader.read()
            if (value) {
              buf += decoder.decode(value, { stream: true })
              let nl = buf.indexOf("\n")
              while (nl >= 0) {
                const line = buf.slice(0, nl).trim()
                buf = buf.slice(nl + 1)
                nl = buf.indexOf("\n")
                if (!line) continue
                let ev: { type?: string; object?: KubeObject }
                try {
                  ev = JSON.parse(line) as { type?: string; object?: KubeObject }
                } catch {
                  continue
                }
                const out = handleParsed(ev)
                if (out === "error_410") {
                  lastRv = undefined
                  initialSent = false
                  needRelistBackoff = true
                  reWatch = true
                  break
                }
                if (out === "error") {
                  needRelistBackoff = true
                  reWatch = true
                  break
                }
                if (out !== undefined) {
                  ac.abort()
                  return out
                }
              }
            }
            if (done) {
              const tail = `${buf}${decoder.decode()}`.trim()
              if (tail) {
                try {
                  const ev = JSON.parse(tail) as { type?: string; object?: KubeObject }
                  const out = handleParsed(ev)
                  if (out === "error_410") {
                    lastRv = undefined
                    initialSent = false
                    needRelistBackoff = true
                  } else if (out === "error") {
                    needRelistBackoff = true
                  } else if (out !== undefined) {
                    ac.abort()
                    return out
                  }
                } catch {
                  // ignore partial trailing JSON on abort/EOF
                }
              }
              break
            }
          }
          if (!reWatch && !needRelistBackoff) {
            if (!sawDataEvent && Date.now() - streamStartedAt < 2_000) {
              needRelistBackoff = true
            } else {
              errorBackoffMs = 200
            }
          }
        } else {
          needRelistBackoff = true
        }
      } catch (cause) {
        if (!ac.signal.aborted) throw cause
      } finally {
        opts.signal?.removeEventListener("abort", onOuterAbort)
        clearTimeout(timer)
        await reader?.cancel().catch(() => undefined)
        reader?.releaseLock()
        ac.abort()
      }
      if (needRelistBackoff && !opts.signal?.aborted) {
        const waitMs = Math.min(errorBackoffMs, Math.max(0, deadline - Date.now()))
        if (waitMs > 0) await sleepWait(waitMs, opts.signal)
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
    } catch {
      // Non-JSON body: fall back to watch's initial list().
    }
    const gone = await watch(
      kind,
      { fieldSelector: `metadata.name=${name}`, ...(opts.namespace ? { namespace: opts.namespace } : {}), ...(initial ? { initial } : {}) },
      (ev) => {
        if (ev.type === "INITIAL") return ev.items.length === 0 ? true : undefined
        if (ev.type === "DELETED") return true
        return undefined
      },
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
    const fallbackIndividual = async (): Promise<number> => {
      const { items } = await list(kind, { labelSelector, ...(opts.namespace ? { namespace: opts.namespace } : {}) })
      await Promise.all(
        items.map((item) =>
          deleteOne(kind, String(item.metadata.name), {
            ignoreNotFound: true,
            wait: false,
            ...(opts.namespace ? { namespace: opts.namespace } : {}),
          }),
        ),
      )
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
        const raw = await res.text().catch(() => "")
        try {
          const parsed = JSON.parse(raw) as { items?: KubeObject[]; metadata?: { resourceVersion?: string } }
          if (Array.isArray(parsed.items)) {
            deletedCount = parsed.items.length
            if (parsed.metadata?.resourceVersion) {
              deletedInitial = { items: parsed.items, resourceVersion: String(parsed.metadata.resourceVersion) }
            }
          }
        } catch {
          // Non-list Status response: leave deletedCount undefined so wait still verifies if asked.
        }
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
        const itemName = String(ev.object.metadata?.name ?? "")
        if (ev.type === "DELETED") {
          remaining.delete(itemName)
          if (remaining.size === 0) return true
        } else if (itemName) {
          remaining.add(itemName)
        }
        return undefined
      },
      opts.timeoutMs ?? 180_000,
    )
    if (!gone) throw new Error(`timed out waiting for ${kind} matching ${labelSelector} to stop`)
  }

  const toHeaders = (raw: NitroFetchResponse["headers"]): Headers => {
    if (raw instanceof Headers) return raw
    const out = new Headers()
    const maybeIterable = raw as unknown as { forEach?: (cb: (value: string, key: string) => void) => void }
    if (typeof maybeIterable.forEach === "function") {
      maybeIterable.forEach((value, key) => out.set(key, value))
    } else {
      for (const name of ["content-type", "retry-after", "cache-control", "x-request-id"]) {
        const value = raw.get(name)
        if (value !== null) out.set(name, value)
      }
    }
    return out
  }

  const sanitizeProxyPath = (rawPath: string): string => {
    if (/[\r\n\0]/.test(rawPath)) {
      throw new Error("invalid proxyPod path: control characters not allowed")
    }
    const normPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`
    const qIdx = normPath.indexOf("?")
    const rawPathname = qIdx >= 0 ? normPath.slice(0, qIdx) : normPath
    const rawQuery = qIdx >= 0 ? normPath.slice(qIdx) : ""
    if (
      rawPathname.includes("\\") ||
      /%2e%2e|%2f|%5c/i.test(rawPathname) ||
      rawPathname.split("/").some((seg) => seg === "." || seg === "..")
    ) {
      throw new Error(`invalid proxyPod path traversal: ${rawPath}`)
    }
    const parsed = new URL(normPath, "http://pod.invalid")
    if (parsed.pathname !== rawPathname) {
      throw new Error(`invalid proxyPod path: ${rawPath}`)
    }
    return `${parsed.pathname}${rawQuery}`
  }

  const proxyPod = async (
    podName: string,
    port: number,
    method: string,
    path: string,
    opts: {
      readonly namespace?: string
      readonly headers?: Record<string, string>
      readonly body?: string | Uint8Array
      readonly timeoutMs?: number
      readonly signal?: AbortSignal
    } = {},
  ): Promise<{ readonly status: number; readonly headers: Headers; readonly body: string }> => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`invalid proxyPod port: ${port}`)
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(podName)) {
      throw new Error(`invalid proxyPod podName: ${podName}`)
    }
    const safePath = sanitizeProxyPath(path)
    const targetNs = opts.namespace || options.namespace
    const proxyPath = `/api/v1/namespaces/${encodeURIComponent(targetNs)}/pods/${encodeURIComponent(podName)}:${port}/proxy${safePath}`
    const filteredHeaders: Record<string, string> = {}
    if (opts.headers) {
      for (const [k, v] of Object.entries(opts.headers)) {
        if (k.toLowerCase() === "authorization") continue
        filteredHeaders[k] = v
      }
    }
    const bodyStr =
      opts.body === undefined
        ? undefined
        : typeof opts.body === "string"
          ? opts.body
          : Buffer.from(opts.body.buffer, opts.body.byteOffset, opts.body.byteLength).toString("utf8")
    const res = await rawRequest(method.toUpperCase(), proxyPath, {
      headers: filteredHeaders,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      timeoutMs: opts.timeoutMs ?? 15_000,
      ...(opts.signal ? { signal: opts.signal } : {}),
      proxied: true,
    })
    const body = await res.text()
    return { status: res.status, headers: toHeaders(res.headers), body }
  }

  const execWs = options.execWs
  const exec = execWs
    ? (() => {
        const runExec = async (
          pod: string,
          container: string,
          command: ReadonlyArray<string>,
          opts: { readonly stdin?: string; readonly timeoutMs?: number; readonly onStdout?: (text: string) => void } = {},
          refusedAt?: number,
        ): Promise<NitroExecWsResult> => {
          const [{ endpoint, caPem }, token] = await Promise.all([ensureEndpoint(), signIn(refusedAt)])
          const usedAt = currentTokenAt()
          const wsEndpoint = endpoint.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")
          const params = new URLSearchParams({ container, stdout: "true", stderr: "true" })
          if (opts.stdin !== undefined) params.set("stdin", "true")
          for (const arg of command) params.append("command", arg)
          const res = await execWs(
            `${wsEndpoint}/api/v1/namespaces/${encodeURIComponent(options.namespace)}/pods/${encodeURIComponent(pod)}/exec?${params.toString()}`,
            {
              headers: { authorization: `Bearer ${token}` },
              ca: caPem,
              ...(opts.stdin !== undefined ? { stdin: opts.stdin } : {}),
              ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
              ...(opts.onStdout ? { onStdout: opts.onStdout } : {}),
            },
          )
          if (res.upgradeStatus === 401 && refusedAt === undefined) {
            return runExec(pod, container, command, opts, usedAt)
          }
          return res
        }
        return runExec
      })()
    : undefined

  const portForwardWs = options.portForwardWs
  const portForward = portForwardWs
    ? (() => {
        const runPortForward = async (
          pod: string,
          port: number,
          opts: { readonly namespace?: string; readonly timeoutMs?: number } = {},
          refusedAt?: number,
        ): Promise<NitroPortForwardWsResult> => {
          const targetNs = opts.namespace || options.namespace
          let lastUsedAt = refusedAt
          let connRefusedAt = refusedAt
          const buildConn = async (retry?: { readonly upgradeStatus?: number }) => {
            const effectiveRefusedAt = retry?.upgradeStatus === 401 ? lastUsedAt : connRefusedAt
            connRefusedAt = undefined
            const [{ endpoint, caPem }, token] = await Promise.all([ensureEndpoint(), signIn(effectiveRefusedAt)])
            lastUsedAt = currentTokenAt()
            const wsEndpoint = endpoint.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")
            return {
              url: `${wsEndpoint}/api/v1/namespaces/${encodeURIComponent(targetNs)}/pods/${encodeURIComponent(pod)}/portforward?ports=${encodeURIComponent(String(port))}`,
              headers: { authorization: `Bearer ${token}` },
              ca: caPem,
            }
          }
          const res = await portForwardWs(buildConn, opts)
          if (res.upgradeStatus === 401 && refusedAt === undefined) {
            return runPortForward(pod, port, opts, lastUsedAt)
          }
          return res
        }
        return runPortForward
      })()
    : undefined

  return {
    writeKubeconfig,
    ensureEndpoint,
    signIn,
    tokenAt,
    get,
    list,
    createOrApply,
    patchAnnotations,
    patchJson,
    watch,
    deleteOne,
    deleteBySelector,
    proxyPod,
    ...(exec ? { exec } : {}),
    ...(portForward ? { portForward } : {}),
  }
}

export type K8sClient = ReturnType<typeof createK8sClient>
