/**
 * Boot stream controller, unified `/v1/claim` payload builders, shared hosts/URL assembly, and
 * WS `--claim --stream` plumbing shared across standby, cold-agent, and legacy cluster paths.
 */
import type { ExecResult, SidecarSpec } from "../../core/plugin.ts"
import type { SharedProxyInfo } from "./shared-proxies.ts"
import { shortMessage } from "./types.ts"
import { fail, k8sName, lastLine } from "./util.ts"

/** Live stream of `S:`/`E:`/`P:` boot lines produced by `AgentClient.claimStream` or `launch.sh --claim --stream`. */
export interface BootStream {
  readonly consume: (
    onLine: (line: string) => void,
    options?: { readonly timeoutSeconds?: number },
  ) => Promise<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }>
}

export interface BootStreamController extends BootStream {
  readonly pushLine: (line: string) => void
  readonly pushChunk: (chunk: string) => void
  readonly finish: (res?: { readonly ok?: boolean; readonly error?: string }) => void
  readonly setFinalize: (fn: () => Promise<void>) => void
}

export const createBootStream = (onAbort?: () => void): BootStreamController => {
  const buffered: string[] = []
  let partial = ""
  let listener: ((line: string) => void) | null = null
  let sawReady = false
  let sawFailed: string | null = null
  let finalized: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string } | null = null
  let finalizeHook: (() => Promise<void>) | null = null
  const waiters: Array<(res: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string }) => void> = []

  const emit = (rawLine: string) => {
    const line = rawLine.replace(/\r$/, "")
    if (!line) return
    if (line === "S:ready") sawReady = true
    else if (line === "S:failed" || line.startsWith("S:failed:")) sawFailed = line
    if (listener) listener(line)
    else buffered.push(line)
  }

  const pushChunk = (chunk: string) => {
    if (!chunk) return
    partial += chunk
    let nl = partial.indexOf("\n")
    while (nl >= 0) {
      emit(partial.slice(0, nl))
      partial = partial.slice(nl + 1)
      nl = partial.indexOf("\n")
    }
  }

  const finish = (res?: { readonly ok?: boolean; readonly error?: string }) => {
    if (finalized) return
    if (partial) {
      const tail = partial
      partial = ""
      emit(tail)
    }
    if (res?.error) finalized = { ok: false, error: res.error }
    else if (sawReady) finalized = { ok: true }
    else if (sawFailed) finalized = { ok: false, error: sawFailed }
    else if (res?.ok === false) finalized = { ok: false, error: "boot stream failed" }
    else finalized = { ok: true, eof: true }
    if (!finalized.ok) {
      try { onAbort?.() } catch {}
    }
    for (const resolve of waiters.splice(0)) resolve(finalized)
  }

  const consume: BootStream["consume"] = async (onLine, options) => {
    listener = onLine
    while (buffered.length > 0) onLine(buffered.shift()!)
    const outcome =
      finalized ??
      (await new Promise<{ readonly ok: boolean; readonly eof?: boolean; readonly error?: string }>((resolve) => {
        let doneFlag = false
        const done = (value: { readonly ok: boolean; readonly eof?: boolean; readonly error?: string }) => {
          if (doneFlag) return
          doneFlag = true
          if (timer) clearTimeout(timer)
          resolve(value)
        }
        const timeoutMs = options?.timeoutSeconds ? options.timeoutSeconds * 1000 : 0
        const timer =
          timeoutMs > 0
            ? setTimeout(() => {
                const idx = waiters.indexOf(done)
                if (idx >= 0) waiters.splice(idx, 1)
                try { onAbort?.() } catch {}
                done({ ok: false, error: `boot stream timed out after ${options!.timeoutSeconds}s` })
              }, timeoutMs)
            : undefined
        timer?.unref?.()
        waiters.push(done)
      }))
    if (finalizeHook) await finalizeHook()
    return outcome
  }

  return {
    pushLine: emit,
    pushChunk,
    finish,
    setFinalize: (fn) => {
      finalizeHook = fn
    },
    consume,
  }
}

export const buildSharedHostsAndUrls = (opts: {
  readonly pod: string
  readonly sidecars: ReadonlyArray<SidecarSpec>
  readonly sharedProxyInfo: SharedProxyInfo | null
  readonly sharedEgressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
  readonly useSharedNode: boolean
  readonly useSharedSnap: boolean
  readonly serviceIps?: ReadonlyMap<string, string>
  readonly perPodEgressIp?: string
  readonly perPodEgressDomains?: ReadonlyArray<string>
  readonly extraCaCerts?: ReadonlyArray<string>
}): {
  readonly hosts: string[]
  readonly snapshotUrl: string
  readonly egressCaCrt: string
  readonly egressCaHash: string
} => {
  const address = (name: string) => {
    const ip = opts.serviceIps?.get(name)
    if (!ip || ip === "None") throw fail(`service ${name} has no address`)
    return ip
  }
  const hosts: string[] = []
  for (const side of opts.sidecars) {
    const names = [side.name, ...(side.domains ?? [])].join(" ")
    hosts.push(
      opts.useSharedNode && side.name === "edge"
        ? `${opts.sharedProxyInfo!.edgeSvcIp!} ${names} # sbx-nitro`
        : `${address(`${opts.pod}-${k8sName(side.name)}`)} ${names} # sbx-nitro`,
    )
  }
  if (opts.perPodEgressIp && opts.perPodEgressDomains?.length) {
    hosts.push(`${opts.perPodEgressIp} ${opts.perPodEgressDomains.join(" ")} # sbx-nitro`)
  } else if (opts.useSharedNode && opts.sharedEgressRoutes) {
    const domains = Object.keys(opts.sharedEgressRoutes)
    if (domains.length) hosts.push(`${opts.sharedProxyInfo!.egressSvcIp!} ${domains.join(" ")} # sbx-nitro`)
  }
  if (!opts.useSharedSnap || !opts.sharedProxyInfo?.snapshotSvcIp) {
    throw fail("shared snapshot-proxy Service is not available on cluster")
  }
  const baseCa = opts.useSharedNode ? (opts.sharedProxyInfo.egressCaCert ?? "") : ""
  const extra = (opts.extraCaCerts ?? []).map((c) => c.trim()).filter(Boolean)
  const combinedCa = [baseCa.trim(), ...extra].filter(Boolean).join("\n")
  const singleSharedCaOnly = extra.length === 0 && Boolean(baseCa)
  return {
    hosts,
    snapshotUrl: `http://${opts.sharedProxyInfo.snapshotSvcIp}:8080`,
    egressCaCrt: combinedCa,
    egressCaHash: singleSharedCaOnly ? (opts.sharedProxyInfo.egressCaHash ?? "") : "",
  }
}

export const buildClaimPayload = (opts: {
  readonly diskMode: string
  readonly diskGib: number
  readonly hosts: ReadonlyArray<string>
  readonly egressCaCrt: string
  readonly egressCaHash: string
  readonly snapshotUrl: string
  readonly exitId: string
  readonly restoreCompression: string
  readonly restoreJson: string
  readonly restoreMetaJson: string
  readonly timeoutSeconds: number
  readonly token: string
  readonly directRestoreJson: string
  readonly datasetMountsJson?: string
  readonly snapshotFormat?: string
  readonly bundleB64?: string
  readonly env: Readonly<Record<string, string>>
  readonly command: ReadonlyArray<string>
}): Record<string, unknown> => ({
  diskMode: opts.diskMode,
  diskGib: opts.diskGib,
  hosts: opts.hosts.length ? `${opts.hosts.join("\n")}\n` : "",
  egressCaCrt: opts.egressCaCrt,
  egressCaHash: opts.egressCaHash,
  snapshotUrl: opts.snapshotUrl,
  exitId: opts.exitId,
  restoreCompression: opts.restoreCompression,
  restoreJson: opts.restoreJson,
  restoreMetaJson: opts.restoreMetaJson,
  timeoutSeconds: opts.timeoutSeconds,
  token: opts.token,
  directRestoreJson: opts.directRestoreJson,
  ...(opts.datasetMountsJson ? { datasetMountsJson: opts.datasetMountsJson } : {}),
  ...(opts.snapshotFormat && opts.snapshotFormat !== "auto" ? { snapshotFormat: opts.snapshotFormat } : {}),
  ...(opts.bundleB64 ? { bundleB64: opts.bundleB64 } : {}),
  env: opts.env,
  command: opts.command,
})

export const assembleClaimPayload = (opts: {
  readonly pod: string
  readonly sidecars: ReadonlyArray<SidecarSpec>
  readonly sharedProxyInfo: SharedProxyInfo | null
  readonly sharedEgressRoutes?: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>>
  readonly useSharedNode: boolean
  readonly useSharedSnap: boolean
  readonly serviceIps?: ReadonlyMap<string, string>
  readonly perPodEgressIp?: string
  readonly perPodEgressDomains?: ReadonlyArray<string>
  readonly extraCaCerts?: ReadonlyArray<string>
  readonly diskMode: string
  readonly diskGib: number
  readonly exitId: string
  readonly restoreCompression: string
  readonly restoreJson: string
  readonly restoreMetaJson: string
  readonly timeoutSeconds: number
  readonly token: string
  readonly directRestoreJson: string
  readonly datasetMountsJson?: string
  readonly snapshotFormat?: string
  readonly bundleB64?: string
  readonly env: Readonly<Record<string, string>>
  readonly command: ReadonlyArray<string>
}): Record<string, unknown> =>
  buildClaimPayload({
    ...buildSharedHostsAndUrls(opts),
    diskMode: opts.diskMode,
    diskGib: opts.diskGib,
    exitId: opts.exitId,
    restoreCompression: opts.restoreCompression,
    restoreJson: opts.restoreJson,
    restoreMetaJson: opts.restoreMetaJson,
    timeoutSeconds: opts.timeoutSeconds,
    token: opts.token,
    directRestoreJson: opts.directRestoreJson,
    ...(opts.datasetMountsJson ? { datasetMountsJson: opts.datasetMountsJson } : {}),
    ...(opts.snapshotFormat ? { snapshotFormat: opts.snapshotFormat } : {}),
    ...(opts.bundleB64 ? { bundleB64: opts.bundleB64 } : {}),
    env: opts.env,
    command: opts.command,
  })

export const deliverWsClaim = async (opts: {
  readonly podName: string
  readonly launchPath: string
  readonly claimPayloadObj: Record<string, unknown>
  readonly hasBundle: boolean
  readonly maxRetries: number
  readonly label: string
  readonly companionPs: ReadonlyArray<Promise<unknown>>
  readonly runPodExec: (
    podName: string,
    container: string,
    commandVec: ReadonlyArray<string>,
    execOpts: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void; maxRetries?: number },
  ) => Promise<ExecResult>
}): Promise<BootStreamController | undefined> => {
  const claimPayload = JSON.stringify(opts.claimPayloadObj)
  if (opts.hasBundle) {
    const streamCtrl = attachWsClaimStream({
      podName: opts.podName,
      launchPath: opts.launchPath,
      claimPayload,
      maxRetries: opts.maxRetries,
      label: opts.label,
      runPodExec: opts.runPodExec,
    })
    if (opts.companionPs.length) await Promise.all(opts.companionPs)
    return streamCtrl
  }
  const [res] = await Promise.all([
    opts.runPodExec(opts.podName, "sandbox", ["bash", opts.launchPath, "--claim"], {
      stdin: claimPayload,
      timeoutMs: 30_000,
      maxRetries: opts.maxRetries,
    }),
    ...opts.companionPs,
  ])
  if (res.code !== 0) {
    throw fail(`${opts.label} ${opts.podName}: ${lastLine(res.stderr || res.stdout) || `exit ${res.code}`}`)
  }
  return undefined
}

export const attachWsClaimStream = (opts: {
  readonly podName: string
  readonly launchPath: string
  readonly claimPayload: string
  readonly maxRetries: number
  readonly label: string
  readonly runPodExec: (
    podName: string,
    container: string,
    commandVec: ReadonlyArray<string>,
    execOpts: { timeoutMs: number; stdin?: string; onStdout?: (text: string) => void; maxRetries?: number },
  ) => Promise<ExecResult>
}): BootStreamController => {
  const streamCtrl = createBootStream()
  void opts
    .runPodExec(opts.podName, "sandbox", ["bash", opts.launchPath, "--claim", "--stream"], {
      stdin: opts.claimPayload,
      timeoutMs: 600_000,
      maxRetries: opts.maxRetries,
      onStdout: (chunk) => streamCtrl.pushChunk(chunk),
    })
    .then(
      (res) =>
        streamCtrl.finish(
          res.code !== 0
            ? { ok: false, error: `${opts.label} ${opts.podName}: ${lastLine(res.stderr || res.stdout) || `exit ${res.code}`}` }
            : { ok: true },
        ),
      (err) => streamCtrl.finish({ ok: false, error: shortMessage(err) }),
    )
  return streamCtrl
}
