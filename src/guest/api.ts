/**
 * The sandbox's way to its control plane: one sbx command, run there as this sandbox
 * (`POST /v1/call` with the sandbox's token). The control plane runs only the commands a plugin
 * lets a sandbox run (`sandbox: true`), in this sandbox's profile, and answers with what the
 * command printed: the same JSON a person gets with `--json`.
 */
import { GuestError, readToken, type GuestConfig } from "./config.ts"

export interface Called {
  readonly exit: number
  readonly stdout: string
  readonly stderr: string
  readonly document: unknown
}

/** Whether this sandbox can reach a control plane, and if not why. */
export const reachable = (config: GuestConfig): { ok: true; token: string } | { ok: false; why: string } => {
  if (!config.api) return { ok: false, why: "this sandbox's profile has no control plane ([control] url, or [sandbox] control_url)" }
  const token = readToken()
  if ("why" in token) return { ok: false, why: token.why }
  return { ok: true, token: token.token }
}

export const post = async (config: GuestConfig, path: string, body: unknown, timeoutMs = 60_000): Promise<Response> => {
  const can = reachable(config)
  if (!can.ok) throw new GuestError(can.why)
  try {
    return await fetch(`${config.api}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${can.token}` },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (cause) {
    throw new GuestError(`the control plane at ${config.api} did not answer: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
}

/** Run `sbx COMMAND ARGS --OPTIONS` on the control plane, as this sandbox. */
export const call = async (config: GuestConfig, command: string, args: ReadonlyArray<string>, options: Record<string, unknown> = {}, stdin?: string, timeoutMs?: number): Promise<Called> => {
  const answer = await post(config, "/v1/call", { profile: config.profile, command, args, options, ...(stdin === undefined ? {} : { stdin }) }, timeoutMs)
  const text = await answer.text()
  let body: Record<string, unknown>
  try {
    body = JSON.parse(text) as Record<string, unknown>
  } catch {
    throw new GuestError(`the control plane answered ${answer.status} with something that is not JSON: ${text.slice(0, 200)}`, answer.status)
  }
  if (!answer.ok) throw new GuestError(`the control plane refused \`sbx ${command}\`: ${String(body.error ?? answer.status)}`, answer.status)
  return { exit: Number(body.exit ?? 1), stdout: String(body.stdout ?? ""), stderr: String(body.stderr ?? ""), document: body.document ?? null }
}

/** How long a command for a sandbox this one spawned may take: making or waking one takes minutes. */
export const LONG_MS = 45 * 60_000

/**
 * The same, answered as it runs (`POST /v1/run`): for a command that takes minutes, which a
 * proxy in front of the control plane would end if nothing came back meanwhile (the control
 * plane sends a line every few seconds). What it prints is handed on as it comes.
 */
export const stream = async (
  config: GuestConfig,
  command: string,
  args: ReadonlyArray<string>,
  options: Record<string, unknown> = {},
  hooks: { readonly stdout?: (text: string) => void; readonly stderr?: (text: string) => void } = {},
  timeoutMs = LONG_MS,
): Promise<Called> => {
  const answer = await post(config, "/v1/run", { profile: config.profile, command, args, options }, timeoutMs)
  if (!answer.ok || !answer.body) {
    const text = await answer.text()
    let said: unknown
    try {
      said = (JSON.parse(text) as { error?: unknown }).error
    } catch {
      said = text.slice(0, 200)
    }
    throw new GuestError(`the control plane refused \`sbx ${command}\`: ${String(said || answer.status)}`)
  }
  let stdout = ""
  let stderr = ""
  let exit: number | undefined
  let error: string | undefined
  const decoder = new TextDecoder()
  let buffer = ""
  const take = (line: string) => {
    if (!line.trim()) return
    const event = JSON.parse(line) as { out?: unknown; err?: unknown; exit?: unknown; error?: unknown }
    if (typeof event.out === "string") {
      stdout += event.out
      hooks.stdout?.(event.out)
    }
    if (typeof event.err === "string") {
      stderr += event.err
      hooks.stderr?.(event.err)
    }
    if (typeof event.exit === "number") exit = event.exit
    if (typeof event.error === "string") error = event.error
  }
  try {
    for await (const chunk of answer.body as unknown as AsyncIterable<Uint8Array>) {
      buffer += decoder.decode(chunk, { stream: true })
      for (let at = buffer.indexOf("\n"); at >= 0; at = buffer.indexOf("\n")) {
        take(buffer.slice(0, at))
        buffer = buffer.slice(at + 1)
      }
    }
    take(buffer + decoder.decode())
  } catch (cause) {
    throw new GuestError(`the control plane's answer to \`sbx ${command}\` broke off: ${cause instanceof Error ? cause.message : String(cause)}`)
  }
  if (exit === undefined) throw new GuestError(error ? `sbx ${command} failed on the control plane: ${error}` : `the control plane's answer to \`sbx ${command}\` ended before the command did`)
  let document: unknown = null
  try {
    document = JSON.parse(stdout)
  } catch {
    // Not one JSON document: what it printed is in stdout.
  }
  return { exit, stdout, stderr, document }
}

/** The same, for a command that prints one JSON document: that document, or what went wrong. */
export const ask = async <A>(config: GuestConfig, command: string, args: ReadonlyArray<string>, options: Record<string, unknown> = {}, stdin?: string, timeoutMs?: number): Promise<A> => {
  const done = await call(config, command, args, { ...options, json: true }, stdin, timeoutMs)
  if (done.exit !== 0 || done.document === null) {
    const said = done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "")
    throw new GuestError(said || `sbx ${command} failed on the control plane (exit ${done.exit})`, 200)
  }
  return done.document as A
}
