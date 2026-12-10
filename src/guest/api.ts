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
    throw new GuestError(`the control plane answered ${answer.status} with something that is not JSON: ${text.slice(0, 200)}`)
  }
  if (!answer.ok) throw new GuestError(`the control plane refused \`sbx ${command}\`: ${String(body.error ?? answer.status)}`)
  return { exit: Number(body.exit ?? 1), stdout: String(body.stdout ?? ""), stderr: String(body.stderr ?? ""), document: body.document ?? null }
}

/** The same, for a command that prints one JSON document: that document, or what went wrong. */
export const ask = async <A>(config: GuestConfig, command: string, args: ReadonlyArray<string>, options: Record<string, unknown> = {}, stdin?: string): Promise<A> => {
  const done = await call(config, command, args, { ...options, json: true }, stdin)
  if (done.exit !== 0 || done.document === null) {
    const said = done.stderr.trim().split("\n").pop()?.replace(/^sbx(ctl)?: /, "")
    throw new GuestError(said || `sbx ${command} failed on the control plane (exit ${done.exit})`)
  }
  return done.document as A
}
