/**
 * Tailscale's API, for the two things the broker needs: minting a one-off tagged auth key for a
 * sandbox, and removing its device afterwards.
 *
 * The OAuth client secret stays on the broker host. A sandbox only ever sees a single-use,
 * short-lived auth key, spent on its first `tailscale up`.
 */
import { existsSync, readFileSync } from "node:fs"
import { expandHome } from "../../core/host.ts"

const API = "https://api.tailscale.com/api/v2"

export interface TailnetAccess {
  readonly tag: string
  /** JSON {"client_id": ..., "client_secret": ...} of an OAuth client that may write auth keys and
   * devices for `tag`. */
  readonly oauthFile: string
}

/** Throws when the OAuth client file is missing: nothing can join the tailnet without it. */
export const credentials = (access: TailnetAccess): { client_id: string; client_secret: string } => {
  const path = expandHome(access.oauthFile)
  if (!existsSync(path)) throw new Error(`Tailscale OAuth client file missing: ${path} (see README: Tailscale setup)`)
  return JSON.parse(readFileSync(path, "utf8"))
}

const call = async (access: TailnetAccess, method: string, path: string, payload?: unknown): Promise<any> => {
  const c = credentials(access)
  const tokenResponse = await fetch(`${API}/oauth/token`, {
    method: "POST",
    body: new URLSearchParams({ client_id: c.client_id, client_secret: c.client_secret }),
    signal: AbortSignal.timeout(30_000),
  })
  if (!tokenResponse.ok) throw new Error(`Tailscale OAuth: HTTP ${tokenResponse.status} ${(await tokenResponse.text()).slice(0, 200)}`)
  const { access_token } = (await tokenResponse.json()) as { access_token: string }
  const response = await fetch(`${API}${path}`, {
    method,
    headers: { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" },
    ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    signal: AbortSignal.timeout(30_000),
  })
  const body = await response.text()
  if (!response.ok) throw new Error(`Tailscale API ${method} ${path}: HTTP ${response.status} ${body.slice(0, 200)}`)
  return body ? JSON.parse(body) : {}
}

const keyRequest = (tag: string, options: { ephemeral: boolean; preauthorized: boolean; expirySeconds: number; description: string }) => ({
  capabilities: { devices: { create: { reusable: false, ephemeral: options.ephemeral, preauthorized: options.preauthorized, tags: [tag] } } },
  expirySeconds: options.expirySeconds,
  description: options.description.slice(0, 50),
})

export const mintAuthKey = async (access: TailnetAccess, workspace: string): Promise<string> =>
  (await call(access, "POST", "/tailnet/-/keys", keyRequest(access.tag, { ephemeral: false, preauthorized: true, expirySeconds: 900, description: `sbx ${workspace}` }))).key

export const deleteDevice = (access: TailnetAccess, nodeId: string): Promise<void> => call(access, "DELETE", `/device/${nodeId}`)

/** Mint a key for the tag and delete it straight away; throws if the client isn't allowed to. */
export const checkCanMint = async (access: TailnetAccess): Promise<void> => {
  const key = await call(access, "POST", "/tailnet/-/keys", keyRequest(access.tag, { ephemeral: true, preauthorized: false, expirySeconds: 60, description: "sbx doctor check" }))
  await call(access, "DELETE", `/tailnet/-/keys/${key.id}`)
}
