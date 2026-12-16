/**
 * Linked environments between T3 servers (S3 Code's): what a link is made of, and the two halves
 * that make one, kept apart so that either can run anywhere.
 *
 * - A **ticket** is minted in the sandbox being linked to: its T3 environment id, the addresses it
 *   answers at that any machine can reach, and a one-time pairing code (five minutes). Only what
 *   can reach into the sandbox mints one: this machine, or the profile's control plane.
 * - A **linker** is a T3 server that takes the ticket: `t3 environment link` against its own
 *   data. This machine's T3 Code (`localLinker`) or another sandbox's T3 server (`sandboxLinker`):
 *   the same commands, run where that server keeps its links.
 *
 * A link only goes one way: the linker's agents may work in the linked sandbox, at the link's
 * access, never the other way.
 */
import { existsSync } from "node:fs"
import { join } from "node:path"
import { expandHome, run, sq } from "../../core/host.ts"
import type { Instance } from "../../core/plugin.ts"

/** What a linking server's agents may do in the linked one, T3's names. */
export const ACCESS = ["read-only", "approval-required", "auto-accept-edits", "auto", "full-access"] as const
export type Access = (typeof ACCESS)[number]
export const isAccess = (value: unknown): value is Access => typeof value === "string" && (ACCESS as ReadonlyArray<string>).includes(value)

/** What a T3 server needs to link a sandbox's. The pairing code is a credential: one use, five minutes. */
export interface Ticket {
  readonly sandbox: string
  readonly profile: string
  /** The sandbox's T3 environment, which the link is to: the same id as its S3 Connect environment. */
  readonly environmentId: string
  /** What T3 calls it (`sbx-<name>`). */
  readonly label: string
  /** Where any machine reaches its T3 server, in the order to try: S3 Connect's tunnel first,
   * then the network's own address where the network publishes the sandbox (a tailnet). */
  readonly urls: ReadonlyArray<string>
  readonly pairingCode: string
  readonly expiresAt: string
  /** The access a link gets unless its linker asks for another: `t3_link.access`. */
  readonly access: Access
}

/** A link as `t3 environment list --json` has it. */
export interface Link {
  readonly environmentId: string
  readonly label: string
  readonly urls: ReadonlyArray<string>
  readonly access: string
  readonly expiresAt: string
  readonly status: "reachable" | "unreachable" | "expired" | string
  readonly lastError?: string | null
}

/** A T3 server that keeps links: its `t3` CLI, run against its own data. */
export interface Linker {
  /** For messages: "T3 Code on this machine", "prtest-a's T3 server". */
  readonly name: string
  readonly t3: (args: ReadonlyArray<string>) => Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }>
  /** Addresses of the linked sandbox only this linker reaches (this machine's ssh forward). */
  readonly ownUrls?: (sandbox: string) => Promise<ReadonlyArray<string>>
}

/** The scopes a pairing code needs to make a full-access link (T3's `mcpClientScopes`): enough
 * for every lower access, and nothing a link never uses (no terminal, files or relay). */
export const LINK_SCOPES = ["orchestration:read", "orchestration:operate", "settings:write", "source-control:write"] as const

/**
 * Run in the sandbox, as root: lets other servers link this one (a T3 server older than S3
 * 0.1.16 refuses links unless its settings say so; later ones ignore the key), then prints the
 * environment's id and label and a pairing code. $1: the pairing code's label.
 */
/** Run in a sandbox, as root: its T3 server takes part in links, either end (a server older than
 * S3 0.1.16 refuses them unless its settings say so; later ones ignore the key). Read live. */
export const ACCEPT_LINKS = `s=/root/.t3/userdata/settings.json
mkdir -p /root/.t3/userdata
[ -f "$s" ] || echo '{}' > "$s"
if [ "$(jq -r '.linkedEnvironmentsEnabled // false' "$s")" != true ]; then
  jq '.linkedEnvironmentsEnabled = true' "$s" > "$s.sbx-link" && mv "$s.sbx-link" "$s"
fi
`

/** The CLI names the link after its own environment, which it knows only from the server: the
 * session in the linked sandbox reads "T3 Code · sbx-boss", not the machine's "modal". */
const NAMED = `export T3CODE_ENVIRONMENT_LABEL="$(curl -fsS --max-time 5 http://127.0.0.1:3773/.well-known/t3/environment 2>/dev/null | jq -r '.label // empty')"`

export const TICKET_SCRIPT = `set -euo pipefail
${ACCEPT_LINKS}id=$(cat /root/.t3/userdata/environment-id 2>/dev/null || true)
desc=""
for _ in $(seq 1 50); do
  if desc=$(curl -fsS --max-time 2 http://127.0.0.1:3773/.well-known/t3/environment 2>/dev/null); then break; fi
  sleep 0.2
done
[ -n "$desc" ] || { echo "its T3 server does not answer" >&2; exit 3; }
[ -n "$id" ] && [ "$(jq -r .environmentId <<<"$desc")" = "$id" ] || { echo "its T3 server answers as another environment than /root/.t3 holds" >&2; exit 3; }
[ "$(jq -r '(.capabilities.linkFence == true) and (.capabilities.mcpModeLimitHeader == true)' <<<"$desc")" = true ] || { echo "its T3 server ($(jq -r .serverVersion <<<"$desc")) is too old to be linked: sandbox.t3_version to an S3 Code server of 0.1.15 or later" >&2; exit 4; }
code=$(t3 auth pairing create --json --ttl 5m --label "$1" ${LINK_SCOPES.map((s) => `--scope ${s}`).join(" ")} --base-dir /root/.t3 2>/dev/null) || { echo "t3 auth pairing create failed" >&2; exit 3; }
jq -cn --arg id "$id" --argjson desc "$desc" --argjson code "$code" '{environmentId: $id, label: $desc.label, pairingCode: $code.credential, expiresAt: $code.expiresAt}'`

/** This machine's T3 Code: the `t3` the desktop app installs, on its own data (T3CODE_HOME). */
export const localLinker = (options: { readonly bin?: string; readonly ownUrls?: Linker["ownUrls"] } = {}): Linker & { readonly present: () => boolean } => {
  const bin = options.bin ?? process.env.SBX_T3_CLI ?? expandHome("~/.t3/bin/t3")
  const home = process.env.T3CODE_HOME ? expandHome(process.env.T3CODE_HOME) : expandHome("~/.t3")
  return {
    name: "T3 Code on this machine",
    // The app has run here: its CLI is there and it has an environment of its own.
    present: () => existsSync(bin) && existsSync(join(home, "userdata", "environment-id")),
    t3: (args) => run(bin, [...args], { timeoutMs: 120_000 }),
    ...(options.ownUrls ? { ownUrls: options.ownUrls } : {}),
  }
}

/** A sandbox's T3 server, as the linker: for links from one sandbox to another. */
export const sandboxLinker = (sandbox: string, instance: Instance): Linker => ({
  name: `${sandbox}'s T3 server`,
  // Linking needs it to take part in links as much as being linked does.
  t3: (args) =>
    instance.exec(`${args[1] === "link" ? `${ACCEPT_LINKS}\n${NAMED}\n` : ""}t3 ${args.map(sq).join(" ")} --base-dir /root/.t3`, { timeoutSeconds: 120 }),
})

/** Why a `t3` call failed, in its own words (it prints "ERROR" and the message on stderr). */
const said = (r: { stdout: string; stderr: string }) =>
  `${r.stderr}\n${r.stdout}`
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && line !== "ERROR")
    .join(" ")
    .slice(0, 400)

/** The linker's links; null where its T3 has no linked environments (an upstream T3 Code). */
export const linksOf = async (linker: Linker): Promise<Link[] | null> => {
  const r = await linker.t3(["environment", "list", "--json"])
  if (r.code !== 0) return null
  try {
    const parsed = JSON.parse(r.stdout) as unknown
    return Array.isArray(parsed) ? (parsed as Link[]) : null
  } catch {
    return null
  }
}

export const unlink = async (linker: Linker, environmentId: string): Promise<void> => {
  const r = await linker.t3(["environment", "unlink", environmentId])
  // Already gone counts as done.
  if (r.code !== 0 && !/not linked|no link|unknown/i.test(said(r))) throw new Error(`${linker.name} could not unlink ${environmentId}: ${said(r)}`)
}

/**
 * Link `ticket`'s sandbox to the linker. Every address is kept with the link (T3 tries them all,
 * each time, and uses one that answers as the sandbox); the first that answers now is the one the
 * pairing goes through. A link that is there already is replaced, so its addresses are the new ones.
 */
export const link = async (linker: Linker, ticket: Ticket, access: Access = ticket.access): Promise<Link> => {
  const urls = [...new Set([...ticket.urls, ...((await linker.ownUrls?.(ticket.sandbox)) ?? [])])]
  if (!urls.length) throw new Error(`${ticket.sandbox} has no address ${linker.name} can reach: [s3] (S3 Connect), a tailnet, or [ssh] on this machine`)
  const attempt = (primary: string) =>
    linker.t3(["environment", "link", primary, ...urls.filter((u) => u !== primary).flatMap((u) => ["--url", u]), "--pairing-code", ticket.pairingCode, "--access", access])
  const failures: string[] = []
  let moved = false
  for (const primary of urls) {
    let r = await attempt(primary)
    // T3 never moves a link by an address alone: the one there goes first (the ticket says which environment it is).
    if (r.code !== 0 && /already linked at another address/i.test(said(r)) && !moved) {
      moved = true
      await unlink(linker, ticket.environmentId)
      r = await attempt(primary)
    }
    if (r.code === 0) {
      const made = (await linksOf(linker))?.find((l) => l.environmentId === ticket.environmentId)
      if (made) return made
      // Something else answered at that address: never keep a link to it.
      const other = /\(([0-9a-f-]{36})\)/.exec(r.stdout)?.[1]
      if (other && other !== ticket.environmentId) await unlink(linker, other).catch(() => {})
      throw new Error(`${primary} answered as another environment than ${ticket.sandbox}'s; not linked`)
    }
    failures.push(said(r))
    // Only an address that did not answer leaves the pairing code unused: anything else is final.
    if (!/did not answer|not answer|unreachable|ENOTFOUND|ECONNREFUSED|timed out|certificate|error code/i.test(said(r))) break
  }
  throw new Error(`${linker.name} could not link ${ticket.sandbox}: ${failures.join("; ")}`)
}
