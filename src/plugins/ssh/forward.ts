/**
 * What sbx and the forwarder's shell (forward.sh) say to each other: a file with the next
 * connection in it. Apart from fast.ts, which a forwarder of an earlier sbx may still have loaded
 * when a checkout is updated under it: such a process loads the rest of the new sbx beside it.
 */
import { mkdirSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { sq } from "../../core/host.ts"
import { configPath, hostAlias, OWN_CONNECTION, sshDir } from "./fast.ts"

/** The ssh that brings a sandbox's ports to this machine, connected by `proxy` (a ProxyCommand). */
export const forwardCommand = (name: string, proxy: string, forwards: ReadonlyArray<string>): string[] => [
  "ssh",
  ...[
    "-F", configPath(), "-N", ...OWN_CONNECTION, "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
    "-o", `ProxyCommand=${proxy}`, ...forwards, hostAlias(name),
  ],
]

/**
 * Where it is left: shell text, in a file and never on stdout, where a configuration may print
 * something of its own.
 */
export const nextPath = (sandbox: string) => join(sshDir(), "forward", `${sandbox}.next`)
export const writeNext = (path: string, next: { readonly summary: string; readonly command: ReadonlyArray<string> } | "asleep") => {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, next === "asleep" ? "asleep=1\n" : `summary=${sq(next.summary)}\nconnection() { exec ${next.command.map(sq).join(" ")}; }\n`, { mode: 0o600 })
  renameSync(tmp, path)
}
