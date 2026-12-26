/**
 * What sbx and the forwarder's shell (forward.sh) say to each other: a file with the next
 * connection in it, and what index.ts needs besides. Apart from fast.ts, which a forwarder of an
 * earlier sbx may still have loaded when a checkout is updated under it: such a process loads the
 * rest of the new sbx beside it, and fails on anything that was added to fast.ts since.
 */
import { mkdirSync, renameSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { sq, STATE_DIR } from "../../core/host.ts"
import { configPath, hostAlias, sshDir } from "./fast.ts"

/** Where the connections that commands share are listened for ([ssh] reuse_connections). Short: a socket's path has a limit. */
export const sharedDir = () => join(STATE_DIR, "cm")
/**
 * For an ssh that sbx keeps running itself: a connection of its own. Over a shared one its
 * forwards would be the shared one's, and stay when it ends.
 */
export const OWN_CONNECTION = ["-o", "ControlMaster=no", "-o", "ControlPath=none"]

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
