/**
 * Lightweight SSH client helpers: config paths, JSON state, WebSocket proxy (`ssh-proxy`), and
 * fast-start `ssh-forward`. Loaded directly by `cli.ts` without importing `effect`, `modal`,
 * or configuration parsers so `ssh-proxy` and `ssh-forward` start in ~50 ms.
 */
import { spawn } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { sleep, STATE_DIR } from "../../core/host.ts"

export const sshDir = () => join(STATE_DIR, "ssh")
export const keyPath = () => join(sshDir(), "id_ed25519")
export const configPath = () => join(sshDir(), "config")
export const hostsPath = () => join(sshDir(), "hosts.json")
export const portsPath = () => join(sshDir(), "ports.json")
export const tokenPath = (sandbox: string) => join(sshDir(), "tokens", `${sandbox}.json`)
export const pidPath = (sandbox: string) => join(sshDir(), "forward", `${sandbox}.pid`)
export const logPath = (sandbox: string) => join(sshDir(), "forward", `${sandbox}.log`)
export const lendPidPath = (sandbox: string) => join(sshDir(), "lend", `${sandbox}.pid`)
export const lendLogPath = (sandbox: string) => join(sshDir(), "lend", `${sandbox}.log`)
export const hostAlias = (sandbox: string) => `sbx-${sandbox}`

/** The socket through which a running forwarder's ssh is told to move one forward (`ssh -O`). ""
 * when the state directory is too deep for a socket's path: forwards then move by starting the
 * forwarder again. */
export const controlPath = (sandbox: string) => {
  const path = join(sshDir(), "forward", `${sandbox}.ctl`)
  return path.length < 100 ? path : ""
}

/** The arguments that make a forwarder's ssh listen on its control socket. */
export const masterArgs = (sandbox: string) => {
  const path = controlPath(sandbox)
  if (!path) return []
  // Only one forwarder runs for a sandbox, so a socket that is still there is a dead one's.
  rmSync(path, { force: true })
  return ["-M", "-S", path]
}

export const readJson = <A>(path: string, fallback: A): A => {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as A
  } catch {
    return fallback
  }
}

export const writeJson = (path: string, value: unknown) => {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 })
  renameSync(tmp, path)
}

export const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

export const forwarderPid = (sandbox: string) => {
  const pid = Number(readJson<{ pid?: number }>(pidPath(sandbox), {}).pid ?? 0)
  return pid && alive(pid) ? pid : 0
}

/** The background process that carries this machine's lends to a sandbox, when one runs. */
export const lenderPid = (sandbox: string) => {
  const pid = Number(readJson<{ pid?: number }>(lendPidPath(sandbox), {}).pid ?? 0)
  return pid && alive(pid) ? pid : 0
}

export interface CachedToken {
  readonly instance: string
  readonly url: string
  readonly token: string
  /** The header the provider's proxy reads the token from; `Authorization` when left out. */
  readonly header?: string
}

/** A connect token as it is kept for the next connection. */
export const cachedToken = (instance: string, made: { readonly url: string; readonly token: string; readonly header?: string }): CachedToken => ({
  instance,
  url: made.url,
  token: made.token,
  ...(made.header ? { header: made.header } : {}),
})

/** Seconds until a connect token expires (its second part is JSON with `exp`, as in a JWT); 0
 * when it can't be read. */
export const secondsLeft = (token: string) => {
  try {
    const claims = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as { exp?: number }
    return (claims.exp ?? 0) - Date.now() / 1000
  } catch {
    return 0
  }
}

/** Carry stdin and stdout over the WebSocket. "refused" when it never opened. */
export const carry = (url: string, token: string, header = "Authorization") =>
  new Promise<"done" | "refused">((resolve) => {
    const ws = new WebSocket(url.replace(/^http/, "ws"), { headers: { [header]: `Bearer ${token}` } } as unknown as string[])
    ws.binaryType = "arraybuffer"
    let opened = false
    let settled = false
    const out = Bun.stdout.writer()
    let openTimer: ReturnType<typeof setTimeout> | undefined
    const finish = (result: "done" | "refused") => {
      if (settled) return
      settled = true
      if (openTimer) clearTimeout(openTimer)
      resolve(result)
    }
    openTimer = setTimeout(() => {
      if (!opened) {
        try {
          ws.close()
        } catch {
          // ignore
        }
        finish("refused")
      }
    }, 8000)
    ws.onmessage = (event) => {
      out.write(new Uint8Array(event.data as ArrayBuffer))
      out.flush()
    }
    ws.onclose = () => finish(opened ? "done" : "refused")
    ws.onerror = () => {
      if (!opened) finish("refused")
    }
    ws.onopen = async () => {
      opened = true
      clearTimeout(openTimer)
      openTimer = undefined
      for await (const chunk of Bun.stdin.stream()) {
        ws.send(chunk)
        while (ws.bufferedAmount > 1 << 22) await sleep(5)
      }
      ws.close()
    }
  })

/** Fast path for `ssh-proxy`: carry a connection over an already-cached token without loading profiles or providers. */
export const tryCachedProxy = async (name: string): Promise<boolean> => {
  const cached = readJson<CachedToken | null>(tokenPath(name), null)
  if (!cached || secondsLeft(cached.token) <= 300) return false
  return (await carry(cached.url, cached.token, cached.header)) === "done"
}

/** Fast path for `ssh-forward`: run the initial SSH tunnel immediately when `SBX_FORWARD_READY=1` is passed,
 * returning null to hand off to the full reconnect loop if the tunnel drops. */
export const tryFastForward = async (name: string): Promise<number | null> => {
  const ready = process.env.SBX_FORWARD_READY === "1"
  const rawArgs = process.env.SBX_FORWARD_ARGS
  const proxy = process.env.SBX_FORWARD_PROXY
  if (!ready || !rawArgs || !proxy || !existsSync(configPath())) return null
  let forwards: unknown
  try {
    forwards = JSON.parse(rawArgs)
  } catch {
    return null
  }
  if (!Array.isArray(forwards) || !forwards.every((a) => typeof a === "string")) return null
  const holder = forwarderPid(name)
  if (holder && holder !== process.pid) return 0
  delete process.env.SBX_FORWARD_READY
  delete process.env.SBX_FORWARD_ARGS
  delete process.env.SBX_FORWARD_PROXY

  writeJson(pidPath(name), { pid: process.pid })
  const alloc = readJson<Record<string, { clients?: Record<string, number>; ports?: Record<string, number> }>>(portsPath(), {})[name]
  const summary = alloc
    ? [...Object.entries(alloc.clients ?? {}), ...Object.entries(alloc.ports ?? {})].map(([p, n]) => `${p} to 127.0.0.1:${n}`).join(", ")
    : (forwards as string[]).join(" ")
  console.log(`${new Date().toISOString()} forwarding ${summary}`)

  const t0 = Date.now()
  const child = spawn(
    "ssh",
    [
      "-F", configPath(), "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
      ...masterArgs(name), "-o", `ProxyCommand=${proxy}`, ...(forwards as string[]), hostAlias(name),
    ],
    { stdio: ["ignore", "inherit", "inherit"] },
  )
  let interrupted = false
  const onSignal = (sig: NodeJS.Signals) => {
    interrupted = true
    try {
      child.kill(sig)
    } catch {
      // ignore
    }
    if (forwarderPid(name) === process.pid) rmSync(pidPath(name), { force: true })
  }
  process.on("SIGINT", onSignal)
  process.on("SIGTERM", onSignal)
  const code = await new Promise<number | null>((resolve) => {
    child.once("exit", (c) => resolve(c))
    child.once("error", () => resolve(1))
  })
  process.off("SIGINT", onSignal)
  process.off("SIGTERM", onSignal)
  if (interrupted) return 0
  console.log(`${new Date().toISOString()} ssh ended (exit ${code})`)
  await sleep(Date.now() - t0 < 10_000 ? 10_000 : 2000)
  return null
}
