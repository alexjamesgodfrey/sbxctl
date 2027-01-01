/**
 * How the exe.dev provider reaches exe.dev, with one key of the account's:
 *
 * - the lobby, `ssh exe.dev <command>`: where VMs, tags, integrations and keys are managed;
 * - the HTTPS API, for the lobby commands that carry a secret: a command sent there travels in
 *   the request's body, while one given to `ssh` is an argument of a local process, which other
 *   people on the machine can read;
 * - `ssh <vm>.exe.xyz`: commands inside a VM, with stdin and an exit code;
 * - tokens signed locally with the key (exe.dev's `exe0` format): for the HTTPS API, and for a
 *   VM's own HTTPS endpoints.
 *
 * Everything the provider does goes through `ExeTransport`, so tests can stand in for exe.dev.
 */
import { createHash, createPrivateKey, sign as cryptoSign, type KeyObject } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { expandHome, run, sq, STATE_DIR } from "../../core/host.ts"
import { forgetSecret, secretFields, type SecretRef } from "../../core/secrets.ts"
import { awsSecrets } from "../../secrets/aws.ts"

export interface VmResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

export interface ExeTransport {
  /** Run a lobby command and give its output. Rejects with exe.dev's own message when it fails. */
  readonly lobby: (command: string, options?: { readonly input?: string; readonly timeoutMs?: number }) => Promise<string>
  /** The same over the HTTPS API, for a command that contains a secret. `verb` is the command
   * without its arguments ("integrations add"): the token is good for that only. */
  readonly lobbyPrivately: (command: string, verb: string) => Promise<string>
  /** Run a shell command (bash -c) in a VM, as root. A non-zero exit is a result; it rejects when
   * the VM can't be reached or isn't running. `onStdout` gets its output as it comes; with
   * `onlyStream` the result has none of it. */
  readonly vm: (
    name: string,
    command: string,
    options?: { readonly stdin?: string | Uint8Array; readonly timeoutSeconds?: number; readonly onStdout?: (text: string) => void; readonly onlyStream?: boolean },
  ) => Promise<VmResult>
  /** A token signed with the account's key: for the HTTPS API, or with `vm` for that VM's HTTPS
   * endpoints. */
  readonly sign: (permissions: Readonly<Record<string, unknown>>, vm?: string) => Promise<string>
  /** Close any cached SSH ControlMaster for `name` (before pause/restart/remove). */
  readonly closeVm?: (name: string) => Promise<void> | void
}

/** exe.dev's ssh host keys, for the lobby and for every VM's ssh address. The RSA one is the
 * fingerprint its documentation gives (SHA256:JJOP/lwiBGOMilfONPWZCXUrfK154cnJFXcqlsi6lPo). */
const HOST_KEYS = [
  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDEKtEcRW8OBtro5B/MG+EaisD+ZVwwHFa5m7M8wFwBlMmPJJssY+1aGBRW3b9InAeCnTU2Kt7gazqbg/9od1KnK6x5piQNVQZ4C/lrjsC2ScBrOydnw9ry9G2+voFCAk+dQGabIrIT6gqqDJNOqxgFiG/lA3Xx6KwpfwI2BH5f3ab2fHCR2BGAC5jlB2RJXPgly80hMxYEHqexhJxYRwC+deeLrQSG795we9rSzPmdz58t9+9jLTKkyyqWKe/hmBvty1AYrEmRsefu6/TUrIGi/UWJfa+RBIQtFgWqN6xT1F6rRwELeVOfwwr5tZbsmgWY5frZU3EOtVWcF7Ve3gfL",
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINSTINaL9QSpFQg2CaCbux/Pwh5fLvPGSyA24zaCTaei",
]

const base64url = (data: Buffer | string) => Buffer.from(data).toString("base64url")
const lastLine = (text: string) => text.trim().split("\n").pop()?.trim() ?? ""

/** What exe.dev said went wrong: the `error` of its JSON answer, else its last line. */
const reason = (stdout: string, stderr: string, code: number) => {
  for (const text of [stdout, stderr]) {
    try {
      const parsed = JSON.parse(text) as { error?: unknown }
      if (typeof parsed.error === "string") return parsed.error
    } catch {
      // not JSON: read it as text below
    }
  }
  return lastLine(stderr) || lastLine(stdout) || `exit ${code}`
}

/** ssh's answer when a VM isn't there to run anything, which comes back as an ordinary exit 1. */
const NOT_RUNNING = /^VM "[^"]+" is (paused|not running)|^VM not found/m

export interface ExeCredentials {
  /** A private key registered with the exe.dev account, without a passphrase. */
  readonly sshKey?: string
  /** Or a secret of a secret provider, with the private key in its field `ssh_key`:
   * `{ from: onePassword({ vault }), name: "sbx-exe" }`. */
  readonly secret?: SecretRef
  /** The same in AWS Secrets Manager, as it was written before secret providers. */
  readonly awsSecret?: { readonly id: string; readonly region?: string; readonly profile?: string }
}

/** The secret a profile's key comes from, however it was written; undefined for a key file. */
export const keySecret = (credentials: ExeCredentials): SecretRef | undefined =>
  credentials.secret ??
  (credentials.awsSecret
    ? { from: awsSecrets({ ...(credentials.awsSecret.region ? { region: credentials.awsSecret.region } : {}), ...(credentials.awsSecret.profile ? { profile: credentials.awsSecret.profile } : {}) }), name: credentials.awsSecret.id }
    : undefined)

/** The key's path on this machine: the file named, or the secret's key kept in a file of ours. */
const keyPath = async (credentials: ExeCredentials): Promise<string> => {
  if (credentials.sshKey) {
    const path = expandHome(credentials.sshKey)
    if (!existsSync(path)) throw new Error(`no ssh key at ${path}: make one (ssh-keygen -t ed25519 -N "" -f ${credentials.sshKey}) and add its .pub to your exe.dev account (Security, or ssh exe.dev ssh-key add)`)
    return path
  }
  const secret = keySecret(credentials)
  if (!secret) throw new Error('needs a key of your exe.dev account: ssh_key = "<a private key file>", or secret = "<a secret of the profile\'s secret provider>"')
  const directory = join(STATE_DIR, "exe")
  const path = join(directory, `key-${createHash("sha256").update(JSON.stringify([secret.from.name, secret.from.description, secret.name])).digest("hex").slice(0, 16)}`)
  // Read once a day: a rotated key is picked up, and most commands don't wait for the secret provider.
  if (existsSync(path) && Date.now() - statSync(path).mtimeMs < 24 * 3600_000) return path
  const key = (await secretFields(secret, "the exe.dev key", ["ssh_key"])).ssh_key.replaceAll("\r\n", "\n").trim()
  // A key is several lines. A field that takes one line only (a text field of 1Password's) loses them.
  if (!key.includes("PRIVATE KEY") || !key.includes("\n")) {
    forgetSecret(secret)
    throw new Error(`secret ${secret.name} in ${secret.from.description} should hold a private key as ssh_key, with its lines as they are (in 1Password: an item of the kind "SSH Key")`)
  }
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  writeFileSync(path, `${key}\n`, { mode: 0o600 })
  chmodSync(path, 0o600)
  return path
}

/** Lobby commands and subcommands sbx uses over HTTPS `/exec` (never includes `ssh`). */
const LOBBY_CMDS = [
  "whoami",
  "ls",
  "new",
  "cp",
  "rm",
  "tag",
  "comment",
  "pause",
  "resume",
  "restart",
  "resize",
  "share port",
  "share show",
  "ssh-key list",
  "ssh-key remove",
  "integrations list",
  "integrations show",
  "integrations add",
  "integrations attach",
  "integrations detach",
  "integrations remove",
]

const u32buf = (data: Buffer | string) => {
  const buf = typeof data === "string" ? Buffer.from(data) : data
  const len = Buffer.allocUnsafe(4)
  len.writeUInt32BE(buf.length, 0)
  return Buffer.concat([len, buf])
}

interface LoadedEd25519 {
  readonly mtimeMs: number
  readonly size: number
  readonly pubBlob: Buffer
  readonly keyObj: KeyObject
}

/** Parse an unencrypted OpenSSH Ed25519 private key for 0.1ms pure-JS SSHSIG signing; null if unsupported. */
const loadEd25519Key = (path: string, mtimeMs: number, size: number): LoadedEd25519 | null => {
  try {
    const lines = readFileSync(path, "utf8").split(/\r?\n/)
    const begin = lines.findIndex((l) => l.trim() === "-----BEGIN OPENSSH PRIVATE KEY-----")
    const end = lines.findIndex((l, i) => i > begin && l.trim() === "-----END OPENSSH PRIVATE KEY-----")
    if (begin < 0 || end < 0) return null
    const raw = Buffer.from(lines.slice(begin + 1, end).join(""), "base64")
    if (raw.subarray(0, 15).toString("latin1") !== "openssh-key-v1\0") return null
    let off = 15
    const readStr = () => {
      if (off + 4 > raw.length) throw new Error("eof")
      const n = raw.readUInt32BE(off)
      off += 4
      if (off + n > raw.length) throw new Error("eof")
      const out = raw.subarray(off, off + n)
      off += n
      return out
    }
    if (readStr().toString() !== "none" || readStr().toString() !== "none") return null
    readStr()
    if (off + 4 > raw.length || raw.readUInt32BE(off) !== 1) return null
    off += 4
    const pubBlob = readStr()
    const priv = readStr()
    if (priv.length < 8 || priv.readUInt32BE(0) !== priv.readUInt32BE(4)) return null
    let po = 8
    const readPriv = () => {
      if (po + 4 > priv.length) throw new Error("eof")
      const n = priv.readUInt32BE(po)
      po += 4
      if (po + n > priv.length) throw new Error("eof")
      const out = priv.subarray(po, po + n)
      po += n
      return out
    }
    if (readPriv().toString() !== "ssh-ed25519") return null
    readPriv()
    const privBytes = readPriv()
    if (privBytes.length !== 64) return null
    const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), privBytes.subarray(0, 32)])
    const keyObj = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })
    return { mtimeMs, size, pubBlob, keyObj }
  } catch {
    return null
  }
}

const signEd25519 = (loaded: LoadedEd25519, payload: string, namespace: string) => {
  const hash = createHash("sha512").update(payload).digest()
  const toSign = Buffer.concat([Buffer.from("SSHSIG"), u32buf(namespace), u32buf(""), u32buf("sha512"), u32buf(hash)])
  const sig = cryptoSign(null, toSign, loaded.keyObj)
  const sigBlob = Buffer.concat([u32buf("ssh-ed25519"), u32buf(sig)])
  const armor = Buffer.concat([Buffer.from("SSHSIG"), Buffer.from([0, 0, 0, 1]), u32buf(loaded.pubBlob), u32buf(namespace), u32buf(""), u32buf("sha512"), u32buf(sigBlob)])
  return `exe0.${base64url(payload)}.${base64url(armor)}`
}

export const makeTransport = (credentials: ExeCredentials): ExeTransport => {
  let found: Promise<string> | undefined
  const key = () => (found ??= keyPath(credentials))
  /** exe.dev refused the key that a secret gave: it was changed there. Read it anew next time,
   * not from the file it is kept in for a day. */
  const forgetKey = () => {
    const secret = keySecret(credentials)
    if (!secret) return
    void found?.then((path) => rmSync(path, { force: true }), () => {})
    found = undefined
    forgetSecret(secret)
  }
  let knownHostsReady = false
  let cachedKey: { path: string; loaded: LoadedEd25519 | null; mtimeMs: number; size: number } | undefined
  let lobbyTok: { token: string; expiresAtMs: number; keyPath: string } | undefined

  /** ssh options that use the account's key and nothing else of this machine's ssh setup. */
  const sshOptions = async () => {
    const directory = join(STATE_DIR, "exe")
    const known = join(directory, "known_hosts")
    if (!knownHostsReady || !existsSync(known)) {
      const lines = HOST_KEYS.map((k) => `exe.dev,*.exe.xyz ${k}\n`).join("")
      if (!existsSync(known) || readFileSync(known, "utf8") !== lines) {
        mkdirSync(directory, { recursive: true, mode: 0o700 })
        writeFileSync(known, lines, { mode: 0o600 })
      }
      knownHostsReady = true
    }
    return [
      "-F", "/dev/null", "-i", await key(), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
      "-o", `UserKnownHostsFile=${known}`, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=20", "-o", "ConnectionAttempts=2",
      "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
    ]
  }

  const vmCtlSocket = (name: string) => {
    const dir = join(STATE_DIR, "exe", "ctl")
    const path = join(dir, `${createHash("sha256").update(name).digest("hex").slice(0, 12)}.sock`)
    return Buffer.byteLength(path, "utf8") < 95 ? { dir, path } : null
  }

  const sign: ExeTransport["sign"] = async (permissions, vm) => {
    const k = await key()
    const payload = JSON.stringify(permissions)
    const namespace = vm ? `v0@${vm}.exe.xyz` : "v0@exe.dev"
    try {
      const st = statSync(k)
      if (!cachedKey || cachedKey.path !== k || cachedKey.mtimeMs !== st.mtimeMs || cachedKey.size !== st.size) {
        cachedKey = { path: k, loaded: loadEd25519Key(k, st.mtimeMs, st.size), mtimeMs: st.mtimeMs, size: st.size }
      }
      if (cachedKey.loaded) return signEd25519(cachedKey.loaded, payload, namespace)
    } catch {
      // fall through to ssh-keygen
    }
    const out = await run("ssh-keygen", ["-Y", "sign", "-f", k, "-n", namespace], { input: payload, timeoutMs: 30_000 })
    const armor = out.stdout.trim().split("\n")
    if (out.code !== 0 || armor.length < 3) throw new Error(`could not sign a token with the exe.dev key: ${lastLine(out.stderr) || `exit ${out.code}`}`)
    return `exe0.${base64url(payload)}.${base64url(Buffer.from(armor.slice(1, -1).join(""), "base64"))}`
  }

  const getLobbyToken = async (forceRefresh = false) => {
    const k = await key()
    const now = Date.now()
    if (!forceRefresh && lobbyTok && lobbyTok.keyPath === k && now + 60_000 < lobbyTok.expiresAtMs) return lobbyTok.token
    const exp = Math.floor(now / 1000) + 300
    const token = await sign({ exp, cmds: LOBBY_CMDS })
    lobbyTok = { token, expiresAtMs: exp * 1000, keyPath: k }
    return token
  }

  const closeVm = async (name: string) => {
    const ctl = vmCtlSocket(name)
    if (!ctl || !existsSync(ctl.path)) return
    await run("ssh", ["-F", "/dev/null", "-o", `ControlPath=${ctl.path}`, "-O", "exit", `root@${name}.exe.xyz`], { timeoutMs: 2000 }).catch(() => {})
    rmSync(ctl.path, { force: true })
  }

  return {
    sign,
    closeVm,
    lobby: async (command, options = {}) => {
      // `ssh-key generate-api-key --exp=never` cannot outlive an exp-bounded exe0 token, so run over SSH.
      if (options.input !== undefined || command.startsWith("ssh-key generate-api-key ")) {
        const out = await run("ssh", [...(await sshOptions()), "exe.dev", command], { input: options.input ?? "", timeoutMs: options.timeoutMs ?? 120_000 })
        if (out.code !== 0) throw new Error(reason(out.stdout, out.stderr, out.code))
        return out.stdout
      }
      const timeoutMs = options.timeoutMs ?? 120_000
      for (let retry = 0; ; retry++) {
        const token = await getLobbyToken(retry > 0)
        const response = await fetch("https://exe.dev/exec", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          body: command,
          signal: AbortSignal.timeout(timeoutMs),
        })
        const text = await response.text()
        if (response.status === 401 && retry === 0) {
          lobbyTok = undefined
          continue
        }
        if (response.status === 401) forgetKey()
        if (!response.ok) throw new Error(reason(text, "", response.status))
        return text
      }
    },
    lobbyPrivately: async (command, verb) => {
      const token = await sign({ exp: Math.floor(Date.now() / 1000) + 300, cmds: [verb] })
      const response = await fetch("https://exe.dev/exec", { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: command, signal: AbortSignal.timeout(120_000) })
      const text = await response.text()
      if (!response.ok) throw new Error(reason(text, "", response.status))
      return text
    },
    vm: async (name, command, options = {}) => {
      const seconds = options.timeoutSeconds ?? 120
      const baseOpts = await sshOptions()
      const ctl = vmCtlSocket(name)
      const remoteCmd = `exec timeout -k 5 ${seconds} bash -c ${sq(command)}`
      let printed = false
      const onStdout = options.onStdout
      const execOnce = async () => {
        printed = false
        const ctlOpts = ctl
          ? (() => {
              mkdirSync(ctl.dir, { recursive: true, mode: 0o700 })
              return ["-o", "ControlMaster=auto", "-o", `ControlPath=${ctl.path}`, "-o", "ControlPersist=30"]
            })()
          : []
        return run("ssh", [...baseOpts, ...ctlOpts, `root@${name}.exe.xyz`, remoteCmd], {
          input: options.stdin ?? "",
          timeoutMs: (seconds + 20) * 1000,
          ...(onStdout ? { onStdout: (text: string) => ((printed ||= text.length > 0), onStdout(text)), onlyStream: options.onlyStream === true } : {}),
        })
      }
      const hadCtl = Boolean(ctl && existsSync(ctl.path))
      let out = await execOnce()
      if (out.code === 255 && ctl && hadCtl) {
        rmSync(ctl.path, { force: true })
        out = await execOnce()
      }
      if (out.code === -1) throw new Error(`no answer from ${name} within ${seconds}s`)
      if (out.code === 255 || (out.code !== 0 && !out.stdout && !printed && NOT_RUNNING.test(out.stderr))) throw new Error(lastLine(out.stderr.replace(/\n\s*To (resume|see)[\s\S]*$/, "")) || `ssh to ${name} failed`)
      return out
    },
  }
}
