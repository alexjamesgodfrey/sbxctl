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
import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { expandHome, run, sq, STATE_DIR } from "../../core/host.ts"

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
   * the VM can't be reached or isn't running. `onStdout` gets its output as it comes. */
  readonly vm: (
    name: string,
    command: string,
    options?: { readonly stdin?: string; readonly timeoutSeconds?: number; readonly onStdout?: (text: string) => void },
  ) => Promise<VmResult>
  /** A token signed with the account's key: for the HTTPS API, or with `vm` for that VM's HTTPS
   * endpoints. */
  readonly sign: (permissions: Readonly<Record<string, unknown>>, vm?: string) => Promise<string>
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
  /** Or a secret in AWS Secrets Manager holding `{"ssh_key": "<the private key>"}`. */
  readonly awsSecret?: { readonly id: string; readonly region?: string; readonly profile?: string }
}

/** The key's path on this machine: the file named, or the AWS secret's key kept in a file of ours. */
const keyPath = async (credentials: ExeCredentials): Promise<string> => {
  if (credentials.sshKey) {
    const path = expandHome(credentials.sshKey)
    if (!existsSync(path)) throw new Error(`no ssh key at ${path}: make one (ssh-keygen -t ed25519 -N "" -f ${credentials.sshKey}) and add its .pub to your exe.dev account (Security, or ssh exe.dev ssh-key add)`)
    return path
  }
  const secret = credentials.awsSecret
  if (!secret) throw new Error('needs a key of your exe.dev account: ssh_key = "<a private key file>", or aws_secret = "<a secret in AWS Secrets Manager>"')
  const directory = join(STATE_DIR, "exe")
  const path = join(directory, `key-${createHash("sha256").update(JSON.stringify(secret)).digest("hex").slice(0, 16)}`)
  // Read once a day: a rotated key is picked up, and most commands don't wait for AWS.
  if (existsSync(path) && Date.now() - statSync(path).mtimeMs < 24 * 3600_000) return path
  const args = ["secretsmanager", "get-secret-value", "--secret-id", secret.id, "--query", "SecretString", "--output", "text", "--region", secret.region ?? "us-west-2"]
  const out = await run("aws", secret.profile ? [...args, "--profile", secret.profile] : args, { timeoutMs: 60_000 })
  if (out.code !== 0) throw new Error(`could not read the exe.dev key from AWS secret ${secret.id}: ${lastLine(out.stderr) || `exit ${out.code}`}`)
  let key: unknown
  try {
    key = (JSON.parse(out.stdout) as { ssh_key?: unknown }).ssh_key
  } catch {
    key = undefined
  }
  if (typeof key !== "string" || !key.includes("PRIVATE KEY")) throw new Error(`AWS secret ${secret.id} should hold {"ssh_key": "<a private key>"}`)
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  writeFileSync(path, key.endsWith("\n") ? key : `${key}\n`, { mode: 0o600 })
  chmodSync(path, 0o600)
  return path
}

export const makeTransport = (credentials: ExeCredentials): ExeTransport => {
  let found: Promise<string> | undefined
  const key = () => (found ??= keyPath(credentials))

  /** ssh options that use the account's key and nothing else of this machine's ssh setup. */
  const sshOptions = async () => {
    const directory = join(STATE_DIR, "exe")
    const known = join(directory, "known_hosts")
    const lines = HOST_KEYS.map((k) => `exe.dev,*.exe.xyz ${k}\n`).join("")
    if (!existsSync(known) || readFileSync(known, "utf8") !== lines) {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      writeFileSync(known, lines, { mode: 0o600 })
    }
    return [
      "-F", "/dev/null", "-i", await key(), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
      "-o", `UserKnownHostsFile=${known}`, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=20", "-o", "ConnectionAttempts=2",
      "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4", "-o", "LogLevel=ERROR",
    ]
  }

  const sign: ExeTransport["sign"] = async (permissions, vm) => {
    const payload = JSON.stringify(permissions)
    const out = await run("ssh-keygen", ["-Y", "sign", "-f", await key(), "-n", vm ? `v0@${vm}.exe.xyz` : "v0@exe.dev"], { input: payload, timeoutMs: 30_000 })
    const armor = out.stdout.trim().split("\n")
    if (out.code !== 0 || armor.length < 3) throw new Error(`could not sign a token with the exe.dev key: ${lastLine(out.stderr) || `exit ${out.code}`}`)
    return `exe0.${base64url(payload)}.${base64url(Buffer.from(armor.slice(1, -1).join(""), "base64"))}`
  }

  return {
    sign,
    lobby: async (command, options = {}) => {
      const out = await run("ssh", [...(await sshOptions()), "exe.dev", command], { input: options.input ?? "", timeoutMs: options.timeoutMs ?? 120_000 })
      if (out.code !== 0) throw new Error(reason(out.stdout, out.stderr, out.code))
      return out.stdout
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
      const out = await run("ssh", [...(await sshOptions()), `root@${name}.exe.xyz`, `exec timeout -k 5 ${seconds} bash -c ${sq(command)}`], {
        input: options.stdin ?? "",
        timeoutMs: (seconds + 20) * 1000,
        ...(options.onStdout ? { onStdout: options.onStdout } : {}),
      })
      if (out.code === -1) throw new Error(`no answer from ${name} within ${seconds}s`)
      if (out.code === 255 || (out.code !== 0 && !out.stdout && NOT_RUNNING.test(out.stderr))) throw new Error(lastLine(out.stderr.replace(/\n\s*To (resume|see)[\s\S]*$/, "")) || `ssh to ${name} failed`)
      return out
    },
  }
}
