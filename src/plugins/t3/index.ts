/**
 * T3 Code: the server inside the sandbox (pinned to the desktop app's version), pairing with the
 * desktop app, first-boot threads, thread transcripts kept on the broker host, and the activity
 * signal the idle reaper uses.
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { expandHome, run, sleep, sq, STATE_DIR } from "../../core/host.ts"
import type { SandboxHandle, WorkspaceContext, WorkspacePlugin } from "../../core/plugin.ts"
import boot from "./guest/boot.sh" with { type: "text" }
import postWelcome from "./guest/post-welcome.sh" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }
import confirmSource from "./t3confirm.swift" with { type: "text" }

export interface T3Options {
  /** "auto": match the T3 desktop app on this host (`~/.t3/bin/t3 --version`), since the app and
   * server are released together. Or an exact npm version of `t3`. */
  readonly version?: string
  /** Open pairing links in the T3 Code app on this Mac. */
  readonly autoPair?: boolean
  /** Answer the app's "Add the backend?" prompt for that exact workspace through macOS
   * accessibility (needs Accessibility permission for the app running sbx). */
  readonly autoConfirm?: boolean
  /** On a workspace's first boot, start one thread per agent with the welcome prompt. */
  readonly welcomeThreads?: boolean
}

const BASE = "--base-dir /root/.t3"
const PORT = 3773

const resolveVersion = (version: string) => {
  if (version !== "auto") return version
  const cli = expandHome("~/.t3/bin/t3")
  const r = spawnSync(cli, ["--version"], { encoding: "utf8", timeout: 60_000 })
  if (r.status !== 0 || !r.stdout) throw new Error(`version "auto" needs the T3 desktop CLI at ${cli}; pin a version instead`)
  return r.stdout.trim().split(/\s+/).pop()!.replace(/^v/, "")
}

/**
 * Press Confirm in T3's "Add the backend at <origin>?" prompt: "clicked", "not-found", or why not.
 * T3 always asks before saving a backend from a pairing link and has no API or setting to skip it.
 * A small Swift helper does it with live accessibility handles (T3's window changes constantly,
 * which breaks AppleScript's name paths), only in the prompt naming this exact origin.
 */
const confirmPairing = async (origin: string, timeoutSeconds = 45): Promise<string> => {
  const dir = join(STATE_DIR, "bin")
  const digest = createHash("sha256").update(confirmSource).digest("hex").slice(0, 12)
  const binary = join(dir, `t3confirm-${digest}`)
  if (!existsSync(binary)) {
    mkdirSync(dir, { recursive: true })
    const source = join(dir, `t3confirm-${digest}.swift`)
    writeFileSync(source, confirmSource)
    const built = await run("swiftc", ["-O", source, "-o", binary])
    if (built.code !== 0) return "swiftc unavailable (install Xcode command line tools)"
  }
  const r = await run(binary, [origin.replace(/\/+$/, ""), String(timeoutSeconds)], { timeoutMs: (timeoutSeconds + 30) * 1000 })
  const out = r.stdout.trim()
  return out === "pressed" ? "clicked" : out || r.stderr.trim().slice(0, 200)
}

interface Thread {
  threadId?: string
  title?: string
  status?: string
  updatedAt?: string
  archivedAt?: string | null
  pendingBackgroundTasks?: unknown
}

const threads = async (ctx: WorkspaceContext, sandbox: SandboxHandle): Promise<Thread[] | null> => {
  const r = await sandbox.exec(`t3 thread list --json --project ${sq(ctx.workspace.workdir)} ${BASE}`, { timeoutSeconds: 60 })
  if (r.code !== 0) return null
  try {
    return JSON.parse(r.stdout) as Thread[]
  } catch {
    return null
  }
}

export const t3 = (options: T3Options = {}): WorkspacePlugin => {
  const autoPair = options.autoPair ?? true
  const autoConfirm = options.autoConfirm ?? true
  let version: string | undefined
  const pinned = () => (version ??= resolveVersion(options.version ?? "auto"))

  const desktopSessions = async (sandbox: SandboxHandle) =>
    Number((await sandbox.exec(`t3 auth session list ${BASE} 2>/dev/null | grep -c '| desktop |'`, { timeoutSeconds: 30 })).stdout.trim() || 0)

  /** Mint a pairing link and, on a Mac running T3 Code, open it so T3 adds the environment. */
  const pair = async (ctx: WorkspaceContext, sandbox: SandboxHandle, open: boolean, retry = true): Promise<void> => {
    const { name } = ctx.workspace
    const network = ctx.registry.network
    const label = network?.hostname(name) ?? name
    const before = await desktopSessions(sandbox)
    const r = await sandbox.exec(`t3 pair ${network?.kind === "tailscale" ? "--tailscale" : ""} --ttl 15m --label ${sq(`sbx ${name}`)} ${BASE} 2>&1`)
    const found = /^Pairing URL:\s*(\S+)/m.exec(r.stdout)
    if (r.code !== 0 || !found) return ctx.say(`pairing failed:\n${r.stdout}${r.stderr}`)
    let pairingUrl = found[1]!
    // Behind a tunnel the server only knows its loopback address; point the link at the tunnel.
    if (network && network.kind !== "tailscale") pairingUrl = pairingUrl.replace(/^https?:\/\/[^/#?]+/, await network.url(name, sandbox))
    const appLink = `t3code://pair?pairingUrl=${encodeURIComponent(pairingUrl)}`

    if (open && autoPair && process.platform === "darwin" && (await run("open", [appLink])).code === 0) {
      ctx.state.set({ paired: true })
      if (autoConfirm) {
        const origin = /^https?:\/\/[^/#?]+/.exec(pairingUrl)![0]
        const result = await confirmPairing(origin)
        if (result === "clicked") {
          // Confirming only starts T3's pairing; make sure it actually connected.
          for (let i = 0; i < 10; i++) {
            if ((await desktopSessions(sandbox)) > before) return ctx.say(`added ${label} to T3 Code (confirmed its prompt for ${origin})`)
            await sleep(3000)
          }
          if (retry) {
            ctx.say("T3 Code didn't finish pairing; trying once more")
            return pair(ctx, sandbox, open, false)
          }
          return ctx.say(`T3 Code confirmed the prompt but didn't pair; run \`sbx pair ${name}\``)
        }
        if (result !== "not-found") ctx.say(`couldn't confirm T3 Code's prompt automatically (${result})`)
      }
      ctx.say(`opened the pairing link in T3 Code; confirm there and ${name} appears as ${label}`)
      console.log(`\nIf T3 Code didn't add it, paste this into Add environment (valid 15 minutes):\n  ${pairingUrl}`)
      return
    }
    // Only links were shown: whether it ended up in T3 Code is not known to sbx.
    if (ctx.state.get().paired !== true) ctx.state.set({ paired: false })
    console.log(`\nPair this workspace in T3 Code (valid 15 minutes): open\n  ${appLink}\nor paste into Add environment:\n  ${pairingUrl}`)
  }

  /** A new node's HTTPS certificate may still be on its way; wait so the first client doesn't fail. */
  const warmTls = async (ctx: WorkspaceContext, url: string, timeoutSeconds = 90) => {
    const deadline = Date.now() + timeoutSeconds * 1000
    while (Date.now() < deadline) {
      // Only a real HTTPS response counts: a new node can hang (not just fail) mid-issuance.
      if ((await run("curl", ["-s", "-o", "/dev/null", "--max-time", "10", url])).code === 0) return
      await sleep(3000)
    }
    ctx.say(`warning: ${url} still has no valid certificate; the first connection may fail`)
  }

  return {
    id: "t3",
    kind: "client",
    image: () => [{ id: "t3", order: 40, commands: [`RUN npm i -g t3@${pinned()}`] }],
    sandbox: () => ({ env: { T3CODE_SERVER_BROWSER_SANDBOX: "0" } }),
    guest: (ctx) => ({
      env: {
        SBX_T3_VERSION: pinned(),
        SBX_T3_PROVIDERS: ctx.registry.agents.map((a) => a.t3Provider).filter(Boolean).join(" "),
        SBX_T3_LABEL: ctx.registry.network?.hostname(ctx.workspace.name) ?? ctx.workspace.name,
        SBX_WELCOME_THREADS: (options.welcomeThreads ?? true) ? "1" : "0",
      },
      steps: [
        { kind: "boot", order: 80, name: "t3", script: boot },
        { kind: "stop", order: 10, name: "t3", script: stop },
        { kind: "post", order: 25, name: "t3-welcome", script: postWelcome },
      ],
    }),
    ready: async (ctx, sandbox, { pair: wanted, open }) => {
      if (!wanted) return
      const network = ctx.registry.network
      if (network?.kind === "tailscale") await warmTls(ctx, await network.url(ctx.workspace.name, sandbox))
      await pair(ctx, sandbox, open)
    },
    activity: async (ctx, sandbox) => {
      const list = await threads(ctx, sandbox)
      if (!list) return null
      // T3 lists pending background tasks as an array, empty when there are none.
      const pending = (t: Thread) => (Array.isArray(t.pendingBackgroundTasks) ? t.pendingBackgroundTasks.length > 0 : Boolean(t.pendingBackgroundTasks))
      if (list.some((t) => t.status === "running" || pending(t))) return "busy"
      const stamps = list.filter((t) => t.updatedAt).map((t) => new Date(t.updatedAt!).getTime())
      // No threads yet: nothing has happened since it woke, which the engine already counts from.
      return stamps.length ? new Date(Math.max(...stamps)) : new Date(0)
    },
    // Transcripts are copied to the broker host, so they survive `sbx rm`.
    beforeSleep: async (ctx, sandbox) => {
      const r = await sandbox.exec(`t3 thread list --json --project ${sq(ctx.workspace.workdir)} ${BASE}`, { timeoutSeconds: 60 })
      if (r.code !== 0) return
      let list: Thread[]
      try {
        list = JSON.parse(r.stdout)
      } catch {
        return
      }
      const dest = join(STATE_DIR, "archive", ctx.workspace.name)
      mkdirSync(dest, { recursive: true })
      writeFileSync(join(dest, "threads.json"), r.stdout)
      for (const thread of list) {
        if (!thread.threadId) continue
        const shown = await sandbox.exec(`t3 thread show ${sq(thread.threadId)} ${BASE} 2>&1`, { timeoutSeconds: 60 })
        if (shown.code === 0) writeFileSync(join(dest, `${thread.threadId}.txt`), shown.stdout)
      }
    },
    // Once the sandbox is gone, T3 can never archive its threads (its server is what archives),
    // and they linger in the sidebar as an offline environment.
    beforeRemove: async (ctx, sandbox) => {
      const { name } = ctx.workspace
      if (!sandbox) {
        return `${name} is asleep, so sbx can't check for unarchived threads. \`sbx up ${name}\`, archive its threads in T3, then \`sbx rm ${name}\` (or \`sbx rm --force ${name}\`).`
      }
      const open = ((await threads(ctx, sandbox)) ?? []).filter((t) => !t.archivedAt)
      if (!open.length) return null
      const titles = open.slice(0, 5).map((t) => JSON.stringify(t.title ?? t.threadId)).join(", ")
      return `${name} still has ${open.length} unarchived thread(s) in T3 (${titles}). Archive them in T3 first, or \`sbx rm --force ${name}\`.`
    },
    removed: (ctx) => {
      const label = ctx.registry.network?.hostname(ctx.workspace.name) ?? ctx.workspace.name
      // T3 Code has no way to remove a saved connection for you. Say so unless sbx knows it only
      // ever printed links for this workspace.
      const hint = ctx.state.get().paired === false ? "" : ` In T3: Settings → Connections → remove ${label} (T3 can't do this for you).`
      ctx.say(`transcripts kept in ${join(STATE_DIR, "archive", ctx.workspace.name)}.${hint}`)
    },
  }
}

export const T3_PORT = PORT
