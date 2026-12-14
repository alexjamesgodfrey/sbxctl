/**
 * T3 Code: the server inside the sandbox (pinned to the desktop app's version), pairing with the
 * desktop app, first-boot threads, thread transcripts kept on the broker host, and a probe for
 * whether its threads are in use.
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { envOf, readStdinText } from "../../core/context.ts"
import { expandHome, run, say, sleep, sq, STATE_DIR } from "../../core/host.ts"
import type { ExecResult, ImageStep, Instance, PluginState, SandboxContext, SandboxInfo, SandboxPlugin } from "../../core/plugin.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import caWatch from "./guest/ca-watch.sh" with { type: "text" }
import postProject from "./guest/post-project.sh" with { type: "text" }
import postWelcome from "./guest/post-welcome.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import sleepStatus from "./guest/sleep-status.py" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }
import confirmSource from "./t3confirm.swift" with { type: "text" }

export interface T3Options {
  /** "auto": match the T3 desktop app on this host (`~/.t3/bin/t3 --version`), since the app and
   * server are released together. Or an exact release version of `t3`. */
  readonly version?: string
  /** Open pairing links in the T3 Code app on this Mac. */
  readonly autoPair?: boolean
  /** Answer the app's "Add the backend?" prompt for that exact sandbox through macOS
   * accessibility (needs Accessibility permission for the app running sbx). */
  readonly autoConfirm?: boolean
  /** On a sandbox's first boot, start one thread per agent with the welcome prompt. Off unless asked for. */
  readonly welcomeThreads?: boolean
  /** false: leave T3 Code on this machine alone, no pairing and no links (the sandbox still runs
   * its T3 server, for whoever else uses it). */
  readonly app?: boolean
  /** Drop T3's bundled web UI assets (~163 MB smaller, for T3 Desktop only; browser access stops working). */
  readonly stripClient?: boolean
  /** Override base URL for downloading T3 standalone release archives. */
  readonly releaseBaseUrl?: string
  /** T3's provider for an agent it doesn't know by itself, by the agent's id: `{ myagent: "opencode" }`. */
  readonly providers?: Readonly<Record<string, string>>
}

export const DEFAULT_RELEASE_BASE_URL = "https://github.com/pingdotgg/t3code/releases/download"

/** What T3 calls the provider that runs each agent, by the agent's id in the registry. */
const T3_PROVIDERS: Readonly<Record<string, string>> = { claude: "claudeAgent", codex: "codex", antigravity: "antigravity", opencode: "opencode" }

const BASE = "--base-dir /root/.t3"
const PORT = 3773
const MAX_SLEEP_THREADS = 64
const MAX_SLEEP_STATUS_CHARS = 65_536
const SLEEP_THREAD_STATUSES = new Set(["completed", "paused", "failed", "limited", "approval", "input", "ready"] as const)

export type SleepThreadStatus = "completed" | "paused" | "failed" | "limited" | "approval" | "input" | "ready"

export interface SleepThreadSnapshot {
  readonly threadId: string
  readonly status: SleepThreadStatus
  readonly updatedAt: string
  readonly completedAt?: string | null
}

const isIsoTime = (value: unknown): value is string =>
  typeof value === "string" && value.trim().length > 0 && value.length <= 64 && Number.isFinite(Date.parse(value.trim()))

/** Validate pre-sleep thread snapshots captured inside a sandbox before storing or serving them. */
export const parseSleepThreads = (raw: unknown): SleepThreadSnapshot[] => {
  if (!Array.isArray(raw)) return []
  const out: SleepThreadSnapshot[] = []
  const seen = new Set<string>()
  for (const item of raw) {
    if (out.length >= MAX_SLEEP_THREADS) break
    if (!item || typeof item !== "object" || Array.isArray(item)) continue
    const o = item as Record<string, unknown>
    const threadId = typeof o.threadId === "string" ? o.threadId.trim() : ""
    if (!threadId || threadId.length > 256 || seen.has(threadId)) continue
    const status = typeof o.status === "string" && SLEEP_THREAD_STATUSES.has(o.status as SleepThreadStatus) ? (o.status as SleepThreadStatus) : null
    if (!status || !isIsoTime(o.updatedAt)) continue
    const completedAt = isIsoTime(o.completedAt) ? o.completedAt.trim() : o.completedAt === null ? null : undefined
    seen.add(threadId)
    out.push({
      threadId,
      status,
      updatedAt: o.updatedAt.trim(),
      ...(completedAt !== undefined ? { completedAt } : {}),
    })
  }
  return out
}

const sandboxCaller = (): { profile: string; sandbox: string; owner: string } | null => {
  const raw = envOf("SBX_SANDBOX_CALLER")
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as { profile?: unknown; sandbox?: unknown; owner?: unknown }
    return typeof parsed.profile === "string" && typeof parsed.sandbox === "string"
      ? { profile: parsed.profile, sandbox: parsed.sandbox, owner: typeof parsed.owner === "string" ? parsed.owner : "" }
      : null
  } catch {
    return null
  }
}

/** The version of the T3 desktop app on this machine; "" where there is none (a CI runner). */
const desktopVersion = () => {
  const bin = expandHome("~/.t3/bin/t3")
  if (!existsSync(bin)) return ""
  const r = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 60_000 })
  return r.status === 0 && r.stdout ? r.stdout.trim().split(/\s+/).pop()!.replace(/^v/, "") : ""
}

export const normalizeVersion = (raw: string): string => {
  const cleaned = raw.trim().replace(/^v/, "")
  if (!cleaned) return ""
  if (!/^[A-Za-z0-9._-]+$/.test(cleaned)) {
    throw new Error(`t3: invalid version "${raw}"`)
  }
  return cleaned
}

/** A version upstream releases: x.y.z, or with its nightly, preview, alpha, beta or rc tag. */
const UPSTREAM_VERSION = /^\d+\.\d+\.\d+(-(nightly|preview|alpha|beta|rc)([.-][0-9A-Za-z.-]+)?)?$/

/**
 * "auto": the desktop app's version, where the releases are upstream's and have it. A fork's
 * (0.1.15-s3.4) is not among them, and would fail the image's download: the latest release then.
 */
export const autoVersion = (desktop: string, releaseBaseUrl: string): string => {
  const found = normalizeVersion(desktop)
  if (!found || releaseBaseUrl !== DEFAULT_RELEASE_BASE_URL || UPSTREAM_VERSION.test(found)) return found
  say(`t3: the T3 app here is ${found}, which T3 Code's releases don't have (a fork's?), so sandboxes get the latest release; set sandbox.t3_version to pin one`)
  return ""
}

export const normalizeReleaseBaseUrl = (raw: string): string => {
  const base = (raw.trim() || DEFAULT_RELEASE_BASE_URL).replace(/\/+$/, "")
  if (/['\s]/.test(base)) {
    throw new Error(`t3: invalid releaseBaseUrl "${raw}"`)
  }
  return base
}

/** Build the Docker layer that installs the standalone T3 release runtime, /usr/local/bin/t3
 * wrapper, and pre-migrated SQLite template. Falls back to npm when no version is pinned. */
export const buildT3ImageStep = (options: {
  readonly version: string
  readonly stripClient: boolean
  readonly releaseBaseUrl: string
}): ImageStep => {
  const ver = normalizeVersion(options.version)
  const base = normalizeReleaseBaseUrl(options.releaseBaseUrl)
  if (!ver) {
    return { id: "t3", order: 40, commands: ["RUN npm i -g t3 && t3 --version"] }
  }
  const tarName = `t3-${ver}-\${plat}.tar.gz`
  const stripClientCmd = options.stripClient
    ? 'rm -rf "$dest/client"; mkdir -p "$dest/client"; printf "<!doctype html><title>t3</title>\\n" > "$dest/client/index.html"; '
    : ""
  const script =
    'arch=$(uname -m); case "$arch" in x86_64|amd64) plat=linux-x64 ;; aarch64|arm64) plat=linux-arm64 ;; *) echo "unsupported arch: $arch" >&2; exit 1 ;; esac; ' +
    'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT; ' +
    `tar="${tarName}"; ` +
    `curl -fsSL "${base}/v${ver}/SHA256SUMS" -o "$tmp/SHA256SUMS"; ` +
    'expected=$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\\*?${tar}$" "$tmp/SHA256SUMS" | head -n1 | tr -s "[:space:]" " " | cut -d" " -f1 || true); ' +
    '[ -n "$expected" ] || { echo "checksum missing for $tar" >&2; exit 1; }; ' +
    `curl -fsSL "${base}/v${ver}/$tar" -o "$tmp/$tar"; ` +
    'printf "%s  %s\\n" "$expected" "$tmp/$tar" | sha256sum -c -; ' +
    `dest="/opt/t3/runtime/versions/${ver}"; ` +
    'rm -rf "$dest"; mkdir -p "$dest"; ' +
    'tar -xzf "$tmp/$tar" -C "$dest" --strip-components=1 --no-same-owner; ' +
    stripClientCmd +
    `printf "%s\\n" "${ver}" > "$dest/.install-complete"; ` +
    '"$dest/t3" --version; ' +
    `printf "%s\\n" "#!/bin/sh" "exec /opt/t3/runtime/versions/${ver}/t3 \\"\\$@\\"" > /usr/local/bin/t3; ` +
    "chmod 755 /usr/local/bin/t3; " +
    'mkdir -p /opt/t3/template "$tmp/tpl"; ' +
    'T3CODE_NO_BROWSER=1 "$dest/t3" auth session list --base-dir "$tmp/tpl" >/dev/null; ' +
    'command -v sqlite3 >/dev/null 2>&1 && sqlite3 "$tmp/tpl/userdata/statev2.sqlite" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true; ' +
    `cp "$tmp/tpl/userdata/statev2.sqlite" "/opt/t3/template/statev2-${ver}.sqlite"; ` +
    `chmod 644 "/opt/t3/template/statev2-${ver}.sqlite"; ` +
    "chmod -R a+rX /opt/t3"

  return {
    id: "t3",
    order: 40,
    commands: [`RUN bash -euo pipefail -c '${script}'`],
  }
}

const t3Exec = (ver: string) =>
  ver
    ? `T3_CMD=${sq(`/opt/t3/runtime/versions/${ver}/t3`)}; [ -x "$T3_CMD" ] || T3_CMD=${sq(`/root/.t3/runtime/versions/${ver}/t3`)}; [ -x "$T3_CMD" ] || T3_CMD=t3; "$T3_CMD"`
    : "t3"

/** Stand-ins for what the plugin asks this machine (tests). */
export interface T3Overrides {
  readonly desktopVersion?: () => string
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
  archivedAt?: string | null
}

const threads = async (ctx: SandboxContext, instance: Instance): Promise<Thread[] | null> => {
  const r = await instance.exec(`t3 thread list --json --project ${sq(ctx.sandbox.workdir)} ${BASE}`, { timeoutSeconds: 60 })
  if (r.code !== 0) return null
  try {
    return JSON.parse(r.stdout) as Thread[]
  } catch {
    return null
  }
}

export const t3 = (options: T3Options = {}, overrides: T3Overrides = {}): SandboxPlugin => {
  const autoPair = options.autoPair ?? true
  const autoConfirm = options.autoConfirm ?? true
  const stripClient = options.stripClient ?? false
  const releaseBaseUrl = normalizeReleaseBaseUrl(
    options.releaseBaseUrl ?? process.env.T3CODE_RELEASE_BASE_URL ?? DEFAULT_RELEASE_BASE_URL,
  )
  if (options.version !== undefined && options.version !== "auto") {
    normalizeVersion(options.version)
  }
  let version: string | undefined
  // "auto" with no desktop app to go by is "": the sandbox then keeps the version it has.
  const providers = { ...T3_PROVIDERS, ...options.providers }
  /** The agents T3 has a provider for. One it doesn't know gets no provider and no first-boot
   * thread here; it is still an agent everywhere else. */
  const known = (ctx: SandboxContext) => ctx.registry.agents.filter((a) => Object.hasOwn(providers, a.id))
  /** The first-boot threads, as the welcome step needs them. An agent a person has to sign in
   * to gets none: nobody has yet, so the thread would only fail. */
  const welcomed = (ctx: SandboxContext) =>
    known(ctx).flatMap((a) => (a.signIn ? [] : [{ name: a.name, provider: providers[a.id]!, ...(a.model ? { model: a.model } : {}) }]))
  const pinned = () => (version ??= (options.version ?? "auto") === "auto" ? autoVersion((overrides.desktopVersion ?? desktopVersion)(), releaseBaseUrl) : normalizeVersion(options.version!))

  const earlyPair = new Map<string, Promise<ExecResult>>()
  const startupUrlsByReg = new WeakMap<object, Map<string, string>>()
  const startupUrlsFor = (ctx: SandboxContext) => {
    let m = startupUrlsByReg.get(ctx.registry)
    if (!m) startupUrlsByReg.set(ctx.registry, (m = new Map()))
    return m
  }

  const pairCommand = (name: string, tailscale: boolean) =>
    `${t3Exec(pinned())} pair ${tailscale ? "--tailscale" : ""} --ttl 15m --label ${sq(`sbx ${name}`)} ${BASE} 2>&1`

  const desktopSessions = async (instance: Instance) =>
    Number((await instance.exec(`${t3Exec(pinned())} auth session list ${BASE} 2>/dev/null | grep -c '| desktop |'`, { timeoutSeconds: 30 })).stdout.trim() || 0)

  /** Mint a pairing link and, on a Mac running T3 Code, open it so T3 adds the environment. */
  const pair = async (ctx: SandboxContext, instance: Instance, open: boolean, retry = true): Promise<void> => {
    const { name } = ctx.sandbox
    const network = ctx.registry.network
    const label = network?.hostname(name) ?? name
    const watchConfirm = open && autoPair && process.platform === "darwin" && autoConfirm
    const before = watchConfirm && !ctx.sandbox.firstBoot ? await desktopSessions(instance) : 0
    const startupUrls = startupUrlsFor(ctx)
    const cachedUrl = retry ? startupUrls.get(name) : undefined
    if (cachedUrl) startupUrls.delete(name)
    let pairingUrl: string
    if (cachedUrl) {
      pairingUrl = cachedUrl
    } else {
      const pending = retry ? earlyPair.get(name) : undefined
      if (pending) earlyPair.delete(name)
      const r = pending ? await pending : await instance.exec(pairCommand(name, network?.kind === "tailscale"))
      const found = /^Pairing URL:\s*(\S+)/m.exec(r.stdout)
      if (r.code !== 0 || !found) return ctx.say(`pairing failed:\n${r.stdout}${r.stderr}`)
      pairingUrl = found[1]!
    }
    // Reached another way (a forward over ssh), or via startup pairing URL on Tailscale,
    // point the link at where this machine reaches the sandbox.
    if (network && (network.kind !== "tailscale" || /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/.test(pairingUrl))) {
      pairingUrl = pairingUrl.replace(/^https?:\/\/[^/#?]+/, await network.url(name, instance))
    }
    const appLink = `t3code://pair?pairingUrl=${encodeURIComponent(pairingUrl)}`

    if (open && autoPair && process.platform === "darwin" && (await run("open", [appLink])).code === 0) {
      ctx.local.set({ paired: true })
      if (autoConfirm) {
        const origin = /^https?:\/\/[^/#?]+/.exec(pairingUrl)![0]
        const result = await confirmPairing(origin)
        if (result === "clicked") {
          // Confirming only starts T3's pairing; make sure it actually connected.
          for (let i = 0; i < 60; i++) {
            if ((await desktopSessions(instance)) > before) return ctx.say(`added ${label} to T3 Code (confirmed its prompt for ${origin})`)
            await sleep(500)
          }
          if (retry) {
            ctx.say("T3 Code didn't finish pairing; trying once more")
            return pair(ctx, instance, open, false)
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
    if (ctx.local.get().paired !== true) ctx.local.set({ paired: false })
    console.log(`\nPair this sandbox in T3 Code (valid 15 minutes): open\n  ${appLink}\nor paste into Add environment:\n  ${pairingUrl}`)
  }

  /** A new node's HTTPS certificate may still be on its way; wait so the first client doesn't fail. */
  const warmTls = async (ctx: SandboxContext, url: string, timeoutSeconds = 90) => {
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
    register: (ctx) => {
      ctx.registry.clientPorts.push({ name: "t3", port: PORT })
      ctx.registry.sessionSources.push({ harness: "t3", command: "python3 /run/sbx/sessions.d/t3.py" })
    },
    image: () => [buildT3ImageStep({ version: pinned(), stripClient, releaseBaseUrl })],
    sandbox: () => ({ env: { T3CODE_SERVER_BROWSER_SANDBOX: "0" } }),
    guest: (ctx) => ({
      env: {
        SBX_T3_VERSION: pinned(),
        SBX_T3_PROVIDERS: [...new Set(known(ctx).map((a) => providers[a.id]!))].join(" "),
        SBX_T3_LABEL: ctx.registry.network?.hostname(ctx.sandbox.name) ?? ctx.sandbox.name,
        SBX_WELCOME_THREADS: (options.welcomeThreads ?? false) ? "1" : "0",
        SBX_T3_STRIP_CLIENT: stripClient ? "1" : "0",
        ...(releaseBaseUrl !== DEFAULT_RELEASE_BASE_URL ? { SBX_T3_RELEASE_BASE_URL: releaseBaseUrl } : {}),
      },
      // For the first-boot threads: [{ name, provider, model? }].
      files: [
        { path: "/run/sbx/t3/agents.json", content: JSON.stringify(welcomed(ctx)) },
        { path: "/run/sbx/sessions.d/t3.py", content: sessions },
        { path: "/run/sbx/t3/sleep-status.py", content: sleepStatus, mode: "755" },
        { path: "/run/sbx/t3/ca-watch.sh", content: caWatch, mode: "700" },
      ],
      steps: [
        { kind: "boot", order: 80, name: "t3", script: boot },
        { kind: "stop", order: 10, name: "t3", script: stop },
        { kind: "post", order: 5, name: "t3-project", script: postProject },
        { kind: "post", order: 25, name: "t3-welcome", script: postWelcome },
        { kind: "activity", name: "t3", script: activity },
      ],
    }),
    bootEvent: (ctx, instance, event, { pair: wanted, open }) => {
      if (options.app === false) return
      if (event.startsWith("t3:pair-url:")) {
        const url = event.slice("t3:pair-url:".length).trim()
        if (url && (wanted || (open && ctx.local.get().paired === undefined))) {
          startupUrlsFor(ctx).set(ctx.sandbox.name, url)
        }
        return
      }
      if (event !== "t3:ready") return
      if (startupUrlsFor(ctx).has(ctx.sandbox.name)) return
      if (!wanted && !(open && ctx.local.get().paired === undefined)) return
      if (ctx.registry.network?.kind === "tailscale") return
      if (!earlyPair.has(ctx.sandbox.name)) {
        earlyPair.set(
          ctx.sandbox.name,
          instance.exec(pairCommand(ctx.sandbox.name, false)).catch((e) => ({ code: 1, stdout: "", stderr: String(e) })),
        )
      }
    },
    ready: async (ctx, instance, { pair: wanted, open }) => {
      if (options.app === false) return
      // Asked to, or this machine's T3 Code was never introduced to it (a teammate's sandbox).
      if (!wanted && !(open && ctx.local.get().paired === undefined)) return
      const network = ctx.registry.network
      if (network?.kind === "tailscale") await warmTls(ctx, await network.url(ctx.sandbox.name, instance))
      await pair(ctx, instance, open)
    },
    // Transcripts are copied to the broker host, so they survive `sbx rm`.
    // Top-level thread states are also captured before T3 shuts down so clients see accurate status while asleep.
    beforeSleep: async (ctx, instance) => {
      const sleepSnap = await instance.exec("python3 /run/sbx/t3/sleep-status.py 2>/dev/null && touch /run/sbx/t3-sleep-status-saved", { timeoutSeconds: 15 }).catch(() => null)
      if (sleepSnap && sleepSnap.code === 0) {
        try {
          const parsed = JSON.parse(sleepSnap.stdout) as unknown
          if (Array.isArray(parsed)) {
            ctx.state.set({ sleepThreads: parseSleepThreads(parsed), sleepCapturedAt: new Date().toISOString() })
          }
        } catch {
          // Leave existing state untouched if output wasn't valid JSON.
        }
      }
      const r = await instance.exec(`t3 thread list --json --project ${sq(ctx.sandbox.workdir)} ${BASE}`, { timeoutSeconds: 60 })
      if (r.code !== 0) return
      let list: Thread[]
      try {
        list = JSON.parse(r.stdout)
      } catch {
        return
      }
      const dest = join(STATE_DIR, "archive", ctx.sandbox.name)
      mkdirSync(dest, { recursive: true })
      writeFileSync(join(dest, "threads.json"), r.stdout)
      for (const thread of list) {
        if (!thread.threadId) continue
        const shown = await instance.exec(`t3 thread show ${sq(thread.threadId)} ${BASE} 2>&1`, { timeoutSeconds: 60 })
        if (shown.code === 0) writeFileSync(join(dest, `${thread.threadId}.txt`), shown.stdout)
      }
    },
    // Once the sandbox is gone, T3 can never archive its threads (its server is what archives),
    // and they linger in the sidebar as an offline environment.
    beforeRemove: async (ctx, instance) => {
      const { name } = ctx.sandbox
      // Asleep: its threads can't be read without waking it, which removing shouldn't need. Say
      // what is kept instead.
      if (!instance) {
        const dir = join(STATE_DIR, "archive", name)
        const saved = existsSync(dir) ? statSync(dir).mtime : undefined
        ctx.say(
          `${name} is asleep, so its threads weren't checked. ` +
            (saved
              ? `Its transcripts as of ${saved.toISOString().slice(0, 16).replace("T", " ")} (when sbx last put it to sleep) are in ${dir}.`
              : "sbx has no transcripts of it (it only copies them when it puts a sandbox to sleep).") +
            ` To keep anything newer: \`sbx up ${name}\` first.`,
        )
        return null
      }
      const open = ((await threads(ctx, instance)) ?? []).filter((t) => !t.archivedAt)
      if (!open.length) return null
      const titles = open.slice(0, 5).map((t) => JSON.stringify(t.title ?? t.threadId)).join(", ")
      return `${name} still has ${open.length} unarchived thread(s) in T3 (${titles}). Archive them in T3 first, or \`sbx rm --force ${name}\`.`
    },
    removed: (ctx) => {
      const label = ctx.registry.network?.hostname(ctx.sandbox.name) ?? ctx.sandbox.name
      // T3 Code has no way to remove a saved connection for you. Say so when it was added here.
      const hint = ctx.local.get().paired === true ? ` In T3: Settings → Connections → remove ${label} (T3 can't do this for you).` : ""
      ctx.say(`transcripts kept in ${join(STATE_DIR, "archive", ctx.sandbox.name)}.${hint}`)
    },
    commands: [
      {
        name: "t3 _sleep-status",
        summary: "record pre-sleep top-level thread states pushed from the calling sandbox",
        internal: true,
        remote: true,
        sandbox: true,
        options: { json: { type: "boolean" } },
        run: async (ctx) => {
          const caller = sandboxCaller()
          if (!caller || caller.profile !== ctx.profile.name) {
            throw new Error("t3 _sleep-status is only for a sandbox calling its control plane")
          }
          if (!ctx.updateState) throw new Error("t3: this command context cannot update shared sandbox state")
          const raw = await readStdinText()
          if (raw.length > MAX_SLEEP_STATUS_CHARS) throw new Error(`t3: request exceeds ${MAX_SLEEP_STATUS_CHARS} characters`)
          let body: { threads?: unknown }
          try {
            const parsed = JSON.parse(raw) as unknown
            if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object")
            body = parsed as { threads?: unknown }
          } catch {
            throw new Error("t3: stdin must be a JSON object: { threads }")
          }
          if (!Array.isArray(body.threads)) throw new Error("t3: threads must be an array")
          const sleepThreads = parseSleepThreads(body.threads)
          let busy = false
          for (let attempt = 1; ; attempt++) {
            try {
              await ctx.updateState(caller.sandbox, "recording pre-sleep thread status", (_sandbox: SandboxInfo & { readonly status: string }, state: PluginState) => {
                state.set({ sleepThreads, sleepCapturedAt: new Date().toISOString() })
              })
              break
            } catch (cause) {
              if (!/is busy/i.test(String(cause))) throw cause
              if (attempt >= 3) {
                busy = true
                break
              }
              await sleep(250)
            }
          }
          console.log(JSON.stringify({ ok: true, count: sleepThreads.length, ...(busy ? { skipped: "busy" } : {}) }))
        },
      },
    ],
  }
}

export const T3_PORT = PORT
