/**
 * T3 Code: the server inside the sandbox (pinned to the desktop app's version), pairing with the
 * desktop app, first-boot threads, thread transcripts kept on the broker host, and a probe for
 * whether its threads are in use.
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { expandHome, run, say, sleep, sq, STATE_DIR } from "../../core/host.ts"
import type { ExecResult, ImageStep, Instance, SandboxContext, SandboxPlugin } from "../../core/plugin.ts"
import activity from "./guest/activity.sh" with { type: "text" }
import boot from "./guest/boot.sh" with { type: "text" }
import caWatch from "./guest/ca-watch.sh" with { type: "text" }
import postProject from "./guest/post-project.sh" with { type: "text" }
import postWelcome from "./guest/post-welcome.sh" with { type: "text" }
import sessions from "./guest/sessions.py" with { type: "text" }
import stop from "./guest/stop.sh" with { type: "text" }
import transcripts from "./guest/transcripts.py" with { type: "text" }
import welcomeHelper from "./guest/welcome.sh" with { type: "text" }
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

/** Runs guest/transcripts.py in the sandbox. */
const inGuest = (...args: string[]) => `python3 -c ${sq(transcripts)} ${args.map(sq).join(" ")}`

/** What `transcripts.py show` ends with. */
const TRANSCRIPT_END = /\nsbx-sha256 ([0-9a-f]{64})$/

const sha256 = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex")

/** Beside the transcripts: which thread each was read from, as it was then. */
const SAVED = ".saved.json"
const SAVED_FORMAT = 1
interface SavedThread {
  /** The thread's mark and its row in the list, when it was read. */
  readonly mark: string
  /** The transcript's own hash: a file that is gone, cut short or from elsewhere is read again. */
  readonly sha256: string
}

/** Written beside and moved into place, so that a sleep that is cut off leaves the old file or the new one. */
const writeWhole = (file: string, text: string) => {
  const beside = `${file}.${process.pid}.tmp`
  try {
    writeFileSync(beside, text)
    renameSync(beside, file)
  } catch (error) {
    rmSync(beside, { force: true })
    throw error
  }
}

const fileHash = (file: string) => {
  try {
    return sha256(readFileSync(file))
  } catch {
    return undefined
  }
}

/** The transcripts remembered as saved; none when that can't be read. */
const readSaved = (dir: string): Readonly<Record<string, SavedThread | undefined>> => {
  try {
    const saved = JSON.parse(readFileSync(join(dir, SAVED), "utf8"))
    return saved?.format === SAVED_FORMAT && saved.threads && typeof saved.threads === "object" ? saved.threads : {}
  } catch {
    return {}
  }
}

/** A mark for each thread that can be skipped while it stays the same; undefined: read them all. */
const threadMarks = async (instance: Instance): Promise<Readonly<Record<string, string>> | undefined> => {
  try {
    const r = await instance.exec(inGuest("marks"), { timeoutSeconds: 20 })
    const marks = r.code === 0 ? JSON.parse(r.stdout) : undefined
    return marks && typeof marks === "object" && !Array.isArray(marks) ? marks : undefined
  } catch {
    return undefined
  }
}

const parseThreads = (json: string): Thread[] => {
  try {
    const list = JSON.parse(json)
    return Array.isArray(list) ? list : []
  } catch {
    return []
  }
}

/** What T3 calls a thread that nothing runs in. */
const ENDED = new Set(["idle", "completed", "failed", "cancelled", "interrupted"])

/** The list's row is part of it: T3 works out a thread's state from more than its own rows. */
const markOf = (thread: Thread, marks: Readonly<Record<string, string>> | undefined) => {
  const mark = marks?.[thread.threadId ?? ""]
  return typeof mark === "string" && ENDED.has(thread.status ?? "") ? sha256(`${mark}\n${JSON.stringify(thread)}`) : undefined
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
/** A version from S3 Code's release feed (e.g. 0.1.16-s3.8). */
const S3_VERSION = /^\d+\.\d+\.\d+-s3\.[0-9A-Za-z.-]+$/

/**
 * "auto": the desktop app's version, where the releases are upstream's and have it. A fork's
 * (0.1.15-s3.4) is not among them, and would fail the image's download: the latest release then.
 */
export const autoVersion = (
  desktop: string,
  releaseBaseUrl: string,
  options?: { readonly fromS3?: boolean },
): string => {
  const found = normalizeVersion(desktop)
  if (!found) return ""
  if (releaseBaseUrl === DEFAULT_RELEASE_BASE_URL) {
    if (UPSTREAM_VERSION.test(found)) return found
    say(`t3: the T3 app here is ${found}, which T3 Code's releases don't have (a fork's?), so sandboxes get the latest release; set sandbox.t3_version to pin one`)
    return ""
  }
  if (options?.fromS3) {
    if (S3_VERSION.test(found)) return found
    say(`t3: the T3 app here is ${found}, which S3 Code's releases don't have, so sandboxes get the latest S3 Code release; set sandbox.t3_version to pin one`)
    return ""
  }
  return found
}

export const normalizeReleaseBaseUrl = (raw: string): string => {
  const base = (raw.trim() || DEFAULT_RELEASE_BASE_URL).replace(/\/+$/, "")
  if (/['\s]/.test(base)) {
    throw new Error(`t3: invalid releaseBaseUrl "${raw}"`)
  }
  return base
}

/**
 * T3 started once in the image, after every agent's layer, for what a first start would otherwise
 * do while a new sandbox waits: the migrated database, the compiled code, and which Codex is
 * installed, which T3 learns by running it (a second or two from a cold disk) and then remembers,
 * by its file's time among other things. An image keeps whole seconds of that, so the file is given
 * a whole second first: T3 would find another file in the sandbox than it saw here.
 */
export const T3_WARM_STEP: ImageStep = {
  id: "t3-warm",
  order: 49,
  commands: [
    "RUN bash -euo pipefail -c '" +
      "ver=$(cat /opt/t3/installed-version); t3=/opt/t3/runtime/versions/$ver/t3; " +
      "if codex=$(command -v codex); then codex=$(readlink -f $codex); touch -d @$(stat -c %Y $codex) $codex; fi; " +
      "tmp=$(mktemp -d); trap \"rm -rf $tmp\" EXIT; mkdir -p /opt/t3/template/caches /opt/t3/compile-cache; " +
      "export NODE_COMPILE_CACHE=/opt/t3/compile-cache T3CODE_NO_BROWSER=1 T3CODE_SHELL_ENVIRONMENT_PREPARED=1 T3CODE_SERVER_BROWSER_SANDBOX=0; " +
      "$t3 auth session list --base-dir $tmp >/dev/null; " +
      "$t3 serve --host 127.0.0.1 --port 13773 --no-browser --base-dir $tmp >/dev/null 2>&1 & pid=$!; " +
      "for _ in $(seq 1 100); do curl -fsS http://127.0.0.1:13773/ >/dev/null 2>&1 && break; sleep 0.2; done; " +
      "kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true; " +
      "sqlite3 $tmp/userdata/statev2.sqlite \"PRAGMA wal_checkpoint(TRUNCATE);\" >/dev/null 2>&1 || true; " +
      "cp $tmp/userdata/statev2.sqlite /opt/t3/template/statev2-$ver.sqlite; " +
      "cp $tmp/caches/codex-local-probe.json /opt/t3/template/caches/ 2>/dev/null || true; " +
      "chmod -R a+rX /opt/t3'",
  ],
}

/** Build the Docker layer that installs the standalone T3 release runtime and the /usr/local/bin/t3
 * wrapper. Resolves latest-linux*.yml on custom feeds or falls back to npm when unpinned on
 * upstream. */
export const buildT3ImageStep = (options: {
  readonly version: string
  readonly stripClient: boolean
  readonly releaseBaseUrl: string
}): ImageStep => {
  const ver = normalizeVersion(options.version)
  const base = normalizeReleaseBaseUrl(options.releaseBaseUrl)
  if (!ver && base === DEFAULT_RELEASE_BASE_URL) {
    return { id: "t3", order: 40, commands: ["RUN npm i -g t3 && rm -rf /root/.npm && t3 --version"] }
  }
  const verExpr = ver || "${ver}"
  const stripClientCmd = options.stripClient
    ? 'rm -rf "$dest/client"; mkdir -p "$dest/client"; printf "<!doctype html><title>t3</title>\\n" > "$dest/client/index.html"; '
    : ""
  const resolveVerCmd = ver
    ? ""
    : `ver=$(curl -fsSL "${base}/\${manifest}" | sed -n "s/^version:[[:space:]]*//p" | head -n1 | tr -d "\\047\\"\\r" | awk "{print \\$1}"); ` +
      `[[ "$ver" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "could not resolve t3 version from ${base}/\${manifest}: $ver" >&2; exit 1; }; `
  const feedMarkerCmd = base !== DEFAULT_RELEASE_BASE_URL ? `printf "%s\\n" "${base}" > /opt/t3/release-base-url; ` : ""
  const script =
    'arch=$(uname -m); case "$arch" in x86_64|amd64) plat=linux-x64; manifest=latest-linux.yml ;; aarch64|arm64) plat=linux-arm64; manifest=latest-linux-arm64.yml ;; *) echo "unsupported arch: $arch" >&2; exit 1 ;; esac; ' +
    resolveVerCmd +
    'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT; ' +
    `tar="t3-${verExpr}-\${plat}.tar.gz"; ` +
    `curl -fsSL "${base}/v${verExpr}/SHA256SUMS" -o "$tmp/SHA256SUMS"; ` +
    'expected=$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\\*?${tar}$" "$tmp/SHA256SUMS" | head -n1 | tr -s "[:space:]" " " | cut -d" " -f1 || true); ' +
    '[ -n "$expected" ] || { echo "checksum missing for $tar" >&2; exit 1; }; ' +
    `curl -fsSL "${base}/v${verExpr}/$tar" -o "$tmp/$tar"; ` +
    'printf "%s  %s\\n" "$expected" "$tmp/$tar" | sha256sum -c -; ' +
    `dest="/opt/t3/runtime/versions/${verExpr}"; ` +
    'rm -rf "$dest"; mkdir -p "$dest"; ' +
    'tar -xzf "$tmp/$tar" -C "$dest" --strip-components=1 --no-same-owner; ' +
    stripClientCmd +
    `printf "%s\\n" "${verExpr}" > "$dest/.install-complete"; ` +
    `printf "%s\\n" "${verExpr}" > /opt/t3/installed-version; ` +
    '"$dest/t3" --version; ' +
    `printf "%s\\n" "#!/bin/sh" "exec /opt/t3/runtime/versions/${verExpr}/t3 \\"\\$@\\"" > /usr/local/bin/t3; ` +
    "chmod 755 /usr/local/bin/t3; " +
    feedMarkerCmd +
    "chmod -R a+rX /opt/t3"

  return {
    id: "t3",
    order: 40,
    commands: [`RUN bash -euo pipefail -c '${script}'`],
  }
}

const t3Exec = (ver: string) => {
  const fallback = ver
    ? `[ -x "$T3_CMD" ] || T3_CMD=${sq(`/opt/t3/runtime/versions/${ver}/t3`)}; [ -x "$T3_CMD" ] || T3_CMD=${sq(`/root/.t3/runtime/versions/${ver}/t3`)}; `
    : ""
  return (
    `_t3_v=$(sed -n 's/.*"activeVersion"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' /root/.t3/runtime/service-state.json 2>/dev/null | head -n1); ` +
    `T3_CMD=""; [ -n "$_t3_v" ] && [ -x "/root/.t3/runtime/versions/$_t3_v/t3" ] && T3_CMD="/root/.t3/runtime/versions/$_t3_v/t3"; ` +
    `${fallback}[ -x "$T3_CMD" ] || T3_CMD=t3; "$T3_CMD"`
  )
}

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
  status?: string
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
  const explicitReleaseBaseUrl =
    options.releaseBaseUrl !== undefined
      ? normalizeReleaseBaseUrl(options.releaseBaseUrl)
      : process.env.T3CODE_RELEASE_BASE_URL?.trim()
        ? normalizeReleaseBaseUrl(process.env.T3CODE_RELEASE_BASE_URL)
        : undefined
  if (options.version !== undefined && options.version !== "auto") {
    normalizeVersion(options.version)
  }
  let detectedDesktop: string | undefined
  let warnedUpstreamPin = false
  const resolveRelease = (ctx?: { readonly registry?: { readonly t3ReleaseBaseUrl?: string } }) => {
    const registryBase = ctx?.registry?.t3ReleaseBaseUrl?.trim()
    if (options.version !== undefined && options.version !== "auto") {
      const ver = normalizeVersion(options.version)
      if (!explicitReleaseBaseUrl && registryBase && UPSTREAM_VERSION.test(ver)) {
        if (!warnedUpstreamPin) {
          warnedUpstreamPin = true
          say(`t3: sandbox.t3_version is pinned to upstream ${ver} while [s3] is enabled; using T3 Code's releases for ${ver} (set sandbox.t3_version = "auto" for S3 Code builds)`)
        }
        return { version: ver, releaseBaseUrl: DEFAULT_RELEASE_BASE_URL }
      }
      return {
        version: ver,
        releaseBaseUrl: normalizeReleaseBaseUrl(explicitReleaseBaseUrl ?? registryBase ?? DEFAULT_RELEASE_BASE_URL),
      }
    }
    const fromS3 = !explicitReleaseBaseUrl && Boolean(registryBase)
    const releaseBaseUrl = normalizeReleaseBaseUrl(explicitReleaseBaseUrl ?? registryBase ?? DEFAULT_RELEASE_BASE_URL)
    detectedDesktop ??= (overrides.desktopVersion ?? desktopVersion)()
    return {
      version: autoVersion(detectedDesktop, releaseBaseUrl, { fromS3 }),
      releaseBaseUrl,
    }
  }
  const providers = { ...T3_PROVIDERS, ...options.providers }
  /** The agents T3 has a provider for. One it doesn't know gets no provider and no first-boot
   * thread here; it is still an agent everywhere else. */
  const known = (ctx: SandboxContext) => ctx.registry.agents.filter((a) => Object.hasOwn(providers, a.id))
  /** The first-boot threads, as the welcome step needs them. An agent a person has to sign in
   * to gets none: nobody has yet, so the thread would only fail. */
  const welcomed = (ctx: SandboxContext) =>
    known(ctx).flatMap((a) => (a.signIn ? [] : [{ name: a.name, provider: providers[a.id]!, ...(a.model ? { model: a.model } : {}) }]))

  const earlyPairByReg = new WeakMap<object, Map<string, Promise<ExecResult>>>()
  const earlyPairFor = (ctx: SandboxContext) => {
    let m = earlyPairByReg.get(ctx.registry)
    if (!m) earlyPairByReg.set(ctx.registry, (m = new Map()))
    return m
  }
  const startupUrlsByReg = new WeakMap<object, Map<string, string>>()
  const startupUrlsFor = (ctx: SandboxContext) => {
    let m = startupUrlsByReg.get(ctx.registry)
    if (!m) startupUrlsByReg.set(ctx.registry, (m = new Map()))
    return m
  }

  const pairCommand = (ctx: SandboxContext, name: string, tailscale: boolean) =>
    `${t3Exec(resolveRelease(ctx).version)} pair ${tailscale ? "--tailscale" : ""} --ttl 15m --label ${sq(`sbx ${name}`)} ${BASE} 2>&1`

  const desktopSessions = async (ctx: SandboxContext, instance: Instance) =>
    Number((await instance.exec(`${t3Exec(resolveRelease(ctx).version)} auth session list ${BASE} 2>/dev/null | grep -c '| desktop |'`, { timeoutSeconds: 30 })).stdout.trim() || 0)

  /** Mint a pairing link and, on a Mac running T3 Code, open it so T3 adds the environment. */
  const pair = async (ctx: SandboxContext, instance: Instance, open: boolean, retry = true): Promise<void> => {
    const { name } = ctx.sandbox
    const network = ctx.registry.network
    const label = network?.hostname(name) ?? name
    const watchConfirm = open && autoPair && process.platform === "darwin" && autoConfirm
    const before = watchConfirm && !ctx.sandbox.firstBoot ? await desktopSessions(ctx, instance) : 0
    const startupUrls = startupUrlsFor(ctx)
    const cachedUrl = retry ? startupUrls.get(name) : undefined
    if (cachedUrl) startupUrls.delete(name)
    let pairingUrl: string
    if (cachedUrl) {
      pairingUrl = cachedUrl
    } else {
      const earlyPair = earlyPairFor(ctx)
      const pending = retry ? earlyPair.get(name) : undefined
      if (pending) earlyPair.delete(name)
      const r = pending ? await pending : await instance.exec(pairCommand(ctx, name, network?.kind === "tailscale"))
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
            if ((await desktopSessions(ctx, instance)) > before) return ctx.say(`added ${label} to T3 Code (confirmed its prompt for ${origin})`)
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
    let waitMs = 250
    while (Date.now() < deadline) {
      // Only a real HTTPS response counts: a new node can hang (not just fail) mid-issuance.
      if ((await run("curl", ["-s", "-o", "/dev/null", "--max-time", "10", url])).code === 0) return
      await sleep(waitMs)
      waitMs = Math.min(waitMs * 2, 3000)
    }
    ctx.say(`warning: ${url} still has no valid certificate; the first connection may fail`)
  }

  return {
    id: "t3",
    kind: "client",
    register: (ctx) => {
      ctx.registry.clientPorts.push({ name: "t3", port: PORT, wait: options.app !== false })
      ctx.registry.sessionSources.push({ harness: "t3", command: "python3 /run/sbx/sessions.d/t3.py" })
    },
    image: (ctx) => {
      const { version, releaseBaseUrl } = resolveRelease(ctx)
      const install = buildT3ImageStep({ version, stripClient, releaseBaseUrl })
      // Not after npm's t3, which has no /opt/t3.
      return install.commands[0]!.includes("/opt/t3/installed-version") ? [install, T3_WARM_STEP] : [install]
    },
    sandbox: (ctx) => {
      const { releaseBaseUrl } = resolveRelease(ctx)
      return {
        env: {
          T3CODE_SERVER_BROWSER_SANDBOX: "0",
          ...(releaseBaseUrl !== DEFAULT_RELEASE_BASE_URL ? { T3CODE_RELEASE_BASE_URL: releaseBaseUrl } : {}),
        },
      }
    },
    guest: (ctx) => {
      const { version, releaseBaseUrl } = resolveRelease(ctx)
      return {
        env: {
          SBX_T3_VERSION: version,
          SBX_T3_PROVIDERS: [...new Set(known(ctx).map((a) => providers[a.id]!))].join(" "),
          SBX_T3_LABEL: ctx.registry.network?.hostname(ctx.sandbox.name) ?? ctx.sandbox.name,
          SBX_WELCOME_THREADS: (options.welcomeThreads ?? false) ? "1" : "0",
          SBX_T3_STRIP_CLIENT: stripClient ? "1" : "0",
          SBX_T3_WANT_PAIR: options.app !== false && Boolean(ctx.sandbox.firstBoot) && !ctx.sandbox.unattended ? "1" : "0",
          NODE_COMPILE_CACHE: "/opt/t3/compile-cache",
          T3CODE_SHELL_ENVIRONMENT_PREPARED: "1",
          SBX_T3_DIRECT_SERVE: "1",
          SBX_T3_BG_READY: options.app === false ? "1" : "0",
          ...(releaseBaseUrl !== DEFAULT_RELEASE_BASE_URL ? { SBX_T3_RELEASE_BASE_URL: releaseBaseUrl } : {}),
        },
        // For the first-boot threads: [{ name, provider, model? }].
        files: [
          { path: "/run/sbx/t3/agents.json", content: JSON.stringify(welcomed(ctx)) },
          { path: "/run/sbx/sessions.d/t3.py", content: sessions },
          { path: "/run/sbx/t3/ca-watch.sh", content: caWatch, mode: "700" },
          { path: "/run/sbx/welcome.d/20-t3.sh", content: welcomeHelper, mode: "644" },
        ],
        steps: [
          { kind: "boot", order: 80, name: "t3", script: boot },
          { kind: "stop", order: 10, name: "t3", script: stop },
          { kind: "post", order: 5, name: "t3-project", script: postProject },
          { kind: "post", order: 25, name: "t3-welcome", script: postWelcome },
          { kind: "activity", name: "t3", script: activity },
        ],
      }
    },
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
      const earlyPair = earlyPairFor(ctx)
      if (!earlyPair.has(ctx.sandbox.name)) {
        earlyPair.set(
          ctx.sandbox.name,
          instance.exec(pairCommand(ctx, ctx.sandbox.name, false)).catch((e) => ({ code: 1, stdout: "", stderr: String(e) })),
        )
      }
    },
    ready: async (ctx, instance, { pair: wanted, open }) => {
      if (options.app === false) return
      // Asked to, or this machine's T3 Code was never introduced to it (a teammate's sandbox).
      if (!wanted && !(open && ctx.local.get().paired === undefined)) return
      const network = ctx.registry.network
      // On firstBoot, tailscale.ready() already runs before clients and warms the node's TLS cert.
      if (network?.kind === "tailscale" && !ctx.sandbox.firstBoot) await warmTls(ctx, await network.url(ctx.sandbox.name, instance))
      await pair(ctx, instance, open)
    },
    // Transcripts are copied to the broker host, so they survive `sbx rm`.
    beforeSleep: async (ctx, instance) => {
      const listed = (timeoutSeconds: number) => instance.exec(`t3 thread list --json --project ${sq(ctx.sandbox.workdir)} ${BASE}`, { timeoutSeconds })
      // The marks are taken before anything is read: a thread that changes after is read again next time.
      const [r, before] = await Promise.all([listed(60), threadMarks(instance)])
      if (r.code !== 0) return
      let list: Thread[]
      try {
        list = JSON.parse(r.stdout)
      } catch {
        return
      }
      const dest = join(STATE_DIR, "archive", ctx.sandbox.name)
      mkdirSync(dest, { recursive: true })
      writeWhole(join(dest, "threads.json"), r.stdout)
      const saved = readSaved(dest)
      const kept: Record<string, SavedThread> = {}
      const fresh: Record<string, SavedThread> = {}
      const marks: Record<string, string | undefined> = {}
      const unread: string[] = []
      for (const thread of list) {
        const id = thread.threadId
        if (!id) continue
        const mark = (marks[id] = markOf(thread, before))
        const last = saved[id]
        if (mark && last?.mark === mark && last.sha256 === fileHash(join(dest, `${id}.txt`))) kept[id] = last
        else unread.push(id)
      }
      let cursor = 0
      // All end before this does, also when one fails: none goes on reading and writing behind what comes next.
      const readers = await Promise.allSettled(
        Array.from({ length: Math.min(4, unread.length) }, async () => {
          while (cursor < unread.length) {
            const id = unread[cursor++]!
            const mark = marks[id]
            if (mark) {
              const shown = await instance.exec(inGuest("show", id), { timeoutSeconds: 60 })
              const end = shown.code === 0 ? TRANSCRIPT_END.exec(shown.stdout) : null
              const text = end ? shown.stdout.slice(0, end.index) : ""
              if (text && end![1] === sha256(text)) {
                writeWhole(join(dest, `${id}.txt`), text)
                fresh[id] = { mark, sha256: end![1]! }
                continue
              }
              // T3 itself said no: asking again would only wait as long again.
              if (shown.code !== 0) continue
            }
            const shown = await instance.exec(`t3 thread show ${sq(id)} ${BASE} 2>&1`, { timeoutSeconds: 60 })
            if (shown.code === 0) writeWhole(join(dest, `${id}.txt`), shown.stdout)
          }
        }),
      )
      const failed = readers.find((one) => one.status === "rejected")
      if (failed) throw failed.reason
      // One that changed while it was read may be saved half old, half new: it is not remembered.
      if (Object.keys(fresh).length) {
        const [again, after] = await Promise.all([listed(20).catch(() => undefined), threadMarks(instance)])
        for (const thread of again?.code === 0 ? parseThreads(again.stdout) : []) {
          const id = thread.threadId ?? ""
          if (fresh[id] && markOf(thread, after) === fresh[id].mark) kept[id] = fresh[id]
        }
      }
      writeWhole(join(dest, SAVED), JSON.stringify({ format: SAVED_FORMAT, threads: kept }))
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
  }
}

export const T3_PORT = PORT
