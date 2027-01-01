/**
 * The lifecycle engine for one profile: up (create or wake), sleep (snapshot and stop), rm, check
 * (which takes over the snapshot of a sandbox that put itself to sleep), and `plan`, which shows
 * what a sandbox would be made of.
 *
 * It knows no integration by name. Everything specific comes from the provider service and from
 * the profile's plugins, through the hooks in plugin.ts.
 */
import { delegationContext, delegationFrom, delegationOfContext, notForDelegation, sameDelegation, stampContext } from "./delegation.ts"
import { randomBytes } from "node:crypto"
import { Cause, Deferred, Duration, Effect, Exit, Fiber, Schedule } from "effect"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { dirname, join } from "node:path"
import { providersOf, type ProfileConfig } from "./config.ts"
import { currentRequestContext, envOf, currentSandboxRequestContext, readStdinText } from "./context.ts"
import { validateExecEnv, validateExecUser } from "./exec.ts"
import { assemble, bootFromStdin, encodeBootPayload, encodeCompactPayload, uploadCompact, uploadScript, waitThenBoot, type GuestBundle } from "./guest.ts"
import { duration, extraRepos, isRepo, isRepoSpec, repoClash, repoDirname, repoSpecUrl, repoUrl, reposOf, say, splitRepoSpec, sq, STATE_DIR, uniqueRepos } from "./host.ts"
import { INSPECT_SCRIPT, INSPECT_SECONDS, parseInspect } from "./inspect.ts"
import { checkedImage } from "./config.ts"
import { orderedSteps } from "./image.ts"
import { checkS3Allow, customImageHash, normalizeS3Mount, validateMountPath } from "./mounts.ts"
import type { S3MountSpec } from "./plugin.ts"
import type {
  Awaitable, CommandContext, ExecResult, Finding, GitCloneMode, GuestContribution, ImageSpec, Instance, ProfileContext, Registry, SandboxContext, SandboxInfo, SandboxPlugin, SandboxSpec, SidecarSpec, SpawnChildContribution, SpawnChildRequest,
} from "./plugin.ts"
import { fail, instanceName, SandboxProvider, SbxError, validateReserveKey, type FileReadStreamOptions, type FileWriteOptions, type FileWriteStream, type PreparedInstance, type ProviderInstance } from "./provider.ts"
import { isGitCloneMode, LEND_NAME_RE, MCP_NAME_RE, NETWORK_FEATURES, OUTBOUND_CIDR_RE, OUTBOUND_DOMAIN_RE, ownSecret, publishedPorts, secretOf, secretOwner, VOLUME_NAME_RE, type EgressRule, type VolumeMountSpec } from "./plugin.ts"
import { EDGE_BOOT_NOTE, sealEdgeSecrets, verifySandboxToken, type SecretWhose } from "../control/sandbox-token.ts"
import { originOf } from "./repo.ts"
import {
  effectiveResourcesOf,
  formatGpu,
  parseCpu,
  parseGpu,
  parseMemoryMiB,
  resourceOverrideOf,
  runningResourcesOf,
  toCoreResources,
  toCoreSize,
  type ResourceOverride,
  type SandboxResources,
} from "./resources.ts"
import { isLocked } from "./toml.ts"
import { emitControlBootEvent, emitControlCreated, runWithQuietStdout, served, servedAdmin, type PersonInfo } from "./served.ts"
import { account, finishing, makeSharing, mcpServersFor, me, sandboxVisibleToCurrentCaller } from "./shared.ts"
import { stateStore } from "./state-provider.ts"
import type { Kind, Patch, Sandbox, Store } from "./state.ts"
import { MAX_TAGS, RESERVED_SYSTEM_TAGS, tagsOf, type Tags } from "./tags.ts"
import { readUpkeep, upkeepFinding } from "./upkeep.ts"
import { dueNow, scheduleOf, type WakeSchedule } from "./wake.ts"
import { base, BASE_IMAGE, setupFiles } from "../plugins/base/index.ts"
import { guest } from "../plugins/guest/index.ts"
import { validateWelcomeStarter, welcome, welcomeFiles } from "../plugins/welcome/index.ts"
import { ask as askControl, documentRemote } from "../control/client.ts"
import { makeMirror } from "../control/mirror.ts"

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
/** The tag on a sandbox made for a run of its profile's schedule ([schedule]); its value is the profile. */
const RUN_TAG = "schedule"
/** What git itself allows at least: nothing that reads as an option, no blanks. */
const BRANCH_RE = /^[^-\s][^\s]*$/
/** How long `sbx ls` waits for the provider to say whether one sandbox runs. */
const LOOK_SECONDS = 60
/** Maximum time a booting sandbox gets to reach "ready" before boot is considered failed / stuck. */
export const BOOT_DEADLINE_SECONDS = 600

const parentSpawnGates = new Map<string, Promise<void>>()
const inFlightSpawnChildren = new Map<string, Set<string>>()

const reserveSpawnSlot = <A>(parentKey: string, work: () => Effect.Effect<A, SbxError>): Effect.Effect<A, SbxError> =>
  Effect.promise(async () => {
    const prev = parentSpawnGates.get(parentKey) ?? Promise.resolve()
    let release!: () => void
    const current = new Promise<void>((resolve) => {
      release = resolve
    })
    const queued = prev.then(() => current)
    parentSpawnGates.set(parentKey, queued)
    await prev.catch(() => undefined)
    return () => {
      release()
      if (parentSpawnGates.get(parentKey) === queued) parentSpawnGates.delete(parentKey)
    }
  }).pipe(Effect.flatMap((releaseGate) => work().pipe(Effect.ensuring(Effect.sync(releaseGate)))))

/** The accounts a sandbox's maker had in it before it was given to them, oldest first (`reown`). */
export const ownerWasOf = (core: Readonly<Record<string, unknown>>): string[] =>
  Array.isArray(core.ownerWas) ? core.ownerWas.filter((one): one is string => typeof one === "string" && /^[a-z_][a-z0-9_-]{0,31}$/.test(one)) : []

const bootOf = (kept: unknown): { readonly id: string; readonly at: number; readonly unattended?: boolean } | null => {
  if (typeof kept !== "object" || kept === null) return null
  const b = kept as Record<string, unknown>
  return typeof b.id === "string" && typeof b.at === "number"
    ? { id: b.id, at: b.at, ...(b.unattended === true ? { unattended: true } : {}) }
    : null
}
const CORE_ENV = {
  GIT_TERMINAL_PROMPT: "0",
  // Egress header injection and the AWS edge present certificates from CAs in the system bundle.
  // Node and Bun ignore that bundle unless told.
  NODE_USE_SYSTEM_CA: "1",
  NODE_EXTRA_CA_CERTS: "/etc/ssl/certs/ca-certificates.crt",
}

const lineStreamer = (onLine: (line: string) => void) => {
  let streamed = 0
  let lineBuf = ""
  const push = (chunk: string) => {
    streamed += chunk.length
    lineBuf += chunk
    const idx = lineBuf.lastIndexOf("\n")
    if (idx >= 0) {
      for (const raw of lineBuf.slice(0, idx).split("\n")) {
        const line = raw.trim()
        if (line) onLine(line)
      }
      lineBuf = lineBuf.slice(idx + 1)
    }
  }
  const flush = (fullStdout: string) => {
    if (fullStdout.length > streamed) push(fullStdout.slice(streamed))
    const tail = lineBuf.trim()
    if (tail) onLine(tail)
    lineBuf = ""
  }
  return { onStdout: push, flush }
}

const PROGRESS_HEARTBEAT_SECONDS = 15

/** Announce a potentially slow phase and emit elapsed-time heartbeats while it runs. */
const trackProgress = <A, E, R>(
  label: string,
  effect: (setStep: (step: string | undefined) => void) => Effect.Effect<A, E, R>,
  options: { readonly announce?: boolean } = {},
): Effect.Effect<A, E, R> =>
  Effect.gen(function* () {
    if (options.announce !== false) say(`  ${label}`)
    const started = Date.now()
    let ticks = 0
    let current: string | undefined
    const ticker = yield* Effect.forkChild(
      Effect.forever(
        Effect.sleep(`${PROGRESS_HEARTBEAT_SECONDS} seconds`).pipe(
          Effect.andThen(
            Effect.sync(() => {
              ticks += 1
              const elapsed = Math.max(ticks * PROGRESS_HEARTBEAT_SECONDS, Math.floor((Date.now() - started) / 1000))
              say(`  still ${label} (${current ? `${current}, ` : ""}${elapsed}s)`)
            }),
          ),
        ),
      ),
    )
    return yield* effect((step) => {
      current = step
    }).pipe(Effect.ensuring(Fiber.interrupt(ticker)))
  })

const text = (cause: unknown) => (cause instanceof Error ? cause.message : typeof cause === "string" ? cause : JSON.stringify(cause)).split("\n")[0]!.slice(0, 400)
const asSbx = (what: string) => (cause: unknown) => (cause instanceof SbxError ? cause : fail(`${what}: ${text(cause)}`, cause))

/** Run a plugin hook, whatever it returns (a value, a Promise or an Effect). */
const lift = <A>(what: string, hook: () => Awaitable<A>): Effect.Effect<A, SbxError> =>
  Effect.suspend(() => {
    let result: Awaitable<A>
    try {
      result = hook()
    } catch (cause) {
      return Effect.fail(asSbx(what)(cause))
    }
    if (Effect.isEffect(result)) return (result as Effect.Effect<A, unknown>).pipe(Effect.mapError(asSbx(what)))
    if (result !== null && (typeof result === "object" || typeof result === "function") && typeof (result as PromiseLike<A>).then === "function") {
      return Effect.tryPromise({ try: () => Promise.resolve(result as PromiseLike<A>), catch: asSbx(what) })
    }
    return Effect.succeed(result as A)
  })

/** An Effect as a Promise that rejects with a plain Error carrying the message. */
const promise = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> =>
  Effect.runPromiseExit(effect).then((exit) => (Exit.isSuccess(exit) ? exit.value : Promise.reject(new Error(text(Cause.squash(exit.cause))))))

const handles = new WeakMap<ProviderInstance, Instance>()
const handle = (instance: ProviderInstance): Instance => {
  let cached = handles.get(instance)
  if (!cached) {
    const built: Instance = {
      id: instance.id,
      exec: (command, options) => promise(instance.exec(command, options)),
      tunnelUrl: (port) => promise(instance.tunnelUrl(port)),
      connectToken: (port, metadata) => promise(instance.connectToken(port, metadata)),
      sidecarExec: (sidecar, command, options) => promise(instance.sidecarExec(sidecar, command, options)),
    }
    cached = built
    handles.set(instance, cached)
  }
  return cached
}

/** One source from /run/sbx/activity.sh inside a sandbox. */
export interface Source {
  readonly name: string
  /** In use right now, or when it was last used. */
  readonly use: "busy" | Date
}

/** The sleep plugin's rule applied to what is in use (see plugins/sleep/guest/verdict.sh). */
export interface Verdict {
  /** In use; unused, not for long enough yet; unused for long enough; close to the lifetime limit. */
  readonly state: "busy" | "idle" | "sleep" | "lifetime"
  /** For idle and sleep: how long unused. For lifetime: how long awake. */
  readonly seconds: number
  /** What is in use, or was used last. */
  readonly source: string
  /** How long unused before it sleeps. */
  readonly idleSeconds: number
}

export interface RunOptions {
  readonly cwd?: string
  readonly timeoutSeconds?: number
  readonly stdin?: string | Uint8Array
  readonly env?: Readonly<Record<string, string>>
  readonly user?: string
}

export interface ExecOptions extends RunOptions {
  readonly onStdout?: (chunk: string) => void
  /** What `onStdout` was given is not wanted in the result too (`ProviderInstance.exec`). */
  readonly onlyStream?: boolean
}

export interface CustomImageSpec {
  readonly base?: string
  readonly commands?: ReadonlyArray<string>
}

export interface BuiltImage {
  readonly imageId: string
  readonly provider: string
  readonly hash: string
  readonly cached: boolean
}

export interface UpOptions {
  readonly repo?: string
  /** More repos cloned next to the main one, for this sandbox only (`sbx up NAME --repo A --repo
   * B`): kept on it, so every wake has them; the profile's `repos` come after. */
  readonly repos?: ReadonlyArray<string>
  readonly branch?: string
  /** Clone mode override for this sandbox (`full`, `thin`, or `blobless`). */
  readonly clone?: GitCloneMode
  /** Boot a brand-new sandbox directly from an existing provider snapshot (`sbx up --snapshot`). */
  readonly snapshot?: string
  /** Claim or schedule onto a Nitro reservation pool created with `sbx reserve --key KEY`. */
  readonly reserveKey?: string
  /** For a new sandbox: "preview" makes it one branch's preview (see `sbx preview`). */
  readonly kind?: Kind
  /** Tags to set on it, new or not (tags.ts); the ones it has stay. */
  readonly tags?: Tags
  /** Introduce the sandbox to clients again (it always happens on the first boot). */
  readonly pair?: boolean
  /** Open desktop apps; false prints links instead. */
  readonly open?: boolean
  /** Wait for post-boot setup scripts (`/run/sbx/setup-done`) to finish; fail if they exit non-zero. */
  readonly waitSetup?: boolean
  /** For a new sandbox made by `CommandContext.scratch`: the plugin it is made for, and the image
   * it starts from. */
  readonly scratch?: { readonly plugin: string; readonly image: ImageSpec }
  /** A wake nobody is at (a schedule's): nothing of this machine or of whoever runs it is added
   * to the sandbox or kept here. No account in it, no way in from here, no apps. */
  readonly unattended?: boolean
  /** false: this boot does not run the profile's start command (`sbx up NAME --no-start`). */
  readonly start?: boolean
  /** Wake from the sandbox's snapshot even where the profile starts every wake from its image
   * ([start] fresh): what `sbx restore` asks for. */
  readonly resume?: boolean
  /**
   * Optional sink for live boot milestones ("created", "ssh:ready", "t3:ready", "t3:pair-url:...",
   * etc.), invoked even on a control plane (`served() === true`) so `/v1/run` streams events while booting.
   */
  readonly onBootEvent?: (event: string) => void
  /** Called with the authoritative `firstBoot` decision once known (already awake, control result, or local resolve). */
  readonly onFirstBoot?: (firstBoot: boolean) => void
  /** Override the recorded owner when creating a child sandbox (`spawn`). */
  readonly owner?: string
  /** Override vCPU count for this sandbox (saved per-sandbox on create or wake when asleep). */
  readonly cpu?: number
  /** Override memory size in MiB for this sandbox (saved per-sandbox on create or wake when asleep). */
  readonly memoryMiB?: number
  /** Override GPU spec for this sandbox (e.g. "T4", "A100:2", or "none" to clear profile default). */
  readonly gpu?: string
  /** Override lifetime timeout in seconds (allowed to increase or decrease unless locked). */
  readonly timeoutSeconds?: number
  /** Override idle sleep timeout in minutes (0 disables idle sleep; allowed to increase or decrease unless locked). */
  readonly idleMinutes?: number
  /** Override working directory on sandbox creation (must be absolute, no `..`, no whitespace/NUL). */
  readonly workdir?: string
  /** Strictly block all outbound network access (tightening-only; cannot combine with non-empty `egressAllow`). */
  readonly blockNetwork?: boolean
  /** Restrict outbound access to these domains/CIDRs (tightening-only; subset of profile allowlist when restricted). */
  readonly egressAllow?: ReadonlyArray<string>
  /** Prebuilt image ID or custom image spec (`Image.from_registry(...)`) for a new sandbox. */
  readonly image?: string | CustomImageSpec
  /** Per-sandbox persistent named volumes mounted at creation time. */
  readonly volumes?: ReadonlyArray<VolumeMountSpec>
  /** Per-sandbox S3 bucket/prefix or `.rafs` dataset mounts. */
  readonly s3Mounts?: ReadonlyArray<S3MountSpec>
  /** Ephemeral sandbox: no exit snapshot by default, hidden from default `ls`, auto-reaped on exit/TTL. */
  readonly ephemeral?: boolean
  /** Disable exit snapshotting for this sandbox (refuses `sleep`). */
  readonly noSnapshot?: boolean
  /** Maximum lifetime in seconds; auto-reaped once expired. */
  readonly ttlSeconds?: number
  /** Pre-staged resources returned by `SandboxProviderShape.prepare` (used internally by `resize`). */
  readonly prepared?: PreparedInstance
  /** Non-persisted per-request context passed into plugin hooks for this boot only. */
  readonly requestContext?: Readonly<Record<string, string>>
}

export interface ResizeOptions {
  readonly cpu?: number
  readonly memoryMiB?: number
  readonly gpu?: string
  readonly reset?: boolean
  readonly wake?: boolean
  readonly waitSetup?: boolean
  readonly open?: boolean
}

export interface ResizeResult {
  readonly sandbox: string
  readonly changed: boolean
  readonly before: SandboxResources
  readonly resources: SandboxResources
  readonly snapshotId: string | null
  readonly status: Sandbox["status"]
}

export interface SpawnOptions {
  readonly name?: string
  readonly prompt?: string
  readonly harness?: string
  readonly tags?: Tags
  readonly waitSetup?: boolean
}

/** What `sbx wake --due` did about one sandbox whose schedule asked for a wake. */
export interface WakeOutcome {
  readonly sandbox: string
  /** woken: it was asleep and is up. awake: it was up already. skipped: the wake was missed by too
   * long to make up for. busy: someone else is changing it; the next run looks again. made: a new
   * sandbox for a run of the profile's schedule ([schedule]). removed: a run that was over. */
  readonly outcome: "woken" | "awake" | "skipped" | "busy" | "failed" | "made" | "removed"
  readonly error?: string
  /** For removed: how the run ended (0: it succeeded). null: it never did, or nobody knows. */
  readonly exit?: number | null
}

/** The last time something ran `sbx wake --due` for a profile, as it is kept in the state provider. */
export interface WakeRun {
  /** Epoch seconds. */
  readonly at: number
  readonly by: string
  readonly host: string
  /** What that run did. Most runs find nothing due. */
  readonly outcomes: ReadonlyArray<WakeOutcome>
  /** The last few things any run did, newest first, each with when (epoch seconds). */
  readonly recent?: ReadonlyArray<WakeOutcome & { readonly at: number }>
}

export interface Plan {
  readonly sandbox: string
  readonly profile: string
  readonly provider: string
  /** Its main repo, where it starts (`workdir`), and the repos cloned next to it under /work:
   * the sandbox's own, then the profile's `repos`. As URLs. */
  readonly repo: string | null
  readonly repos: ReadonlyArray<string>
  /** What a new sandbox's image is built from: `base` and the `steps` put on top of it. With
   * `prebuilt`, an image the provider already has is what it starts from, and `steps` are only
   * the layers that image lacks. */
  readonly image: { readonly base: string; readonly steps: ReadonlyArray<{ id: string; commands: ReadonlyArray<string> }>; readonly prebuilt?: string }
  /** `lifetimeLimit` false: the provider has no limit, and `timeoutHours` applies to nothing. */
  readonly resources: { cpu: number; memoryMiB: number; timeoutHours: number; lifetimeLimit: boolean; idleMinutes?: number; gpu?: string; gpuCount?: number; region?: string }
  readonly spec: SandboxSpec
  readonly guest: { readonly env: Readonly<Record<string, string>>; readonly oneShot: ReadonlyArray<string>; readonly files: ReadonlyArray<string> }
}

export interface PlanOptions {
  readonly repo?: string
  readonly repos?: ReadonlyArray<string>
  readonly clone?: GitCloneMode
  readonly gpu?: string
  readonly timeoutSeconds?: number
  readonly idleMinutes?: number
  readonly workdir?: string
  readonly blockNetwork?: boolean
  readonly egressAllow?: ReadonlyArray<string>
  readonly image?: string
  readonly volumes?: ReadonlyArray<VolumeMountSpec>
  readonly s3Mounts?: ReadonlyArray<S3MountSpec>
}

/** Whether an edge may fetch a sandbox's secrets from `url`: https, or plain http to a control
 * plane on the machine itself (a local provider's sandboxes, tests). */
export const secretsUrlIsSafe = (url: string): boolean => {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return false
  }
  if (parsed.protocol === "https:") return true
  if (parsed.protocol !== "http:") return false
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase()
  return host === "localhost" || host.endsWith(".localhost") || /^127\.\d+\.\d+\.\d+$/.test(host) || host === "::1" || host === "host.docker.internal" || host === "host.containers.internal"
}

export const makeEngine = (profile: ProfileConfig, store: Store) =>
  Effect.gen(function* () {
    const provider = yield* SandboxProvider
    const settings = profile.settings
    const plugins: ReadonlyArray<SandboxPlugin> = [base(), guest(), welcome(), ...profile.plugins]
    const registry: Registry = { agents: [], sessionSources: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], clientAddresses: [], welcomeStarters: [], edge: { domains: [], hosts: [], secrets: [], exchanges: [] } }
    // The profile's own provider, or another one a sandbox of it can be made on (config.ts, onProvider).
    const own = providersOf(profile)[0]!.name === provider.name
    const controlUrl = profile.direct?.control?.url ?? profile.control?.url
    // Where a sandbox's own sbx reaches the control plane: the profile's word, else where this
    // machine is told (on a control plane, its address), else the control plane people use.
    const sandboxUrl = (profile.settings.sandboxControlUrl || envOf("SBX_SANDBOX_CONTROL_URL") || controlUrl || "").trim().replace(/\/+$/, "")
    const pctx: ProfileContext = {
      profile: {
        name: profile.name,
        base: profile.base,
        dir: profile.dir,
        providerDir: own ? profile.dir : join(profile.dir, "providers", provider.name),
        flags: own ? `-p ${profile.base}` : `-p ${profile.base} --provider ${provider.name}`,
        ...(profile.source ? { source: profile.source } : {}),
        ...(controlUrl ? { controlUrl } : {}),
        ...(sandboxUrl ? { sandboxUrl } : {}),
        ...(profile.secretStore ? { secretStore: profile.secretStore.description } : {}),
      },
      settings,
      provider: {
        name: provider.name,
        description: provider.description,
        app: provider.app,
        capabilities: provider.capabilities,
        lifetimeLimit: provider.lifetimeLimit !== false,
        ...(provider.ephemeralConnectTokens ? { ephemeralConnectTokens: true } : {}),
        hasSecret: (name) => promise(provider.hasSecret(name)),
        putSecret: (name, values) => promise(provider.putSecret(name, values)),
        ...(provider.deleteSecret ? { deleteSecret: (name: string) => promise(provider.deleteSecret!(name)) } : {}),
        readSecret: (name) => promise(provider.readSecret(name)),
        ...(provider.describeSecret ? { describeSecret: (name: string) => promise(provider.describeSecret!(name)) } : {}),
        identity: (sidecar) => promise(provider.identity(sidecar)),
      },
      registry,
      say,
    }

    /**
     * The profile's control plane, on a person's machine that uses the profile through one
     * (served.ts): it makes, wakes and removes the sandboxes, and this engine does this machine's
     * half of them. And `acting`: this engine is the control plane's own, for one person's request.
     */
    const control = profile.control
    const acting = served()
    const mirror = control ? makeMirror(control, store, profile) : undefined
    /** For a shared profile: its state provider, where everyone's sandboxes are kept (see shared.ts). */
    const sharing = mirror ?? makeSharing(profile.state, store, profile)
    const recentUp = new Map<string, { readonly instanceId: string | null; readonly urls?: ReadonlyArray<{ readonly name: string; readonly url: string }> }>()
    /** One sbx command run by the control plane, with what it prints shown here as it comes. */
    const ask = (argv: ReadonlyArray<string>, person?: PersonInfo, onEvent?: (event: string) => void, onStderr?: (text: string) => void, onCreated?: (sandbox: Sandbox, firstBoot: boolean) => void) =>
      Effect.tryPromise({
        try: () =>
          askControl(
            control!.url,
            { profile: profile.name, argv: own ? argv : ["--provider", provider.name, ...argv], ...(person ? { person } : {}) },
            {
              stdout: (text) => void process.stderr.write(text),
              stderr: (text) => {
                process.stderr.write(text)
                onStderr?.(text)
              },
              ...(onEvent ? { onEvent } : {}),
              ...(onCreated ? { onCreated } : {}),
            },
          ),
        catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
      })
    const askJson = <A>(argv: ReadonlyArray<string>, person?: PersonInfo) =>
      Effect.tryPromise({
        try: () =>
          documentRemote<A>(control!.url, {
            profile: profile.name,
            argv: own ? argv : ["--provider", provider.name, ...argv],
            ...(person ? { person } : {}),
          }),
        catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
      })
    /** Stream stderr progress from `/v1/run` while capturing a command's `--json` stdout document. */
    const askStreamJson = <A>(argv: ReadonlyArray<string>, person?: PersonInfo) =>
      Effect.tryPromise({
        try: async () => {
          let stdout = ""
          const res = await askControl(
            control!.url,
            { profile: profile.name, argv: own ? argv : ["--provider", provider.name, ...argv], ...(person ? { person } : {}) },
            {
              stdout: (chunk) => { stdout += chunk },
              stderr: (chunk) => void process.stderr.write(chunk),
            },
          )
          if (res.exit !== 0) throw fail(`${profile.name}'s control plane did not finish \`sbx ${argv[0]}\`: what it said is above`)
          try {
            return JSON.parse(stdout) as A
          } catch (cause) {
            throw fail(`${profile.name}'s control plane returned malformed JSON for \`sbx ${argv[0]}\``, cause)
          }
        },
        catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
      })
    // The repo whose config the person trusted: the one that defines the profile, or the main repo
    // of one imported from that repo's config (sandbox.repo_setup).
    const trustedRepo = profile.repo ? (originOf(profile.repo) ?? settings.repo) : settings.repoSetup ? settings.repo : undefined
    const ownSetup = trustedRepo ? repoDirname(repoUrl(trustedRepo)) : ""
    /** The engine's own notes on a sandbox, next to the plugins' in the state database. */
    const notes = (name: string) => store.plugin(name, "core")
    const clearBoot = (name: string) => {
      if (notes(name).get().boot !== undefined) notes(name).set({ boot: undefined })
    }
    /** The sandbox stopped (asleep, crashed, a wake undone): its edge's boot ends with it, and no
     * edge token of it is answered any more (EDGE_BOOT_NOTE). Null, not left out: a record that
     * never had one is from before it was kept. */
    const stopped = (name: string, patch: Patch) => {
      store.update(name, patch)
      if (typeof notes(name).get()[EDGE_BOOT_NOTE] === "string") notes(name).set({ [EDGE_BOOT_NOTE]: null })
    }

    const seen = new Set<string>()
    for (const plugin of plugins) {
      if (plugin.id === "core") return yield* fail(`profile ${profile.name}: a plugin can't be called "core"; that name is sbxctl's own`)
      if (seen.has(plugin.id)) return yield* fail(`profile ${profile.name}: two plugins are called "${plugin.id}"`)
      seen.add(plugin.id)
      for (const capability of plugin.requires ?? []) {
        if (!provider.capabilities.has(capability)) {
          return yield* fail(`profile ${profile.name}: the ${plugin.id} plugin needs "${capability}", which the ${provider.name} provider doesn't have`)
        }
      }
    }
    for (const plugin of plugins) plugin.register?.(pctx)
    if (settings.welcome?.starter) {
      try {
        validateWelcomeStarter(settings.welcome.starter, registry.welcomeStarters)
      } catch (cause) {
        return yield* fail(`profile ${profile.name}: ${cause instanceof Error ? cause.message : String(cause)}`)
      }
    }
    // What a plugin needs from the network is known once the network has announced itself.
    for (const plugin of plugins) {
      for (const feature of plugin.needs ?? []) {
        if (registry.network && NETWORK_FEATURES[feature].offered(registry.network)) continue
        const { what, by } = NETWORK_FEATURES[feature]
        return yield* fail(
          `profile ${profile.name}: the ${plugin.id} plugin needs ${what} ("${feature}"). ` +
            `${registry.network ? `The ${registry.network.kind} network doesn't offer that` : "This profile has no network"}; the ${by} network does`,
        )
      }
    }
    {
      const names = new Set<string>()
      for (const server of registry.mcpServers) {
        if (!MCP_NAME_RE.test(server.name)) return yield* fail(`profile ${profile.name}: an MCP server's name is lowercase letters, digits, dashes and underscores, not ${JSON.stringify(server.name)}`)
        if (names.has(server.name)) return yield* fail(`profile ${profile.name}: two MCP servers are called "${server.name}"`)
        names.add(server.name)
      }
      const lent = new Set<string>()
      for (const lend of registry.lends) {
        if (!LEND_NAME_RE.test(lend.name)) return yield* fail(`profile ${profile.name}: a lend's name is lowercase letters, digits and dashes, not ${JSON.stringify(lend.name)}`)
        if (lent.has(lend.name)) return yield* fail(`profile ${profile.name}: two lends are called "${lend.name}"`)
        lent.add(lend.name)
      }
    }

    // ------------------------------------------------------------ helpers

    const cloneOf = (sandbox: Sandbox): GitCloneMode | undefined => {
      const fromSandbox = sandbox.plugins.core?.clone
      if (isGitCloneMode(fromSandbox)) return fromSandbox
      const fromNotes = notes(sandbox.name).get().clone
      return isGitCloneMode(fromNotes) ? fromNotes : undefined
    }
    const effectiveCloneOf = (sandbox: Sandbox): GitCloneMode => cloneOf(sandbox) ?? settings.git.clone ?? "full"

    const lockedRules = profile.locked ?? []
    const defaultGpuSpec = settings.gpu ? parseGpu(settings.gpu) : null
    const defaultResources = (): SandboxResources => ({
      cpu: settings.cpu,
      memoryMiB: settings.memoryMiB,
      ...(defaultGpuSpec ? { gpu: defaultGpuSpec.gpu, gpuCount: defaultGpuSpec.gpuCount } : {}),
    })

    const overridesOf = (sandbox: Sandbox): { readonly timeoutSeconds?: number; readonly idleMinutes?: number } => {
      const raw = sandbox.plugins.core?.overrides
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {}
      const r = raw as { timeout_seconds?: unknown; idle_minutes?: unknown }
      const timeoutSeconds = typeof r.timeout_seconds === "number" && Number.isFinite(r.timeout_seconds) && r.timeout_seconds > 0 ? r.timeout_seconds : undefined
      const idleMinutes = typeof r.idle_minutes === "number" && Number.isFinite(r.idle_minutes) && r.idle_minutes >= 0 ? r.idle_minutes : undefined
      return {
        ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
        ...(idleMinutes !== undefined ? { idleMinutes } : {}),
      }
    }

    const egressOverrideOf = (sandbox: Sandbox): { readonly blockNetwork?: boolean; readonly allow?: ReadonlyArray<string> } | null => {
      const raw = sandbox.plugins.core?.egress
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
      const r = raw as { block_network?: unknown; allow?: unknown }
      const blockNetwork = typeof r.block_network === "boolean" ? r.block_network : undefined
      const allow = Array.isArray(r.allow) && r.allow.every((x) => typeof x === "string") ? (r.allow as string[]) : undefined
      if (blockNetwork === undefined && allow === undefined) return null
      return { ...(blockNetwork !== undefined ? { blockNetwork } : {}), ...(allow !== undefined ? { allow } : {}) }
    }

    const validateWorkdir = (raw: string): string => {
      if (!raw || !raw.startsWith("/") || raw.includes("\0") || /\s/.test(raw) || raw.split("/").includes("..")) {
        throw fail(`--workdir must be an absolute path without "..", whitespace, or NUL, not ${JSON.stringify(raw)}`)
      }
      return raw.length > 1 ? raw.replace(/\/+$/, "") : "/"
    }

    const normalizeEgressList = (entries: ReadonlyArray<string>): string[] => {
      const out: string[] = []
      for (const raw of entries) {
        const trimmed = raw.trim()
        const normalized = trimmed.includes("/") ? trimmed : trimmed.toLowerCase()
        if (!normalized || (!OUTBOUND_DOMAIN_RE.test(normalized) && !OUTBOUND_CIDR_RE.test(normalized))) {
          throw fail(`invalid --egress-allow entry ${JSON.stringify(raw)}: expected a domain (optionally *.domain) or CIDR`)
        }
        if (!out.includes(normalized)) out.push(normalized)
      }
      return out
    }

    const parseCidr = (raw: string): { readonly family: 4 | 6; readonly network: bigint; readonly prefixLen: number } | null => {
      const slash = raw.indexOf("/")
      if (slash <= 0) return null
      const ip = raw.slice(0, slash)
      const prefixStr = raw.slice(slash + 1)
      if (!/^\d+$/.test(prefixStr)) return null
      const prefixLen = Number(prefixStr)
      if (!ip.includes(":")) {
        const octets = ip.split(".")
        if (octets.length !== 4 || prefixLen < 0 || prefixLen > 32) return null
        let val = 0n
        for (const o of octets) {
          if (!/^\d+$/.test(o)) return null
          const n = Number(o)
          if (n < 0 || n > 255) return null
          val = (val << 8n) | BigInt(n)
        }
        return { family: 4, network: val, prefixLen }
      }
      if (prefixLen < 0 || prefixLen > 128) return null
      const halves = ip.split("::")
      if (halves.length > 2) return null
      const left = halves[0] ? halves[0].split(":").filter(Boolean) : []
      const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : []
      const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0
      if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null
      const groups = [...left, ...Array<string>(missing).fill("0"), ...right]
      if (groups.length !== 8) return null
      let val = 0n
      for (const g of groups) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
        val = (val << 16n) | BigInt(parseInt(g, 16))
      }
      return { family: 6, network: val, prefixLen }
    }

    const outboundCovers = (allowedEntry: string, candidate: string): boolean => {
      const a = allowedEntry.toLowerCase()
      const c = candidate.toLowerCase()
      if (a === c) return true
      const aCidr = parseCidr(a)
      const cCidr = parseCidr(c)
      if (aCidr && cCidr && aCidr.family === cCidr.family) {
        if (cCidr.prefixLen < aCidr.prefixLen) return false
        const width = aCidr.family === 4 ? 32n : 128n
        const shift = width - BigInt(aCidr.prefixLen)
        return (aCidr.network >> shift) === (cCidr.network >> shift)
      }
      if (a.startsWith("*.")) {
        const suffix = a.slice(1) // ".example.com"
        if (c.startsWith("*.")) return c.slice(2).endsWith(suffix)
        if (!c.includes("/")) return c.endsWith(suffix)
      }
      return false
    }

    const validateSandboxOverrides = (opts: {
      readonly timeoutSeconds?: number
      readonly idleMinutes?: number
      readonly workdir?: string
      readonly blockNetwork?: boolean
      readonly egressAllow?: ReadonlyArray<string>
      readonly gpu?: string
    }): Effect.Effect<
      {
        readonly timeoutSeconds?: number
        readonly idleMinutes?: number
        readonly workdir?: string
        readonly blockNetwork?: boolean
        readonly egressAllow?: ReadonlyArray<string>
        readonly gpuOverride?: string | null
      },
      SbxError
    > =>
      Effect.gen(function* () {
        if (opts.timeoutSeconds !== undefined) {
          if (!Number.isFinite(opts.timeoutSeconds) || opts.timeoutSeconds <= 0) {
            return yield* fail(`--timeout must be a positive duration, not ${JSON.stringify(opts.timeoutSeconds)}`)
          }
          if (isLocked("sandbox.timeout_hours", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks sandbox.timeout_hours; per-sandbox --timeout is not allowed`)
          }
        }
        if (opts.idleMinutes !== undefined) {
          if (!Number.isFinite(opts.idleMinutes) || opts.idleMinutes < 0) {
            return yield* fail(`--idle-minutes must be 0 or greater (0 disables idle sleep), not ${JSON.stringify(opts.idleMinutes)}`)
          }
          if (isLocked("sandbox.idle_minutes", lockedRules) || isLocked("sleep.idle_minutes", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks idle_minutes; per-sandbox --idle-minutes is not allowed`)
          }
        }
        let workdir: string | undefined
        if (opts.workdir !== undefined) {
          if (isLocked("sandbox.workdir", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks sandbox.workdir; per-sandbox --workdir is not allowed`)
          }
          workdir = yield* Effect.try({ try: () => validateWorkdir(opts.workdir!), catch: asSbx("workdir") })
        }
        let egressAllow: string[] | undefined
        if (opts.blockNetwork !== undefined || opts.egressAllow !== undefined) {
          if (isLocked("egress.allow", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks egress.allow; per-sandbox egress overrides are not allowed`)
          }
          if (opts.egressAllow !== undefined) {
            egressAllow = yield* Effect.try({ try: () => normalizeEgressList(opts.egressAllow!), catch: asSbx("egress-allow") })
          }
          if (opts.blockNetwork === true && egressAllow && egressAllow.length > 0) {
            return yield* fail(`cannot combine --block-network with non-empty --egress-allow`)
          }
        }
        let gpuOverride: string | null | undefined
        if (opts.gpu !== undefined) {
          if (isLocked("sandbox.gpu", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks sandbox.gpu; per-sandbox --gpu is not allowed`)
          }
          const parsed = yield* Effect.try({ try: () => parseGpu(opts.gpu!), catch: asSbx("gpu") })
          gpuOverride = parsed ? formatGpu(parsed)! : null
        }
        return {
          ...(opts.timeoutSeconds !== undefined ? { timeoutSeconds: Math.ceil(opts.timeoutSeconds) } : {}),
          ...(opts.idleMinutes !== undefined ? { idleMinutes: opts.idleMinutes } : {}),
          ...(workdir !== undefined ? { workdir } : {}),
          ...(opts.blockNetwork !== undefined ? { blockNetwork: opts.blockNetwork } : {}),
          ...(egressAllow !== undefined ? { egressAllow } : {}),
          ...(gpuOverride !== undefined ? { gpuOverride } : {}),
        }
      })

    const ensureGpuCapability = (res: SandboxResources): Effect.Effect<void, SbxError> => {
      if (!res.gpu) return Effect.void
      if (provider.capabilities.has("gpu")) return Effect.void
      const hasModal = providersOf(profile).some((p) => p.name === "modal")
      return fail(
        `the ${provider.name} provider does not support GPUs (${formatGpu(res)})${hasModal ? "; try --provider modal" : ""}`,
      )
    }

    const info = (sandbox: Sandbox, firstBoot: boolean, unattended = false, skipStart = false): SandboxInfo => {
      const others = extraRepos(sandbox, settings.repos)
      const clone = cloneOf(sandbox)
      const overrides = overridesOf(sandbox)
      return {
        name: sandbox.name,
        repo: sandbox.repo,
        branch: sandbox.branch,
        workdir: sandbox.workdir,
        repos: [...(sandbox.repo ? [repoDirname(sandbox.workdir)] : []), ...others.map(repoDirname)],
        extraRepos: others,
        firstBoot,
        kind: sandbox.kind,
        owner: sandbox.owner,
        ...(clone ? { clone } : {}),
        ...(scratchOf(sandbox) ? { scratch: true } : {}),
        ...(unattended ? { unattended: true } : {}),
        ...(skipStart ? { skipStart: true } : {}),
        ...(overrides.idleMinutes !== undefined ? { idleMinutes: overrides.idleMinutes } : {}),
        ...(overrides.timeoutSeconds !== undefined ? { timeoutSeconds: overrides.timeoutSeconds } : {}),
        // Any stored delegation, even one that can't be read: such a sandbox is never a person's.
        ...(sandbox.plugins.core?.delegation != null ? { delegated: delegationFrom(sandbox.plugins.core.delegation)?.delegator ?? "a delegator" } : {}),
      }
    }
    /** The plugin a sandbox was made for by `CommandContext.scratch`; null for one people use. */
    const scratchOf = (sandbox: Sandbox): string | null => {
      const by = notes(sandbox.name).get().scratch
      return typeof by === "string" ? by : null
    }
    /**
     * Whether a plugin takes part in a sandbox: its steps run inside, and its hooks are called.
     * In a scratch sandbox only what clones the repos and runs the setup scripts does (`base`,
     * the credential plugins), with the plugin it was made for. In any other, every plugin.
     */
    const takesPart = (by: string | null) => (plugin: SandboxPlugin) => by === null || plugin.id === "base" || plugin.kind === "credential" || plugin.id === by
    const partOf = (sandbox: Sandbox) => takesPart(scratchOf(sandbox))
    // A delegator's caller (its request carries the delegation the control plane stamped) acts only
    // on the sandboxes made for that delegation, whatever the profile's visibility.
    const callerDelegation = () => delegationOfContext(currentSandboxRequestContext())
    const forCallersDelegation = (sandbox: Sandbox): boolean => {
      const d = callerDelegation()
      return !d || sameDelegation(d, sandbox.plugins.core?.delegation)
    }
    const visible = (sandbox: Sandbox): boolean => sandboxVisibleToCurrentCaller(settings.visibility, sandbox.owner) && forCallersDelegation(sandbox)
    /** What a caller is told of a sandbox it may not see: a delegated caller, why. */
    const hiddenFrom = (name: string, sandbox: Sandbox | null | undefined) => {
      const d = callerDelegation()
      return fail(sandbox && d && !forCallersDelegation(sandbox) ? notForDelegation(name, d) : `no sandbox named ${name}`)
    }

    const wctx = (
      plugin: SandboxPlugin,
      sandbox: Sandbox,
      flags: { firstBoot?: boolean; planning?: boolean; unattended?: boolean; skipStart?: boolean; requestContext?: Readonly<Record<string, string>> } = {},
    ): SandboxContext => {
      const reqCtx = flags.requestContext ?? currentSandboxRequestContext()
      return {
        ...pctx,
        sandbox: info(sandbox, flags.firstBoot ?? false, flags.unattended ?? false, flags.skipStart ?? false),
        state: store.plugin(sandbox.name, plugin.id),
        local: store.local(sandbox.name, plugin.id),
        planning: flags.planning ?? false,
        ...(reqCtx && Object.keys(reqCtx).length ? { requestContext: reqCtx } : {}),
      }
    }
    /** Run one hook on every plugin that has it, in order. A failure stops the command. */
    const each = <A>(run: (plugin: SandboxPlugin) => Effect.Effect<A, SbxError> | undefined) =>
      Effect.gen(function* () {
        const results: Array<{ plugin: SandboxPlugin; value: A }> = []
        for (const plugin of plugins) {
          const effect = run(plugin)
          if (effect) results.push({ plugin, value: yield* effect })
        }
        return results
      })
    /** The same, for hooks whose failure is worth a warning but must not stop the command. */
    const eachSoft = (label: string, run: (plugin: SandboxPlugin) => Effect.Effect<unknown, SbxError> | undefined) =>
      each((plugin) => run(plugin)?.pipe(Effect.catch((e) => Effect.sync(() => say(`warning: ${label}: ${e.message}`)))))
    /**
     * Run one hook across independent plugins concurrently, preserving plugin array order in results.
     * Synchronous plain-value hooks resolve inline without allocating fibers so sync validation errors
     * fail immediately before concurrent work begins.
     */
    const eachParallelRaw = <A>(
      run: (plugin: SandboxPlugin) => (() => Awaitable<A>) | undefined,
      softLabel?: string,
    ): Effect.Effect<Array<{ plugin: SandboxPlugin; value: A }>, SbxError> =>
      Effect.suspend(() => {
        const entries: Array<{ plugin: SandboxPlugin; value?: A; effect?: Effect.Effect<A, SbxError> }> = []
        let hasAsync = false
        for (const plugin of plugins) {
          const fn = run(plugin)
          if (!fn) continue
          let out: Awaitable<A>
          try {
            out = fn()
          } catch (cause) {
            const err = asSbx(plugin.id)(cause)
            if (softLabel !== undefined) {
              say(`warning: ${softLabel}: ${err.message}`)
              continue
            }
            return Effect.fail(err)
          }
          if (Effect.isEffect(out)) {
            hasAsync = true
            let eff = (out as Effect.Effect<A, unknown>).pipe(Effect.mapError(asSbx(plugin.id)))
            if (softLabel !== undefined) {
              eff = eff.pipe(
                Effect.catch((e) =>
                  Effect.sync(() => {
                    say(`warning: ${softLabel}: ${e.message}`)
                    return undefined as A
                  }),
                ),
              )
            }
            entries.push({ plugin, effect: eff })
          } else if (out !== null && (typeof out === "object" || typeof out === "function") && typeof (out as PromiseLike<A>).then === "function") {
            hasAsync = true
            let eff: Effect.Effect<A, SbxError> = Effect.tryPromise<A, SbxError>({
              try: () => Promise.resolve(out as PromiseLike<A>) as Promise<A>,
              catch: asSbx(plugin.id),
            })
            if (softLabel !== undefined) {
              eff = eff.pipe(
                Effect.catch((e) =>
                  Effect.sync(() => {
                    say(`warning: ${softLabel}: ${e.message}`)
                    return undefined as A
                  }),
                ),
              )
            }
            entries.push({ plugin, effect: eff })
          } else {
            entries.push({ plugin, value: out as A })
          }
        }
        if (!hasAsync) return Effect.succeed(entries.map((e) => ({ plugin: e.plugin, value: e.value as A })))
        const asyncEntries = entries.filter((e) => e.effect !== undefined)
        return Effect.forEach(asyncEntries, (e) => e.effect!, { concurrency: "unbounded" }).pipe(
          Effect.map((resolved) => {
            let idx = 0
            return entries.map((e) => ({ plugin: e.plugin, value: e.effect !== undefined ? resolved[idx++]! : (e.value as A) }))
          }),
        )
      })
    const eachParallel = <A>(run: (plugin: SandboxPlugin) => Effect.Effect<A, SbxError> | undefined) =>
      eachParallelRaw((plugin) => {
        const eff = run(plugin)
        return eff ? () => eff : undefined
      })
    const eachParallelSoft = (label: string, run: (plugin: SandboxPlugin) => Effect.Effect<unknown, SbxError> | undefined) =>
      eachParallelRaw((plugin) => {
        const eff = run(plugin)
        return eff ? () => eff : undefined
      }, label)

    /**
     * A sandbox stays with the provider it was made with: its snapshots and its instance are
     * that provider's. The name of another provider than this engine's, for a sandbox made on one:
     * a command reaches such a sandbox through the engine of its own provider (cli-main.ts).
     */
    const madeElsewhere = (sandbox: Sandbox) => {
      const made = notes(sandbox.name).get().provider
      return typeof made === "string" && made !== provider.name ? made : null
    }
    const elsewhere = (sandbox: Sandbox, made: string) =>
      fail(
        providersOf(profile).some((p) => p.name === made)
          ? `${sandbox.name} runs on ${made}, not ${provider.name}: a sandbox stays on the provider it was made on`
          : `${sandbox.name} was made with the ${made} provider, which profile ${profile.name} no longer has: give the profile its [${made}] section back to use or remove it`,
      )

    const needLocal = (name: string) =>
      Effect.gen(function* () {
        const sandbox = store.get(name)
        if (!sandbox || !visible(sandbox)) return yield* hiddenFrom(name, sandbox)
        if (sandbox.profile !== profile.name) return yield* fail(`${name} belongs to profile ${sandbox.profile}, not ${profile.name}`)
        const made = madeElsewhere(sandbox)
        if (made) return yield* elsewhere(sandbox, made)
        return sandbox
      })
    const need = (name: string) =>
      Effect.gen(function* () {
        // In a shared profile someone else may have made, woken or removed it since we looked.
        yield* sharing.refresh(name)
        return yield* needLocal(name)
      })
    /** A sandbox of this profile on any of its providers, only to read it: a spawned child's parent. */
    const needAnyProvider = (name: string) =>
      Effect.gen(function* () {
        yield* sharing.refresh(name)
        const sandbox = store.get(name)
        if (!sandbox || !visible(sandbox)) return yield* hiddenFrom(name, sandbox)
        if (sandbox.profile !== profile.name) return yield* fail(`${name} belongs to profile ${sandbox.profile}, not ${profile.name}`)
        return sandbox
      })
    const running = (sandbox: Sandbox) => (sandbox.instanceId ? provider.find(sandbox.instanceId) : Effect.succeed(null))

    /** The profile's image as it is built from sbxctl's base: every plugin's layers. */
    const imageSpec = (): ImageSpec => ({
      base: BASE_IMAGE,
      steps: [...plugins.flatMap((p) => p.image?.(pctx) ?? []), ...(provider.imageSteps?.() ?? [])],
    })
    const canPrebuild = provider.capabilities.has("images") && provider.buildImage !== undefined
    const noImages = () =>
      fail(`the ${provider.name} provider has no images built ahead of a sandbox: it builds a sandbox's image when the sandbox is first made, and what it keeps of one is that sandbox's own`)
    /** What a new sandbox starts from: the profile's image, or what a plugin makes of it (`startFrom`). */
    const startSpec: Effect.Effect<ImageSpec, SbxError> = Effect.gen(function* () {
      let spec = imageSpec()
      for (const p of plugins) {
        if (!p.startFrom) continue
        spec = yield* lift(p.id, () => p.startFrom!(pctx, spec))
        if (spec.prebuilt !== undefined && !canPrebuild) return yield* fail(`the ${p.id} plugin starts new sandboxes from an image built ahead of time, and ${noImages().message}`)
      }
      return spec
    })

    const sandboxSpec = (sandbox: Sandbox, flags: { firstBoot: boolean; planning: boolean; unattended?: boolean; skipStart?: boolean }) =>
      Effect.gen(function* () {
        let spec: SandboxSpec = { env: CORE_ENV, egress: [], sidecars: [], ...(settings.runtime ? { runtime: settings.runtime } : {}) }
        const parts = yield* eachParallelRaw((p) => (p.sandbox ? () => p.sandbox!(wctx(p, sandbox, flags)) : undefined))
        // A volume is mounted where the plugin that asks for it says, and one place holds one volume.
        const mounts = new Map<string, { readonly plugin: string; readonly volume: VolumeMountSpec }>()
        const registerVolume = (who: string, volume: VolumeMountSpec) => {
          const refuse = (why: string) => fail(`profile ${profile.name}: ${who} ${why}`)
          if (!provider.capabilities.has("volumes")) return refuse(`mounts a volume, which the ${provider.name} provider doesn't have ("volumes")`)
          if (!VOLUME_NAME_RE.test(volume.name)) return refuse(`names a volume ${JSON.stringify(volume.name)}: a volume's name is letters, digits, dots, dashes and underscores (max 64)`)
          let at: string
          try {
            at = validateMountPath(volume.mountPath, "volume mountPath")
          } catch {
            return refuse(`mounts volume ${volume.name} at ${JSON.stringify(volume.mountPath)}: a mount path is an absolute path in the sandbox, without blanks, colons or commas`)
          }
          const sub = volume.subPath
          if (sub !== undefined) {
            if (!provider.capabilities.has("volumes.subPath")) {
              return refuse(`mounts ${JSON.stringify(sub)} of volume ${volume.name}, which the ${provider.name} provider doesn't support ("volumes.subPath")`)
            }
            if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(sub) || sub.split("/").some((part) => part === "." || part === "..")) {
              return refuse(`mounts ${JSON.stringify(sub)} of volume ${volume.name}: a sub-path is a directory in the volume, like "users/ada"`)
            }
          }
          const taken = mounts.get(at)
          if (taken) {
            return fail(`profile ${profile.name}: ${taken.plugin === who ? `${who} mounts two volumes` : `${taken.plugin} and ${who} both mount a volume`} at ${at} (${taken.volume.name} and ${volume.name}); give one of them another path`)
          }
          mounts.set(at, { plugin: who, volume: { ...volume, mountPath: at } })
          return Effect.void
        }
        for (const { plugin, value: part } of parts) {
          for (const volume of part.volumes ?? []) {
            yield* registerVolume(`the ${plugin.id} plugin`, volume)
          }
        }
        const rawSandboxVolumes = sandbox.plugins.core?.volumes
        if (Array.isArray(rawSandboxVolumes)) {
          for (const volume of rawSandboxVolumes as ReadonlyArray<VolumeMountSpec>) {
            yield* registerVolume(`sandbox ${sandbox.name}`, volume)
          }
        }
        const s3MountsList: S3MountSpec[] = []
        const s3MountPaths = new Set<string>()
        const rawS3Mounts = sandbox.plugins.core?.s3_mounts
        if (Array.isArray(rawS3Mounts) && rawS3Mounts.length) {
          if (!provider.capabilities.has("mounts.s3")) {
            return yield* fail(`S3 mounts require a provider with capability "mounts.s3", which ${provider.name} lacks`)
          }
          for (const rawMount of rawS3Mounts as ReadonlyArray<S3MountSpec>) {
            const norm = yield* Effect.try({ try: () => normalizeS3Mount(rawMount), catch: asSbx("s3-mount") })
            yield* Effect.try({ try: () => checkS3Allow(norm, settings.s3Allow, served(), profile.name), catch: asSbx("s3-mount") })
            if (mounts.has(norm.mountPath) || s3MountPaths.has(norm.mountPath)) {
              return yield* fail(`sandbox ${sandbox.name}: duplicate mount path ${norm.mountPath}`)
            }
            s3MountPaths.add(norm.mountPath)
            s3MountsList.push(norm)
          }
        }
        // Headers are added per host: one host takes one rule. Two plugins (or two servers of one)
        // that set different ones for a host would leave one of them silently without its token.
        const byHost = new Map<string, { plugin: string; rule: EgressRule }>()
        const egressOf = new Map<object, EgressRule[]>()
        const sameRule = (a: EgressRule, b: EgressRule) => a.secret === b.secret && JSON.stringify(Object.entries(a.headers).sort()) === JSON.stringify(Object.entries(b.headers).sort())
        for (const { plugin, value: part } of parts) {
          const kept: EgressRule[] = []
          for (const rule of part.egress ?? []) {
            const host = rule.domain.toLowerCase()
            const taken = byHost.get(host)
            if (!taken) {
              byHost.set(host, { plugin: plugin.id, rule })
              kept.push(rule)
              continue
            }
            if (sameRule(taken.rule, rule)) continue
            const who = taken.plugin === plugin.id ? `the ${plugin.id} plugin sets two` : `the ${taken.plugin} plugin and the ${plugin.id} plugin both set`
            return yield* fail(`profile ${profile.name}: ${who} headers for ${host}${taken.rule.secret || rule.secret ? ` (from ${[taken.rule.secret, rule.secret].filter(Boolean).join(" and ")})` : ""}, and a host takes one set: give one of them a host of its own`)
          }
          egressOf.set(part, kept)
        }
        for (const { value: part } of parts) {
          for (const side of part.sidecars ?? []) {
            for (const domain of side.domains ?? []) {
              if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(domain) || domain.includes("..")) {
                return yield* fail(`profile ${profile.name}: invalid sidecar domain ${JSON.stringify(domain)} on ${side.name}`)
              }
            }
          }
          const runtime = part.runtime === "vm" || spec.runtime === "vm" ? "vm" : (part.runtime ?? spec.runtime)
          const ports = [...(spec.ports ?? []), ...(part.ports ?? [])]
          const inboundCidrs = [...(spec.inboundCidrs ?? []), ...(part.inboundCidrs ?? [])]
          const outbound =
            spec.outbound || part.outbound
              ? { ...(spec.outbound?.only || part.outbound?.only ? { only: true } : {}), allow: [...new Set([...(spec.outbound?.allow ?? []), ...(part.outbound?.allow ?? [])])] }
              : undefined
          spec = {
            env: { ...spec.env, ...part.env },
            egress: [...spec.egress, ...(egressOf.get(part) ?? part.egress ?? [])],
            sidecars: [...spec.sidecars, ...(part.sidecars ?? [])],
            ...(ports.length ? { ports } : {}),
            ...(inboundCidrs.length ? { inboundCidrs } : {}),
            ...(runtime ? { runtime } : {}),
            ...(outbound ? { outbound } : {}),
          }
        }
        // What plugins would need of a list only counts where something holds the sandbox to one.
        if (spec.outbound && !spec.outbound.only) {
          const { outbound: _unheld, ...open } = spec
          spec = open
        }
        const egressOverride = egressOverrideOf(sandbox)
        if (egressOverride) {
          if (isLocked("egress.allow", lockedRules)) {
            return yield* fail(`profile ${profile.name} locks egress.allow; per-sandbox egress overrides are not allowed`)
          }
          if (!provider.capabilities.has("egress.allowlist")) {
            return yield* fail(`per-sandbox egress restrictions (--block-network / --egress-allow) require a provider with capability "egress.allowlist", which ${provider.name} lacks`)
          }
          if (egressOverride.blockNetwork === true) {
            if (egressOverride.allow && egressOverride.allow.length > 0) {
              return yield* fail(`sandbox ${sandbox.name} cannot combine block_network with non-empty egress allow list`)
            }
            spec = { ...spec, egress: [], outbound: { only: true, allow: [] } }
          } else if (egressOverride.allow !== undefined) {
            const normalized = yield* Effect.try({ try: () => normalizeEgressList(egressOverride.allow!), catch: asSbx("egress-allow") })
            if (spec.outbound?.only) {
              const allowedPool = [...spec.outbound.allow, ...spec.egress.map((r) => r.domain)]
              for (const entry of normalized) {
                if (!allowedPool.some((allowed) => outboundCovers(allowed, entry))) {
                  return yield* fail(
                    `cannot widen sandbox ${sandbox.name}'s egress to ${entry}: profile ${profile.name} restricts outbound destinations to ${spec.outbound.allow.join(", ") || "none"}`,
                  )
                }
              }
            }
            spec = {
              ...spec,
              egress: spec.egress.filter((r) => normalized.some((entry) => outboundCovers(entry, r.domain))),
              outbound: { only: true, allow: normalized },
            }
          }
        }
        if (spec.outbound && !provider.capabilities.has("egress.allowlist")) {
          return yield* fail(`profile ${profile.name}: its sandboxes are held to a list of destinations ([egress] allow), which the ${provider.name} provider can't do ("egress.allowlist")`)
        }
        if (mounts.size) spec = { ...spec, volumes: [...mounts.values()].map((m) => m.volume) }
        if (s3MountsList.length) spec = { ...spec, s3Mounts: s3MountsList }
        // A secret named for a person is, in a sandbox, its maker's own. One made for a delegator
        // is no person's: whatever name its owner has, no person's secret is loaded for it.
        const maker = account(sandbox.owner || me())
        const delegated = sandbox.plugins.core?.delegation != null
        const personal = (name: string) => name.includes("{person}")
        const resolved: SandboxSpec = {
          ...spec,
          egress: spec.egress
            .filter((rule) => !(delegated && rule.secret && personal(rule.secret)))
            .map((rule) => (rule.secret ? { ...rule, secret: secretOf(rule.secret, maker) } : rule)),
          sidecars: spec.sidecars.map((sidecar) =>
            sidecar.secrets ? { ...sidecar, secrets: sidecar.secrets.filter((name) => !(delegated && personal(name))).map((name) => secretOf(name, maker)) } : sidecar,
          ),
        }
        return profile.secretStore ? yield* fetchedByEdge(sandbox, resolved, flags) : resolved
      })

    /** With the one store of sandbox secrets: for each sandbox, the domains whose headers its edge
     * adds (its spec's), which its boot points at the edge. */
    const edgeHeaderDomains = new Map<string, ReadonlyArray<string>>()

    /**
     * A sandbox's spec as it is with the one store of sandbox secrets (`[sandbox_secrets] store`):
     * nothing in it names a secret for the provider to give. What the edge was to be given, and
     * the headers of every rule with a secret, the edge fetches from the control plane when it
     * starts (control/sandbox-secrets.ts), with its edge token, which is signed again here with
     * the names of those secrets and whose each is: the maker's own or the team's. A secret of
     * another person's is never one of them (a sandbox acts as its maker only), and one made for a
     * delegator has no person's at all.
     */
    const fetchedByEdge = (sandbox: Sandbox, spec: SandboxSpec, flags: { firstBoot: boolean; planning: boolean }) =>
      Effect.gen(function* () {
        const maker = account(sandbox.owner || me())
        // One made for a delegator, or by no one, acts as no person: no one's own secret.
        const delegated = sandbox.plugins.core?.delegation != null || !sandbox.owner
        const edge = spec.sidecars.find((side) => side.name === "edge")
        for (const side of spec.sidecars) {
          if (side !== edge && side.secrets?.length) {
            return yield* fail(`profile ${profile.name}: the sidecar ${side.name} is to be given ${side.secrets.join(", ")}; with the one store of sandbox secrets ([sandbox_secrets] store) a provider is given none, and only the edge fetches them`)
          }
        }
        const rules = spec.egress.filter((rule) => rule.secret)
        const names = [...new Set([...(edge?.secrets ?? []), ...rules.map((rule) => rule.secret!)])]
        edgeHeaderDomains.delete(sandbox.name)
        if (!names.length) return spec
        if (!edge) {
          return yield* fail(`profile ${profile.name}: ${names.join(", ")} would be added outside the sandbox by its edge, which this profile has none of; with the one store of sandbox secrets the edge adds them: turn on [aws] (or [edge] with no AWS, which [sandbox_secrets] store gives)`)
        }
        if (!pctx.profile.sandboxUrl) {
          return yield* fail(`profile ${profile.name}: with [sandbox_secrets] store, a sandbox's edge fetches its secrets from the control plane, and this profile has none its sandboxes reach: use it through \`sbx serve\`, or set [control] sandbox_url`)
        }
        // The values travel on it: over TLS, unless the control plane is on this machine.
        if (!secretsUrlIsSafe(pctx.profile.sandboxUrl)) {
          return yield* fail(`profile ${profile.name}: with [sandbox_secrets] store, a sandbox's edge fetches its secrets from ${pctx.profile.sandboxUrl}, which is not https: set [control] sandbox_url (or SBX_SANDBOX_CONTROL_URL) to the control plane's https address`)
        }
        const whose: Record<string, SecretWhose> = {}
        for (const name of names) {
          const of = secretOwner(name, maker, registry.personSecrets)
          if (typeof of === "object") return yield* fail(`profile ${profile.name}: ${sandbox.name} would be given ${name}, which is ${of.other}'s: a sandbox acts as its maker (${maker}) only`)
          // One made for a delegator is no person's: no one's own secret is fetched for it.
          if (of === "maker" && delegated) continue
          whose[name] = of
        }
        const headers = rules
          .filter((rule) => whose[rule.secret!] !== undefined)
          .map((rule) => ({ domain: rule.domain.toLowerCase(), headers: { ...rule.headers }, secret: rule.secret! }))
        const domains = [...new Set(headers.map((rule) => rule.domain))]
        if (!flags.planning && domains.length && registry.edge.uncovered) {
          const missing = registry.edge.uncovered(domains)
          const why = `profile ${profile.base}'s edge CA can't sign for ${missing.join(", ")}, whose headers the edge adds with the one store of sandbox secrets, so TLS to ${missing.length > 1 ? "them" : "it"} would fail in ${sandbox.name}: run \`sbx init --rotate-ca ${pctx.profile.flags}\``
          if (missing.length && flags.firstBoot) return yield* fail(why)
          if (missing.length) say(`warning: ${why}`)
        }
        edgeHeaderDomains.set(sandbox.name, domains)
        const env = edge.env ?? {}
        const token = env.SBX_EDGE_TOKEN
        if (!token) return yield* fail(`profile ${profile.name}: the edge of ${sandbox.name} has no token to fetch its secrets with`)
        const sealed = flags.planning ? token : yield* Effect.try({ try: () => sealEdgeSecrets(token, whose), catch: (cause) => fail(`the edge's token: ${cause instanceof Error ? cause.message : String(cause)}`) })
        const intercept = [...new Set([...(env.SBX_INTERCEPT ?? "").split(",").filter(Boolean), ...domains])]
        const fetching: SidecarSpec = {
          ...edge,
          secrets: [],
          env: {
            ...env,
            SBX_EDGE_TOKEN: sealed,
            SBX_INTERCEPT: intercept.join(","),
            SBX_SECRETS_URL: `${pctx.profile.sandboxUrl}/v1/sandbox/secrets`,
            SBX_EDGE_SECRETS: JSON.stringify(Object.keys(whose)),
            ...(headers.length ? { SBX_EDGE_HEADERS: JSON.stringify(headers) } : {}),
          },
        }
        // Held to a list of destinations: the hosts whose headers the edge adds are still on it.
        const outbound = spec.outbound?.only ? { outbound: { ...spec.outbound, allow: [...new Set([...spec.outbound.allow, ...domains])] } } : {}
        return { ...spec, ...outbound, egress: spec.egress.filter((rule) => !rule.secret), sidecars: spec.sidecars.map((side) => (side === edge ? fetching : side)) }
      })

    /** The domains whose headers the edge adds, for every sandbox a person would make now. */
    registry.edge.headerDomains = () =>
      promise(
        Effect.gen(function* () {
          if (!profile.secretStore) return []
          const probe: Sandbox = {
            name: "probe-header-domains", profile: profile.name, repo: null, branch: null, workdir: "/work", status: "new",
            instanceId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
            kind: "dev", owner: me(), rev: 0,
          }
          yield* sandboxSpec(probe, { firstBoot: true, planning: true })
          const domains = edgeHeaderDomains.get(probe.name) ?? []
          edgeHeaderDomains.delete(probe.name)
          return domains
        }),
      )

    const guestBundle = (sandbox: Sandbox, flags: { firstBoot: boolean; planning: boolean; unattended?: boolean; skipStart?: boolean }) =>
      Effect.gen(function* () {
        const part = partOf(sandbox)
        let parts = yield* eachParallelRaw((p) => (part(p) && p.guest ? () => p.guest!(wctx(p, sandbox, flags)) : undefined))
        // With the one store of sandbox secrets, the hosts whose headers the edge adds are pointed
        // at it, as the edge's own are (its spec says which; made now when it was not yet).
        if (profile.secretStore) {
          if (!edgeHeaderDomains.has(sandbox.name)) yield* sandboxSpec(sandbox, { ...flags, planning: true })
          const domains = edgeHeaderDomains.get(sandbox.name) ?? []
          if (domains.length) {
            const more = (list: string | undefined, sep: string) => [...new Set([...(list ?? "").split(sep).filter(Boolean), ...domains])].join(sep)
            parts = parts.map((one) =>
              one.plugin.id === "aws" && one.value
                ? { ...one, value: { ...one.value, env: { ...one.value.env, SBX_INTERCEPT: more(one.value.env?.SBX_INTERCEPT, ","), SBX_EDGE_HOSTS: more(one.value.env?.SBX_EDGE_HOSTS, " ") } } }
                : one,
            )
          }
        }
        const core = {
          SBX_NAME: sandbox.name,
          SBX_FIRST_BOOT: flags.firstBoot ? "1" : "0",
          SBX_PROFILE: profile.name,
          SBX_REPO: sandbox.repo ?? "",
          SBX_BRANCH: sandbox.branch ?? "",
          SBX_WORKDIR: sandbox.workdir,
          // A preview is for looking at the running app: no first-boot agents saying hello.
          SBX_WELCOME: settings.welcome.enabled && sandbox.kind !== "preview" ? "1" : "0",
          SBX_KIND: sandbox.kind,
          SBX_OWNER: sandbox.owner,
          // The accounts its maker had here before it was given to them (`sbx team merge`), oldest
          // first: the one its snapshot still has is renamed to theirs on this boot.
          SBX_OWNER_WAS: ownerWasOf(notes(sandbox.name).get()).join(" "),
          // The repos whose own .sbxctl/setup.sh may run here: the one whose config this profile
          // comes from, which is the one that was trusted. A repo that is merely cloned into a
          // sandbox runs nothing by itself.
          SBX_OWN_SETUP: ownSetup,
          // Asked for by `sbx preview`: bring the checkout to its branch's head on this boot.
          SBX_SYNC: notes(sandbox.name).get().sync === true ? "1" : "0",
          SBX_WELCOME_PROMPT: settings.welcome.prompt,
          SBX_AGENTS: registry.agents.map((a) => a.id).join(" "),
          ...(sandbox.plugins.core?.no_snapshot === true ? { SBX_EPHEMERAL: "1" } : {}),
          ...(registry.editor ? { SBX_EDITOR_LABEL: registry.editor.label, SBX_EDITOR_COMMAND: registry.editor.command } : {}),
        }
        // What plugins registered for each other, for the steps that need it inside the sandbox.
        const shared: GuestContribution = {
          files: [
            { path: "/run/sbx/agents.json", content: JSON.stringify(registry.agents) },
            // What was noted on the sandbox (`sbx tag`), as it was when this boot began: how
            // whoever wakes it tells what runs in it something (a commit, a pull request).
            // Read anew: `sbx up NAME --tag ...` sets them just before the boot it starts.
            { path: "/run/sbx/tags.json", content: JSON.stringify(tagsOf((store.get(sandbox.name) ?? sandbox).plugins.core?.tags)), mode: "644" },
            // A person's own servers only in a sandbox they made: in a teammate's, the team's only.
            { path: "/run/sbx/mcp.json", content: JSON.stringify(mcpServersFor(registry.mcpServers, sandbox.owner)), mode: "644" },
          ],
        }
        return yield* Effect.try({
          try: () => assemble(core, [{ plugin: "core", guest: shared }, ...parts.map(({ plugin, value }) => ({ plugin: plugin.id, guest: value as GuestContribution }))]),
          catch: asSbx("guest bundle"),
        })
      })

    const create = (name: string, request: Parameters<typeof provider.create>[0]) => {
      const deadline = Date.now() + 120_000
      let told = false
      let delayMs = 150
      const asked = Date.now()
      // A provider can take a moment to release the name after the previous instance stopped
      // (waking right after a sleep), a second or two mostly: ask again soon while that is so,
      // since a longer wait is time the name has been free, and less often after ten seconds.
      const attempt = (): Effect.Effect<ProviderInstance, SbxError> =>
        provider.create(request, { announceBuild: say }).pipe(
          Effect.catchTag("NameInUse", () => {
            if (Date.now() > deadline) return Effect.fail(fail(`${name}: its previous instance is still shutting down; try again shortly`))
            if (!told) say("its previous instance is still shutting down; waiting for it")
            told = true
            const waitMs = delayMs
            delayMs = Date.now() - asked < 10_000 ? 200 : 2000
            return Effect.sleep(Duration.millis(waitMs)).pipe(Effect.andThen(Effect.suspend(attempt)))
          }),
        )
      return attempt()
    }

    const waitReady = (
      instance: ProviderInstance,
      timeoutSeconds = 600,
      opts: { last?: string; onEvent?: (ev: string) => void } = {},
    ) =>
      Effect.gen(function* () {
        const deadline = Date.now() + timeoutSeconds * 1000
        let last = opts.last ?? ""
        while (Date.now() < deadline) {
          const stream = lineStreamer((line) => {
            if (line.startsWith("E:")) {
              opts.onEvent?.(line.slice(2))
              return
            }
            const state = line.startsWith("S:") ? line.slice(2) : line
            if (state && state !== last) {
              say(`  ${state}`)
              last = state
            }
          })
          const res = yield* instance
            .exec(
              `last=${sq(last)}; ev_n=0; for _ in $(seq 1 750); do if [ -f /run/sbx/events ]; then ev_i=0; while IFS= read -r ev || [ -n "$ev" ]; do if [ "$ev_i" -ge "$ev_n" ] && [ -n "$ev" ]; then printf 'E:%s\\n' "$ev"; ev_n=$((ev_i + 1)); fi; ev_i=$((ev_i + 1)); done < /run/sbx/events; fi; if [ -s /run/sbx/t3-pair-url ]; then printf 'E:t3:pair-url:%s\\n' "$(cat /run/sbx/t3-pair-url)"; rm -f /run/sbx/t3-pair-url; fi; s=$(cat /run/sbx/state 2>/dev/null || true); if [ -n "$s" ] && [ "$s" != "$last" ]; then printf 'S:%s\\n' "$s"; last="$s"; fi; if [ "$s" = ready ] || [ "\${s#failed}" != "$s" ]; then exit 0; fi; sleep 0.02; done`,
              { timeoutSeconds: 30, onStdout: stream.onStdout },
            )
            .pipe(Effect.catch(() => Effect.succeed({ code: 1, stdout: "", stderr: "" })))
          stream.flush(res.stdout)
          if (last === "ready") return
          if (last.startsWith("failed")) {
            const log = yield* instance.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
            return yield* fail(`boot ${last}\n${log.stdout}`)
          }
          if (!(yield* instance.alive.pipe(Effect.catch(() => Effect.succeed(true))))) return yield* fail("the instance exited during boot")
          yield* Effect.sleep("100 millis")
        }
        return yield* fail("timed out waiting for the sandbox to boot")
      })

    const waitSetup = (name: string, instance: ProviderInstance, timeoutSeconds = 1800) =>
      Effect.gen(function* () {
        say(`waiting for setup scripts on ${name}`)
        const deadline = Date.now() + timeoutSeconds * 1000
        const checkCmd =
          "if [ ! -e /run/sbx/setup-done ] && ! grep -q setup-done /run/sbx/post.d/10-setup.sh 2>/dev/null; then printf 'legacy\\n'; exit 0; fi; " +
          "for _ in $(seq 1 150); do if [ -e /run/sbx/setup-done ]; then printf 'done\\n'; cat /run/sbx/setup-done; exit 0; fi; sleep 0.2; done"
        while (Date.now() < deadline) {
          const res = yield* instance
            .exec(checkCmd, { timeoutSeconds: 60 })
            .pipe(Effect.catch(() => Effect.succeed({ code: 1, stdout: "", stderr: "" })))
          const lines = res.stdout.trimEnd().split("\n")
          if (lines[0] === "legacy") {
            say("  setup completion marker is absent (sandbox booted with an older sbxctl); skipping wait")
            return
          }
          if (lines[0] === "done") {
            const status = (lines[1] ?? "").trim()
            if (status === "none") {
              say("  no setup script applies")
              return
            }
            if (status === "0") {
              say("  setup scripts succeeded")
              return
            }
            const log = yield* instance
              .exec("tail -n 40 /var/log/sbx-setup.log 2>/dev/null || true", { timeoutSeconds: 30 })
              .pipe(Effect.catch(() => Effect.succeed({ code: 0, stdout: "", stderr: "" })))
            const tail = log.stdout.trimEnd()
            return yield* fail(`setup scripts failed (exit ${status || "?"})${tail ? `\n${tail}` : ""}`)
          }
          if (!(yield* instance.alive.pipe(Effect.catch(() => Effect.succeed(true))))) {
            return yield* fail("the instance exited while setup scripts ran")
          }
          yield* Effect.sleep("100 millis")
        }
        return yield* fail(`timed out waiting for setup scripts on ${name}`)
      })

    const printInfo = (sandbox: Sandbox, instance: ProviderInstance) =>
      Effect.gen(function* () {
        const lines = yield* eachParallel((p) => p.info && lift(p.id, () => p.info!(wctx(p, sandbox), handle(instance))).pipe(Effect.catch(() => Effect.succeed([] as ReadonlyArray<string>))))
        // The headline is where the sandbox is: the network plugin's first line.
        const network = lines.find((l) => l.plugin.kind === "network" && l.value.length > 0)
        console.log(`\n${sandbox.name}: ${network?.value[0] ?? instance.id}  (${sandbox.repo ?? "empty"} → ${sandbox.workdir})`)
        for (const l of lines) for (const line of l === network ? l.value.slice(1) : l.value) console.log(`  ${line}`)
      })

    /** For a shared profile: bring this machine's copy up to date. Without the registry, what
     * this machine knows has to do. */
    const sync = sharing.pull.pipe(
      Effect.catch((e) => Effect.sync(() => say(`warning: couldn't read ${profile.name}'s shared sandboxes (${e.message}); going by what this machine last saw`))),
    )

    // ------------------------------------------------------------ snapshots

    /** True if another sandbox in the store still points at `snap`. */
    const snapshotUsedElsewhere = (ownerName: string, snap: string) =>
      store.all().some((other) => other.name !== ownerName && (other.snapshotId === snap || other.snapshotHistory.includes(snap)))

    /** Make `snapshot` the one the sandbox wakes from. Returns the older ones, newest first. */
    const keep = (sandbox: Sandbox, snapshot: string) => {
      const older = [sandbox.snapshotId, ...sandbox.snapshotHistory].filter((s): s is string => !!s && s !== snapshot)
      store.update(sandbox.name, { snapshotId: snapshot, snapshotHistory: older })
      return older
    }
    /** Delete the snapshots beyond the profile's `keepSnapshots`, unless another sandbox uses them. */
    const prune = (name: string, older: ReadonlyArray<string>) =>
      Effect.gen(function* () {
        const kept = Math.max(0, settings.keepSnapshots - 1)
        for (const old of older.slice(kept)) {
          if (snapshotUsedElsewhere(name, old)) continue
          yield* provider.deleteSnapshot(old).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete old snapshot ${old}: ${e.message}`))))
        }
        store.update(name, { snapshotHistory: older.slice(0, kept) })
      })

    /**
     * A sandbox recorded as awake whose instance no longer runs: it put itself to sleep, reached
     * the provider's lifetime limit, or crashed. Where the provider snapshots an instance as it
     * exits, that snapshot becomes the one to wake from; otherwise the previous one is all there
     * is. Fails, changing nothing, while the exit snapshot is still being written.
     */
    const settle = (sandbox: Sandbox, waitSeconds: number): Effect.Effect<Sandbox, SbxError> =>
      Effect.gen(function* () {
        // Through a control plane, noting that is the control plane's (`sbx ls` asks it to).
        if (sandbox.status !== "awake" || control) return sandbox
        const id = sandbox.instanceId
        const left = id ? yield* provider.exitSnapshot(id, { waitSeconds }) : { none: "" }
        // Another command (`sbx ls` elsewhere, say) may have dealt with it while this one waited.
        const now = store.get(sandbox.name)
        if (!now || now.instanceId !== id || now.status !== "awake") {
          if ("snapshot" in left && left.snapshot !== now?.snapshotId) yield* Effect.ignore(provider.deleteSnapshot(left.snapshot))
          return now ?? sandbox
        }
        if ("snapshot" in left) {
          if (now.plugins.core?.ephemeral === true) {
            yield* Effect.ignore(provider.deleteSnapshot(left.snapshot))
            store.delete(sandbox.name)
            clearBoot(sandbox.name)
            say(`${sandbox.name} (ephemeral) stopped and was removed`)
            return sandbox
          }
          const older = keep(now, left.snapshot)
          stopped(sandbox.name, { status: "asleep", instanceId: null, sleptAt: Date.now() / 1000 })
          clearBoot(sandbox.name)
          yield* prune(sandbox.name, older)
          say(`${sandbox.name} went to sleep by itself (snapshot ${left.snapshot})`)
        } else if (now.plugins.core?.ephemeral === true) {
          store.delete(sandbox.name)
          clearBoot(sandbox.name)
          say(`${sandbox.name} (ephemeral) stopped and was removed`)
          return sandbox
        } else {
          const why = left.none ? ` (${left.none})` : ""
          say(`${sandbox.name}: its instance stopped without leaving a snapshot${why}; ${now.snapshotId ? "the last one is what it wakes from" : "there is none to wake from"}`)
          stopped(sandbox.name, { status: now.snapshotId ? "asleep" : "crashed", instanceId: null })
          clearBoot(sandbox.name)
        }
        return store.get(sandbox.name)!
      })

    /**
     * Instances that were snapshotted and then stopped by the broker also left an exit snapshot,
     * which nothing uses. Delete those; one that is still being written is tried again next time.
     */
    const discardLeftovers = (name: string) =>
      Effect.gen(function* () {
        const ids = ((notes(name).get().leftovers as string[] | undefined) ?? []).slice(-5)
        if (!ids.length) return
        const pending: string[] = []
        yield* Effect.forEach(ids, (id) => provider.discardExitSnapshot(id).pipe(Effect.catch(() => Effect.sync(() => void pending.push(id)))), { concurrency: "unbounded", discard: true })
        notes(name).set({ leftovers: pending })
      })

    const needAwake = (sandbox: Sandbox) =>
      Effect.gen(function* () {
        const instance = sandbox.status === "awake" || !control ? yield* running(sandbox) : null
        if (!instance) {
          // Recorded as awake, so it stopped by itself: note that while we are here.
          yield* Effect.ignore(sharing.exclusive(sandbox.name, "checking on", settle(sandbox, 20), { skipIfBusy: true }))
          return yield* fail(`${sandbox.name} is asleep; \`sbx up ${sandbox.name}\` first (with --no-open it opens nothing here), and \`sbx sleep ${sandbox.name}\` when done`)
        }
        return instance
      })

    // ------------------------------------------------------------ commands

    /** Dispatch a single boot milestone event to matching plugin `bootEvent` hooks. */
    const invokeBootEventHooks = (
      sandbox: Sandbox,
      instance: ProviderInstance,
      flags: { firstBoot: boolean; planning: boolean; unattended?: boolean; skipStart?: boolean },
      ev: string,
      introOpts: { pair: boolean; open: boolean },
      networkOnly: boolean,
      pending?: Array<Promise<unknown>>,
    ) => {
      const isMetadataEvent = ev.startsWith("ts:") || ev.startsWith("ts2:")
      if ((flags.unattended || acting) && !isMetadataEvent) return
      const part = partOf(sandbox)
      const h = handle(instance)
      for (const p of plugins) {
        if (!part(p) || !p.bootEvent) continue
        if (!isMetadataEvent && networkOnly && p.kind !== "network") continue
        try {
          const out = p.bootEvent(wctx(p, sandbox, flags), h, ev, introOpts)
          if (out && typeof (out as PromiseLike<unknown>).then === "function") {
            const settled = Promise.resolve(out).catch(() => {})
            if (pending) pending.push(settled)
          }
        } catch {
          // Boot events are best-effort; ready/afterBoot carry the authoritative fallback.
        }
      }
    }

    const recordRestoredSnapshot = (
      sandbox: Sandbox,
      target: string,
      patch?: Partial<Pick<Sandbox, "status" | "instanceId" | "wokeAt">>,
    ) => {
      const history = [
        ...(sandbox.snapshotId && sandbox.snapshotId !== target ? [sandbox.snapshotId] : []),
        ...sandbox.snapshotHistory.filter((s) => s !== target && s !== sandbox.snapshotId),
      ]
      store.update(sandbox.name, { snapshotId: target, snapshotHistory: history, ...patch })
    }
    const RESERVED_SYSTEM_TAGS_CHECK = RESERVED_SYSTEM_TAGS
    const isDescendantOf = (ancestor: string, target: string): boolean => {
      const seen = new Set<string>()
      let cur: string | undefined = target
      while (cur && !seen.has(cur)) {
        seen.add(cur)
        const p: string | undefined = tagsOf(store.get(cur)?.plugins.core?.tags)["sbx.parent"]
        if (!p) return false
        if (p === ancestor) return true
        cur = p
      }
      return false
    }
    const sandboxCallerCanManage = (targetName: string): string | null => {
      const callerRaw = envOf("SBX_SANDBOX_CALLER")
      if (!callerRaw) return null
      let callerName = ""
      try {
        callerName = String((JSON.parse(callerRaw) as { sandbox?: unknown })?.sandbox ?? "")
      } catch {
        return "invalid sandbox caller context"
      }
      if (!callerName) return "invalid sandbox caller context"
      if (callerName === targetName || isDescendantOf(callerName, targetName)) return null
      return `sandbox ${callerName} may only manage itself or its descendants, not ${targetName}`
    }
    const validateTagUpdates = (
      existing: Tags,
      set: Readonly<Record<string, string>>,
      remove: ReadonlyArray<string>,
      opts: { readonly canEditSystemTags: boolean; readonly maxDepth: number | undefined },
    ): Tags | string => {
      const next = { ...existing }
      for (const [k, v] of Object.entries(set)) {
        if (RESERVED_SYSTEM_TAGS_CHECK.has(k) && !opts.canEditSystemTags && next[k] !== v) {
          return next[k] === undefined ? `tag ${k} cannot be set directly` : `tag ${k} cannot be modified after creation`
        }
        if (k === "sbx.depth" && /^\d+$/.test(v) && opts.maxDepth !== undefined && Number(v) > opts.maxDepth) {
          return `sbx.depth ${v} exceeds max_depth (${opts.maxDepth})`
        }
        next[k] = v
      }
      for (const key of remove) {
        if (RESERVED_SYSTEM_TAGS_CHECK.has(key) && !opts.canEditSystemTags && next[key] !== undefined) {
          return `tag ${key} cannot be removed`
        }
        delete next[key]
      }
      return next
    }

    const wakeWithOptions = (name: string, options: UpOptions, internalSystemTags = false): Effect.Effect<void, SbxError> =>
      Effect.suspend(() => {
        const before = store.get(name)
        return sharing.exclusive(name, "waking", waking(name, options, internalSystemTags)).pipe(
          Effect.asVoid,
          // A sandbox this made and could not boot is kept, with what it was given.
          Effect.tapError(() =>
            Effect.sync(() => {
              if (!before && !options.scratch && store.get(name)?.status === "new") say(`${name} is kept as new, with its repos: once that is fixed, \`sbx up ${name}\` boots it`)
            }),
          ),
        )
      })

    const up = (name: string, options: UpOptions = {}): Effect.Effect<void, SbxError> =>
      !NAME_RE.test(name)
        ? Effect.fail(fail("sandbox names are lowercase letters, digits and dashes (max 31)"))
        : options.branch !== undefined && !BRANCH_RE.test(options.branch)
          ? Effect.fail(fail(`${JSON.stringify(options.branch)} is not a branch name`))
          : options.repo !== undefined && !isRepo(splitRepoSpec(options.repo).repo)
            ? Effect.fail(fail(`a repo is "owner/name" or a git URL, not ${JSON.stringify(options.repo)}`))
            : options.repo !== undefined && options.repo.includes("#")
              ? Effect.fail(fail(`the main repo's branch is given with --branch: \`--repo ${splitRepoSpec(options.repo).repo} --branch ${splitRepoSpec(options.repo).branch}\`. #BRANCH is for the repos after it`))
            : (options.repos ?? []).some((r) => !isRepoSpec(r))
              ? Effect.fail(fail(`a repo is "owner/name" or a git URL, with #BRANCH for a branch of its own, not ${JSON.stringify((options.repos ?? []).find((r) => !isRepoSpec(r)))}`))
            : options.repos?.length && !options.repo
              ? Effect.fail(fail("the first --repo is the sandbox's main repo, and the others are cloned next to it: give its main repo first"))
            : options.snapshot !== undefined && !options.snapshot.trim()
              ? Effect.fail(fail("snapshot id must not be empty"))
              : options.clone !== undefined && !isGitCloneMode(options.clone)
                ? Effect.fail(fail(`--clone is "full", "thin" or "blobless", not ${JSON.stringify(options.clone)}`))
                : Effect.gen(function* () {
                  if (options.cpu !== undefined) {
                    yield* Effect.try({ try: () => parseCpu(options.cpu!), catch: asSbx("cpu") })
                  }
                  if (options.memoryMiB !== undefined) {
                    yield* Effect.try({ try: () => parseMemoryMiB(options.memoryMiB!), catch: asSbx("memory") })
                  }
                  if (options.ttlSeconds !== undefined && (!Number.isFinite(options.ttlSeconds) || options.ttlSeconds <= 0)) {
                    return yield* fail(`--ttl must be a positive duration, not ${JSON.stringify(options.ttlSeconds)}`)
                  }
                  if (options.reserveKey !== undefined) {
                    yield* Effect.try({ try: () => validateReserveKey(options.reserveKey!, "--reserve-key"), catch: asSbx("reserve key") })
                  }
                  // A sandbox wakes one it spawned, never makes one: that is `sbx spawn`, with its limits.
                  if (envOf("SBX_SANDBOX_CALLER")) {
                    yield* sharing.refresh(name)
                    if (!store.get(name)) return yield* fail(`a sandbox makes its children with \`sbx spawn\`: there is no sandbox ${name} to wake`)
                    const denied = sandboxCallerCanManage(name)
                    if (denied) return yield* fail(denied)
                  }
                  yield* control ? asked(name, options) : wakeWithOptions(name, options, false)
                })

    /**
     * `up` for a profile used through its control plane: the control plane makes or wakes the
     * sandbox and lets this person in, told what they bring from this machine; then this machine
     * does its own half, as it would after waking it itself.
     */
    const asked = (name: string, options: UpOptions): Effect.Effect<void, SbxError> =>
      Effect.gen(function* () {
        if (options.scratch) return yield* fail(`a throwaway sandbox for the ${options.scratch.plugin} plugin is made where the profile's credentials are: on its control plane`)
        const person: PersonInfo = {}
        const brought = yield* eachParallel((p) =>
          p.bring
            ? lift(p.id, () => p.bring!(pctx)).pipe(
                Effect.catch((e) =>
                  Effect.sync(() => {
                    say(`warning: what you bring to the sandbox: ${e.message}`)
                    return undefined
                  }),
                ),
              )
            : undefined,
        )
        for (const { value } of brought) if (value) Object.assign(person, value)
        const before = store.get(name)
        if (before && before.profile !== profile.name) return yield* fail(`${name} belongs to profile ${before.profile}, not ${profile.name}`)
        const initialFirstBoot = !before || (before.snapshotId === null && before.status !== "awake")
        const earlyIntroOpts = { pair: options.pair || initialFirstBoot, open: options.open ?? true }
        const earlyReadyFor = new Map<string, string>()
        const streamedEvents: string[] = []
        const seenStreamEvents = new Set<string>()
        const dispatchedStreamEvents = new Set<string>()
        const pendingLiveEvents: Promise<unknown>[] = []
        let adoptedSandbox: Sandbox | undefined
        let adoptedFirstBoot = initialFirstBoot
        let earlyInstance: ProviderInstance | null = null
        let earlyResolvePromise: Promise<ProviderInstance | null> | undefined
        const dispatchLiveEvent = (ev: string) => {
          if (!adoptedSandbox || !earlyInstance || dispatchedStreamEvents.has(ev)) return
          dispatchedStreamEvents.add(ev)
          const flags = { firstBoot: adoptedFirstBoot, planning: false, unattended: Boolean(options.unattended) }
          const netOnly = adoptedSandbox.kind === "preview" && !options.pair
          invokeBootEventHooks(adoptedSandbox, earlyInstance, flags, ev, { pair: options.pair || adoptedFirstBoot, open: options.open ?? true }, netOnly, pendingLiveEvents)
        }
        const onCreated = (createdSandbox: Sandbox, createdFirstBoot: boolean) => {
          if (adoptedSandbox) return
          if (!mirror!.adopt(createdSandbox)) return
          adoptedSandbox = store.get(name) ?? createdSandbox
          adoptedFirstBoot = createdFirstBoot
          earlyResolvePromise ??= Effect.runPromise(running(adoptedSandbox).pipe(Effect.catch(() => Effect.succeed(null)))).then((inst) => {
            earlyInstance = inst
            if (inst) {
              for (const ev of streamedEvents) dispatchLiveEvent(ev)
            }
            return inst
          })
        }
        const onStreamEvent = (ev: string) => {
          if (seenStreamEvents.has(ev)) return
          seenStreamEvents.add(ev)
          streamedEvents.push(ev)
          options.onBootEvent?.(ev)
          if (adoptedSandbox && earlyInstance) dispatchLiveEvent(ev)
        }
        let earlyWork: Promise<void> | undefined
        let askDone = false
        let stderrPending = ""
        const readyPrefix = `${name} ready in `
        const startEarlyNetwork = async () => {
          if (seenStreamEvents.size > 0 || adoptedSandbox || earlyResolvePromise) return
          const prevId = before?.instanceId ?? null
          let earlySandbox: Sandbox | undefined
          let earlyInstanceLocal: ProviderInstance | null = null
          for (let attempt = 0; attempt < 10 && !askDone; attempt++) {
            await Effect.runPromise(sharing.refresh(name).pipe(Effect.catch(() => Effect.void)))
            if (askDone || adoptedSandbox) return
            const cur = store.get(name)
            if (cur && cur.status === "awake" && cur.instanceId && (cur.instanceId !== prevId || before?.status === "awake")) {
              const inst = await Effect.runPromise(running(cur).pipe(Effect.catch(() => Effect.succeed(null))))
              if (inst) {
                earlySandbox = cur
                earlyInstanceLocal = inst
                break
              }
            }
            if (!askDone) await new Promise((resolve) => setTimeout(resolve, 150))
          }
          if (!earlySandbox || !earlyInstanceLocal || askDone || adoptedSandbox) return
          for (const p of plugins) {
            if (p.kind !== "network" || !p.ready) continue
            try {
              await Promise.resolve(p.ready(wctx(p, earlySandbox, { firstBoot: initialFirstBoot }), handle(earlyInstanceLocal), earlyIntroOpts))
              earlyReadyFor.set(p.id, earlyInstanceLocal.id)
            } catch {
              // Fall back to normal sequential introduce() after `up` completes.
            }
          }
        }
        const onUpStderr = options.unattended
          ? undefined
          : (chunk: string) => {
              if (earlyWork || seenStreamEvents.size > 0 || adoptedSandbox || earlyResolvePromise) return
              stderrPending += chunk
              let nl: number
              while ((nl = stderrPending.indexOf("\n")) >= 0) {
                const line = stderrPending.slice(0, nl).trim()
                stderrPending = stderrPending.slice(nl + 1)
                if (/^sbx(?:ctl)?: /.test(line) && line.replace(/^sbx(?:ctl)?: /, "").startsWith(readyPrefix)) {
                  earlyWork = startEarlyNetwork().catch(() => {})
                  return
                }
              }
            }
        const remoteImageId =
          options.image === undefined
            ? undefined
            : typeof options.image === "string"
              ? options.image
              : yield* buildCustomImage(options.image).pipe(Effect.map((b) => b.imageId))
        const { exit, result } = yield* ask(
          [
            "up", name,
            ...(options.repo ? ["--repo", options.repo] : []),
            ...(options.repos ?? []).flatMap((r) => ["--repo", r]),
            ...(options.branch ? ["--branch", options.branch] : []),
            ...(options.clone ? ["--clone", options.clone] : []),
            ...(options.snapshot !== undefined ? ["--snapshot", options.snapshot] : []),
            ...(options.reserveKey !== undefined ? ["--reserve-key", options.reserveKey] : []),
            ...(options.cpu !== undefined ? ["--cpu", String(options.cpu)] : []),
            ...(options.memoryMiB !== undefined ? ["--memory", String(options.memoryMiB)] : []),
            ...(options.gpu !== undefined ? ["--gpu", options.gpu] : []),
            ...(options.timeoutSeconds !== undefined ? ["--timeout", `${Math.ceil(options.timeoutSeconds)}s`] : []),
            ...(options.idleMinutes !== undefined ? ["--idle-minutes", String(options.idleMinutes)] : []),
            ...(options.workdir !== undefined ? ["--workdir", options.workdir] : []),
            ...(remoteImageId !== undefined ? ["--image-id", remoteImageId] : []),
            ...(options.volumes ?? []).flatMap((vol) => [
              "--volume",
              `${vol.name}:${vol.mountPath}${vol.readOnly ? ":ro" : ""}${vol.subPath ? `:subPath=${vol.subPath}` : ""}`,
            ]),
            ...(options.s3Mounts ?? []).flatMap((m) => [
              "--s3-mount",
              `s3://${m.bucket}${m.key ?? m.prefix ? `/${m.key ?? m.prefix}` : ""}:${m.mountPath}${m.readOnly ? ":ro" : ":rw"}${m.format ? `:format=${m.format}` : ""}${m.secret ? `:secret=${m.secret}` : ""}`,
            ]),
            ...(options.blockNetwork ? ["--block-network"] : []),
            ...(options.egressAllow ?? []).flatMap((e) => ["--egress-allow", e]),
            ...(options.ephemeral ? ["--ephemeral"] : []),
            ...(options.noSnapshot ? ["--no-snapshot"] : []),
            ...(options.ttlSeconds !== undefined ? ["--ttl", `${Math.ceil(options.ttlSeconds)}s`] : []),
            ...Object.entries(options.tags ?? {}).flatMap(([key, value]) => ["--tag", `${key}=${value}`]),
            ...(options.waitSetup ? ["--wait-setup"] : []),
            ...(options.start === false ? ["--no-start"] : []),
          ],
          person,
          onStreamEvent,
          onUpStderr,
          onCreated,
        ).pipe(
          Effect.ensuring(
            Effect.sync(() => {
              askDone = true
            }),
          ),
        )
        if (exit !== 0) return yield* fail(`${profile.name}'s control plane did not bring ${name} up: what it said is above`)
        if (earlyResolvePromise) yield* Effect.promise(() => earlyResolvePromise!)
        if (earlyWork) yield* Effect.promise(() => earlyWork!)
        let firstBoot: boolean
        if (result?.sandbox) {
          if (!mirror!.adopt(result.sandbox)) {
            const clash = store.get(name)
            return yield* fail(clash ? `${name} belongs to profile ${clash.profile}, not ${profile.name}` : `${name} is not among ${profile.name}'s sandboxes after all`)
          }
          firstBoot = result.firstBoot
          recentUp.set(name, { instanceId: result.sandbox.instanceId, ...(result.urls ? { urls: result.urls } : {}) })
        } else {
          // Legacy control plane without structured result frame: fall back to refreshing `_records`.
          yield* sharing.refresh(name)
          firstBoot = initialFirstBoot
        }
        options.onFirstBoot?.(firstBoot)
        const sandbox = store.get(name)
        if (!sandbox || sandbox.profile !== profile.name) return yield* fail(`${name} is not among ${profile.name}'s sandboxes after all`)
        const instance = yield* running(sandbox)
        if (!instance || sandbox.status !== "awake") return yield* fail(`${name} did not stay awake`)
        // Let in to this instance: asked again only after it wakes anew.
        store.local(name, "core").set({ admitted: instance.id })
        const introOpts = { pair: options.pair || firstBoot, open: options.open ?? true }
        const networkOnly = sandbox.kind === "preview" && !options.pair
        if (streamedEvents.length) {
          const pendingStreamEvents: Promise<unknown>[] = [...pendingLiveEvents]
          const flags = { firstBoot, planning: false, unattended: Boolean(options.unattended) }
          for (const ev of streamedEvents) {
            if (dispatchedStreamEvents.has(ev)) continue
            invokeBootEventHooks(sandbox, instance, flags, ev, introOpts, networkOnly, pendingStreamEvents)
          }
          if (pendingStreamEvents.length) yield* Effect.promise(() => Promise.allSettled(pendingStreamEvents))
        } else if (pendingLiveEvents.length) {
          yield* Effect.promise(() => Promise.allSettled(pendingLiveEvents))
        }
        if (options.unattended) return
        const skipReady = new Set<string>()
        for (const [pluginId, instId] of earlyReadyFor) {
          if (instId === instance.id) skipReady.add(pluginId)
        }
        yield* introduce(sandbox, instance, introOpts, firstBoot, networkOnly, skipReady)
        yield* printInfo(sandbox, instance)
      })

    const waking = (name: string, options: UpOptions, internalSystemTags = false) =>
      Effect.gen(function* () {
        let sandbox = store.get(name)
        if (sandbox && !visible(sandbox)) return yield* hiddenFrom(name, sandbox)
        const createdLocally = !sandbox
        // Before anything is made or woken: with these it would have too many.
        const existingTags = tagsOf(sandbox?.plugins.core?.tags)
        const baseTags: Tags = createdLocally ? (settings.tags ?? {}) : existingTags
        let tags: Tags = baseTags
        if (options.tags && Object.keys(options.tags).length) {
          const canEditSystemTags = internalSystemTags || (!envOf("SBX_SANDBOX_CALLER") && (!acting || envOf("SBX_PERSON_ADMIN") === "1"))
          const validated = validateTagUpdates(baseTags, options.tags, [], { canEditSystemTags, maxDepth: settings.maxDepth })
          if (typeof validated === "string") return yield* fail(validated)
          tags = validated
          if (Object.keys(tags).length > MAX_TAGS) return yield* fail(`${name} would have ${Object.keys(tags).length} tags; a sandbox has ${MAX_TAGS} at most`)
        }
        if (options.snapshot !== undefined) {
          if (sandbox) return yield* fail(`${name} already exists; use \`sbx restore ${name} ${options.snapshot}\` or choose a new name`)
          if (provider.name === "exe") {
            return yield* fail(`${provider.name} keeps one disk per sandbox and cannot fork a new sandbox from a snapshot`)
          }
          if (provider.validateRestoreSnapshot) {
            yield* provider.validateRestoreSnapshot(options.snapshot)
          }
        }
        if (options.reserveKey !== undefined && !provider.supportsReserveKey) {
          return yield* fail(`--reserve-key is only supported on providers that hold room ahead of time (nitro), not ${provider.name}`)
        }
        const validatedOverrides = yield* validateSandboxOverrides({
          timeoutSeconds: options.timeoutSeconds,
          idleMinutes: options.idleMinutes,
          workdir: options.workdir,
          blockNetwork: options.blockNetwork,
          egressAllow: options.egressAllow,
          gpu: options.gpu,
        })
        let resolvedStartSpec: ImageSpec | undefined
        const memoizedStartSpec = () =>
          resolvedStartSpec !== undefined
            ? Effect.succeed(resolvedStartSpec)
            : startSpec.pipe(Effect.tap((spec) => Effect.sync(() => { resolvedStartSpec = spec })))
        if (!sandbox) {
          const chosen = options.repo ?? settings.repo
          const repo = chosen ? repoUrl(chosen) : null
          const clash = repoClash(repo, [], options.repos ?? [])
          if (clash) return yield* fail(`${clash}: each repo of a sandbox has a directory of its own`)
          // Fail before creating anything if a plugin can't do its part (e.g. join its tailnet).
          const part = takesPart(options.scratch?.plugin ?? null)
          yield* eachParallel((p) => (part(p) && p.preflight ? lift(p.id, () => p.preflight!(pctx)) : undefined))
          // And if what it would start from can't be used (an image built ahead on another base).
          if (!options.scratch && !options.snapshot && options.image === undefined) yield* memoizedStartSpec()
          if (options.image !== undefined && !canPrebuild) return yield* noImages()
          if (options.s3Mounts?.length && !provider.capabilities.has("mounts.s3")) {
            return yield* fail(`S3 mounts require a provider with capability "mounts.s3", which ${provider.name} lacks`)
          }
          for (const m of options.s3Mounts ?? []) {
            const norm = yield* Effect.try({ try: () => normalizeS3Mount(m), catch: asSbx("s3-mount") })
            yield* Effect.try({ try: () => checkS3Allow(norm, settings.s3Allow, served(), profile.name), catch: asSbx("s3-mount") })
          }
          const initialOverride: ResourceOverride | null =
            options.cpu !== undefined || options.memoryMiB !== undefined || validatedOverrides.gpuOverride !== undefined
              ? {
                  ...(options.cpu !== undefined ? { cpu: options.cpu } : {}),
                  ...(options.memoryMiB !== undefined ? { memoryMiB: options.memoryMiB } : {}),
                  ...(validatedOverrides.gpuOverride !== undefined ? { gpu: validatedOverrides.gpuOverride } : {}),
                }
              : null
          const initialGpuParsed =
            initialOverride?.gpu === null
              ? null
              : initialOverride?.gpu !== undefined
                ? parseGpu(initialOverride.gpu)
                : defaultGpuSpec
          const initialRes: SandboxResources = {
            cpu: initialOverride?.cpu ?? settings.cpu,
            memoryMiB: initialOverride?.memoryMiB ?? settings.memoryMiB,
            ...(initialGpuParsed ? { gpu: initialGpuParsed.gpu, gpuCount: initialGpuParsed.gpuCount } : {}),
          }
          yield* ensureGpuCapability(initialRes)
          sandbox = store.create(
            name,
            profile.name,
            repo,
            options.branch ?? null,
            validatedOverrides.workdir ?? `/work/${repoDirname(repo)}`,
            { owner: options.owner ?? me(), kind: options.kind ?? "dev" },
          )
          const wantEphemeral = options.ephemeral === true
          const wantNoSnapshot = options.noSnapshot ?? wantEphemeral
          const expiresAt = options.ttlSeconds !== undefined ? Math.floor(Date.now() / 1000) + Math.ceil(options.ttlSeconds) : undefined
          const overridesPatch = {
            ...(validatedOverrides.timeoutSeconds !== undefined ? { timeout_seconds: validatedOverrides.timeoutSeconds } : {}),
            ...(validatedOverrides.idleMinutes !== undefined ? { idle_minutes: validatedOverrides.idleMinutes } : {}),
          }
          const egressPatch =
            validatedOverrides.blockNetwork === true
              ? { block_network: true }
              : validatedOverrides.egressAllow !== undefined
                ? { block_network: false, allow: [...validatedOverrides.egressAllow] }
                : undefined
          notes(name).set({
            provider: provider.name,
            ...(initialOverride ? { size: toCoreSize(initialOverride) } : {}),
            resources: toCoreResources(initialRes),
            ...(Object.keys(overridesPatch).length ? { overrides: overridesPatch } : {}),
            ...(egressPatch ? { egress: egressPatch } : {}),
            ...(options.volumes?.length ? { volumes: [...options.volumes] } : {}),
            ...(options.s3Mounts?.length ? { s3_mounts: options.s3Mounts.map((m) => normalizeS3Mount(m)) } : {}),
            ...(wantEphemeral ? { ephemeral: true } : {}),
            ...(wantNoSnapshot ? { no_snapshot: true } : {}),
            ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
            ...(options.repos?.length ? { repos: uniqueRepos(options.repos) } : {}),
            ...(options.clone ? { clone: options.clone } : {}),
            ...(options.scratch ? { scratch: options.scratch.plugin } : {}),
            // Made for a delegator: whose behalf it acts on (core/delegation.ts), for its identity.
            ...((d) => (d ? { delegation: d } : {}))(delegationOfContext(options.requestContext ?? currentSandboxRequestContext())),
          })
          if (options.snapshot !== undefined) {
            store.update(name, { snapshotId: options.snapshot })
            sandbox = store.get(name)!
          }
          say(`created sandbox ${name} in profile ${profile.name}`)
        } else if (sandbox.profile !== profile.name) {
          return yield* fail(`${name} belongs to profile ${sandbox.profile}, not ${profile.name}`)
        } else if (madeElsewhere(sandbox)) {
          return yield* elsewhere(sandbox, madeElsewhere(sandbox)!)
        } else if (options.repo && repoUrl(options.repo) !== sandbox.repo) {
          // Its main repo stays. One more is added after it: what someone who said only that one meant, often.
          const main = sandbox.repo ?? "<its repo>"
          return yield* fail(`${name} already exists for ${main}, and keeps it as its main repo. To add ${options.repo} next to it: \`sbx up ${name} --repo ${main} --repo ${options.repo}\`. For a sandbox of its own, pick another name`)
        } else if (scratchOf(sandbox) && !options.scratch) {
          return yield* fail(`${name} is a throwaway sandbox the ${scratchOf(sandbox)} plugin made, left over from a command that did not finish: remove it with \`sbx rm ${name} --force ${pctx.profile.flags}\``)
        }
        if ((createdLocally && Object.keys(tags).length) || (options.tags && Object.keys(options.tags).length)) notes(name).set({ tags: tagsOf(tags) })
        if (!createdLocally && options.clone !== undefined) notes(name).set({ clone: options.clone })
        // More repos for one that exists: kept with the ones it has, cloned from its next boot on.
        sandbox = store.get(name)!
        const added = uniqueRepos(options.repos ?? []).filter((spec) => !reposOf(sandbox!).includes(spec))
        if (added.length) {
          const clash = repoClash(sandbox.repo, reposOf(sandbox), added)
          if (clash) return yield* fail(`${clash}: each repo of a sandbox has a directory of its own (\`sbx repos ${name} --rm REPO\` takes one away)`)
          notes(name).set({ repos: uniqueRepos([...reposOf(sandbox), ...added]) })
          sandbox = store.get(name)!
          say(`${name} has ${added.length === 1 ? "a repo" : "repos"} added: ${added.join(", ")}`)
        }
        // A scratch sandbox is nobody's: it is in no one's apps, and no way in is printed.
        const unseen = scratchOf(sandbox) !== null
        const part = partOf(sandbox)

        let already = yield* running(sandbox)
        // A sleep cut off after its stop step (killed, or its control plane restarted) leaves the
        // instance running with nothing serving in it. Finish that sleep, then wake it as usual.
        if (already && notes(name).get().stopping === already.id) {
          yield* sleeping(name, "an earlier sleep stopped it and did not finish")
          sandbox = yield* need(name)
          already = null
        }
        if (already) {
          if (validatedOverrides.workdir !== undefined && validatedOverrides.workdir !== sandbox.workdir) {
            return yield* fail(`${name} already uses workdir ${sandbox.workdir}; workdir is set when a sandbox is created`)
          }
          const curOverrides = overridesOf(sandbox)
          if (validatedOverrides.timeoutSeconds !== undefined && validatedOverrides.timeoutSeconds !== curOverrides.timeoutSeconds) {
            return yield* fail(`${name} is already awake: sleep and wake it to change --timeout`)
          }
          if (validatedOverrides.idleMinutes !== undefined && validatedOverrides.idleMinutes !== curOverrides.idleMinutes) {
            return yield* fail(`${name} is already awake: sleep and wake it to change --idle-minutes`)
          }
          const curEgress = egressOverrideOf(sandbox)
          if (
            (validatedOverrides.blockNetwork === true && curEgress?.blockNetwork !== true) ||
            (validatedOverrides.egressAllow !== undefined &&
              JSON.stringify(curEgress?.allow ?? null) !== JSON.stringify(validatedOverrides.egressAllow))
          ) {
            return yield* fail(`${name} is already awake: sleep and wake it to change egress restrictions`)
          }
          if (options.cpu !== undefined || options.memoryMiB !== undefined || validatedOverrides.gpuOverride !== undefined) {
            const cur = runningResourcesOf(sandbox, defaultResources())
            const wantCpu = options.cpu ?? cur.cpu
            const wantMem = options.memoryMiB ?? cur.memoryMiB
            const wantGpu = validatedOverrides.gpuOverride === null ? undefined : (validatedOverrides.gpuOverride ?? formatGpu(cur))
            if (wantCpu !== cur.cpu || wantMem !== cur.memoryMiB || wantGpu !== formatGpu(cur)) {
              return yield* fail(
                `${name} is already awake at ${cur.cpu} CPU / ${cur.memoryMiB} MiB${cur.gpu ? ` / ${formatGpu(cur)}` : ""}: run \`sbx resize ${name}${options.cpu !== undefined ? ` --cpu ${options.cpu}` : ""}${options.memoryMiB !== undefined ? ` --memory ${options.memoryMiB}` : ""}${options.gpu !== undefined ? ` --gpu ${options.gpu}` : ""}\` to resize it`,
              )
            }
          }
          options.onFirstBoot?.(false)
          say(`${name} is already awake`)
          if (unseen) return
          if (added.length) yield* cloneNow(already, added, effectiveCloneOf(sandbox))
          if (options.waitSetup) yield* waitSetup(name, already)
          // Someone else may have woken it: this machine still needs its way in.
          yield* introduce(sandbox, already, { pair: options.pair ?? false, open: options.open ?? true }, false, sandbox.kind === "preview" && !options.pair)
          // On a control plane there is nothing of this machine to say: the person's own says it.
          if (acting) return
          return yield* printInfo(sandbox, already)
        }
        if (sandbox.status === "awake") {
          sandbox = yield* settle(sandbox, 600).pipe(Effect.mapError((e) => fail(`${name}'s instance stopped and the snapshot it left isn't there yet (${e.message}); try again shortly`)))
        }
        if (!createdLocally && validatedOverrides.workdir !== undefined && validatedOverrides.workdir !== sandbox.workdir) {
          return yield* fail(`${name} already uses workdir ${sandbox.workdir}; workdir is set when a sandbox is created`)
        }
        if (!createdLocally) {
          const coreUpdates: Record<string, unknown> = {}
          if (options.cpu !== undefined || options.memoryMiB !== undefined || validatedOverrides.gpuOverride !== undefined) {
            const prevSize = resourceOverrideOf(sandbox)
            const nextSize: ResourceOverride = {
              ...(options.cpu !== undefined ? { cpu: options.cpu } : prevSize?.cpu !== undefined ? { cpu: prevSize.cpu } : {}),
              ...(options.memoryMiB !== undefined ? { memoryMiB: options.memoryMiB } : prevSize?.memoryMiB !== undefined ? { memoryMiB: prevSize.memoryMiB } : {}),
              ...(validatedOverrides.gpuOverride !== undefined ? { gpu: validatedOverrides.gpuOverride } : prevSize?.gpu !== undefined ? { gpu: prevSize.gpu } : {}),
            }
            const gpuParsed =
              nextSize.gpu === null ? null : nextSize.gpu !== undefined ? parseGpu(nextSize.gpu) : defaultGpuSpec
            const nextRes: SandboxResources = {
              cpu: nextSize.cpu ?? settings.cpu,
              memoryMiB: nextSize.memoryMiB ?? settings.memoryMiB,
              ...(gpuParsed ? { gpu: gpuParsed.gpu, gpuCount: gpuParsed.gpuCount } : {}),
            }
            yield* ensureGpuCapability(nextRes)
            coreUpdates.size = toCoreSize(nextSize)
            coreUpdates.resources = toCoreResources(nextRes)
          }
          if (validatedOverrides.timeoutSeconds !== undefined || validatedOverrides.idleMinutes !== undefined) {
            const prev = overridesOf(sandbox)
            coreUpdates.overrides = {
              ...(validatedOverrides.timeoutSeconds !== undefined ? { timeout_seconds: validatedOverrides.timeoutSeconds } : prev.timeoutSeconds !== undefined ? { timeout_seconds: prev.timeoutSeconds } : {}),
              ...(validatedOverrides.idleMinutes !== undefined ? { idle_minutes: validatedOverrides.idleMinutes } : prev.idleMinutes !== undefined ? { idle_minutes: prev.idleMinutes } : {}),
            }
          }
          if (validatedOverrides.blockNetwork === true) {
            coreUpdates.egress = { block_network: true }
          } else if (validatedOverrides.egressAllow !== undefined) {
            coreUpdates.egress = { block_network: false, allow: [...validatedOverrides.egressAllow] }
          }
          if (options.volumes?.length) coreUpdates.volumes = [...options.volumes]
          if (options.s3Mounts?.length) {
            if (!provider.capabilities.has("mounts.s3")) {
              return yield* fail(`S3 mounts require a provider with capability "mounts.s3", which ${provider.name} lacks`)
            }
            const normalized = options.s3Mounts.map((m) => normalizeS3Mount(m))
            for (const m of normalized) {
              yield* Effect.try({ try: () => checkS3Allow(m, settings.s3Allow, served(), profile.name), catch: asSbx("s3-mount") })
            }
            coreUpdates.s3_mounts = normalized
          }
          if (Object.keys(coreUpdates).length) {
            notes(name).set(coreUpdates)
            sandbox = store.get(name)!
          }
        }

        const t0 = Date.now()
        // A profile whose sandboxes start every wake from its image ([sandbox] fresh): this boot
        // is a first one, whatever the last one left. Not for a throwaway sandbox, which has no
        // second boot, and not when a snapshot was asked for by name (`sbx restore`, `sbx up
        // NEW --snapshot ID`).
        const fresh = settings.fresh === true && sandbox.snapshotId !== null && !unseen && !options.resume && options.snapshot === undefined
        const firstBoot = sandbox.snapshotId === null || fresh
        options.onFirstBoot?.(firstBoot)
        const flags = {
          firstBoot,
          planning: false,
          unattended: Boolean(options.unattended),
          skipStart: options.start === false,
          ...(options.requestContext ? { requestContext: options.requestContext } : {}),
        }
        const explicitImageFrom: Effect.Effect<ImageSpec | undefined, SbxError> = !firstBoot
          ? Effect.succeed(undefined)
          : options.scratch?.image
            ? Effect.succeed(options.scratch.image)
            : typeof options.image === "string"
              ? canPrebuild
                ? Effect.succeed({ ...imageSpec(), prebuilt: options.image, steps: [] })
                : Effect.fail(noImages())
              : options.image
                ? buildCustomImage(options.image).pipe(Effect.map((built) => ({ ...imageSpec(), prebuilt: built.imageId, steps: [] })))
                : memoizedStartSpec()
        const from = yield* explicitImageFrom
        const spec = yield* sandboxSpec(sandbox, flags)
        const bootId = randomBytes(6).toString("hex")
        // With the one store of sandbox secrets, the boot its edge's token is for is the sandbox's
        // current one, recorded (and published) before the provider makes the instance: the
        // control plane answers that token only, from the moment the edge starts, and no other.
        if (profile.secretStore) {
          const edgeToken = spec.sidecars.find((side) => side.name === "edge")?.env?.SBX_EDGE_TOKEN
          const edgeBoot = edgeToken ? verifySandboxToken(edgeToken)?.bootId : undefined
          if (edgeBoot) {
            notes(name).set({ [EDGE_BOOT_NOTE]: edgeBoot })
            yield* sharing.flush(name)
          }
        }
        const useStdinBoot = Boolean(provider.supportsStdinBoot)
        say(`${fresh ? "waking" : firstBoot ? "creating" : "waking"} ${name}${fresh ? " from the profile's image" : ""}`)
        const beforeWake = { status: sandbox.status, instanceId: sandbox.instanceId, wokeAt: sandbox.wokeAt }
        if (from?.prebuilt !== undefined && !unseen) {
          const added = orderedSteps(from).map((step) => step.id)
          say(`  from the prebuilt image ${from.prebuilt}${added.length ? `, with ${added.length === 1 ? "the layer" : "the layers"} ${added.join(", ")} it lacks added on top` : ""}`)
        }
        // Pipeline guestBundle assembly (e.g. Tailscale key minting, lazyvim tar) concurrently with
        // provider.create(), which only needs `spec`. Clean up any created instance + brand-new store
        // entry if guestBundle fails or the fiber is interrupted before boot begins.
        const res = effectiveResourcesOf(sandbox, defaultResources())
        yield* ensureGpuCapability(res)
        const gpuSpec = formatGpu(res)
        const bundleDeferred = yield* Deferred.make<GuestBundle, SbxError>()
        let compactPayload: string | undefined
        let createdInstance: ProviderInstance | undefined
        const [bundle, instance] = yield* Effect.all(
          [
            guestBundle(sandbox, flags).pipe(
              Effect.tap((built) => Deferred.succeed(bundleDeferred, built)),
              Effect.tapError((err) => Deferred.fail(bundleDeferred, err)),
              Effect.onInterrupt(() => Deferred.fail(bundleDeferred, fail("request cancelled"))),
            ),
            create(name, {
              name: instanceName(name),
              image: from ? { spec: from } : { snapshot: sandbox.snapshotId! },
              command: useStdinBoot
                ? // Not over a snapshot, whose repo may be gone on purpose, nor where an image has it.
                  bootFromStdin(firstBoot && sandbox.repo && from && from.prebuilt === undefined ? { repo: sandbox.repo, workdir: sandbox.workdir, branch: sandbox.branch, mode: effectiveCloneOf(sandbox) } : undefined)
                : waitThenBoot(bootId),
              spec,
              cpu: res.cpu,
              memoryMiB: res.memoryMiB,
              ...(gpuSpec ? { gpu: gpuSpec } : {}),
              timeoutSeconds: (() => {
                const ov = overridesOf(sandbox)
                const baseSec = ov.timeoutSeconds ?? Math.round(settings.timeoutHours * 3600)
                const exp = sandbox.plugins.core?.expires_at
                if (typeof exp === "number" && exp > 0) {
                  const remaining = Math.ceil(exp - Date.now() / 1000)
                  if (remaining <= 0) {
                    throw fail(`sandbox ${name} TTL has expired; remove it with \`sbx rm ${name}\``)
                  }
                  return Math.min(baseSec, remaining)
                }
                return options.ttlSeconds !== undefined ? Math.min(baseSec, Math.ceil(options.ttlSeconds)) : baseSec
              })(),
              ...(sandbox.plugins.core?.no_snapshot === true ? { noSnapshot: true } : {}),
              ...(sandbox.plugins.core?.ephemeral === true ? { ephemeral: true } : {}),
              ...(settings.region ? { region: settings.region } : {}),
              ...(options.reserveKey ? { reserveKey: options.reserveKey } : {}),
              ...(options.prepared ? { prepared: options.prepared } : {}),
              getCompactBundle: () =>
                promise(
                  Deferred.await(bundleDeferred).pipe(
                    Effect.map((built) => (compactPayload ??= encodeCompactPayload(built.files))),
                  ),
                ),
            }).pipe(Effect.tap((inst) => Effect.sync(() => { createdInstance = inst }))),
          ],
          { concurrency: 2 },
        ).pipe(
          Effect.onExit((exit) =>
            Exit.isSuccess(exit)
              ? Effect.void
              : Effect.gen(function* () {
                  if (createdInstance) {
                    yield* Effect.ignore(firstBoot ? (createdInstance.destroy ?? createdInstance.terminate) : createdInstance.terminate)
                  }
                  if (createdInstance && createdLocally && options.snapshot === undefined) store.delete(name)
                  // A wake that failed: its edge's boot is not the sandbox's.
                  else if (store.get(name)) stopped(name, {})
                }),
          ),
        )
        const wokeAt = Date.now() / 1000
        store.update(name, { instanceId: instance.id, status: "awake", wokeAt })
        notes(name).set({
          resources: toCoreResources(res),
          boot: { id: instance.id, at: wokeAt, ...(options.unattended ? { unattended: true } : {}) },
        })
        if (options.unattended) yield* sharing.flush(name)
        const current = store.get(name)!

        const introOpts = { pair: options.pair || firstBoot, open: options.open ?? true }
        const networkOnly = current.kind === "preview" && !options.pair
        const seenEvents = new Set<string>()
        const pendingEvents: Promise<unknown>[] = []
        let setupDoneStatus: string | undefined
        const dispatchEvent = (ev: string) => {
          if (seenEvents.has(ev)) return
          seenEvents.add(ev)
          if (ev === "setup:none") setupDoneStatus = "none"
          else if (ev === "setup:0") setupDoneStatus = "0"
          options.onBootEvent?.(ev)
          emitControlBootEvent(ev)
          invokeBootEventHooks(current, instance, flags, ev, introOpts, networkOnly, pendingEvents)
        }
        emitControlCreated(current, firstBoot)
        dispatchEvent("created")

        const bootDeadlineMs = Date.now() + BOOT_DEADLINE_SECONDS * 1000
        const remainingBootSeconds = () => Math.max(1, Math.ceil((bootDeadlineMs - Date.now()) / 1000))
        const recordBoot = eachParallelSoft("recording the boot", (p) => (part(p) && p.afterBoot ? lift(p.id, () => p.afterBoot!(wctx(p, current, flags), handle(instance))) : undefined))
        yield* Effect.all(
          [
            Effect.gen(function* () {
              if (instance.streamBoot) {
                let last = ""
                const streamed = yield* instance.streamBoot(
                  instance.bundleDelivered ? "" : encodeBootPayload(bundle.files),
                  (line) => {
                    if (line.startsWith("E:")) {
                      dispatchEvent(line.slice(2))
                    } else if (line.startsWith("P:")) {
                      dispatchEvent(`t3:pair-url:${line.slice(2)}`)
                    } else if (line.startsWith("S:")) {
                      const state = line.slice(2)
                      if (state && state !== last) {
                        say(`  ${state}`)
                        last = state
                      }
                    }
                  },
                  { timeoutSeconds: remainingBootSeconds() },
                )
                if (last === "ready") return
                if (last.startsWith("failed")) {
                  const log = yield* instance.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
                  return yield* fail(`boot ${last}\n${log.stdout}`)
                }
                if (!streamed.eof && !streamed.ok) {
                  return yield* fail(streamed.error ?? "boot failed")
                }
                if (streamed.eof) {
                  if (Date.now() >= bootDeadlineMs) return yield* fail("timed out waiting for the sandbox to boot")
                  yield* waitReady(instance, remainingBootSeconds(), { last, onEvent: dispatchEvent })
                }
              } else if (instance.bundleDelivered) {
                yield* waitReady(instance, remainingBootSeconds(), { onEvent: dispatchEvent })
              } else if (provider.supportsCompactWatch || provider.name === "modal") {
                let uploaded = false
                let last = ""
                const stream = lineStreamer((line) => {
                  if (line === "__SBX_UPLOADED__") {
                    uploaded = true
                  } else if (line.startsWith("E:")) {
                    dispatchEvent(line.slice(2))
                  } else {
                    const state = line.startsWith("S:") ? line.slice(2) : line
                    if (state && state !== last) {
                      say(`  ${state}`)
                      last = state
                    }
                  }
                })
                const put = yield* instance.exec("bash -s", {
                  stdin: uploadCompact(bundle.files, { flag: `/run/sbx/go-${bootId}`, watch: true }),
                  timeoutSeconds: remainingBootSeconds(),
                  onStdout: stream.onStdout,
                })
                stream.flush(put.stdout)
                if (!uploaded && put.code !== 0) return yield* fail(`uploading the boot files failed: ${put.stderr.slice(-400)}`)
                if (last === "ready") return
                if (last.startsWith("failed")) {
                  const log = yield* instance.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
                  return yield* fail(`boot ${last}\n${log.stdout}`)
                }
                if (Date.now() >= bootDeadlineMs) return yield* fail("timed out waiting for the sandbox to boot")
                yield* waitReady(instance, remainingBootSeconds(), { last, onEvent: dispatchEvent })
              } else {
                const put = yield* instance.exec("bash -s", { stdin: uploadScript(bundle.files, { flag: `/run/sbx/go-${bootId}` }), timeoutSeconds: remainingBootSeconds() })
                if (put.code !== 0) return yield* fail(`uploading the boot files failed: ${put.stderr.slice(-400)}`)
                if (Date.now() >= bootDeadlineMs) return yield* fail("timed out waiting for the sandbox to boot")
                yield* waitReady(instance, remainingBootSeconds(), { onEvent: dispatchEvent })
              }
            }),
            instance.awaitSidecars ?? Effect.void,
            // What earlier instances left, while the boot takes its time (within exclusive()).
            // Providers with noExitSnapshotOnTerminate (e.g. Nitro) leave nothing.
            provider.noExitSnapshotOnTerminate ? Effect.void : discardLeftovers(name),
          ],
          { concurrency: "unbounded", discard: true },
        ).pipe(
          Effect.tapError(() =>
            options.unattended
              ? Effect.promise(() => Promise.allSettled(pendingEvents)).pipe(
                  Effect.andThen(
                    Effect.gen(function* () {
                      yield* Effect.ignore(firstBoot ? (instance.destroy ?? instance.terminate) : instance.terminate)
                      const latest = store.get(name)
                      if (latest && latest.instanceId === instance.id) {
                        stopped(name, { status: latest.snapshotId ? "asleep" : "crashed", instanceId: null })
                        clearBoot(name)
                        if (!provider.noExitSnapshotOnTerminate && !firstBoot) {
                          notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), instance.id] })
                        }
                      }
                      say(`boot failed; stopped instance ${instance.id}`)
                    }),
                  ),
                )
              : Effect.promise(() => Promise.allSettled(pendingEvents)).pipe(
                  Effect.andThen(recordBoot),
                  Effect.andThen(
                    Effect.sync(() => {
                      say(
                        `boot failed; instance ${instance.id} left running for inspection (\`sbx logs ${name}\`, \`sbx rm ${name}\`)` +
                          // Nothing ends it by itself there, as a lifetime limit would.
                          (provider.lifetimeLimit === false ? `; on ${provider.name} it stays up, and is paid for, until \`sbx sleep ${name}\` or \`sbx rm ${name}\`` : ""),
                      )
                    }),
                  ),
                ),
          ),
          // Stopped while it boots (Ctrl-C): the new instance goes, and the record is as it was. A
          // sandbox's first instance is all there is of it, so it goes entirely (where stopping
          // only pauses it, as on exe.dev, it would be left behind holding the name).
          Effect.onInterrupt(() =>
            Effect.gen(function* () {
              yield* Effect.ignore(firstBoot ? (instance.destroy ?? instance.terminate) : instance.terminate)
              if (createdLocally && options.snapshot === undefined) store.delete(name)
              else {
                stopped(name, beforeWake)
                clearBoot(name)
              }
            }),
          ),
        )
        clearBoot(name)
        if (pendingEvents.length) yield* Effect.promise(() => Promise.allSettled(pendingEvents))
        yield* recordBoot
        if (notes(name).get().sync === true) notes(name).set({ sync: false })
        say(`${name} ready in ${Math.round((Date.now() - t0) / 1000)}s`)
        const settled = Effect.suspend(() => sharing.flush(name))
        if (unseen) return yield* settled
        if (options.waitSetup) {
          if (setupDoneStatus === "none") {
            say(`waiting for setup scripts on ${name}`)
            say("  no setup script applies")
          } else if (setupDoneStatus === "0") {
            say(`waiting for setup scripts on ${name}`)
            say("  setup scripts succeeded")
          } else {
            yield* waitSetup(name, instance)
          }
        }
        // A preview is for looking at the running app: it is only added to your apps when asked.
        // The network still gives this machine its way in.
        if (options.unattended) return yield* settled
        yield* Effect.all(
          [
            introduce(store.get(name)!, instance, introOpts, firstBoot, networkOnly, undefined, options.requestContext),
            settled,
          ],
          { concurrency: 2, discard: true },
        )
        if (acting) return
        yield* printInfo(store.get(name)!, instance)
      })

    /**
     * A preview: a sandbox for one branch, to look at the running app. Made on first use; after
     * that, each call brings it to the branch's head and starts everything again on that code,
     * which is a sleep and a wake. Whatever was changed in it by hand is put aside with git stash.
     */
    const preview = (name: string, options: { branch: string; head?: string; pr?: number; pair?: boolean; open?: boolean }): Effect.Effect<void, SbxError> =>
      control
        ? Effect.fail(fail(`a preview is made and brought up to date where the profile's credentials are, and ${profile.name}'s control plane does not make them yet: \`sbx up NAME --branch ${options.branch}\` gives you a sandbox on that branch`))
        : !BRANCH_RE.test(options.branch)
        ? Effect.fail(fail(`${JSON.stringify(options.branch)} is not a branch name`))
        : NAME_RE.test(name)
        ? sharing
            .exclusive(
              name,
              "updating",
              Effect.gen(function* () {
                const existing = store.get(name)
                if (existing && existing.profile !== profile.name) return yield* fail(`${name} belongs to profile ${existing.profile}, not ${profile.name}`)
                if (existing && existing.kind !== "preview") return yield* fail(`${name} is a sandbox people work in, not a preview: give the preview another name (--name)`)
                if (existing) {
                  if (yield* running(existing)) yield* sleeping(name, `updating to ${options.branch}`)
                  store.update(name, { branch: options.branch })
                  notes(name).set({ sync: true })
                }
                yield* waking(name, { branch: options.branch, kind: "preview", pair: options.pair ?? false, open: options.open ?? true })
                notes(name).set({ preview: { branch: options.branch, ...(options.pr ? { pr: options.pr } : {}) } })
                // It is up; is it showing what was asked for? Moving the checkout can fail
                // without failing the boot.
                if (options.head) {
                  const sandbox = store.get(name)!
                  const at = (yield* (yield* needAwake(sandbox)).exec(`git -C ${sq(sandbox.workdir)} rev-parse HEAD`)).stdout.trim()
                  if (at !== options.head) {
                    notes(name).set({ sync: true }) // the next boot tries again
                    return yield* fail(
                      `${name} is up, but its checkout is at ${at.slice(0, 7) || "no commit"} and not at the head of ${options.branch} (${options.head.slice(0, 7)}): \`sbx logs ${name}\` says why (look for ${options.branch})`,
                    )
                  }
                }
              }),
            )
            .pipe(Effect.asVoid)
        : Effect.fail(fail("sandbox names are lowercase letters, digits and dashes (max 31)"))

    /** Where a running sandbox is reached: its own address, then each published port. */
    const urls = (name: string, options: { readonly refresh?: boolean } = {}) =>
      Effect.gen(function* () {
        const network = registry.network
        if (control && options.refresh === false && network && network.kind !== "ssh") {
          const cached = recentUp.get(name)
          const current = store.get(name)
          if (cached && cached.urls && (!current || cached.instanceId === current.instanceId)) {
            return [...cached.urls]
          }
        }
        const sandbox = options.refresh === false ? yield* needLocal(name) : yield* need(name)
        if (!network) return [] as Array<{ name: string; url: string }>
        const cached = recentUp.get(name)
        if (options.refresh === false && network.kind !== "ssh" && cached && cached.instanceId === sandbox.instanceId && cached.urls) {
          return [...cached.urls]
        }
        const instance =
          options.refresh === false && network.kind === "ssh"
            ? ({ id: sandbox.instanceId ?? "" } as unknown as ProviderInstance)
            : yield* needAwake(sandbox)
        return yield* Effect.tryPromise({
          try: async () => {
            const found = [{ name: "sandbox", url: await network.url(name, handle(instance)) }]
            for (const port of publishedPorts(settings, sandbox.kind)) if (network.portUrl) found.push({ name: port.name, url: await network.portUrl(name, handle(instance), port) })
            return found
          },
          catch: asSbx("addresses"),
        })
      })

    /** Tell the plugins a sandbox is up on this machine (its way in, pairing, host lists).
     * `networkOnly`: only the network plugin, for a sandbox that isn't added to apps. */
    const introduce = (
      sandbox: Sandbox,
      instance: ProviderInstance,
      options: { pair: boolean; open: boolean },
      firstBoot = false,
      networkOnly = false,
      skipReady?: ReadonlySet<string>,
      requestContext?: Readonly<Record<string, string>>,
    ) =>
      Effect.gen(function* () {
        const takes = (p: SandboxPlugin) => !networkOnly || p.kind === "network"
        // Letting the person in takes the profile's credentials: here, unless a control plane has
        // them (it did this when it was asked to bring the sandbox up).
        if (!control) yield* eachParallelSoft("letting you in", (p) => (takes(p) && p.admit ? lift(p.id, () => p.admit!(wctx(p, sandbox, { firstBoot, ...(requestContext ? { requestContext } : {}) }), handle(instance))) : undefined))
        // Network plugins run first (establishing SSH forwards / TLS certs) before client/tool plugins run in parallel.
        if (!acting) {
          yield* eachParallelSoft("introducing the sandbox", (p) =>
            takes(p) && p.kind === "network" && p.ready && !skipReady?.has(p.id) ? lift(p.id, () => p.ready!(wctx(p, sandbox, { firstBoot }), handle(instance), options)) : undefined,
          )
          yield* eachParallelSoft("introducing the sandbox", (p) =>
            takes(p) && p.kind !== "network" && p.ready && !skipReady?.has(p.id) ? lift(p.id, () => p.ready!(wctx(p, sandbox, { firstBoot }), handle(instance), options)) : undefined,
          )
        }
      })

    const pair = (name: string, options: { open?: boolean } = {}) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        yield* introduce(sandbox, instance, { pair: true, open: options.open ?? true })
      })

    /** `until`: wake again by itself then (epoch seconds), once; a cron line it has stays. */
    const sleep = (name: string, reason = "", until?: number): Effect.Effect<void, SbxError> =>
      sandboxCallerCanManage(name) !== null
        ? Effect.fail(fail(sandboxCallerCanManage(name)!))
        : control
        ? Effect.gen(function* () {
            const at = until === undefined ? [] : ["--until", `${new Date(Math.ceil(until / 60) * 60_000).toISOString().slice(0, 16)}Z`]
            if ((yield* ask(["sleep", name, ...at])).exit !== 0) return yield* fail(`${profile.name}'s control plane did not put ${name} to sleep: what it said is above`)
            yield* sharing.refresh(name)
          })
        : Effect.gen(function* () {
            if (until !== undefined) {
              const had = scheduleOf(notes(name).get().wake)
              yield* schedule(name, { ...(had?.cron ? { cron: had.cron, tz: had.tz ?? "UTC" } : {}), at: until })
            }
            yield* sharing.exclusive(name, "putting to sleep", sleeping(name, reason))
          })

    const sleeping = (name: string, reason: string) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        if (sandbox.plugins.core?.no_snapshot === true) {
          return yield* fail(`${name} was created with --no-snapshot / --ephemeral and cannot be slept; use \`sbx rm ${name}\` instead`)
        }
        const instance = yield* running(sandbox)
        if (!instance) {
          if (sandbox.status === "awake") yield* settle(sandbox, 120)
          else say(`${name} is not running`)
          return
        }
        const t0 = Date.now()
        say(`sleeping ${name}${reason ? ` (${reason})` : ""}`)
        const part = partOf(sandbox)
        if (plugins.some((p) => part(p) && p.beforeSleep)) {
          yield* trackProgress("saving state", (setStep) =>
            eachSoft("before sleep", (p) =>
              part(p) && p.beforeSleep
                ? Effect.sync(() => setStep(p.id)).pipe(
                    Effect.andThen(lift(p.id, () => p.beforeSleep!(wctx(p, sandbox), handle(instance)))),
                  )
                : undefined,
            ),
          )
        }
        const t1 = Date.now()
        let t2 = t1
        yield* sharing.holding(name)
        notes(name).set({ stopping: instance.id })
        yield* sharing.flush(name)
        const taken = yield* finishing(instance.stopAndSnapshot
          ? trackProgress("stopping services and snapshotting filesystem", () => instance.stopAndSnapshot!).pipe(Effect.result)
          : Effect.gen(function* () {
              // Stopping cleanly is best effort. If it can't be confirmed (the connection dropped, e.g.
              // because this machine slept mid-way), the snapshot is still taken: an instance must never
              // be left running with its services half-stopped.
              const stopRes = yield* trackProgress("stopping services", (setStep) => {
                const stream = lineStreamer((line) => {
                  if (line.startsWith("S:")) setStep(line.slice(2) || undefined)
                  else if (line === "stopped") setStep(undefined)
                })
                return instance
                  .exec("[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*", { timeoutSeconds: 180, onStdout: stream.onStdout })
                  .pipe(Effect.catch((e) => Effect.sync(() => (say(`warning: couldn't confirm a clean stop (${e.message}); snapshotting anyway`), null))))
              })
              t2 = Date.now()
              yield* sharing.holding(name)
              const stopConfirmed = stopRes !== null && stopRes.code === 0 && stopRes.stdout.split(/\r?\n/).some((line) => line.trim() === "stopped")
              const snap = stopConfirmed && instance.snapshotSynced ? instance.snapshotSynced : instance.snapshot
              return yield* trackProgress("snapshotting filesystem", () => snap).pipe(Effect.result)
            }))
        if (taken._tag === "Failure") {
          // It may have put itself to sleep in the meantime, which is just as good.
          if (yield* instance.alive.pipe(Effect.catch(() => Effect.succeed(true)))) return yield* taken.failure
          yield* settle(sandbox, 120)
          return
        }
        const snapshot = taken.success
        const t3 = Date.now()
        // Recorded as soon as it exists: if stopping or pruning fails below, the next wake still
        // restores this snapshot and not an older one.
        const older = keep(sandbox, snapshot)
        yield* finishing(trackProgress("stopping instance", () => instance.terminate))
        stopped(name, { status: "asleep", instanceId: null, sleptAt: Date.now() / 1000 })
        notes(name).set({ stopping: undefined })
        clearBoot(name)
        if (!provider.noExitSnapshotOnTerminate) {
          notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), instance.id] })
        }
        yield* prune(name, older)
        const parts = { "before sleep": t1 - t0, stopping: t2 - t1, snapshot: t3 - t2 }
        const detail = Object.entries(parts).filter(([, ms]) => ms >= 3000).map(([k, ms]) => `${k} ${Math.round(ms / 1000)}s`).join(", ")
        say(`${name} asleep (snapshot ${snapshot}, ${Math.round((Date.now() - t0) / 1000)}s${detail ? `: ${detail}` : ""})`)
      })

    const rm = (name: string, options: { keepSnapshot?: boolean; force?: boolean; forget?: boolean; tree?: boolean } = {}): Effect.Effect<void, SbxError> =>
      options.tree
        ? rmTree(name, options).pipe(Effect.asVoid)
        : control
          ? Effect.gen(function* () {
              // As this machine has it now: what it set up for the sandbox goes once the sandbox has.
              const sandbox = yield* need(name)
              const { exit } = yield* ask(["rm", name, ...(options.force ? ["--force"] : []), ...(options.forget ? ["--forget"] : []), ...(options.keepSnapshot ? ["--keep-snapshot"] : [])])
              if (exit !== 0) return yield* fail(`${profile.name}'s control plane did not remove ${name}: what it said is above`)
              yield* eachSoft("cleaning up", (p) => (p.removed ? lift(p.id, () => p.removed!(wctx(p, sandbox))) : undefined))
              store.delete(name)
            })
          : sharing.exclusive(name, "removing", removing(name, options)).pipe(Effect.asVoid)

    const collectTreePostOrder = (rootName: string): ReadonlyArray<Sandbox> => {
      const seen = new Set<string>()
      const ordered: Sandbox[] = []
      const byParent = new Map<string, Sandbox[]>()
      for (const s of store.all()) {
        if (s.profile !== profile.name) continue
        const p = tagsOf(s.plugins.core?.tags)["sbx.parent"]
        if (p) {
          const list = byParent.get(p) ?? []
          list.push(s)
          byParent.set(p, list)
        }
      }
      const visit = (cur: string) => {
        if (seen.has(cur)) return
        seen.add(cur)
        for (const child of byParent.get(cur) ?? []) {
          if (visible(child)) visit(child.name)
        }
        const self = store.get(cur)
        if (self && self.profile === profile.name && visible(self)) ordered.push(self)
      }
      visit(rootName)
      return ordered
    }

    /**
     * A sandbox and its descendants, children first. A child spawned on another of the profile's
     * providers (`spawn --provider`) is that provider's to remove: `elsewhere` removes it there, in
     * its place in the order (the command gives it the other provider's engine); without it, such a
     * child is refused as any command on it here is.
     */
    const rmTree = (
      name: string,
      options: { keepSnapshot?: boolean; force?: boolean; forget?: boolean; elsewhere?: (sandbox: string, provider: string) => Effect.Effect<unknown, SbxError> } = {},
    ): Effect.Effect<ReadonlyArray<string>, SbxError> =>
      control
        ? Effect.gen(function* () {
            const target = yield* need(name)
            yield* sync
            const nodes = collectTreePostOrder(target.name)
            const { exit } = yield* ask(["rm", name, "--tree", ...(options.force ? ["--force"] : []), ...(options.forget ? ["--forget"] : []), ...(options.keepSnapshot ? ["--keep-snapshot"] : [])])
            if (exit !== 0) return yield* fail(`${profile.name}'s control plane did not remove ${name}: what it said is above`)
            for (const s of nodes) {
              yield* eachSoft("cleaning up", (p) => (p.removed ? lift(p.id, () => p.removed!(wctx(p, s))) : undefined))
              store.delete(s.name)
            }
            return nodes.map((s) => s.name)
          })
        : Effect.gen(function* () {
            yield* need(name)
            yield* sync
            const nodes = collectTreePostOrder(name)
            const denied = sandboxCallerCanManage(name)
            if (denied) return yield* fail(denied)
            const removed: string[] = []
            for (const node of nodes) {
              const made = madeElsewhere(node)
              if (made && options.elsewhere) yield* options.elsewhere(node.name, made)
              else yield* sharing.exclusive(node.name, "removing", removing(node.name, options))
              removed.push(node.name)
            }
            return removed
          })

    const children = (parentName: string): Effect.Effect<ReadonlyArray<Sandbox>, SbxError> =>
      Effect.gen(function* () {
        yield* need(parentName)
        yield* sync
        return store.all().filter((s) => s.profile === profile.name && tagsOf(s.plugins.core?.tags)["sbx.parent"] === parentName && visible(s))
      })

    const spawn = (
      parentName: string,
      options: SpawnOptions = {},
    ): Effect.Effect<{ readonly sandbox: Sandbox; readonly parent: string; readonly root: string; readonly depth: number; readonly boardChannel?: string }, SbxError> =>
      Effect.gen(function* () {
        const maxDepth = settings.maxDepth ?? 0
        if (maxDepth <= 0) return yield* fail(`depth_limit_reached: sub-agent spawning is disabled for profile ${profile.name} ([sandbox] max_depth = 0)`)
        const callerRaw = envOf("SBX_SANDBOX_CALLER")
        if (callerRaw) {
          let callerSandbox = ""
          try {
            callerSandbox = String((JSON.parse(callerRaw) as { sandbox?: unknown })?.sandbox ?? "")
          } catch {
            return yield* fail("invalid sandbox caller context")
          }
          if (callerSandbox && callerSandbox !== parentName) {
            return yield* fail(`sandbox ${callerSandbox} may only spawn children under itself, not ${parentName}`)
          }
        }

        const parentKey = `${profile.name}\0${parentName}`
        const slot = yield* reserveSpawnSlot(parentKey, () =>
          Effect.gen(function* () {
            yield* sync
            // The child may be made on another of the profile's providers than its parent's.
            const parent = yield* needAnyProvider(parentName)
            const parentTags = tagsOf(parent.plugins.core?.tags)
            const rawDepth = parentTags["sbx.depth"]
            const parentDepth = rawDepth !== undefined && /^\d+$/.test(rawDepth) ? Math.min(Number(rawDepth), maxDepth) : maxDepth
            if (parentDepth <= 0) return yield* fail(`depth_limit_reached: ${parentName} has reached depth 0 and cannot spawn further children`)
            const maxChildren = settings.maxChildren ?? 4
            const reservedSet = inFlightSpawnChildren.get(parentKey) ?? new Set<string>()
            const allChildNames = new Set<string>(
              store.all().filter((s) => s.profile === profile.name && tagsOf(s.plugins.core?.tags)["sbx.parent"] === parentName).map((s) => s.name),
            )
            for (const name of reservedSet) allChildNames.add(name)
            if (allChildNames.size >= maxChildren) {
              return yield* fail(`child_limit_reached: ${parentName} already has ${allChildNames.size} children (limit ${maxChildren})`)
            }
            const childDepth = parentDepth - 1
            const root = parentTags["sbx.root"] || parentName
            const childName = options.name?.trim() || `${parentName.slice(0, 14).replace(/-+$/, "") || "sbx"}-c${randomBytes(3).toString("hex")}`
            if (!NAME_RE.test(childName)) return yield* fail("sandbox names are lowercase letters, digits and dashes (max 31)")
            if (store.get(childName) || reservedSet.has(childName)) return yield* fail(`sandbox ${childName} already exists`)
            if (!inFlightSpawnChildren.has(parentKey)) inFlightSpawnChildren.set(parentKey, reservedSet)
            reservedSet.add(childName)
            return { parent, childDepth, root, childName }
          }),
        )

        const { parent, childDepth, root, childName } = slot
        const safeUserTags: Record<string, string> = {}
        for (const [k, v] of Object.entries(options.tags ?? {})) {
          if (!RESERVED_SYSTEM_TAGS.has(k)) safeUserTags[k] = v
        }
        const req: SpawnChildRequest = {
          parent: info(parent, false),
          childName,
          childDepth,
          root,
          ...(options.harness ? { harness: options.harness } : {}),
          ...(options.prompt ? { prompt: options.prompt } : {}),
          tags: safeUserTags,
        }
        const spawnBody = Effect.gen(function* () {
          const contributions = yield* each((p) => (p.onSpawnChild ? lift(p.id, () => p.onSpawnChild!(wctx(p, parent), req)) : undefined))
          const pluginTags: Record<string, string> = {}
          const pluginCtx: Record<string, string> = {}
          const extraPrompts: string[] = []
          for (const { value } of contributions) {
            if (!value || typeof value !== "object") continue
            const c = value as SpawnChildContribution
            for (const [k, v] of Object.entries(c.tags ?? {})) {
              if (!RESERVED_SYSTEM_TAGS.has(k)) pluginTags[k] = v
            }
            Object.assign(pluginCtx, c.requestContext ?? {})
            if (typeof c.extraPrompt === "string" && c.extraPrompt.trim()) extraPrompts.push(c.extraPrompt.trim())
          }
          const boardChannel = plugins.some((p) => p.id === "board") ? `tree-${root}` : undefined
          const childTags: Record<string, string> = {
            ...safeUserTags,
            ...pluginTags,
            ...(boardChannel ? { "sbx.board_channel": boardChannel } : {}),
            ...(options.harness ? { harness: options.harness } : {}),
            "sbx.parent": parentName,
            "sbx.root": root,
            "sbx.depth": String(childDepth),
          }
          const fullPrompt = [options.prompt?.trim(), ...extraPrompts].filter(Boolean).join("\n\n") || undefined
          const reqCtx: Record<string, string> = {
            ...(stampContext({ ...(currentSandboxRequestContext() ?? {}), ...pluginCtx }, null) ?? {}),
            ...(fullPrompt ? { prompt: fullPrompt } : {}),
            ...(options.harness ? { harness: options.harness } : {}),
            // A child of a sandbox made for a delegator is made for it too, and only then.
            ...delegationContext(delegationFrom(parent.plugins.core?.delegation)),
          }
          yield* wakeWithOptions(
            childName,
            {
              open: false,
              tags: childTags,
              owner: parent.owner || me(),
              // Given even when empty: a child's context is this, never the request's as it came.
              requestContext: reqCtx,
              ...(options.waitSetup ? { waitSetup: true } : {}),
            },
            true,
          )

          // Best-effort T3 sandbox link from parent -> child when [t3_link] sandboxes = true.
          const t3LinkPlugin = plugins.find((p) => p.id === "t3-link")
          const linkCmd = t3LinkPlugin?.commands?.find((c) => c.name === "t3-link sandbox add" && c.remote)
          if (t3LinkPlugin && linkCmd) {
            yield* Effect.tryPromise({
              try: () => Promise.resolve(linkCmd.run(commandContext(t3LinkPlugin), { values: {}, positionals: [parentName, childName] })),
              catch: asSbx("t3-link"),
            }).pipe(Effect.catch((e) => Effect.sync(() => say(`note: could not link T3 from ${parentName} to ${childName}: ${e.message}`))))
          }

          return { sandbox: store.get(childName)!, parent: parentName, root, depth: childDepth, ...(boardChannel ? { boardChannel } : {}) }
        })

        return yield* spawnBody.pipe(
          Effect.ensuring(
            Effect.sync(() => {
              const set = inFlightSpawnChildren.get(parentKey)
              if (!set) return
              set.delete(childName)
              if (set.size === 0) inFlightSpawnChildren.delete(parentKey)
            }),
          ),
        )
      })

    const removing = (name: string, options: { keepSnapshot?: boolean; force?: boolean; forget?: boolean }) =>
      Effect.gen(function* () {
        const denied = sandboxCallerCanManage(name)
        if (denied) return yield* fail(denied)
        let sandbox = yield* need(name)
        // While the provider can't say whether it runs, only `--forget` takes it off the list: for
        // someone whose account there is gone. Not `--force`, which is also what clean-ups that
        // nobody watches say: one "too many requests" would leave a sandbox running unknown to all.
        const instance = yield* running(sandbox).pipe(
          Effect.catch((e) => {
            if (!options.forget) return Effect.fail(fail(`${e.message}. ${name} is not removed, since it may still run: try again once ${provider.description} answers (\`sbx rm --force --forget ${name}\` takes it off the list anyway, and what runs there stays)`))
            say(`warning: ${e.message}. ${name} is forgotten all the same: what is left of it at ${provider.description} (${sandbox.instanceId}) is yours to remove there`)
            return Effect.succeed(null)
          }),
        )
        // An instance that stopped by itself may have left a snapshot: know about it, to delete it too.
        if (!instance) sandbox = yield* settle(sandbox, 60).pipe(Effect.catch((e) => Effect.sync(() => (say(`warning: ${e.message}`), sandbox))))
        const part = partOf(sandbox)
        if (!options.force) {
          const reasons = yield* each((p) => (part(p) && p.beforeRemove ? lift(p.id, () => p.beforeRemove!(wctx(p, sandbox), instance ? handle(instance) : null)) : undefined))
          const reason = reasons.map((r) => r.value).find((r) => r)
          if (reason) return yield* fail(reason)
        }
        if (instance) {
          yield* eachSoft("before removal", (p) => (part(p) && p.beforeSleep ? lift(p.id, () => p.beforeSleep!(wctx(p, sandbox), handle(instance))) : undefined))
          yield* sharing.holding(name)
          // Where the instance is its own snapshot, stopping it would leave it behind.
          yield* options.keepSnapshot || !instance.destroy ? instance.terminate : instance.destroy
          // Providers that snapshot on terminate leave an exit snapshot to discard.
          // It is there only some seconds after the stop, and nothing here is about it: a control
          // plane, which goes on after this, deletes it then. A command of its own has to wait.
          if (!provider.noExitSnapshotOnTerminate) {
            const discarding = Effect.ignore(provider.discardExitSnapshot(instance.id).pipe(Effect.retry({ times: 40, schedule: Schedule.spaced("500 millis") })))
            if (currentRequestContext()) Effect.runFork(discarding)
            else yield* discarding
          }
        }
        yield* sharing.holding(name)
        if (!options.keepSnapshot) {
          const unused = [...new Set([sandbox.snapshotId, ...sandbox.snapshotHistory])].filter((s): s is string => !!s && !snapshotUsedElsewhere(name, s))
          yield* Effect.forEach(unused, (snapshot) => provider.deleteSnapshot(snapshot).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete snapshot ${snapshot}: ${e.message}`)))), { concurrency: 4, discard: true })
        }
        yield* discardLeftovers(name)
        yield* eachSoft("cleaning up", (p) => (part(p) && p.removed ? lift(p.id, () => p.removed!(wctx(p, sandbox))) : undefined))
        store.delete(name)
        say(`removed ${name}`)
      })

    /** Take a live filesystem snapshot without stopping the sandbox. */
    const snapshot = (name: string): Effect.Effect<{ readonly sandbox: string; readonly snapshotId: string; readonly history: ReadonlyArray<string> }, SbxError> =>
      control
        ? Effect.gen(function* () {
            const res = yield* askJson<{ readonly sandbox: string; readonly snapshotId: string; readonly history: ReadonlyArray<string> }>(["snapshot", name, "--json"])
            yield* sharing.refresh(name)
            return res
          })
        : sharing
            .exclusive(
              name,
              "snapshotting",
              Effect.gen(function* () {
                const sandbox = yield* need(name)
                const instance = yield* needAwake(sandbox)
                if (!provider.capabilities.has("snapshots")) {
                  return yield* fail(`the ${provider.name} provider does not support snapshots`)
                }
                const t0 = Date.now()
                say(`snapshotting ${name}`)
                const snapshotId = yield* trackProgress("snapshotting filesystem", () => instance.snapshot, { announce: false })
                const older = keep(sandbox, snapshotId)
                yield* prune(name, older)
                say(`snapshotted ${name} (${snapshotId}, ${Math.round((Date.now() - t0) / 1000)}s)`)
                return { sandbox: name, snapshotId, history: [...(store.get(name)?.snapshotHistory ?? [])] }
              }),
            )
            .pipe(Effect.map((v) => v!))

    /** Read known snapshots for a sandbox without modifying provider state. */
    const snapshots = (name: string): Effect.Effect<{ readonly sandbox: string; readonly current: string | null; readonly history: ReadonlyArray<string> }, SbxError> =>
      Effect.gen(function* () {
        if (!store.get(name)) yield* sync
        const sandbox = yield* need(name)
        return { sandbox: name, current: sandbox.snapshotId, history: [...sandbox.snapshotHistory] }
      })

    /** Roll a sandbox back to `snapshotId` (default: its current `snapshotId`), terminating any
     * running instance without snapshotting it and waking from the chosen snapshot unless `wake: false`. */
    const restore = (
      name: string,
      options: { readonly snapshotId?: string; readonly wake?: boolean; readonly waitSetup?: boolean } = {},
    ): Effect.Effect<{ readonly sandbox: string; readonly snapshotId: string; readonly status: Sandbox["status"] }, SbxError> =>
      control
        ? Effect.gen(function* () {
            if (options.snapshotId !== undefined && !options.snapshotId.trim()) {
              return yield* fail("snapshot id must not be empty")
            }
            const person: PersonInfo = {}
            const brought = yield* eachParallel((p) =>
              p.bring
                ? lift(p.id, () => p.bring!(pctx)).pipe(
                    Effect.catch((e) =>
                      Effect.sync(() => {
                        say(`warning: what you bring to the sandbox: ${e.message}`)
                        return undefined
                      }),
                    ),
                  )
                : undefined,
            )
            for (const { value } of brought) if (value) Object.assign(person, value)
            const res = yield* askJson<{ readonly snapshotId: string }>(
              [
                "restore", name,
                ...(options.snapshotId !== undefined ? [options.snapshotId] : []),
                ...(options.wake === false ? ["--no-wake"] : []),
                ...(options.waitSetup ? ["--wait-setup"] : []),
                "--json",
              ],
              person,
            )
            yield* sharing.refresh(name)
            const sandbox = store.get(name)
            if (!sandbox || sandbox.profile !== profile.name) return yield* fail(`${name} is not among ${profile.name}'s sandboxes after all`)
            if (options.wake !== false && sandbox.status === "awake") {
              const instance = yield* running(sandbox)
              if (!instance) return yield* fail(`${name} did not stay awake`)
              store.local(name, "core").set({ admitted: instance.id })
              yield* introduce(sandbox, instance, { pair: false, open: false }, false, sandbox.kind === "preview")
            }
            return { sandbox: name, snapshotId: res.snapshotId, status: sandbox.status }
          })
        : sharing
            .exclusive(
              name,
              "restoring",
              Effect.gen(function* () {
                if (options.snapshotId !== undefined && !options.snapshotId.trim()) {
                  return yield* fail("snapshot id must not be empty")
                }
                let sandbox = yield* need(name)
                if (provider.name === "exe") {
                  return yield* fail(`${provider.name} keeps one disk per sandbox and cannot roll back to an earlier filesystem snapshot`)
                }
                const target = options.snapshotId ?? sandbox.snapshotId
                if (!target) return yield* fail(`${name} has no snapshot to restore`)
                // Validate target snapshot BEFORE stopping or modifying any running instance.
                if (provider.validateRestoreSnapshot) {
                  yield* provider.validateRestoreSnapshot(target)
                }
                const invalidateS3Link = () => {
                  // Invalidate s3 link-state fast-path after snapshot rollback so it re-verifies the guest.
                  if (store.plugin(name, "s3").get().relayUrl !== undefined) {
                    store.plugin(name, "s3").set({ relayUrl: null })
                  }
                }
                const instance = yield* running(sandbox)
                if (instance) {
                  if (instance.destroy) {
                    return yield* fail(`${provider.name} keeps one disk per sandbox and cannot roll back to an earlier filesystem snapshot`)
                  }
                  const part = partOf(sandbox)
                  yield* eachSoft("before sleep", (p) => (part(p) && p.beforeSleep ? lift(p.id, () => p.beforeSleep!(wctx(p, sandbox), handle(instance))) : undefined))
                  yield* sharing.holding(name)
                  let rollbackFailed = false
                  if (options.wake !== false && instance.rollbackInPlace) {
                    const flags = { firstBoot: false, planning: false, unattended: false, skipStart: true }
                    const spec = yield* sandboxSpec(sandbox, flags)
                    let compactPayload: string | undefined
                    const getCompactBundle = () =>
                      promise(
                        Effect.gen(function* () {
                          if (compactPayload !== undefined) return compactPayload
                          const built = yield* guestBundle(sandbox, flags)
                          compactPayload = encodeCompactPayload(built.files)
                          return compactPayload
                        }),
                      )
                    const introOpts = { pair: false, open: false }
                    const networkOnly = sandbox.kind === "preview"
                    const seenEvents = new Set<string>()
                    const pendingRollbackEvents: Array<Promise<unknown>> = []
                    const dispatchEvent = (ev: string) => {
                      if (seenEvents.has(ev)) return
                      seenEvents.add(ev)
                      emitControlBootEvent(ev)
                      invokeBootEventHooks(sandbox, instance, flags, ev, introOpts, networkOnly, pendingRollbackEvents)
                    }
                    let lastState = ""
                    const onEvent = (ev: string) => {
                      if (ev.startsWith("E:")) {
                        dispatchEvent(ev.slice(2))
                      } else if (ev.startsWith("P:")) {
                        dispatchEvent(`t3:pair-url:${ev.slice(2)}`)
                      } else if (ev.startsWith("S:")) {
                        const state = ev.slice(2)
                        if (state && state !== lastState) {
                          say(`  ${state}`)
                          lastState = state
                        }
                      } else if (ev) {
                        dispatchEvent(ev)
                      }
                    }
                    const rolled = yield* instance
                      .rollbackInPlace({ snapshotId: target, spec, getCompactBundle, onEvent })
                      .pipe(Effect.result)
                    if (rolled._tag === "Success" && rolled.success?.restored) {
                      sandbox = store.get(name)!
                      recordRestoredSnapshot(sandbox, target, {
                        status: "awake",
                        instanceId: instance.id,
                        wokeAt: Date.now() / 1000,
                      })
                      clearBoot(name)
                      invalidateS3Link()
                      const current = store.get(name)!
                      if (pendingRollbackEvents.length) yield* Effect.promise(() => Promise.allSettled(pendingRollbackEvents))
                      yield* eachParallelSoft("recording the boot", (p) =>
                        part(p) && p.afterBoot ? lift(p.id, () => p.afterBoot!(wctx(p, current, flags), handle(instance))) : undefined,
                      )
                      if (options.waitSetup) yield* waitSetup(name, instance)
                      yield* Effect.all(
                        [
                          introduce(store.get(name)!, instance, introOpts, false, networkOnly),
                          sharing.flush(name),
                        ],
                        { concurrency: 2, discard: true },
                      )
                      say(`restored ${name} to snapshot ${target}`)
                      return { sandbox: name, snapshotId: target, status: store.get(name)!.status }
                    }
                    if (rolled._tag === "Failure") {
                      rollbackFailed = true
                      say(`in-pod rollback failed (${rolled.failure.message}); falling back to recreating ${name}`)
                    }
                  }
                  if (rollbackFailed) {
                    yield* instance.terminate.pipe(
                      Effect.catch((e) => Effect.sync(() => say(`warning: could not stop ${name} cleanly (${e.message})`))),
                    )
                  } else {
                    yield* instance.terminate
                  }
                  if (!provider.noExitSnapshotOnTerminate) {
                    notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), instance.id] })
                  }
                  stopped(name, { status: "asleep", instanceId: null, sleptAt: Date.now() / 1000 })
                  clearBoot(name)
                } else if (sandbox.status === "awake") {
                  if (sandbox.instanceId && !provider.noExitSnapshotOnTerminate) {
                    notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), sandbox.instanceId] })
                  }
                  stopped(name, { status: "asleep", instanceId: null })
                  clearBoot(name)
                }
                sandbox = store.get(name)!
                recordRestoredSnapshot(sandbox, target)
                invalidateS3Link()
                say(`restored ${name} to snapshot ${target}`)
                if (options.wake !== false) {
                  // As the snapshot left it: the profile's start command is not run again over it.
                  yield* waking(name, { open: false, pair: false, resume: true, start: false, ...(options.waitSetup ? { waitSetup: true } : {}) })
                } else {
                  yield* sharing.flush(name)
                }
                return { sandbox: name, snapshotId: target, status: store.get(name)!.status }
              }),
            )
            .pipe(Effect.map((v) => v!))

    /** Change a sandbox's CPU/memory/GPU: stages compute while awake, then snapshots, sleeps, and wakes in the new sandbox. */
    const resize = (name: string, options: ResizeOptions = {}): Effect.Effect<ResizeResult, SbxError> =>
      Effect.gen(function* () {
        if (options.reset && (options.cpu !== undefined || options.memoryMiB !== undefined || options.gpu !== undefined)) {
          return yield* fail(`--reset returns ${name} to its profile's default size; leave out --cpu, --memory, and --gpu with it`)
        }
        if (!options.reset && options.cpu === undefined && options.memoryMiB === undefined && options.gpu === undefined) {
          return yield* fail(`give --cpu, --memory, --gpu, or --reset to change ${name}'s size`)
        }
        const parsedCpu = options.cpu !== undefined ? yield* Effect.try({ try: () => parseCpu(options.cpu!), catch: asSbx("cpu") }) : undefined
        const parsedMem = options.memoryMiB !== undefined ? yield* Effect.try({ try: () => parseMemoryMiB(options.memoryMiB!), catch: asSbx("memory") }) : undefined
        if (options.gpu !== undefined && isLocked("sandbox.gpu", lockedRules)) {
          return yield* fail(`profile ${profile.name} locks sandbox.gpu; resizing GPU is not allowed`)
        }
        const parsedGpuOpt = options.gpu !== undefined ? yield* Effect.try({ try: () => parseGpu(options.gpu!), catch: asSbx("gpu") }) : undefined
        const gpuOverride: string | null | undefined =
          options.gpu !== undefined ? (parsedGpuOpt ? formatGpu(parsedGpuOpt)! : null) : undefined
        if (gpuOverride && !provider.capabilities.has("gpu")) {
          const hasModal = providersOf(profile).some((p) => p.name === "modal")
          return yield* fail(
            `the ${provider.name} provider does not support GPUs (${gpuOverride})${hasModal ? "; try --provider modal" : ""}`,
          )
        }
        const callerRaw = envOf("SBX_SANDBOX_CALLER")
        if (callerRaw) {
          if (settings.selfResize !== true) {
            return yield* fail(`resizing from inside a sandbox is disabled for profile ${profile.name} ([sandbox] self_resize = false)`)
          }
          let callerSandbox = ""
          try {
            callerSandbox = String((JSON.parse(callerRaw) as { sandbox?: unknown })?.sandbox ?? "")
          } catch {
            return yield* fail("invalid sandbox caller context")
          }
          if (!callerSandbox || callerSandbox !== name) {
            return yield* fail(`sandbox ${callerSandbox || "(unknown)"} may only resize itself, not ${name}`)
          }
        }

        if (control) {
          const person: PersonInfo = {}
          const brought = yield* eachParallel((p) =>
            p.bring
              ? lift(p.id, () => p.bring!(pctx)).pipe(
                  Effect.catch((e) =>
                    Effect.sync(() => {
                      say(`warning: what you bring to the sandbox: ${e.message}`)
                      return undefined
                    }),
                  ),
                )
              : undefined,
          )
          for (const { value } of brought) if (value) Object.assign(person, value)
          const wasAwake = store.get(name)?.status === "awake"
          const res = yield* askStreamJson<{
            readonly changed: boolean
            readonly before: SandboxResources
            readonly resources: SandboxResources
            readonly snapshotId: string | null
          }>(
            [
              "resize",
              name,
              ...(options.reset ? ["--reset"] : []),
              ...(parsedCpu !== undefined ? ["--cpu", String(parsedCpu)] : []),
              ...(parsedMem !== undefined ? ["--memory", String(parsedMem)] : []),
              ...(options.gpu !== undefined ? ["--gpu", options.gpu] : []),
              ...(options.wake === false ? ["--no-wake"] : []),
              ...(options.waitSetup ? ["--wait-setup"] : []),
              "--no-open",
              "--json",
            ],
            person,
          )
          yield* sharing.refresh(name)
          const sandbox = store.get(name)
          if (!sandbox || sandbox.profile !== profile.name) return yield* fail(`${name} is not among ${profile.name}'s sandboxes after all`)
          if (options.wake !== false && sandbox.status === "awake" && (res.changed || !wasAwake)) {
            const instance = yield* running(sandbox)
            if (!instance) return yield* fail(`${name} did not stay awake`)
            store.local(name, "core").set({ admitted: instance.id })
            yield* introduce(sandbox, instance, { pair: false, open: options.open ?? true }, false, sandbox.kind === "preview")
            if (!acting) yield* printInfo(sandbox, instance)
          }
          return {
            sandbox: name,
            changed: res.changed,
            before: res.before,
            resources: res.resources,
            snapshotId: res.snapshotId,
            status: sandbox.status,
          }
        }

        return yield* sharing
          .exclusive(
            name,
            "resizing",
            Effect.gen(function* () {
              let sandbox = yield* need(name)
              let instance = yield* running(sandbox)
              if (instance && notes(name).get().stopping === instance.id) {
                yield* sleeping(name, "an earlier sleep stopped it and did not finish")
                sandbox = yield* need(name)
                instance = null
              }
              const defaults = defaultResources()
              const prevOverride = resourceOverrideOf(sandbox)
              const nextOverride: ResourceOverride | null = options.reset
                ? null
                : {
                    ...(parsedCpu !== undefined ? { cpu: parsedCpu } : prevOverride?.cpu !== undefined ? { cpu: prevOverride.cpu } : {}),
                    ...(parsedMem !== undefined ? { memoryMiB: parsedMem } : prevOverride?.memoryMiB !== undefined ? { memoryMiB: prevOverride.memoryMiB } : {}),
                    ...(gpuOverride !== undefined ? { gpu: gpuOverride } : prevOverride?.gpu !== undefined ? { gpu: prevOverride.gpu } : {}),
                  }
              const targetGpuParsed =
                nextOverride?.gpu === null
                  ? null
                  : nextOverride?.gpu !== undefined
                    ? parseGpu(nextOverride.gpu)
                    : defaultGpuSpec
              const target: SandboxResources = {
                cpu: nextOverride?.cpu ?? defaults.cpu,
                memoryMiB: nextOverride?.memoryMiB ?? defaults.memoryMiB,
                ...(targetGpuParsed ? { gpu: targetGpuParsed.gpu, gpuCount: targetGpuParsed.gpuCount } : {}),
              }
              yield* ensureGpuCapability(target)
              const before: SandboxResources = instance ? runningResourcesOf(sandbox, defaults) : effectiveResourcesOf(sandbox, defaults)
              const changed =
                before.cpu !== target.cpu ||
                before.memoryMiB !== target.memoryMiB ||
                before.gpu !== target.gpu ||
                (before.gpuCount ?? 0) !== (target.gpuCount ?? 0)
              const persistSize = () => {
                notes(name).set({
                  size: toCoreSize(nextOverride),
                  resources: toCoreResources(target),
                })
              }

              // Case 1: Already awake at the target size.
              if (instance && !changed) {
                persistSize()
                yield* sharing.flush(name)
                say(`${name} is already ${target.cpu} CPU, ${target.memoryMiB} MiB`)
                return {
                  sandbox: name,
                  changed: false,
                  before,
                  resources: target,
                  snapshotId: sandbox.snapshotId,
                  status: sandbox.status,
                }
              }

              // Case 2: Not currently awake (asleep, new, or crashed).
              if (!instance) {
                if (sandbox.status === "awake") sandbox = yield* settle(sandbox, 120)
                persistSize()
                yield* sharing.flush(name)
                if (options.wake !== false) {
                  say(
                    changed
                      ? `resizing ${name}: ${before.cpu} CPU / ${before.memoryMiB} MiB → ${target.cpu} CPU / ${target.memoryMiB} MiB`
                      : `waking ${name} (already ${target.cpu} CPU / ${target.memoryMiB} MiB)`,
                  )
                  yield* waking(name, {
                    open: options.open ?? true,
                    pair: false,
                    resume: true,
                    ...(sandbox.snapshotId !== null ? { start: false } : {}),
                    ...(options.waitSetup ? { waitSetup: true } : {}),
                  })
                } else {
                  say(`resized ${name} to ${target.cpu} CPU, ${target.memoryMiB} MiB (applies on next wake)`)
                }
                const after = store.get(name)!
                return {
                  sandbox: name,
                  changed,
                  before,
                  resources: target,
                  snapshotId: after.snapshotId,
                  status: after.status,
                }
              }

              // Case 3: Awake and changing size.
              if (!provider.capabilities.has("snapshots")) {
                return yield* fail(`the ${provider.name} provider does not support snapshots, which resizing an awake sandbox needs`)
              }
              say(`resizing ${name}: ${before.cpu} CPU / ${before.memoryMiB} MiB → ${target.cpu} CPU / ${target.memoryMiB} MiB`)
              if (options.wake === false) {
                yield* sleeping(name, `resizing to ${target.cpu} CPU, ${target.memoryMiB} MiB`)
                persistSize()
                yield* sharing.flush(name)
                const after = store.get(name)!
                return {
                  sandbox: name,
                  changed: true,
                  before,
                  resources: target,
                  snapshotId: after.snapshotId,
                  status: after.status,
                }
              }

              // Pre-stage as much as possible while the old instance is still running.
              const wakeFlags = { firstBoot: false, planning: false, unattended: false, skipStart: true }
              const spec = yield* sandboxSpec(sandbox, wakeFlags)
              yield* sharing.holding(name)
              const targetGpu = formatGpu(target)
              const prepared = provider.prepare
                ? yield* provider.prepare(
                    {
                      name: instanceName(name),
                      currentInstanceId: instance.id,
                      ...(sandbox.snapshotId ? { baseSnapshotId: sandbox.snapshotId } : {}),
                      spec,
                      cpu: target.cpu,
                      memoryMiB: target.memoryMiB,
                      timeoutSeconds: overridesOf(sandbox).timeoutSeconds ?? Math.round(settings.timeoutHours * 3600),
                      ...(targetGpu ? { gpu: targetGpu } : {}),
                      ...(settings.region ? { region: settings.region } : {}),
                    },
                    { announceBuild: say },
                  )
                : null

              yield* Effect.gen(function* () {
                yield* sharing.holding(name)
                yield* sleeping(name, `resizing to ${target.cpu} CPU, ${target.memoryMiB} MiB`)
                const slept = store.get(name)!
                if (!slept.snapshotId) {
                  return yield* fail(`${name} went to sleep without leaving a snapshot to wake in the resized sandbox`)
                }
                persistSize()
                yield* sharing.flush(name)
                yield* waking(name, {
                  open: options.open ?? true,
                  pair: false,
                  resume: true,
                  start: false,
                  ...(options.waitSetup ? { waitSetup: true } : {}),
                  ...(prepared ? { prepared } : {}),
                })
              }).pipe(Effect.ensuring(prepared ? prepared.release : Effect.void))

              const after = store.get(name)!
              return {
                sandbox: name,
                changed: true,
                before,
                resources: target,
                snapshotId: after.snapshotId,
                status: after.status,
              }
            }),
          )
          .pipe(Effect.map((v) => v!))
      })

    /** Upload the current setup scripts to a running sandbox and run them now. */
    const runSetup = (name: string): Effect.Effect<{ readonly code: number; readonly log: string }, SbxError> =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        const files = setupFiles(pctx, info(sandbox, false))
        yield* instance.exec("rm -rf /run/sbx/setup /run/sbx/run-setup.sh")
        const put = yield* instance.exec("bash -s", { stdin: uploadScript(new Map(files.map((f) => [f.path, { content: f.content, mode: f.mode ?? "600" }]))) })
        if (put.code !== 0) return yield* fail(`uploading the setup scripts failed: ${put.stderr.slice(-400)}`)
        const result = yield* instance.exec("/run/sbx/run-setup.sh", { timeoutSeconds: 1800 })
        if (result.stdout.trimEnd().endsWith("sbx-setup: nothing to run")) {
          const repo = info(sandbox, false).repos[0] ?? "<repo>"
          const own = ownSetup ? `commit one to the repo as .sbxctl/setup.sh, or ` : ""
          return yield* fail(`no setup script applies to ${name}: ${own}create your own ${profile.dir}/setup.sh (every sandbox) or ${profile.dir}/repos/${repo}/setup.sh (that repo)`)
        }
        const log = yield* instance.exec(`awk '/^===== sbx setup/{buf=""} {buf=buf $0 "\\n"} END{printf "%s", buf}' /var/log/sbx-setup.log`)
        say(`setup on ${name} ${result.code === 0 ? "succeeded" : `failed (exit ${result.code})`}; full log: /var/log/sbx-setup.log`)
        return { code: result.code, log: log.stdout.trimEnd() }
      })

    const setup = (name: string) =>
      Effect.gen(function* () {
        const res = yield* runSetup(name)
        console.log(res.log)
        return res.code
      })

    /** Upload the current welcome script and plugin helpers to a running sandbox and run them now. */
    const runWelcome = (
      name: string,
      options: { readonly reset?: boolean } = {},
    ): Effect.Effect<{ readonly code: number; readonly log: string; readonly source: string; readonly starter: string; readonly reset: boolean }, SbxError> =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        const { files: baseFiles, resolved } = welcomeFiles(pctx)
        const part = partOf(sandbox)
        const helperFiles: Array<{ path: string; content: string; mode?: string }> = []
        const parts = yield* eachParallelRaw((p) => (part(p) && p.id !== "welcome" && p.guest ? () => p.guest!(wctx(p, sandbox, { firstBoot: false, planning: true })) : undefined))
        for (const { value } of parts) {
          for (const f of ((value as GuestContribution | undefined)?.files ?? [])) {
            if (f.path.startsWith("/run/sbx/welcome.d/")) helperFiles.push(f)
          }
        }
        const allFiles = [...baseFiles, ...helperFiles]
        yield* instance.exec("rm -rf /run/sbx/welcome /run/sbx/welcome-lib.sh /run/sbx/run-welcome.sh /run/sbx/welcome.d")
        const put = yield* instance.exec("bash -s", {
          stdin: uploadScript(new Map(allFiles.map((f) => [f.path, { content: f.content, mode: f.mode ?? "600" }]))),
        })
        if (put.code !== 0) return yield* fail(`uploading the welcome scripts failed: ${put.stderr.slice(-400)}`)
        const sourceLabel =
          resolved.source === "script"
            ? "custom script (welcome.script)"
            : resolved.source === "file"
              ? "profile welcome.sh"
              : `starter (${resolved.starter})`
        const envArgs = [
          `SBX_WELCOME_PROMPT=${sq(settings.welcome.prompt)}`,
          `SBX_WELCOME_STARTER=${sq(resolved.starter)}`,
          `SBX_WELCOME_SOURCE=${sq(sourceLabel)}`,
          ...(registry.editor ? [`SBX_EDITOR_LABEL=${sq(registry.editor.label)}`, `SBX_EDITOR_COMMAND=${sq(registry.editor.command)}`] : []),
        ].join(" ")
        const flag = options.reset ? "--reset" : "--force"
        const result = yield* instance.exec(`${envArgs} /run/sbx/run-welcome.sh ${flag}`, { timeoutSeconds: 180 })
        const log = yield* instance.exec(`awk '/^===== sbx welcome/{buf=""} {buf=buf $0 "\\n"} END{printf "%s", buf}' /var/log/sbx-welcome.log`)
        say(`welcome on ${name} ${result.code === 0 ? "succeeded" : `failed (exit ${result.code})`}; full log: /var/log/sbx-welcome.log`)
        return { code: result.code, log: log.stdout.trimEnd(), source: resolved.source, starter: resolved.starter, reset: options.reset === true }
      })

    const readLogs = (name: string, lines: number): Effect.Effect<string, SbxError> =>
      Effect.gen(function* () {
        const instance = yield* needAwake(yield* need(name))
        const n = Math.max(1, Math.floor(lines))
        const out = yield* instance.exec(
          `tail -n ${n} /var/log/sbx-boot.log; echo '--- t3'; tail -n ${n} /var/log/t3.log 2>/dev/null; echo '--- tailscaled'; tail -n 20 /var/log/tailscaled.log 2>/dev/null; echo '--- sleep'; tail -n 20 /var/log/sbx-sleep.log 2>/dev/null`,
        )
        return out.stdout
      })

    const logs = (name: string, lines: number) =>
      Effect.gen(function* () {
        console.log(yield* readLogs(name, lines))
      })

    const exec = (name: string, command: string, options: ExecOptions = {}): Effect.Effect<ExecResult, SbxError> =>
      Effect.gen(function* () {
        const denied = sandboxCallerCanManage(name)
        if (denied) return yield* fail(denied)
        const env = yield* Effect.try({ try: () => validateExecEnv(options.env), catch: asSbx("env") })
        const user = yield* Effect.try({ try: () => validateExecUser(options.user), catch: asSbx("user") })
        const sandbox = yield* need(name)
        const full = options.cwd !== undefined ? `cd ${sq(options.cwd)} || exit $?\n${command}` : command
        let streamed = false
        const execOpts = {
          timeoutSeconds: options.timeoutSeconds ?? 600,
          ...(options.stdin !== undefined ? { stdin: options.stdin } : {}),
          ...(env !== undefined ? { env } : {}),
          ...(user !== undefined ? { user } : {}),
          ...(options.onStdout
            ? {
                onStdout: (chunk: string) => {
                  if (chunk) streamed = true
                  options.onStdout!(chunk)
                },
                ...(options.onlyStream ? { onlyStream: true } : {}),
              }
            : {}),
        }
        const direct =
          sandbox.status === "awake" && sandbox.instanceId && provider.directExec
            ? yield* provider.directExec(sandbox.instanceId, full, { ...execOpts, onStarted: () => { streamed = true } }).pipe(
                Effect.catch((e) => (streamed ? Effect.fail(e) : Effect.succeed(null))),
              )
            : null
        return direct ?? (yield* (yield* needAwake(sandbox)).exec(full, execOpts))
      })

    const run = (name: string, command: string, options: RunOptions = {}) =>
      Effect.gen(function* () {
        let streamed = false
        const out = yield* exec(name, command, {
          ...options,
          onlyStream: true,
          onStdout: (chunk) => {
            if (!chunk) return
            streamed = true
            process.stdout.write(chunk)
          },
        })
        if (!streamed && out.stdout) process.stdout.write(out.stdout)
        process.stderr.write(out.stderr)
        return out.code
      })

    /** What runs in an awake sandbox right now (core/inspect.ts). Changes nothing in it. */
    const inspect = (name: string) =>
      Effect.gen(function* () {
        const instance = yield* needAwake(yield* need(name))
        const out = yield* instance.exec(INSPECT_SCRIPT, { timeoutSeconds: INSPECT_SECONDS })
        return yield* Effect.try({ try: () => parseInspect(out.stdout), catch: (cause) => fail(`${name}: ${cause instanceof Error ? cause.message : String(cause)}`, cause) })
      })

    /**
     * The ones of these that a look doesn't find running, without their locks: held for as long as
     * looking at all of them takes, those would keep others from their sandboxes. Nothing is decided
     * here: `check` looks at these again, with the lock. One there is no answer about is left out.
     */
    const notSeenRunning = (awake: ReadonlyArray<Sandbox>): Effect.Effect<ReadonlyArray<Sandbox>> =>
      Effect.filter(
        awake,
        (sandbox) =>
          running(sandbox).pipe(
            Effect.timeoutOrElse({ duration: `${LOOK_SECONDS} seconds`, orElse: () => Effect.fail(fail(`${provider.description} did not answer within ${LOOK_SECONDS}s`)) }),
            Effect.map((instance) => !instance),
            Effect.catch((e) => Effect.sync(() => (say(`${sandbox.name}: ${e.message}`), false))),
          ),
        { concurrency: 8 },
      )

    /**
     * For the profile's sandboxes recorded as awake: record the ones whose instance has stopped
     * (put itself to sleep, reached the lifetime limit, crashed) as asleep. One whose snapshot is
     * still being written stays awake until the next look.
     */
    const openFileWrite = (name: string, filePath: string, options: FileWriteOptions = {}): Effect.Effect<FileWriteStream, SbxError> =>
      Effect.gen(function* () {
        const denied = sandboxCallerCanManage(name)
        if (denied) return yield* fail(denied)
        const user = yield* Effect.try({ try: () => validateExecUser(options.user), catch: asSbx("user") })
        if (options.mode !== undefined && !/^[0-7]{3,4}$/.test(options.mode)) {
          return yield* fail(`mode must be octal like "644" or "0755", not ${JSON.stringify(options.mode)}`)
        }
        const sandbox = yield* need(name)
        const inst = yield* needAwake(sandbox)
        if (inst.openFileWrite) {
          const native = yield* inst.openFileWrite(filePath, { ...options, ...(user ? { user } : {}) }).pipe(
            Effect.catch((err) => (err.message.includes("does not support streaming /v1/files") ? Effect.succeed(null) : Effect.fail(err))),
          )
          if (native) return native
        }
        // Bounded-memory fallback via chunked temp-file append + atomic rename.
        const mkdir = options.mkdir ?? true
        const tmp = `${filePath}.sbx-tmp-${randomBytes(6).toString("hex")}`
        const timeoutSeconds = options.timeoutSeconds ?? 120
        const initScript = `p=${sq(filePath)}; t=${sq(tmp)}; ${mkdir ? `mkdir -p "$(dirname "$p")" && ` : ""}: > "$t"`
        const initRes = yield* inst.exec(initScript, { timeoutSeconds, ...(user ? { user } : {}) })
        if (initRes.code !== 0) return yield* fail(`opening ${filePath} in ${name}: ${(initRes.stderr || initRes.stdout).trim() || `exit ${initRes.code}`}`)
        let size = 0
        let closed = false
        return {
          write: async (chunk: Uint8Array) => {
            if (closed) throw fail("file write stream is closed")
            size += chunk.byteLength
            const maxChunk = 192 * 1024
            for (let off = 0; off < chunk.byteLength; off += maxChunk) {
              const b64 = Buffer.from(chunk.subarray(off, Math.min(off + maxChunk, chunk.byteLength))).toString("base64")
              const r = await Effect.runPromise(inst.exec(`base64 -d >> ${sq(tmp)}`, { stdin: b64, timeoutSeconds, ...(user ? { user } : {}) }))
              if (r.code !== 0) throw fail(`writing ${filePath} in ${name}: ${(r.stderr || r.stdout).trim() || `exit ${r.code}`}`)
            }
          },
          close: async () => {
            if (closed) return { size }
            closed = true
            const chmodStep = options.mode ? `chmod ${options.mode} ${sq(tmp)} && ` : ""
            const r = await Effect.runPromise(inst.exec(`${chmodStep}mv -f ${sq(tmp)} ${sq(filePath)}`, { timeoutSeconds, ...(user ? { user } : {}) }))
            if (r.code !== 0) {
              await Effect.runPromise(inst.exec(`rm -f ${sq(tmp)}`, { ...(user ? { user } : {}) })).catch(() => {})
              throw fail(`committing ${filePath} in ${name}: ${(r.stderr || r.stdout).trim() || `exit ${r.code}`}`)
            }
            return { size }
          },
          abort: async () => {
            if (closed) return
            closed = true
            await Effect.runPromise(inst.exec(`rm -f ${sq(tmp)}`, { ...(user ? { user } : {}) })).catch(() => {})
          },
        }
      })

    const readFileStream = (name: string, filePath: string, options: FileReadStreamOptions = {}): Effect.Effect<ReadableStream<Uint8Array>, SbxError> =>
      Effect.gen(function* () {
        const denied = sandboxCallerCanManage(name)
        if (denied) return yield* fail(denied)
        const user = yield* Effect.try({ try: () => validateExecUser(options.user), catch: asSbx("user") })
        const sandbox = yield* need(name)
        const inst = yield* needAwake(sandbox)
        if (inst.readFileStream) {
          const native = yield* inst.readFileStream(filePath, { ...options, ...(user ? { user } : {}) }).pipe(
            Effect.catch((err) => (err.message.includes("does not support streaming /v1/files") ? Effect.succeed(null) : Effect.fail(err))),
          )
          if (native) return native
        }
        const timeoutSeconds = options.timeoutSeconds ?? 120
        const statCmd = `p=${sq(filePath)}; if [ -d "$p" ]; then exit 67; fi; if [ ! -e "$p" ]; then exit 66; fi`
        const statRes = yield* inst.exec(statCmd, { timeoutSeconds, ...(user ? { user } : {}) })
        if (statRes.code === 66) return yield* fail(`no such file in ${name}: ${filePath}`)
        if (statRes.code === 67) return yield* fail(`path in ${name} is a directory: ${filePath}`)
        if (statRes.code !== 0) return yield* fail(`reading ${filePath} in ${name}: ${(statRes.stderr || statRes.stdout).trim() || `exit ${statRes.code}`}`)
        const blockBytes = 256 * 1024
        let offset = 0
        let done = false
        return new ReadableStream<Uint8Array>({
          async pull(controller) {
            if (done) {
              controller.close()
              return
            }
            const cmd = `set -o pipefail; dd if=${sq(filePath)} iflag=skip_bytes,count_bytes,fullblock bs=${blockBytes} skip=${offset} count=${blockBytes} 2>/dev/null | base64 | tr -d '\\n'`
            try {
              const r = await Effect.runPromise(inst.exec(cmd, { timeoutSeconds, ...(user ? { user } : {}) }))
              if (r.code !== 0) {
                done = true
                controller.error(fail(`reading ${filePath} in ${name}: ${(r.stderr || r.stdout).trim() || `exit ${r.code}`}`))
                return
              }
              const b64 = r.stdout.replace(/\s+/g, "")
              if (!b64) {
                done = true
                controller.close()
                return
              }
              const buf = new Uint8Array(Buffer.from(b64, "base64"))
              if (buf.byteLength === 0) {
                done = true
                controller.close()
                return
              }
              offset += buf.byteLength
              controller.enqueue(buf)
              if (buf.byteLength < blockBytes) {
                done = true
                controller.close()
              }
            } catch (err) {
              done = true
              controller.error(err)
            }
          },
        })
      })

    const isExpired = (sandbox: Sandbox, nowSec: number): boolean => {
      const exp = sandbox.plugins.core?.expires_at
      return typeof exp === "number" && Number.isFinite(exp) && exp > 0 && exp <= nowSec
    }

    const check = Effect.gen(function* () {
      // Through a control plane, looking is the control plane's: this machine takes what it found.
      // One that can't be asked (nobody signed in here, say) fails the check: what this machine
      // last saw is then all there is, and whoever asked says so.
      if (mirror) return yield* mirror.checked
      // A teammate may have woken a sandbox this machine never saw.
      yield* sync
      const nowSec = Date.now() / 1000
      const expired = store.all().filter((s) => s.profile === profile.name && !madeElsewhere(s) && isExpired(s, nowSec))
      if (expired.length) {
        yield* Effect.forEach(
          expired,
          (s) =>
            rm(s.name, { force: true }).pipe(
              Effect.tap(() => Effect.sync(() => say(`${s.name}: TTL expired; removed`))),
              Effect.catch((e) => Effect.sync(() => say(`${s.name}: TTL expiry cleanup failed: ${e.message}`))),
            ),
          { concurrency: 4, discard: true },
        )
      }
      const awake = store.all().filter((s) => s.status === "awake" && s.profile === profile.name && !madeElsewhere(s))
      if (!awake.length) return
      const liveIds = provider.listRunning ? yield* provider.listRunning.pipe(Effect.catch(() => Effect.succeed(null))) : null
      const missing = liveIds ? awake.filter((s) => !s.instanceId || !liveIds.has(s.instanceId)) : yield* notSeenRunning(awake)
      if (!missing.length) return
      yield* Effect.forEach(
        missing,
        (listed) =>
          sharing
            .exclusive(
              listed.name,
              "checking on",
              Effect.gen(function* () {
                const sandbox = store.get(listed.name)
                if (sandbox?.status === "awake" && !(liveIds && sandbox.instanceId && liveIds.has(sandbox.instanceId)) && !(yield* running(sandbox))) {
                  yield* Effect.ignore(settle(sandbox, 0))
                }
              }),
              { skipIfBusy: true },
            )
            .pipe(Effect.catch((e) => Effect.sync(() => say(`${listed.name}: ${e.message}`)))),
        { concurrency: 8, discard: true },
      )
    })

    /** What is in use in a running sandbox, and what the sleep plugin's rule makes of it. */
    const activity = (name: string) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        const out = yield* instance.exec("if [ -x /run/sbx/sleep/verdict.sh ]; then /run/sbx/sleep/verdict.sh --sources; else /run/sbx/activity.sh; fi", { timeoutSeconds: 180 })
        const sources: Source[] = []
        let verdict: Verdict | null = null
        for (const line of out.code === 0 ? out.stdout.split("\n") : []) {
          const [source, value, seconds, from, idle] = line.trim().split(/\s+/)
          if (source === "verdict:") verdict = { state: value as Verdict["state"], seconds: Number(seconds), source: from ?? "-", idleSeconds: Number.isFinite(Number(idle)) && idle !== undefined ? Number(idle) : Math.round((overridesOf(sandbox).idleMinutes ?? settings.idleMinutes) * 60) }
          else if (source && value === "busy") sources.push({ name: source, use: "busy" })
          else if (source && /^\d+$/.test(value ?? "")) sources.push({ name: source, use: new Date(Number(value) * 1000) })
        }
        const rank = (s: Source) => (s.use === "busy" ? Infinity : s.use.getTime())
        sources.sort((x, y) => rank(y) - rank(x))
        return { sandbox: name, wokeAt: sandbox.wokeAt ? new Date(sandbox.wokeAt * 1000) : null, probed: out.code === 0, sources, verdict }
      })

    /** What `up` would create, without creating or minting anything. */
    const plan = (name: string, options: PlanOptions = {}): Effect.Effect<Plan, SbxError> => planned(name, options).pipe(Effect.map((p) => p.plan))

    /** `plan`, and every file it would write in the sandbox with what is in it (test/matrix reads them). */
    const planned = (name: string, options: PlanOptions = {}): Effect.Effect<{ readonly plan: Plan; readonly bundle: GuestBundle }, SbxError> =>
      Effect.gen(function* () {
        if (options.repo !== undefined && !isRepo(options.repo)) return yield* fail(`a repo is "owner/name" or a git URL, not ${JSON.stringify(options.repo)}`)
        const bad = (options.repos ?? []).find((r) => !isRepoSpec(r))
        if (bad !== undefined) return yield* fail(`a repo is "owner/name" or a git URL, with #BRANCH for a branch of its own, not ${JSON.stringify(bad)}`)
        if (options.clone !== undefined && !isGitCloneMode(options.clone)) return yield* fail(`--clone is "full", "thin" or "blobless", not ${JSON.stringify(options.clone)}`)
        const validatedOverrides = yield* validateSandboxOverrides({
          timeoutSeconds: options.timeoutSeconds,
          idleMinutes: options.idleMinutes,
          workdir: options.workdir,
          blockNetwork: options.blockNetwork,
          egressAllow: options.egressAllow,
          gpu: options.gpu,
        })
        const chosen = options.repo ?? settings.repo
        const repo = chosen ? repoUrl(chosen) : null
        const found = store.get(name)
        if (found && !visible(found)) return yield* hiddenFrom(name, found)
        const given: Sandbox = found ?? {
          name, profile: profile.name, repo, branch: null, workdir: validatedOverrides.workdir ?? `/work/${repoDirname(repo)}`, status: "new",
          instanceId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
          kind: "dev", owner: me(), rev: 0,
        }
        // The repos it would have: the ones it was given before, and these.
        const repos = uniqueRepos([...reposOf(given), ...(options.repos ?? [])])
        const prevSize = resourceOverrideOf(given)
        const nextSize: ResourceOverride | null =
          validatedOverrides.gpuOverride !== undefined
            ? { ...(prevSize ?? {}), gpu: validatedOverrides.gpuOverride }
            : prevSize
        const prevOverrides = overridesOf(given)
        const nextOverrides = {
          ...(validatedOverrides.timeoutSeconds !== undefined ? { timeout_seconds: validatedOverrides.timeoutSeconds } : prevOverrides.timeoutSeconds !== undefined ? { timeout_seconds: prevOverrides.timeoutSeconds } : {}),
          ...(validatedOverrides.idleMinutes !== undefined ? { idle_minutes: validatedOverrides.idleMinutes } : prevOverrides.idleMinutes !== undefined ? { idle_minutes: prevOverrides.idleMinutes } : {}),
        }
        const nextEgress =
          validatedOverrides.blockNetwork === true
            ? { block_network: true }
            : validatedOverrides.egressAllow !== undefined
              ? { block_network: false, allow: [...validatedOverrides.egressAllow] }
              : undefined
        const corePatch = {
          ...(repos.length ? { repos } : {}),
          ...(options.clone ? { clone: options.clone } : {}),
          ...(nextSize && validatedOverrides.gpuOverride !== undefined ? { size: toCoreSize(nextSize) } : {}),
          ...(Object.keys(nextOverrides).length ? { overrides: nextOverrides } : {}),
          ...(nextEgress ? { egress: nextEgress } : {}),
          ...(options.volumes?.length ? { volumes: [...options.volumes] } : {}),
          ...(options.s3Mounts?.length ? { s3_mounts: options.s3Mounts.map((m) => normalizeS3Mount(m)) } : {}),
        }
        const sandbox: Sandbox = Object.keys(corePatch).length ? { ...given, plugins: { ...given.plugins, core: { ...given.plugins.core, ...corePatch } } } : given
        const flags = { firstBoot: sandbox.snapshotId === null, planning: true }
        const res = effectiveResourcesOf(sandbox, defaultResources())
        yield* ensureGpuCapability(res)
        const spec = yield* sandboxSpec(sandbox, flags)
        const bundle: GuestBundle = yield* guestBundle(sandbox, flags)
        // One that has a snapshot wakes from it, whatever a new one would start from: a plugin's
        // refusal of that is not about this sandbox.
        const image =
          options.image !== undefined && flags.firstBoot
            ? canPrebuild
              ? { ...imageSpec(), prebuilt: options.image, steps: [] }
              : yield* noImages()
            : yield* flags.firstBoot
              ? startSpec
              : startSpec.pipe(Effect.catch(() => Effect.succeed(imageSpec())))
        const effectiveTimeoutHours = nextOverrides.timeout_seconds !== undefined ? nextOverrides.timeout_seconds / 3600 : settings.timeoutHours
        const effectiveIdleMinutes = nextOverrides.idle_minutes
        const plan: Plan = {
          sandbox: name,
          profile: profile.name,
          provider: provider.description,
          repo: sandbox.repo,
          repos: extraRepos(sandbox, settings.repos),
          image: { base: image.base, steps: orderedSteps(image).map((s) => ({ id: s.id, commands: s.commands })), ...(image.prebuilt !== undefined ? { prebuilt: image.prebuilt } : {}) },
          resources: {
            cpu: res.cpu,
            memoryMiB: res.memoryMiB,
            timeoutHours: effectiveTimeoutHours,
            lifetimeLimit: provider.lifetimeLimit !== false,
            ...(effectiveIdleMinutes !== undefined ? { idleMinutes: effectiveIdleMinutes } : {}),
            ...(res.gpu ? { gpu: res.gpu, gpuCount: res.gpuCount ?? 1 } : {}),
            ...(settings.region ? { region: settings.region } : {}),
          },
          spec,
          guest: { env: bundle.env, oneShot: bundle.secretNames, files: [...bundle.files.keys()].sort() },
        }
        return { plan, bundle }
      })

    const doctor: Effect.Effect<ReadonlyArray<Finding>, SbxError> = Effect.gen(function* () {
      const findings: Finding[] = []
      const credentials = yield* provider.check.pipe(Effect.result)
      findings.push(
        credentials._tag === "Success"
          ? { level: "ok", label: `${provider.description}: credentials work` }
          : { level: "fix", label: `${provider.description}: credentials`, fix: credentials.failure.message },
      )
      if (profile.provider.credentials) findings.push({ level: "info", label: `credentials: ${profile.provider.credentials}` })
      if (credentials._tag === "Success" && provider.doctor) {
        const setup = yield* provider.doctor.pipe(Effect.result)
        if (setup._tag === "Success") findings.push(...setup.success)
        else findings.push({ level: "fix", label: `${provider.description}: check failed`, fix: setup.failure.message })
      }
      for (const plugin of plugins) {
        if (!plugin.doctor) continue
        const result = yield* lift(plugin.id, () => plugin.doctor!(pctx)).pipe(Effect.result)
        if (result._tag === "Success") findings.push(...result.success)
        else findings.push({ level: "fix", label: `${plugin.id}: check failed`, fix: result.failure.message })
      }
      if (profile.state) {
        const state = profile.state
        const reached = yield* stateStore(state).get("sandbox/").pipe(Effect.result)
        findings.push(
          reached._tag === "Success"
            ? { level: "ok", label: `shared: its sandboxes are kept in ${state.description}. Everyone who uses the profile sees them, and acts with the credentials of ${provider.description}` }
            : { level: "fix", label: `shared: ${state.description}`, fix: reached.failure.message },
        )
      } else findings.push({ level: "info", label: "not shared: its sandboxes are known only to the machine that made them (a state provider shares them: [state] provider)" })
      if (profile.cron) {
        // It runs somewhere else, as itself: a token in a file on one machine is out of its reach.
        if (/~\/\.modal\.toml/.test(profile.provider.credentials ?? "")) {
          findings.push({
            level: "fix",
            label: `scheduled wakes: ${profile.cron.description} cannot sign in to Modal`,
            fix: `the Modal token is ${profile.provider.credentials}, a file on this machine: keep it in the profile's secret provider instead ([modal] secret), where the cron can read it`,
          })
        }
        const run = yield* lastRun.pipe(Effect.catch(() => Effect.succeed(null)))
        const ago = run ? Date.now() / 1000 - run.at : Infinity
        findings.push(
          ago < 300
            ? { level: "ok", label: `scheduled wakes: ${profile.cron.description} ran \`sbx wake --due\` ${Math.round(ago)}s ago` }
            : {
                level: "fix",
                label: `scheduled wakes: ${profile.cron.description}`,
                fix: `${run ? `\`sbx wake --due\` last ran ${duration(ago * 1000)} ago` : "nothing has run `sbx wake --due` for this profile yet"}, so no schedule is acted on: \`sbx cron setup ${pctx.profile.flags}\` (and \`sbx cron status ${pctx.profile.flags}\` says more)`,
              },
        )
      }
      // Through a control plane: it acts on the schedules of the shared profiles it serves itself.
      if (!profile.cron && profile.state && served()) {
        const run = yield* lastRun.pipe(Effect.catch(() => Effect.succeed(null)))
        const ago = run ? Date.now() / 1000 - run.at : Infinity
        findings.push(
          ago < 300
            ? { level: "ok", label: `scheduled wakes: the control plane ran \`sbx wake --due\` ${Math.round(ago)}s ago` }
            : { level: "fix", label: "scheduled wakes: the control plane", fix: `${run ? `\`sbx wake --due\` last ran ${duration(ago * 1000)} ago` : "nothing has run `sbx wake --due` for this profile yet"}, so no schedule is acted on: whoever runs the control plane finds why in its log` },
        )
      }
      if (profile.state && served()) {
        for (const plugin of plugins.filter((p) => p.upkeep)) {
          const last = yield* Effect.promise(() => readUpkeep(profile.state!, profile.name, plugin.id))
          const { said, fix } = upkeepFinding(last, Date.now() / 1000)
          const label = `${plugin.id}: its upkeep (${plugin.upkeep!.cron}, UTC), ${said}`
          findings.push(fix ? { level: "fix", label, fix } : { level: "ok", label })
        }
      }
      if (!plugins.some((p) => p.id === "sleep")) {
        findings.push({ level: "info", label: `idle sleep: off (add the sleep plugin). Sandboxes sleep by \`sbx sleep\`${provider.lifetimeLimit !== false ? " or at the lifetime limit" : ""}` })
      }
      findings.push({ level: "info", label: `sandbox: ${settings.cpu} CPU, ${settings.memoryMiB} MiB; plugins: ${plugins.map((p) => p.id).join(", ")}` })
      return findings
    })

    /** After the last lifecycle operation of a command. */
    const finish = eachSoft("finishing", (p) => p.finish && lift(p.id, () => p.finish!(pctx)))

    // ------------------------------------------------------------ scheduled wakes (wake.ts)

    /** Set when a sandbox wakes by itself, or with null take that away. What is given is the whole
     * schedule; `by` is who set it (a sandbox setting its own: "sandbox NAME"). */
    const schedule = (name: string, change: Pick<WakeSchedule, "cron" | "tz" | "at"> | null, by?: string): Effect.Effect<WakeSchedule | null, SbxError> =>
      sharing
        .exclusive(
          name,
          "scheduling",
          Effect.gen(function* () {
            yield* need(name)
            notes(name).set({ wake: change === null ? null : { ...change, by: by ?? me(), since: Date.now() / 1000 } })
            return scheduleOf(notes(name).get().wake)
          }),
        )
        .pipe(Effect.map((kept) => kept ?? null))

    // ------------------------------------------------------------ tags (tags.ts)

    /** Set tags on a sandbox and take others away; the rest stay. Resolves to all it has afterwards. */
    /**
     * Clone repos into an awake sandbox now, as its boot would have (each `URL` or `URL#BRANCH`,
     * next to the main one), and say how it went. One already there is left as it is. T3 and the
     * other plugins see it as a project of the sandbox from its next boot on.
     */
    const cloneNow = (instance: ProviderInstance, specs: ReadonlyArray<string>, mode: GitCloneMode = settings.git.clone ?? "full"): Effect.Effect<string[], SbxError> =>
      Effect.gen(function* () {
        const cloneFlags =
          mode === "thin"
            ? "--depth=1 --single-branch --no-tags"
            : mode === "blobless"
              ? "--single-branch --no-tags --filter=blob:none"
              : "--no-tags"
        const script = [
          "cloned=",
          "for spec in \"$@\"; do",
          '  url=${spec%#*}; branch=; [ "$url" = "$spec" ] || branch=${spec##*#}',
          '  d="/work/$(basename "${url%.git}")"',
          '  if [ -d "$d/.git" ]; then echo "there $d"; continue; fi',
          `  if git clone --quiet ${cloneFlags} \${branch:+--branch "$branch"} -- "$url" "$d" 2>&1 \\`,
          `    || { [ -n "$branch" ] && rm -rf "$d" && git clone --quiet ${cloneFlags} -- "$url" "$d" 2>&1 && git -C "$d" checkout -q -b "$branch"; }; then`,
          '    echo "cloned $d"',
          "  else",
          '    rm -rf "$d"; echo "failed $url"',
          "  fi",
          "done",
        ].join("\n")
        const out = yield* instance.exec(`bash -s -- ${specs.map(sq).join(" ")}`, { stdin: script })
        const lines = out.stdout.split("\n")
        const cloned = lines.filter((l) => l.startsWith("cloned ")).map((l) => l.slice(7))
        for (const dir of cloned) say(`cloned into ${dir}`)
        for (const l of lines.filter((l) => l.startsWith("failed "))) say(`warning: could not clone ${l.slice(7)} (\`sbx logs\` or \`sbx run\` in it says more); it is tried again on every boot`)
        if (cloned.length) say(`T3 and the panes have ${cloned.length === 1 ? "it" : "them"} from the sandbox's next boot on`)
        return cloned
      })

    /**
     * A sandbox's own repos next to its main one (`sbx repos NAME`): take some away, add some.
     * Nothing is woken. One taken away is no longer cloned or listed; its checkout in /work stays,
     * with whatever is in it. One added is cloned at once when the sandbox is awake, else on the
     * boot that wakes it.
     */
    const repos = (name: string, add: ReadonlyArray<string>, remove: ReadonlyArray<string>): Effect.Effect<{ repos: string[]; added: string[]; removed: string[]; cloned: string[] | null }, SbxError> =>
      sharing
        .exclusive(
          name,
          "changing the repos of",
          Effect.gen(function* () {
            const sandbox = yield* need(name)
            const bad = [...add, ...remove].find((r) => !isRepoSpec(r) && !/^[A-Za-z0-9._-]+$/.test(r))
            if (bad !== undefined) return yield* fail(`a repo is "owner/name" or a git URL, with #BRANCH for a branch of its own, not ${JSON.stringify(bad)}`)
            const own = reposOf(sandbox)
            const removed: string[] = []
            for (const r of remove) {
              // Named as it was given, without its branch, or by its directory under /work.
              const found = own.find((spec) => spec === repoSpecUrl(r) || (isRepoSpec(r) && splitRepoSpec(spec).repo === repoUrl(splitRepoSpec(r).repo)) || repoDirname(spec) === r)
              if (found) {
                removed.push(found)
                continue
              }
              const dir = isRepoSpec(r) ? repoDirname(repoSpecUrl(r)) : r
              if (sandbox.repo && repoDirname(sandbox.workdir) === dir) return yield* fail(`${r} is ${name}'s main repo, which it keeps for good: a sandbox for another one is a new sandbox`)
              if (settings.repos.some((spec) => repoDirname(repoSpecUrl(spec)) === dir)) return yield* fail(`${r} is among the profile's repos (sandbox.repos), which every sandbox of ${profile.name} has: not one ${name} can drop by itself`)
              return yield* fail(`${name} has no repo ${r} of its own${own.length ? `; its own are ${own.join(", ")}` : ""}`)
            }
            const kept = own.filter((spec) => !removed.includes(spec))
            const given = uniqueRepos(add).filter((spec) => !kept.includes(spec))
            const clash = repoClash(sandbox.repo, kept, given)
            if (clash) return yield* fail(`${clash}: each repo of a sandbox has a directory of its own (\`--rm\` the one there first)`)
            const next = [...kept, ...given]
            notes(name).set({ repos: next })
            if (removed.length) say(`${name} no longer has ${removed.join(", ")}; ${removed.length === 1 ? "its checkout stays" : "their checkouts stay"} in /work, as ${removed.length === 1 ? "it was" : "they were"}`)
            if (given.length) say(`${name} has ${given.length === 1 ? "a repo" : "repos"} added: ${given.join(", ")}`)
            let cloned: string[] | null = null
            if (given.length) {
              const instance = sandbox.status === "awake" ? yield* running(sandbox) : null
              if (instance) cloned = yield* cloneNow(instance, given, effectiveCloneOf(sandbox))
              else say(`${name} is asleep: ${given.length === 1 ? "it is" : "they are"} cloned when it wakes (\`sbx up ${name}\`)`)
            }
            return { repos: next, added: given, removed, cloned }
          }),
        )
        .pipe(Effect.map((done) => done ?? { repos: [], added: [], removed: [], cloned: null }))

    /**
     * Give a sandbox to another person (`sbx team merge`): its maker becomes `to`, and the account
     * its snapshot has for the one before is renamed to theirs on its next boot (SBX_OWNER_WAS).
     * Only one that is not awake: a running one carries its maker's tokens until it sleeps. Says
     * whether it changed anything ("busy" while someone else is changing it).
     */
    const reown = (name: string, to: string): Effect.Effect<"given" | "theirs" | "busy", SbxError> =>
      sharing
        .exclusive(
          name,
          "giving to another person",
          Effect.gen(function* () {
            const sandbox = yield* need(name)
            if (account(sandbox.owner) === account(to)) return "theirs" as const
            if (sandbox.status === "awake") return yield* fail(`${name} is awake: put it to sleep (\`sbx sleep ${name} -p ${profile.name}\`), then run the merge again`)
            const was = ownerWasOf(notes(name).get())
            store.put({ ...sandbox, owner: to })
            notes(name).set({ ownerWas: [...was.filter((one) => one !== account(sandbox.owner)), account(sandbox.owner)] })
            return "given" as const
          }),
          { skipIfBusy: true },
        )
        .pipe(Effect.map((done) => done ?? "busy"))

    const tag = (name: string, set: Tags, remove: ReadonlyArray<string>): Effect.Effect<Tags, SbxError> =>
      sharing
        .exclusive(
          name,
          "tagging",
          Effect.gen(function* () {
            yield* need(name)
            const canEditSystemTags = !envOf("SBX_SANDBOX_CALLER") && (!acting || envOf("SBX_PERSON_ADMIN") === "1")
            const validated = validateTagUpdates(tagsOf(notes(name).get().tags), set, remove, { canEditSystemTags, maxDepth: settings.maxDepth })
            if (typeof validated === "string") return yield* fail(validated)
            if (Object.keys(validated).length > MAX_TAGS) return yield* fail(`${name} would have ${Object.keys(validated).length} tags; a sandbox has ${MAX_TAGS} at most`)
            notes(name).set({ tags: validated })
            return tagsOf(validated)
          }),
        )
        .pipe(Effect.map((kept) => kept ?? {}))

    /** Where the last run of `wakeDue` for the profile is noted, for everyone to read. */
    const runKey = `cron/${profile.name}/${provider.name}`
    const lastRun: Effect.Effect<WakeRun | null, SbxError> = profile.state
      ? stateStore(profile.state)
          .get(runKey)
          .pipe(
            Effect.map((text) => {
              try {
                return text ? (JSON.parse(text) as WakeRun) : null
              } catch {
                return null
              }
            }),
          )
      : Effect.succeed(null)

    /**
     * If a sandbox has been booting longer than `BOOT_DEADLINE_SECONDS` without reaching "ready",
     * stop the stuck instance and return the sandbox to "asleep" (or "crashed" if it has no
     * snapshot) so future wakes retry instead of treating "awake" as healthy.
     */
    const reapStuckBoot = (
      sandbox: Sandbox,
      now: number,
      opts: { readonly recordError: boolean; readonly requireScheduledOrUnattended: boolean },
    ): Effect.Effect<{ readonly sandbox: Sandbox; readonly reaped: boolean }, never> =>
      Effect.gen(function* () {
        if (sandbox.status !== "awake" || !sandbox.instanceId) return { sandbox, reaped: false }
        const boot = bootOf(notes(sandbox.name).get().boot)
        if (!boot || boot.id !== sandbox.instanceId || now - boot.at < BOOT_DEADLINE_SECONDS) {
          return { sandbox, reaped: false }
        }
        const sched = scheduleOf(notes(sandbox.name).get().wake)
        if (opts.requireScheduledOrUnattended && !boot.unattended && !sched) {
          return { sandbox, reaped: false }
        }
        const stuckId = sandbox.instanceId
        const looked = yield* running(sandbox).pipe(Effect.result)
        // No answer: it may still run, and would be recorded as asleep. The next look decides.
        if (looked._tag === "Failure") return { sandbox, reaped: false }
        const inst = looked.success
        if (inst) {
          yield* Effect.ignore(sandbox.snapshotId === null ? (inst.destroy ?? inst.terminate) : inst.terminate)
        }
        if (!provider.noExitSnapshotOnTerminate && sandbox.snapshotId) {
          notes(sandbox.name).set({ leftovers: [...((notes(sandbox.name).get().leftovers as string[] | undefined) ?? []), stuckId] })
        }
        stopped(sandbox.name, { status: sandbox.snapshotId ? "asleep" : "crashed", instanceId: null })
        clearBoot(sandbox.name)
        const mins = Math.max(1, Math.round((now - boot.at) / 60))
        const reason = `boot timed out after ${mins}m without reaching ready`
        if (opts.recordError && sched) {
          notes(sandbox.name).set({ wake: { ...sched, last: sched.last ?? Math.floor(boot.at), error: reason } })
        }
        say(`${sandbox.name}: ${reason}; stopped ${stuckId}`)
        yield* Effect.ignore(sharing.flush(sandbox.name))
        return { sandbox: store.get(sandbox.name)!, reaped: true }
      })

    /**
     * Let the plugins look at the profile's sandboxes that are awake (`watch`), and reap any
     * sandbox stuck in boot past `BOOT_DEADLINE_SECONDS`. Part of every `sbx wake --due`, so it
     * happens each minute wherever something acts on the schedules. One that someone else is
     * changing is left for the next run; nothing here fails the run.
     */
    const watchAwake = (only: (sandbox: Sandbox) => boolean = () => true, now: number = Date.now() / 1000): Effect.Effect<void, never> =>
      Effect.gen(function* () {
        const hasWatch = plugins.some((p) => p.watch)
        const awake = store.all().filter((s) => {
          if (s.profile !== profile.name || madeElsewhere(s) || s.status !== "awake" || !s.instanceId || scratchOf(s) || !only(s)) return false
          if (hasWatch) return true
          const boot = bootOf(s.plugins.core?.boot)
          return boot !== null && boot.id === s.instanceId && now - boot.at >= BOOT_DEADLINE_SECONDS && (boot.unattended === true || scheduleOf(s.plugins.core?.wake) !== null)
        })
        if (!awake.length) return
        for (const listed of awake) {
          yield* sharing
            .exclusive(
              listed.name,
              "checking on",
              Effect.gen(function* () {
                const sandbox = store.get(listed.name)
                if (!sandbox || sandbox.status !== "awake") return
                const checked = yield* reapStuckBoot(sandbox, now, { recordError: true, requireScheduledOrUnattended: true })
                if (checked.reaped || !hasWatch) return
                const instance = yield* running(checked.sandbox)
                if (!instance) return
                const part = partOf(checked.sandbox)
                yield* eachSoft("looking at the sandbox", (p) => (part(p) && p.watch ? lift(p.id, () => p.watch!(wctx(p, checked.sandbox), handle(instance))) : undefined))
                yield* sharing.flush(listed.name)
              }),
              { skipIfBusy: true },
            )
            .pipe(Effect.catch((e) => Effect.sync(() => say(`warning: could not look at ${listed.name}: ${e.message.split("\n")[0]}`))))
        }
      })

    /**
     * Wake the profile's sandboxes on this provider whose schedule asks for it now. Runs with
     * nobody watching, every minute: a schedule is marked as acted on before its sandbox is woken,
     * so a wake that fails is tried once and said, not tried again each minute.
     */
    const wakeDue = (now: number = Date.now() / 1000, only: (sandbox: Sandbox) => boolean = () => true): Effect.Effect<ReadonlyArray<WakeOutcome>, SbxError> =>
      Effect.gen(function* () {
        // Not going by what this machine last saw: where it runs there may be nothing to go by,
        // and a run that could not read the schedules has to say so, not find nothing due.
        yield* sharing.pull
        const expired = store.all().filter((s) => s.profile === profile.name && !madeElsewhere(s) && isExpired(s, now) && only(s))
        if (expired.length) {
          yield* Effect.forEach(
            expired,
            (s) =>
              rm(s.name, { force: true }).pipe(
                Effect.tap(() => Effect.sync(() => say(`${s.name}: TTL expired; removed`))),
                Effect.catch(() => Effect.void),
              ),
            { concurrency: 4, discard: true },
          )
        }
        const scheduled = store.all().filter((s) => s.profile === profile.name && !madeElsewhere(s) && scheduleOf(s.plugins.core?.wake) && only(s))
        const outcomes: WakeOutcome[] = []
        for (const listed of scheduled) {
          // Before taking its lock: most minutes nothing is due.
          const seen = dueNow(scheduleOf(listed.plugins.core?.wake)!, now)
          if (!seen.due && !seen.skipped) continue
          const name = listed.name
          const outcome = yield* sharing
            .exclusive(
              name,
              "waking",
              Effect.gen(function* () {
                const sandbox = store.get(name)
                const kept = sandbox ? scheduleOf(notes(name).get().wake) : null
                if (!sandbox || !kept) return null
                const { due, skipped, after } = dueNow(kept, now)
                if (!due && !skipped) return null
                notes(name).set({ wake: after })
                if (skipped) return { sandbox: name, outcome: "skipped" } satisfies WakeOutcome
                // Said to everyone before the wake, which takes a while and may fail.
                yield* sharing.flush(name)
                const checked = yield* reapStuckBoot(sandbox, now, { recordError: false, requireScheduledOrUnattended: false })
                // A provider that can't say whether it runs is a wake that failed, and is noted like one.
                const woke = yield* running(checked.sandbox).pipe(
                  Effect.flatMap((up) => (up ? Effect.succeed("awake" as const) : waking(name, { open: false, pair: false, unattended: true }).pipe(Effect.as("woken" as const)))),
                  Effect.result,
                )
                if (woke._tag === "Success") return { sandbox: name, outcome: woke.success } satisfies WakeOutcome
                const error = woke.failure.message.split("\n")[0]!.slice(0, 400)
                if (after) notes(name).set({ wake: { ...after, error } })
                return { sandbox: name, outcome: "failed", error } satisfies WakeOutcome
              }),
              { skipIfBusy: true },
            )
            .pipe(
              Effect.map((done): WakeOutcome | null => (done === undefined ? { sandbox: name, outcome: "busy" } : done)),
              Effect.catch((e) => Effect.succeed<WakeOutcome | null>({ sandbox: name, outcome: "failed", error: e.message.split("\n")[0]!.slice(0, 400) })),
            )
          if (outcome) {
            outcomes.push(outcome)
            say(`${name}: ${outcome.outcome === "woken" ? "woken, as scheduled" : outcome.outcome === "awake" ? "due, and awake already" : outcome.outcome === "skipped" ? "a scheduled wake was missed by more than an hour; skipped" : outcome.outcome === "busy" ? "due, but someone is changing it; looking again next time" : `its scheduled wake failed: ${outcome.error}`}`)
          }
        }
        yield* watchAwake(only, now)
        if (profile.state) {
          const before = outcomes.length ? [] : ((yield* lastRun.pipe(Effect.catch(() => Effect.succeed(null))))?.recent ?? [])
          const recent = outcomes.length
            ? [...outcomes.map((o) => ({ ...o, at: now })), ...((yield* lastRun.pipe(Effect.catch(() => Effect.succeed(null))))?.recent ?? [])].slice(0, 10)
            : before
          const run: WakeRun = { at: now, by: me(), host: hostname().split(".")[0]!, outcomes, recent }
          yield* stateStore(profile.state).put(runKey, JSON.stringify(run)).pipe(Effect.catch((e) => Effect.sync(() => say(`warning: could not note this run in ${profile.state!.description}: ${e.message}`))))
        }
        return outcomes
      })

    // ------------------------------------------------------------ a new sandbox for each run ([schedule])

    /** Where the profile's schedule keeps when it was set and when it last made a run: with its sandboxes. */
    const scheduleKey = `schedule/${profile.name}`
    const scheduleFile = join(STATE_DIR, "schedules", `${profile.name}.json`)
    const readSchedule: Effect.Effect<{ since: number; last?: number } | null, SbxError> = (
      profile.state ? stateStore(profile.state).get(scheduleKey) : Effect.sync(() => (existsSync(scheduleFile) ? readFileSync(scheduleFile, "utf8") : null))
    ).pipe(
      Effect.map((text) => {
        try {
          const kept = text ? (JSON.parse(text) as { since?: unknown; last?: unknown }) : null
          return kept && typeof kept.since === "number" ? { since: kept.since, ...(typeof kept.last === "number" ? { last: kept.last } : {}) } : null
        } catch {
          return null
        }
      }),
    )
    const writeSchedule = (kept: { since: number; last?: number }): Effect.Effect<void, SbxError> =>
      profile.state
        ? stateStore(profile.state).put(scheduleKey, JSON.stringify(kept))
        : Effect.sync(() => {
            mkdirSync(dirname(scheduleFile), { recursive: true })
            writeFileSync(scheduleFile, JSON.stringify(kept))
          })

    /** A run's sandbox: made by the profile's schedule, which removes it again. */
    const runsOf = () => store.all().filter((s) => s.profile === profile.name && !madeElsewhere(s) && tagsOf(s.plugins.core?.tags)[RUN_TAG] === profile.name)
    /** How a run's start command ended; null when it never did (it did not boot, or was stopped). */
    const exitOf = (sandbox: Sandbox): number | null => {
      const last = (sandbox.plugins.start as { last?: { exit?: unknown } } | undefined)?.last
      return typeof last?.exit === "number" ? last.exit : null
    }
    const runName = (now: number) => {
      const d = new Date(now * 1000)
      const two = (n: number) => String(n).padStart(2, "0")
      const prefix = profile.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").slice(0, 22).replace(/-+$/, "") || "run"
      return `${prefix}-${two(d.getUTCMonth() + 1)}${two(d.getUTCDate())}${two(d.getUTCHours())}${two(d.getUTCMinutes())}`
    }

    /**
     * Remove the runs that are over: asleep (or never up), with how they ended noted or not. One
     * that succeeded goes; of the failed ones the newest stays when the profile keeps failures.
     */
    const sweepRuns = (keepFailed: boolean): Effect.Effect<ReadonlyArray<WakeOutcome>, never> =>
      Effect.gen(function* () {
        // A run's sandbox puts itself to sleep, which nobody notes until someone looks at it: until
        // then it counts as awake, and the next run was skipped for one that was long over.
        for (const listed of runsOf().filter((s) => s.status === "awake")) {
          yield* sharing
            .exclusive(
              listed.name,
              "checking on",
              Effect.gen(function* () {
                const sandbox = store.get(listed.name)
                if (sandbox?.status !== "awake" || (yield* running(sandbox))) return
                yield* settle(sandbox, 0)
                yield* sharing.flush(listed.name)
              }),
              { skipIfBusy: true },
            )
            .pipe(Effect.ignore)
        }
        const over = runsOf().filter((s) => s.status !== "awake")
        const failed = over.filter((s) => exitOf(s) !== 0).sort((a, b) => b.createdAt - a.createdAt || (b.name > a.name ? 1 : -1))
        const kept = keepFailed ? failed[0]?.name : undefined
        const outcomes: WakeOutcome[] = []
        for (const sandbox of over) {
          if (sandbox.name === kept) continue
          const gone = yield* sharing.exclusive(sandbox.name, "removing", removing(sandbox.name, { force: true }).pipe(Effect.as(true)), { skipIfBusy: true }).pipe(Effect.result)
          if (gone._tag === "Success" && gone.success !== undefined) outcomes.push({ sandbox: sandbox.name, outcome: "removed", exit: exitOf(sandbox) })
          else if (gone._tag === "Failure") outcomes.push({ sandbox: sandbox.name, outcome: "failed", error: `not removed: ${gone.failure.message.split("\n")[0]!.slice(0, 300)}` })
        }
        return outcomes
      })

    /**
     * The profile's schedule ([schedule]): when its cron line is due, a new sandbox for the run,
     * made from the profile's image and left to run the start command and sleep, as a scheduled
     * wake does. Every time, the runs that are over are removed first. Nothing is made up for:
     * the first look only notes when the schedule was set, and a run missed by more than an hour
     * is skipped. While the last run is still awake, the next one is skipped.
     */
    const scheduledRuns = (now: number = Date.now() / 1000, options: { readonly asked?: boolean } = {}): Effect.Effect<ReadonlyArray<WakeOutcome>, SbxError> =>
      // One at a time for the profile, by its cron line or asked for: two that both found none going would
      // each make one, as a run's own sandbox is locked by its name, which has the minute in it.
      sharing.exclusive(`schedule of ${profile.name}`, "making a run for", makingRuns(now, options), { skipIfBusy: true }).pipe(
        Effect.map((done): ReadonlyArray<WakeOutcome> => done ?? (options.asked ? [{ sandbox: runsOf().sort((a, b) => b.createdAt - a.createdAt)[0]?.name ?? `(${profile.name} schedule)`, outcome: "busy" }] : [])),
        Effect.tap((outcomes): Effect.Effect<unknown> => {
          // What was made and how it ended goes beside what `wakeDue` did, for `sbx cron status`: a run
          // that succeeded leaves no sandbox to ask. Asked for while one is going is no news.
          const news = outcomes.filter((o) => !(options.asked && o.outcome === "busy"))
          if (!profile.state || !news.length) return Effect.void
          const shared = profile.state
          return lastRun.pipe(
            Effect.flatMap((run): Effect.Effect<unknown, SbxError> => (run ? stateStore(shared).put(runKey, JSON.stringify({ ...run, recent: [...news.map((o) => ({ ...o, at: now })), ...(run.recent ?? [])].slice(0, 10) })) : Effect.void)),
            Effect.catch((e) => Effect.sync(() => say(`warning: could not note this run in ${shared.description}: ${e.message}`))),
          )
        }),
      )
    const makingRuns = (now: number, options: { readonly asked?: boolean }): Effect.Effect<ReadonlyArray<WakeOutcome>, SbxError> =>
      Effect.gen(function* () {
        const plan = settings.schedule
        yield* sharing.pull
        const outcomes: WakeOutcome[] = [...(yield* sweepRuns(plan?.keepFailed ?? true))]
        if (!plan) return outcomes
        // Asked for now (`sbx wake --run`): beside its cron line, which goes on as it was.
        const kept = options.asked ? { since: now } : yield* readSchedule
        if (!kept) {
          yield* writeSchedule({ since: now })
          return outcomes
        }
        const { due, skipped } = dueNow({ cron: plan.cron, tz: plan.tz, by: plan.owner, since: kept.since, ...("last" in kept && kept.last !== undefined ? { last: kept.last } : {}) }, now)
        if (!options.asked && !due && !skipped) return outcomes
        if (!options.asked) yield* writeSchedule({ since: kept.since, last: now })
        const name = runName(now)
        const say_ = (o: WakeOutcome) => (outcomes.push(o), say(`${o.sandbox}: ${o.outcome === "made" ? "made for the schedule's run" : o.outcome === "skipped" ? "the schedule's run was missed by more than an hour; skipped" : o.outcome === "busy" ? "the schedule's run is skipped: the last one is still awake" : `the schedule's run failed: ${o.error}`}`))
        if (skipped && !options.asked) {
          say_({ sandbox: name, outcome: "skipped" })
          return outcomes
        }
        const going = runsOf().find((s) => s.status === "awake")
        if (going || store.get(name)) {
          say_({ sandbox: going?.name ?? name, outcome: "busy" })
          return outcomes
        }
        const made = yield* up(name, { open: false, pair: false, unattended: true, tags: { [RUN_TAG]: profile.name } }).pipe(Effect.result)
        say_(made._tag === "Success" ? { sandbox: name, outcome: "made" } : { sandbox: name, outcome: "failed", error: made.failure.message.split("\n")[0]!.slice(0, 400) })
        return outcomes
      })

    /**
     * What a person's machine asks of a running sandbox through a control plane, by the id of its
     * instance (control/provider.ts): a command in it, whether it runs, where a port of it is
     * published, a way in to a port. Refused for an instance that is not the sandbox's now.
     */
    const reach = (name: string, id: string) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        if (instance.id !== id) return yield* fail(`${name} woke again since: it is no longer ${id}`)
        return instance
      })
    const instance = (name: string, request: { readonly id: string; readonly action: string; readonly command?: string; readonly stdin?: string; readonly timeoutSeconds?: number; readonly port?: number; readonly metadata?: string }) =>
      Effect.gen(function* () {
        if (request.action === "alive") return { alive: (yield* running(yield* need(name)))?.id === request.id }
        const found = yield* reach(name, request.id)
        if (request.action === "exec") {
          if (typeof request.command !== "string") return yield* fail("no command given")
          const done = yield* found.exec(request.command, { ...(request.stdin !== undefined ? { stdin: request.stdin } : {}), ...(request.timeoutSeconds ? { timeoutSeconds: request.timeoutSeconds } : {}) })
          return { code: done.code, stdout: done.stdout, stderr: done.stderr }
        }
        if (request.action === "tunnel") return { url: yield* found.tunnelUrl(Number(request.port)) }
        if (request.action === "connect") return yield* found.connectToken(Number(request.port), request.metadata ?? "{}")
        return yield* fail(`nothing is called ${JSON.stringify(request.action)}`)
      })

    /** What a plugin's command gets (see CommandContext). */
    const commandContext = (plugin: SandboxPlugin): CommandContext => ({
      ...pctx,
      readStdin: readStdinText,
      person: account(),
      open: (name, options = {}) =>
        promise(
          Effect.gen(function* () {
            let sandbox = yield* need(name)
            let instance = yield* running(sandbox)
            if (!instance) {
              if (!options.wake) {
                if (sandbox.status === "awake") {
                  yield* Effect.ignore(sharing.exclusive(sandbox.name, "checking on", settle(sandbox, 0), { skipIfBusy: true }))
                }
                return null
              }
              // Whatever the wake prints is for people; this command's output may be a byte stream.
              const quiet = runWithQuietStdout(() => promise(up(name, { open: false })))
              if (quiet !== undefined) {
                yield* Effect.tryPromise({ try: () => quiet, catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)) })
              } else {
                const log = console.log
                console.log = (...args: unknown[]) => console.error(...args)
                yield* up(name, { open: false }).pipe(Effect.ensuring(Effect.sync(() => (console.log = log))))
              }
              sandbox = store.get(name)!
              instance = yield* running(sandbox)
              if (!instance) return yield* fail(`${name} did not stay awake`)
            } else if (options.admit) {
              if (!control) {
                const awake = instance
                yield* eachParallelSoft("letting you in", (p) => (p.admit ? lift(p.id, () => p.admit!(wctx(p, sandbox, {}), handle(awake))) : undefined))
              } else if (store.local(name, "core").get().admitted !== instance.id) {
                // Someone else woke it: the control plane lets this person in, once for each time it wakes.
                yield* asked(name, { open: false, unattended: true })
                sandbox = store.get(name)!
              }
            }
            return { ctx: wctx(plugin, sandbox), instance: handle(instance) }
          }),
        ),
      sandboxState: (name) =>
        promise(
          Effect.gen(function* () {
            yield* sharing.refresh(name)
            const sandbox = store.get(name)
            if (!sandbox || sandbox.profile !== profile.name || !visible(sandbox)) return null
            return {
              sandbox: { ...info(sandbox, false), status: sandbox.status },
              state: store.plugin(name, plugin.id).get(),
            }
          }),
        ),
      updateState: (name, what, fn) =>
        promise(
          sharing
            .exclusive(
              name,
              what,
              Effect.gen(function* () {
                const sandbox = store.get(name)
                if (!sandbox || sandbox.profile !== profile.name || !visible(sandbox)) return null
                const out = fn({ ...info(sandbox, false), status: sandbox.status }, store.plugin(name, plugin.id))
                if (Effect.isEffect(out)) return yield* (out as Effect.Effect<any, unknown, never>).pipe(Effect.mapError(asSbx(plugin.id)))
                return yield* Effect.tryPromise({ try: () => Promise.resolve(out), catch: asSbx(plugin.id) })
              }),
            )
            .pipe(Effect.map((value) => (value === undefined ? null : value))),
        ),
      imageSpec,
      startSpec: () => promise(startSpec),
      companionSpecs: () =>
        promise(
          Effect.gen(function* () {
            const chosen = settings.repo
            const repo = chosen ? repoUrl(chosen) : null
            const dummy: Sandbox = {
              name: "reserve", profile: profile.name, repo, branch: null, workdir: `/work/${repoDirname(repo)}`, status: "new",
              instanceId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
              kind: "dev", owner: me(), rev: 0,
            }
            const spec = yield* sandboxSpec(dummy, { firstBoot: true, planning: true })
            return { sidecarImages: spec.sidecars.map((s) => s.image), hasEgress: spec.egress.length > 0 || Boolean(spec.outbound?.only), ownCompanions: spec.sidecars.some((s) => s.name !== "edge") || Boolean(spec.outbound?.only) }
          }),
        ),
      buildImage: (spec) => promise(canPrebuild ? provider.buildImage!(spec, { announceBuild: say }) : Effect.fail(noImages())),
      deleteImage: (id) => promise(provider.deleteSnapshot(id)),
      scratch: (options, use) =>
        promise(
          Effect.gen(function* () {
            if (!canPrebuild) return yield* noImages()
            const name = `${plugin.id}-${randomBytes(4).toString("hex")}`
            return yield* Effect.gen(function* () {
              yield* up(name, {
                ...(options.repo ? { repo: options.repo } : {}),
                ...(options.repos?.length ? { repos: options.repos } : {}),
                ...(options.branch ? { branch: options.branch } : {}),
                ...(options.clone ? { clone: options.clone } : {}),
                scratch: { plugin: plugin.id, image: options.image },
                pair: false,
                open: false,
              })
              const sandbox = yield* need(name)
              const instance = yield* needAwake(sandbox)
              yield* Effect.tryPromise({ try: () => use(wctx(plugin, sandbox), handle(instance)), catch: asSbx(plugin.id) })
              const snapshot = yield* instance.snapshot
              return { snapshot, repo: sandbox.repo, branch: sandbox.branch, repos: extraRepos(sandbox, settings.repos) }
            }).pipe(
              // Whatever happened, the sandbox goes, with what it registered. The snapshot was
              // never recorded as the sandbox's own, so removing the sandbox keeps it.
              Effect.ensuring(
                Effect.suspend(() => (store.get(name) ? rm(name, { force: true }) : Effect.void)).pipe(
                  Effect.catch((e) => Effect.sync(() => say(`warning: the sandbox ${name} is still there (${e.message}): \`sbx rm ${name} --force ${pctx.profile.flags}\``))),
                ),
              ),
            )
          }),
        ),
    })

    type CustomImageEntry = { imageId: string; provider: string; base: string; owner?: string }
    const customImageCachePath = join(profile.dir, "custom-images.json")
    const readCustomImageCache = (): Record<string, CustomImageEntry> => {
      try {
        const raw = JSON.parse(readFileSync(customImageCachePath, "utf8"))
        return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
      } catch {
        return {}
      }
    }
    const writeCustomImageCache = (cache: Record<string, CustomImageEntry>) => {
      mkdirSync(dirname(customImageCachePath), { recursive: true, mode: 0o700 })
      const tmp = `${customImageCachePath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`
      writeFileSync(tmp, JSON.stringify(cache, null, 2), { mode: 0o600 })
      renameSync(tmp, customImageCachePath)
    }
    const withCustomImageLock = async <T>(fn: () => T): Promise<T> => {
      mkdirSync(dirname(customImageCachePath), { recursive: true, mode: 0o700 })
      const lockDir = `${customImageCachePath}.lock`
      let held = false
      for (let attempt = 0; attempt < 200 && !held; attempt++) {
        try {
          mkdirSync(lockDir)
          held = true
        } catch {
          try {
            if (Date.now() - statSync(lockDir).mtimeMs > 30_000) rmSync(lockDir, { recursive: true, force: true })
          } catch {
            // Released concurrently.
          }
          await new Promise((r) => setTimeout(r, 25))
        }
      }
      if (!held) throw fail(`timed out waiting for custom image cache lock (${lockDir})`)
      try {
        return fn()
      } finally {
        try {
          rmSync(lockDir, { recursive: true, force: true })
        } catch {
          // Best-effort unlock.
        }
      }
    }
    const askControlJson = <A>(argv: ReadonlyArray<string>, stdin?: string) =>
      Effect.tryPromise({
        try: async () => {
          let stdout = ""
          let stderr = ""
          const res = await askControl(
            control!.url,
            { profile: profile.name, argv: own ? argv : ["--provider", provider.name, ...argv], ...(stdin !== undefined ? { stdin } : {}) },
            {
              stdout: (chunk) => { stdout += chunk },
              stderr: (chunk) => { stderr += chunk; process.stderr.write(chunk) },
            },
          )
          if (res.exit !== 0) throw fail(stderr.trim() || `${profile.name}'s control plane did not finish \`sbx ${argv.join(" ")}\``)
          return JSON.parse(stdout) as A
        },
        catch: (cause) => (cause instanceof SbxError ? cause : fail(text(cause), cause)),
      })

    const buildCustomImage = (spec: CustomImageSpec): Effect.Effect<BuiltImage, SbxError> =>
      Effect.gen(function* () {
        if (control) {
          return yield* askControlJson<BuiltImage>(["_image", "build"], JSON.stringify(spec))
        }
        const hasCustom = Boolean(spec.base?.trim() || spec.commands?.length)
        if (hasCustom && settings.adHocImages === false) {
          return yield* fail(`profile ${profile.name} disables ad-hoc custom images ([image] ad_hoc = false)`)
        }
        if (!canPrebuild) return yield* noImages()
        const commands = yield* Effect.try({
          try: () => checkedImage((msg) => { throw fail(msg) }, spec.commands ?? []),
          catch: asSbx("image"),
        })
        const baseSpec = hasCustom ? imageSpec() : yield* startSpec
        const effectiveBase = spec.base?.trim() || baseSpec.base
        const hash = customImageHash(effectiveBase, commands, provider.name, baseSpec.steps, baseSpec.prebuilt ?? null, hasCustom)
        const cachedHit = yield* Effect.tryPromise({
          try: () =>
            withCustomImageLock(() => {
              const hit = readCustomImageCache()[hash]
              return hit && hit.provider === provider.name && hit.imageId ? hit : null
            }),
          catch: asSbx("image"),
        })
        if (cachedHit) {
          return { imageId: cachedHit.imageId, provider: provider.name, hash, cached: true }
        }
        const imgSpec: ImageSpec = hasCustom
          ? {
              base: effectiveBase,
              steps: [
                ...baseSpec.steps,
                ...(commands.length ? [{ id: "custom", order: 9999, commands }] : []),
              ],
            }
          : baseSpec
        const imageId = yield* provider.buildImage!(imgSpec, { announceBuild: say })
        const owner = account() || me()
        yield* Effect.tryPromise({
          try: () =>
            withCustomImageLock(() => {
              const cache = readCustomImageCache()
              cache[hash] = { imageId, provider: provider.name, base: effectiveBase, ...(owner ? { owner } : {}) }
              writeCustomImageCache(cache)
            }),
          catch: asSbx("image"),
        })
        return { imageId, provider: provider.name, hash, cached: false }
      })

    const rmCustomImage = (imageId: string): Effect.Effect<{ readonly imageId: string; readonly removed: boolean }, SbxError> =>
      Effect.gen(function* () {
        if (control) {
          return yield* askControlJson<{ readonly imageId: string; readonly removed: boolean }>(["_image", "rm", imageId])
        }
        const outcome = yield* Effect.tryPromise({
          try: () =>
            withCustomImageLock(() => {
              const cache = readCustomImageCache()
              const matches = Object.entries(cache).filter(([, v]) => v.imageId === imageId && v.provider === provider.name)
              if (!matches.length) return { removed: false as const }
              if (acting && !servedAdmin()) {
                const caller = account()
                if (!caller || matches.some(([, v]) => !v.owner || v.owner !== caller)) {
                  throw fail(`only an admin or the image's creator may remove custom image ${imageId}`)
                }
              }
              for (const [k] of matches) delete cache[k]
              writeCustomImageCache(cache)
              return { removed: true as const }
            }),
          catch: asSbx("image"),
        })
        if (!outcome.removed) return { imageId, removed: false }
        yield* provider.deleteSnapshot(imageId).pipe(Effect.catch(() => Effect.void))
        return { imageId, removed: true }
      })

    return {
      profile, plugins, context: pctx, commandContext, up, preview, urls, pair, sleep, rm, rmTree, spawn, children, snapshot, snapshots, restore, resize, setup, runSetup, runWelcome, logs, readLogs, exec, run, openFileWrite, readFileStream, inspect, check, activity, plan, planned, doctor, finish, sync, pull: sharing.pull, schedule, tag, reown, repos, wakeDue, scheduledRuns, lastRun, buildCustomImage, rmCustomImage,
      instance,
      /**
       * Whether whoever this engine acts for may keep the provider secret `name`. On a control
       * plane (served.ts): a secret that is their own, by the names plugins declare for a person
       * and the names under `p.<account>.`; anything else only as one of the profile's admins.
       * Anywhere else it is their own machine, with the profile's credentials: anything.
       */
      mayKeep: (name: string): boolean =>
        !acting || servedAdmin() || name.startsWith(ownSecret(account(), "")) || (registry.personSecrets ?? []).some((of) => of(account()) === name),
      /** With the one store of sandbox secrets: the secrets a sandbox this person made now would
       * have its edge fetch (`sbx secret migrate` moves these). */
      edgeSecretNames: (): Promise<ReadonlyArray<string>> =>
        promise(
          Effect.gen(function* () {
            const probe: Sandbox = {
              name: "probe-secret-names", profile: profile.name, repo: null, branch: null, workdir: "/work", status: "new",
              instanceId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
              kind: "dev", owner: me(), rev: 0,
            }
            const spec = yield* sandboxSpec(probe, { firstBoot: true, planning: true })
            edgeHeaderDomains.delete(probe.name)
            const listed = spec.sidecars.find((side) => side.name === "edge")?.env?.SBX_EDGE_SECRETS
            if (listed) return JSON.parse(listed) as string[]
            // Before the store is on: what its provider would give the sandbox.
            return [...new Set([...spec.sidecars.flatMap((side) => side.secrets ?? []), ...spec.egress.flatMap((rule) => (rule.secret ? [rule.secret] : []))])]
          }),
        ),
      /** Bring this machine's copy of one sandbox up to date. */
      refresh: (name: string) => sharing.refresh(name),
      /** What the provider is, for a machine that reaches it through a control plane. */
      facts: { name: provider.name, description: provider.description, app: provider.app, capabilities: [...provider.capabilities].sort(), lifetimeLimit: provider.lifetimeLimit !== false },
    }
  })

export type Engine = Effect.Success<ReturnType<typeof makeEngine>>
