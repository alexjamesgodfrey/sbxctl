/**
 * The lifecycle engine for one profile: up (create or wake), sleep (snapshot and stop), rm, check
 * (which takes over the snapshot of a sandbox that put itself to sleep), and `plan`, which shows
 * what a sandbox would be made of.
 *
 * It knows no integration by name. Everything specific comes from the provider service and from
 * the profile's plugins, through the hooks in plugin.ts.
 */
import { randomBytes } from "node:crypto"
import { Cause, Effect, Exit, Schedule } from "effect"
import { checkedBaseImage, checkedImage, type ProfileConfig } from "./config.ts"
import { assemble, bootFromStdin, encodeCompactPayload, uploadCompact, uploadScript, waitThenBoot, type GuestBundle } from "./guest.ts"
import { isRepo, repoDirname, repoUrl, say, sq } from "./host.ts"
import { INSPECT_SCRIPT, INSPECT_SECONDS, parseInspect } from "./inspect.ts"
import { orderedSteps } from "./image.ts"
import type {
  Awaitable, CommandContext, Finding, GuestContribution, ImageSpec, Instance, ProfileContext, Registry, SandboxContext, SandboxInfo, SandboxPlugin, SandboxSpec, VolumeMountSpec,
} from "./plugin.ts"
import { fail, instanceName, SandboxProvider, SbxError, type ProviderInstance } from "./provider.ts"
import { LEND_NAME_RE, MCP_NAME_RE, NETWORK_FEATURES, publishedPorts } from "./plugin.ts"
import { originOf } from "./repo.ts"
import { makeSharing, me } from "./shared.ts"
import type { Kind, Sandbox, Store } from "./state.ts"
import { base, BASE_IMAGE, setupFiles } from "../plugins/base/index.ts"

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
/** What git itself allows at least: nothing that reads as an option, no blanks. */
const BRANCH_RE = /^[^-\s][^\s]*$/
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
    return Effect.isEffect(result)
      ? (result as Effect.Effect<A, unknown>).pipe(Effect.mapError(asSbx(what)))
      : Effect.tryPromise({ try: () => Promise.resolve(result as A | Promise<A>), catch: asSbx(what) })
  })

/** An Effect as a Promise that rejects with a plain Error carrying the message. */
const promise = <A>(effect: Effect.Effect<A, SbxError>): Promise<A> =>
  Effect.runPromiseExit(effect).then((exit) => (Exit.isSuccess(exit) ? exit.value : Promise.reject(new Error(text(Cause.squash(exit.cause))))))

const handle = (instance: ProviderInstance): Instance => ({
  id: instance.id,
  exec: (command, options) => promise(instance.exec(command, options)),
  tunnelUrl: (port) => promise(instance.tunnelUrl(port)),
  connectToken: (port, metadata) => promise(instance.connectToken(port, metadata)),
  sidecarExec: (sidecar, command, options) => promise(instance.sidecarExec(sidecar, command, options)),
  ...(instance.reloadVolumes ? { reloadVolumes: () => promise(instance.reloadVolumes!) } : {}),
})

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

export interface UpOptions {
  readonly repo?: string
  readonly branch?: string
  readonly baseImage?: string
  readonly prebuiltImage?: string
  readonly imageCommands?: ReadonlyArray<string>
  /** For a new sandbox: "preview" makes it one branch's preview (see `sbx preview`). */
  readonly kind?: Kind
  /** Introduce the sandbox to clients again (it always happens on the first boot). */
  readonly pair?: boolean
  /** Open desktop apps; false prints links instead. */
  readonly open?: boolean
}

export interface Plan {
  readonly sandbox: string
  readonly profile: string
  readonly provider: string
  readonly image: { readonly base: string; readonly prebuilt?: boolean; readonly steps: ReadonlyArray<{ id: string; commands: ReadonlyArray<string> }> }
  /** `lifetimeLimit` false: the provider has no limit, and `timeoutHours` applies to nothing. */
  readonly resources: { cpu: number; memoryMiB: number; timeoutHours: number; lifetimeLimit: boolean; region?: string }
  readonly spec: SandboxSpec
  readonly guest: { readonly env: Readonly<Record<string, string>>; readonly oneShot: ReadonlyArray<string>; readonly files: ReadonlyArray<string> }
}

export const makeEngine = (profile: ProfileConfig, store: Store) =>
  Effect.gen(function* () {
    const provider = yield* SandboxProvider
    const settings = profile.settings
    const plugins: ReadonlyArray<SandboxPlugin> = [base(), ...profile.plugins]
    const registry: Registry = { agents: [], mcpServers: [], lends: [], forwards: [], clientPorts: [], edge: { domains: [], hosts: [], secrets: [] } }
    const pctx: ProfileContext = {
      profile: { name: profile.name, base: profile.base, dir: profile.dir },
      settings,
      provider: {
        name: provider.name,
        description: provider.description,
        app: provider.app,
        capabilities: provider.capabilities,
        lifetimeLimit: provider.lifetimeLimit !== false,
        hasSecret: (name) => promise(provider.hasSecret(name)),
        putSecret: (name, values) => promise(provider.putSecret(name, values)),
        readSecret: (name) => promise(provider.readSecret(name)),
        identity: (sidecar) => promise(provider.identity(sidecar)),
        ...(provider.ensureVolume ? { ensureVolume: (name, options) => promise(provider.ensureVolume!(name, options)) } : {}),
        ...(provider.syncVolumeDir ? { syncVolumeDir: (options) => promise(provider.syncVolumeDir!(options)) } : {}),
      },
      registry,
      say,
    }

    if (profile.shared && !provider.capabilities.has("registry")) {
      return yield* fail(`profile ${profile.name} is shared, which needs a provider that keeps a registry of sandboxes; ${provider.name} doesn't`)
    }
    /** For a shared profile: the registry everyone's sandboxes are kept in (see shared.ts). */
    const sharing = makeSharing(provider.kv, store, profile)
    const trustedRepo = profile.repo ? (originOf(profile.repo) ?? settings.repo) : undefined
    const ownSetup = trustedRepo ? repoDirname(repoUrl(trustedRepo)) : ""
    /** The engine's own notes on a sandbox, next to the plugins' in the state database. */
    const notes = (name: string) => store.plugin(name, "core")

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

    const info = (sandbox: Sandbox, firstBoot: boolean): SandboxInfo => {
      const repos = sandbox.repo ? [repoDirname(sandbox.workdir)] : []
      for (const r of settings.repos) if (!repos.includes(repoDirname(repoUrl(r)))) repos.push(repoDirname(repoUrl(r)))
      return { name: sandbox.name, repo: sandbox.repo, branch: sandbox.branch, workdir: sandbox.workdir, repos, firstBoot, kind: sandbox.kind, owner: sandbox.owner }
    }
    const wctx = (plugin: SandboxPlugin, sandbox: Sandbox, flags: { firstBoot?: boolean; planning?: boolean } = {}): SandboxContext => ({
      ...pctx,
      sandbox: info(sandbox, flags.firstBoot ?? false),
      state: store.plugin(sandbox.name, plugin.id),
      local: store.local(sandbox.name, plugin.id),
      planning: flags.planning ?? false,
    })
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
     * A sandbox stays with the provider it was made with: its snapshots and its instance are
     * that provider's. The name of another provider, when the profile has changed to one since.
     */
    const madeElsewhere = (sandbox: Sandbox) => {
      const made = notes(sandbox.name).get().provider
      return typeof made === "string" && made !== provider.name ? made : null
    }
    const elsewhere = (sandbox: Sandbox, made: string) =>
      fail(`${sandbox.name} was made with the ${made} provider, and profile ${profile.name} now uses ${provider.name}: use and remove it with the profile's provider set back to ${made}`)

    const need = (name: string) =>
      Effect.gen(function* () {
        // In a shared profile someone else may have made, woken or removed it since we looked.
        yield* sharing.refresh(name)
        const sandbox = store.get(name)
        if (!sandbox) return yield* fail(`no sandbox named ${name}`)
        if (sandbox.profile !== profile.name) return yield* fail(`${name} belongs to profile ${sandbox.profile}, not ${profile.name}`)
        const made = madeElsewhere(sandbox)
        if (made) return yield* elsewhere(sandbox, made)
        return sandbox
      })
    const running = (sandbox: Sandbox) => (sandbox.instanceId ? provider.find(sandbox.instanceId) : Effect.succeed(null))

    const resolveImageSpec = (overrides?: {
      readonly baseImage?: string
      readonly prebuiltImage?: string
      readonly imageCommands?: ReadonlyArray<string>
    }): Effect.Effect<ImageSpec, SbxError> =>
      Effect.try({
        try: () => {
          const refuse = (msg: string): never => {
            throw fail(msg)
          }
          const prebuiltOverride = checkedBaseImage(refuse, overrides?.prebuiltImage)
          if (prebuiltOverride) {
            return { base: prebuiltOverride, steps: [], prebuilt: true }
          }
          const baseOverride = checkedBaseImage(refuse, overrides?.baseImage)
          const extraCommands = overrides?.imageCommands?.length
            ? checkedImage(refuse, overrides.imageCommands)
            : []
          if (!baseOverride && extraCommands.length === 0 && settings.baseImagePrebuilt && settings.baseImage) {
            return { base: settings.baseImage, steps: [], prebuilt: true }
          }
          const effectiveBase = baseOverride ?? settings.baseImage ?? BASE_IMAGE
          const effectiveSettings = {
            ...settings,
            baseImage: effectiveBase,
            image: [...settings.image, ...extraCommands],
          }
          const effectivePctx: ProfileContext = { ...pctx, settings: effectiveSettings }
          return {
            base: effectiveBase,
            steps: plugins.flatMap((p) => p.image?.(effectivePctx) ?? []),
          }
        },
        catch: asSbx("image"),
      })

    const sandboxSpec = (sandbox: Sandbox, flags: { firstBoot: boolean; planning: boolean }) =>
      Effect.gen(function* () {
        let spec: SandboxSpec = { env: CORE_ENV, egress: [], sidecars: [], ...(settings.runtime ? { runtime: settings.runtime } : {}) }
        const parts = yield* each((p) => p.sandbox && lift(p.id, () => p.sandbox!(wctx(p, sandbox, flags))))
        const volumeMap = new Map<string, VolumeMountSpec>()
        for (const { value: part } of parts) {
          const runtime = part.runtime === "vm" || spec.runtime === "vm" ? "vm" : (part.runtime ?? spec.runtime)
          const ports = [...(spec.ports ?? []), ...(part.ports ?? [])]
          const inboundCidrs = [...(spec.inboundCidrs ?? []), ...(part.inboundCidrs ?? [])]
          for (const volume of part.volumes ?? []) volumeMap.set(volume.mountPath, volume)
          spec = {
            env: { ...spec.env, ...part.env },
            egress: [...spec.egress, ...(part.egress ?? [])],
            sidecars: [...spec.sidecars, ...(part.sidecars ?? [])],
            ...(volumeMap.size ? { volumes: [...volumeMap.values()] } : {}),
            ...(ports.length ? { ports } : {}),
            ...(inboundCidrs.length ? { inboundCidrs } : {}),
            ...(runtime ? { runtime } : {}),
          }
        }
        return spec
      })

    const guestBundle = (sandbox: Sandbox, flags: { firstBoot: boolean; planning: boolean }) =>
      Effect.gen(function* () {
        const parts = yield* each((p) => p.guest && lift(p.id, () => p.guest!(wctx(p, sandbox, flags))))
        const core = {
          SBX_NAME: sandbox.name,
          SBX_REPO: sandbox.repo ?? "",
          SBX_BRANCH: sandbox.branch ?? "",
          SBX_WORKDIR: sandbox.workdir,
          // A preview is for looking at the running app: no first-boot agents saying hello.
          SBX_WELCOME: settings.welcome.enabled && sandbox.kind !== "preview" ? "1" : "0",
          SBX_KIND: sandbox.kind,
          SBX_OWNER: sandbox.owner,
          // The repos whose own .sbxctl/setup.sh may run here: the one whose config this profile
          // comes from, which is the one that was trusted. A repo that is merely cloned into a
          // sandbox runs nothing by itself.
          SBX_OWN_SETUP: ownSetup,
          // Asked for by `sbx preview`: bring the checkout to its branch's head on this boot.
          SBX_SYNC: notes(sandbox.name).get().sync === true ? "1" : "0",
          SBX_WELCOME_PROMPT: settings.welcome.prompt,
          SBX_AGENTS: registry.agents.map((a) => a.id).join(" "),
        }
        // What plugins registered for each other, for the steps that need it inside the sandbox.
        const shared: GuestContribution = {
          files: [
            { path: "/run/sbx/agents.json", content: JSON.stringify(registry.agents) },
            { path: "/run/sbx/mcp.json", content: JSON.stringify(registry.mcpServers), mode: "644" },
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
      // A provider can take a moment to release the name after the previous instance stopped
      // (waking right after a sleep): wait for it.
      const attempt = (): Effect.Effect<ProviderInstance, SbxError> =>
        provider.create(request, { announceBuild: say }).pipe(
          Effect.catchTag("NameInUse", () => {
            if (Date.now() > deadline) return Effect.fail(fail(`${name}: its previous instance is still shutting down; try again shortly`))
            if (!told) say("its previous instance is still shutting down; waiting for it")
            told = true
            return Effect.sleep("3 seconds").pipe(Effect.andThen(Effect.suspend(attempt)))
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
              `last=${sq(last)}; ev_n=0; for _ in $(seq 1 300); do if [ -f /run/sbx/events ]; then ev_i=0; while IFS= read -r ev || [ -n "$ev" ]; do if [ "$ev_i" -ge "$ev_n" ] && [ -n "$ev" ]; then printf 'E:%s\\n' "$ev"; ev_n=$((ev_i + 1)); fi; ev_i=$((ev_i + 1)); done < /run/sbx/events; fi; if [ -s /run/sbx/t3-pair-url ]; then printf 'E:t3:pair-url:%s\\n' "$(cat /run/sbx/t3-pair-url)"; rm -f /run/sbx/t3-pair-url; fi; s=$(cat /run/sbx/state 2>/dev/null || true); if [ -n "$s" ] && [ "$s" != "$last" ]; then printf 'S:%s\\n' "$s"; last="$s"; fi; if [ "$s" = ready ] || [ "\${s#failed}" != "$s" ]; then exit 0; fi; sleep 0.05; done`,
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

    const printInfo = (sandbox: Sandbox, instance: ProviderInstance) =>
      Effect.gen(function* () {
        const lines = yield* each((p) => p.info && lift(p.id, () => p.info!(wctx(p, sandbox), handle(instance))).pipe(Effect.catch(() => Effect.succeed([] as ReadonlyArray<string>))))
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

    /** Make `snapshot` the one the sandbox wakes from. Returns the older ones, newest first. */
    const keep = (sandbox: Sandbox, snapshot: string) => {
      const older = [sandbox.snapshotId, ...sandbox.snapshotHistory].filter((s): s is string => !!s && s !== snapshot)
      store.update(sandbox.name, { snapshotId: snapshot, snapshotHistory: older })
      return older
    }
    /** Delete the snapshots beyond the profile's `keepSnapshots`. */
    const prune = (name: string, older: ReadonlyArray<string>) =>
      Effect.gen(function* () {
        const kept = Math.max(0, settings.keepSnapshots - 1)
        for (const old of older.slice(kept)) {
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
        if (sandbox.status !== "awake") return sandbox
        const id = sandbox.instanceId
        const left = id ? yield* provider.exitSnapshot(id, { waitSeconds }) : { none: "" }
        // Another command (`sbx ls` elsewhere, say) may have dealt with it while this one waited.
        const now = store.get(sandbox.name)
        if (!now || now.instanceId !== id || now.status !== "awake") {
          if ("snapshot" in left && left.snapshot !== now?.snapshotId) yield* Effect.ignore(provider.deleteSnapshot(left.snapshot))
          return now ?? sandbox
        }
        if ("snapshot" in left) {
          const older = keep(now, left.snapshot)
          store.update(sandbox.name, { status: "asleep", instanceId: null, sleptAt: Date.now() / 1000 })
          yield* prune(sandbox.name, older)
          say(`${sandbox.name} went to sleep by itself (snapshot ${left.snapshot})`)
        } else {
          const why = left.none ? ` (${left.none})` : ""
          say(`${sandbox.name}: its instance stopped without leaving a snapshot${why}; ${now.snapshotId ? "the last one is what it wakes from" : "there is none to wake from"}`)
          store.update(sandbox.name, { status: now.snapshotId ? "asleep" : "crashed", instanceId: null })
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
        for (const id of ids) yield* provider.discardExitSnapshot(id).pipe(Effect.catch(() => Effect.sync(() => void pending.push(id))))
        notes(name).set({ leftovers: pending })
      })

    const needAwake = (sandbox: Sandbox) =>
      Effect.gen(function* () {
        const instance = yield* running(sandbox)
        if (!instance) {
          // Recorded as awake, so it stopped by itself: note that while we are here.
          yield* Effect.ignore(sharing.exclusive(sandbox.name, "checking on", settle(sandbox, 20), { skipIfBusy: true }))
          return yield* fail(`${sandbox.name} is asleep; \`sbx up ${sandbox.name}\` first`)
        }
        return instance
      })

    // ------------------------------------------------------------ commands

    const up = (name: string, options: UpOptions = {}): Effect.Effect<void, SbxError> =>
      !NAME_RE.test(name)
        ? Effect.fail(fail("sandbox names are lowercase letters, digits and dashes (max 31)"))
        : options.branch !== undefined && !BRANCH_RE.test(options.branch)
          ? Effect.fail(fail(`${JSON.stringify(options.branch)} is not a branch name`))
          : options.repo !== undefined && !isRepo(options.repo)
            ? Effect.fail(fail(`a repo is "owner/name" or a git URL, not ${JSON.stringify(options.repo)}`))
            : sharing.exclusive(name, "waking", waking(name, options)).pipe(Effect.asVoid)

    const waking = (name: string, options: UpOptions) =>
      Effect.gen(function* () {
        let sandbox = store.get(name)
        if (!sandbox) {
          const chosen = options.repo ?? settings.repo
          const repo = chosen ? repoUrl(chosen) : null
          // Fail before creating anything if a plugin can't do its part (e.g. join its tailnet).
          yield* each((p) => p.preflight && lift(p.id, () => p.preflight!(pctx)))
          sandbox = store.create(name, profile.name, repo, options.branch ?? null, `/work/${repoDirname(repo)}`, { owner: me(), kind: options.kind ?? "dev" })
          notes(name).set({ provider: provider.name })
          say(`created sandbox ${name} in profile ${profile.name}`)
        } else if (sandbox.profile !== profile.name) {
          return yield* fail(`${name} belongs to profile ${sandbox.profile}, not ${profile.name}`)
        } else if (madeElsewhere(sandbox)) {
          return yield* elsewhere(sandbox, madeElsewhere(sandbox)!)
        } else if (options.repo && repoUrl(options.repo) !== sandbox.repo) {
          return yield* fail(`${name} already exists for ${sandbox.repo}; pick another name or \`sbx rm ${name}\``)
        }

        const already = yield* running(sandbox)
        if (already) {
          say(`${name} is already awake`)
          // Someone else may have woken it: this machine still needs its way in.
          yield* introduce(sandbox, already, { pair: options.pair ?? false, open: options.open ?? true }, false, sandbox.kind === "preview" && !options.pair)
          return yield* printInfo(sandbox, already)
        }
        if (sandbox.status === "awake") {
          sandbox = yield* settle(sandbox, 600).pipe(Effect.mapError((e) => fail(`${name}'s instance stopped and the snapshot it left isn't there yet (${e.message}); try again shortly`)))
        }

        const t0 = Date.now()
        const firstBoot = sandbox.snapshotId === null
        const flags = { firstBoot, planning: false }
        const imgSpec = firstBoot
          ? yield* resolveImageSpec({
              ...(options.baseImage ? { baseImage: options.baseImage } : {}),
              ...(options.prebuiltImage ? { prebuiltImage: options.prebuiltImage } : {}),
              ...(options.imageCommands?.length ? { imageCommands: options.imageCommands } : {}),
            })
          : null
        const [spec, bundle] = yield* Effect.all([sandboxSpec(sandbox, flags), guestBundle(sandbox, flags)], { concurrency: 2 })
        const bootId = randomBytes(6).toString("hex")
        const useStdinBoot = Boolean(provider.supportsStdinBoot)
        say(`${firstBoot ? "creating" : "waking"} ${name}`)
        const instance = yield* create(name, {
          name: instanceName(name),
          image: firstBoot ? { spec: imgSpec! } : { snapshot: sandbox.snapshotId! },
          command: useStdinBoot ? bootFromStdin() : waitThenBoot(bootId),
          spec,
          cpu: settings.cpu,
          memoryMiB: settings.memoryMiB,
          timeoutSeconds: Math.round(settings.timeoutHours * 3600),
          ...(settings.region ? { region: settings.region } : {}),
        })
        store.update(name, { instanceId: instance.id, status: "awake", wokeAt: Date.now() / 1000 })
        const current = store.get(name)!

        const introOpts = { pair: options.pair || firstBoot, open: options.open ?? true }
        const networkOnly = current.kind === "preview" && !options.pair
        const seenEvents = new Set<string>()
        const pendingEvents: Promise<unknown>[] = []
        const dispatchEvent = (ev: string) => {
          if (seenEvents.has(ev)) return
          seenEvents.add(ev)
          const h = handle(instance)
          for (const p of plugins) {
            if ((!networkOnly || p.kind === "network") && p.bootEvent) {
              pendingEvents.push(Promise.resolve().then(() => p.bootEvent!(wctx(p, current, flags), h, ev, introOpts)).catch(() => {}))
            }
          }
        }
        dispatchEvent("created")

        const recordBoot = eachSoft("recording the boot", (p) => p.afterBoot && lift(p.id, () => p.afterBoot!(wctx(p, current, flags), handle(instance))))
        yield* Effect.all(
          [
            Effect.gen(function* () {
              if (useStdinBoot && instance.streamBoot) {
                let last = ""
                const streamed = yield* instance.streamBoot(
                  encodeCompactPayload(bundle.files),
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
                  { timeoutSeconds: 600 },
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
                  yield* waitReady(instance, 600, { last, onEvent: dispatchEvent })
                }
              } else if (provider.name === "modal") {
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
                  timeoutSeconds: 600,
                  onStdout: stream.onStdout,
                })
                stream.flush(put.stdout)
                if (!uploaded && put.code !== 0) return yield* fail(`uploading the boot files failed: ${put.stderr.slice(-400)}`)
                if (last === "ready") return
                if (last.startsWith("failed")) {
                  const log = yield* instance.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
                  return yield* fail(`boot ${last}\n${log.stdout}`)
                }
                yield* waitReady(instance, 600, { last, onEvent: dispatchEvent })
              } else {
                const put = yield* instance.exec("bash -s", { stdin: uploadScript(bundle.files, { flag: `/run/sbx/go-${bootId}` }) })
                if (put.code !== 0) return yield* fail(`uploading the boot files failed: ${put.stderr.slice(-400)}`)
                yield* waitReady(instance, 600, { onEvent: dispatchEvent })
              }
            }),
            instance.awaitSidecars ?? Effect.void,
          ],
          { concurrency: "unbounded", discard: true },
        ).pipe(
          Effect.tapError(() =>
            recordBoot.pipe(
              Effect.andThen(
                Effect.sync(() =>
                  say(
                    `boot failed; instance ${instance.id} left running for inspection (\`sbx logs ${name}\`, \`sbx rm ${name}\`)` +
                      // Nothing ends it by itself there, as a lifetime limit would.
                      (provider.lifetimeLimit === false ? `; on ${provider.name} it stays up, and is paid for, until \`sbx sleep ${name}\` or \`sbx rm ${name}\`` : ""),
                  ),
                ),
              ),
            ),
          ),
        )
        yield* recordBoot
        if (notes(name).get().sync === true) notes(name).set({ sync: false })
        say(`${name} ready in ${Math.round((Date.now() - t0) / 1000)}s`)
        // By now the instance this one replaced has finished stopping, and its exit snapshot exists.
        yield* discardLeftovers(name)
        // A preview is for looking at the running app: it is only added to your apps when asked.
        // The network still gives this machine its way in.
        yield* Effect.all(
          [
            introduce(store.get(name)!, instance, introOpts, firstBoot, networkOnly),
            sharing.flush(name),
          ],
          { concurrency: 2, discard: true },
        )
        yield* printInfo(store.get(name)!, instance)
      })

    /**
     * A preview: a sandbox for one branch, to look at the running app. Made on first use; after
     * that, each call brings it to the branch's head and starts everything again on that code,
     * which is a sleep and a wake. Whatever was changed in it by hand is put aside with git stash.
     */
    const preview = (name: string, options: { branch: string; head?: string; pr?: number; pair?: boolean; open?: boolean }): Effect.Effect<void, SbxError> =>
      !BRANCH_RE.test(options.branch)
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
    const urls = (name: string) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        const network = registry.network
        if (!network) return [] as Array<{ name: string; url: string }>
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
    const introduce = (sandbox: Sandbox, instance: ProviderInstance, options: { pair: boolean; open: boolean }, firstBoot = false, networkOnly = false) =>
      eachSoft("introducing the sandbox", (p) => (!networkOnly || p.kind === "network") && p.ready ? lift(p.id, () => p.ready!(wctx(p, sandbox, { firstBoot }), handle(instance), options)) : undefined)

    const pair = (name: string, options: { open?: boolean } = {}) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* needAwake(sandbox)
        yield* introduce(sandbox, instance, { pair: true, open: options.open ?? true })
      })

    const sleep = (name: string, reason = ""): Effect.Effect<void, SbxError> => sharing.exclusive(name, "putting to sleep", sleeping(name, reason)).pipe(Effect.asVoid)

    const sleeping = (name: string, reason: string) =>
      Effect.gen(function* () {
        const sandbox = yield* need(name)
        const instance = yield* running(sandbox)
        if (!instance) {
          if (sandbox.status === "awake") yield* settle(sandbox, 120)
          else say(`${name} is not running`)
          return
        }
        const t0 = Date.now()
        say(`sleeping ${name}${reason ? ` (${reason})` : ""}`)
        yield* eachSoft("before sleep", (p) => p.beforeSleep && lift(p.id, () => p.beforeSleep!(wctx(p, sandbox), handle(instance))))
        const t1 = Date.now()
        // Stopping cleanly is best effort. If it can't be confirmed (the connection dropped, e.g.
        // because this machine slept mid-way), the snapshot is still taken: an instance must never
        // be left running with its services half-stopped.
        yield* instance.exec("[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*", { timeoutSeconds: 180 }).pipe(
          Effect.catch((e) => Effect.sync(() => say(`warning: couldn't confirm a clean stop (${e.message}); snapshotting anyway`))),
        )
        const t2 = Date.now()
        yield* sharing.holding(name)
        const taken = yield* instance.snapshot.pipe(Effect.result)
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
        yield* instance.terminate
        store.update(name, { status: "asleep", instanceId: null, sleptAt: Date.now() / 1000 })
        notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), instance.id] })
        yield* prune(name, older)
        const parts = { "before sleep": t1 - t0, stopping: t2 - t1, snapshot: t3 - t2 }
        const detail = Object.entries(parts).filter(([, ms]) => ms >= 3000).map(([k, ms]) => `${k} ${Math.round(ms / 1000)}s`).join(", ")
        say(`${name} asleep (snapshot ${snapshot}, ${Math.round((Date.now() - t0) / 1000)}s${detail ? `: ${detail}` : ""})`)
      })

    const rm = (name: string, options: { keepSnapshot?: boolean; force?: boolean } = {}): Effect.Effect<void, SbxError> =>
      sharing.exclusive(name, "removing", removing(name, options)).pipe(Effect.asVoid)

    const removing = (name: string, options: { keepSnapshot?: boolean; force?: boolean }) =>
      Effect.gen(function* () {
        let sandbox = yield* need(name)
        const instance = yield* running(sandbox)
        // An instance that stopped by itself may have left a snapshot: know about it, to delete it too.
        if (!instance) sandbox = yield* settle(sandbox, 60).pipe(Effect.catch((e) => Effect.sync(() => (say(`warning: ${e.message}`), sandbox))))
        if (!options.force) {
          const reasons = yield* each((p) => p.beforeRemove && lift(p.id, () => p.beforeRemove!(wctx(p, sandbox), instance ? handle(instance) : null)))
          const reason = reasons.map((r) => r.value).find((r) => r)
          if (reason) return yield* fail(reason)
        }
        if (instance) {
          yield* eachSoft("before removal", (p) => p.beforeSleep && lift(p.id, () => p.beforeSleep!(wctx(p, sandbox), handle(instance))))
          yield* sharing.holding(name)
          // Where the instance is its own snapshot, stopping it would leave it behind.
          yield* options.keepSnapshot || !instance.destroy ? instance.terminate : instance.destroy
          // The provider snapshots it on the way out all the same: wait briefly for that, to delete it.
          yield* Effect.ignore(provider.discardExitSnapshot(instance.id).pipe(Effect.retry({ times: 6, schedule: Schedule.spaced("3 seconds") })))
        }
        yield* sharing.holding(name)
        if (!options.keepSnapshot) {
          for (const snapshot of [sandbox.snapshotId, ...sandbox.snapshotHistory]) {
            if (snapshot) yield* provider.deleteSnapshot(snapshot).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete snapshot ${snapshot}: ${e.message}`))))
          }
        }
        yield* discardLeftovers(name)
        yield* eachSoft("cleaning up", (p) => p.removed && lift(p.id, () => p.removed!(wctx(p, sandbox))))
        store.delete(name)
        say(`removed ${name}`)
      })

    /** Upload the current setup scripts to a running sandbox and run them now. */
    const setup = (name: string) =>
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
        console.log(log.stdout.trimEnd())
        say(`setup on ${name} ${result.code === 0 ? "succeeded" : `failed (exit ${result.code})`}; full log: /var/log/sbx-setup.log`)
        return result.code
      })

    const logs = (name: string, lines: number) =>
      Effect.gen(function* () {
        const instance = yield* needAwake(yield* need(name))
        const out = yield* instance.exec(
          `tail -n ${lines} /var/log/sbx-boot.log; echo '--- t3'; tail -n ${lines} /var/log/t3.log 2>/dev/null; echo '--- tailscaled'; tail -n 20 /var/log/tailscaled.log 2>/dev/null; echo '--- sleep'; tail -n 20 /var/log/sbx-sleep.log 2>/dev/null`,
        )
        console.log(out.stdout)
      })

    const run = (name: string, command: string) =>
      Effect.gen(function* () {
        const instance = yield* needAwake(yield* need(name))
        const out = yield* instance.exec(command, { timeoutSeconds: 600 })
        process.stdout.write(out.stdout)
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
     * For the profile's sandboxes recorded as awake: record the ones whose instance has stopped
     * (put itself to sleep, reached the lifetime limit, crashed) as asleep. One whose snapshot is
     * still being written stays awake until the next look.
     */
    const check = Effect.gen(function* () {
      // A teammate may have woken a sandbox this machine never saw.
      yield* sync
      const awake = store.all().filter((s) => s.status === "awake" && s.profile === profile.name && !madeElsewhere(s))
      yield* Effect.forEach(
        awake,
        (listed) =>
          sharing
            .exclusive(
              listed.name,
              "checking on",
              Effect.gen(function* () {
                const sandbox = store.get(listed.name)
                if (sandbox?.status === "awake" && !(yield* running(sandbox))) yield* Effect.ignore(settle(sandbox, 0))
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
          if (source === "verdict:") verdict = { state: value as Verdict["state"], seconds: Number(seconds), source: from ?? "-", idleSeconds: Number.isFinite(Number(idle)) && idle !== undefined ? Number(idle) : Math.round(settings.idleMinutes * 60) }
          else if (source && value === "busy") sources.push({ name: source, use: "busy" })
          else if (source && /^\d+$/.test(value ?? "")) sources.push({ name: source, use: new Date(Number(value) * 1000) })
        }
        const rank = (s: Source) => (s.use === "busy" ? Infinity : s.use.getTime())
        sources.sort((x, y) => rank(y) - rank(x))
        return { sandbox: name, wokeAt: sandbox.wokeAt ? new Date(sandbox.wokeAt * 1000) : null, probed: out.code === 0, sources, verdict }
      })

    /** What `up` would create, without creating or minting anything. */
    const plan = (
      name: string,
      options: { repo?: string; baseImage?: string; prebuiltImage?: string; imageCommands?: ReadonlyArray<string> } = {},
    ): Effect.Effect<Plan, SbxError> =>
      Effect.gen(function* () {
        const chosen = options.repo ?? settings.repo
        const repo = chosen ? repoUrl(chosen) : null
        const sandbox: Sandbox = store.get(name) ?? {
          name, profile: profile.name, repo, branch: null, workdir: `/work/${repoDirname(repo)}`, status: "new",
          instanceId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
          kind: "dev", owner: me(), rev: 0,
        }
        const flags = { firstBoot: sandbox.snapshotId === null, planning: true }
        const spec = yield* sandboxSpec(sandbox, flags)
        const bundle: GuestBundle = yield* guestBundle(sandbox, flags)
        const image = yield* resolveImageSpec({
          ...(options.baseImage ? { baseImage: options.baseImage } : {}),
          ...(options.prebuiltImage ? { prebuiltImage: options.prebuiltImage } : {}),
          ...(options.imageCommands?.length ? { imageCommands: options.imageCommands } : {}),
        })
        return {
          sandbox: name,
          profile: profile.name,
          provider: provider.description,
          image: {
            base: image.base,
            ...(image.prebuilt ? { prebuilt: true } : {}),
            steps: orderedSteps(image).map((s) => ({ id: s.id, commands: s.commands })),
          },
          resources: { cpu: settings.cpu, memoryMiB: settings.memoryMiB, timeoutHours: settings.timeoutHours, lifetimeLimit: provider.lifetimeLimit !== false, ...(settings.region ? { region: settings.region } : {}) },
          spec,
          guest: { env: bundle.env, oneShot: bundle.secretNames, files: [...bundle.files.keys()].sort() },
        }
      })

    const buildImage = (
      options: { readonly baseImage?: string; readonly imageCommands?: ReadonlyArray<string> } = {},
    ) =>
      Effect.gen(function* () {
        if (!provider.buildImage) {
          return yield* fail(`${provider.description} does not support standalone image builds`)
        }
        const spec = yield* resolveImageSpec({
          ...(options.baseImage ? { baseImage: options.baseImage } : {}),
          ...(options.imageCommands?.length ? { imageCommands: options.imageCommands } : {}),
        })
        say(`building image from ${spec.base}`)
        const imageId = yield* provider.buildImage(spec, { announceBuild: say })
        say(`image ready: ${imageId}`)
        return {
          imageId,
          base: spec.base,
          steps: orderedSteps(spec).map((s) => s.id),
          prebuilt: true as const,
        }
      })

    const bakeImage = (
      options: {
        readonly baseImage?: string
        readonly imageCommands?: ReadonlyArray<string>
        readonly repo?: string
        readonly branch?: string
        readonly setupCommand?: string
      } = {},
    ) =>
      Effect.gen(function* () {
        if (!provider.capabilities.has("snapshots")) {
          return yield* fail(`${provider.description} does not support image snapshots`)
        }
        if (options.branch !== undefined && !BRANCH_RE.test(options.branch)) {
          return yield* fail(`${JSON.stringify(options.branch)} is not a branch name`)
        }
        if (options.repo !== undefined && !isRepo(options.repo)) {
          return yield* fail(`a repo is "owner/name" or a git URL, not ${JSON.stringify(options.repo)}`)
        }
        const specImg = yield* resolveImageSpec({
          ...(options.baseImage ? { baseImage: options.baseImage } : {}),
          ...(options.imageCommands?.length ? { imageCommands: options.imageCommands } : {}),
        })
        const chosenRepo = options.repo ?? settings.repo
        const repo = chosenRepo ? repoUrl(chosenRepo) : null
        const branch = options.branch ?? null
        const workdir = `/work/${repoDirname(repo)}`
        const bakeName = `bake-${randomBytes(4).toString("hex")}`
        const tempSandbox: Sandbox = {
          name: bakeName,
          profile: profile.name,
          repo,
          branch,
          workdir,
          status: "new",
          instanceId: null,
          snapshotId: null,
          snapshotHistory: [],
          createdAt: 0,
          wokeAt: null,
          sleptAt: null,
          plugins: {},
          kind: "dev",
          owner: me(),
          rev: 0,
        }
        const flags = { firstBoot: true, planning: false }
        const [spec, bundle] = yield* Effect.all(
          [sandboxSpec(tempSandbox, flags), guestBundle(tempSandbox, flags)],
          { concurrency: 2 },
        )
        say(`baking image ${specImg.base}${repo ? ` with ${repo}` : ""} (temporary sandbox ${bakeName})`)
        const instance = yield* create(bakeName, {
          name: instanceName(bakeName),
          image: { spec: specImg },
          command: ["bash", "-c", "trap 'exit 0' TERM; sleep infinity & wait $!"],
          spec,
          cpu: settings.cpu,
          memoryMiB: settings.memoryMiB,
          timeoutSeconds: 1800,
          ...(settings.region ? { region: settings.region } : {}),
        })
        return yield* Effect.gen(function* () {
          yield* instance.awaitSidecars ?? Effect.void
          const ghOwner = bundle.env.SBX_GH_OWNER
          const ghHelperLine = ghOwner
            ? `git config --global --unset-all credential.helper 2>/dev/null || true; git config --global --replace-all 'credential.https://github.com.helper' "!f() { test \\"\\$1\\" = get && printf 'username=x-access-token\\npassword=sbx-gh-%s\\n' '${ghOwner.replaceAll("'", "'\\''")}'; }; f"`
            : ""
          const gitConfigLine = [
            `git config --global --replace-all safe.directory '*'`,
            settings.git.name ? `git config --global user.name ${sq(settings.git.name)}` : "",
            settings.git.email ? `git config --global user.email ${sq(settings.git.email)}` : "",
          ]
            .filter(Boolean)
            .join("; ")
          const cloneBlock = repo
            ? branch
              ? `( umask 002; git clone --depth=1 --single-branch --no-tags --branch ${sq(branch)} -- ${sq(repo)} ${sq(workdir)} 2>&1 ) || { rm -rf ${sq(workdir)} && ( umask 002; git clone --depth=1 --single-branch --no-tags -- ${sq(repo)} ${sq(workdir)} ) && ( umask 002; git -C ${sq(workdir)} checkout -b ${sq(branch)} ); }`
              : `( umask 002; git clone --depth=1 --single-branch --no-tags -- ${sq(repo)} ${sq(workdir)} 2>&1 )`
            : `mkdir -p ${sq(workdir)}`
          const setupBlock = options.setupCommand?.trim()
            ? `( umask 002; cd ${sq(workdir)} && bash -c ${sq(options.setupCommand.trim())} )`
            : ownSetup
              ? `[ -f ${sq(`${workdir}/.sbxctl/setup.sh`)} ] && ( umask 002; cd ${sq(workdir)} && bash ${sq(`${workdir}/.sbxctl/setup.sh`)} ) || true`
              : "true"
          const bakeScript = [
            "set -euo pipefail",
            "umask 022",
            "getent group sbx >/dev/null || groupadd sbx",
            "mkdir -p /work /var/lib/sbx /opt/t3/runtime/versions",
            "chgrp sbx /work && chmod 2775 /work",
            "setfacl -R -m g:sbx:rwX -m m::rwX -m d:g:sbx:rwX /work 2>/dev/null || true",
            gitConfigLine,
            ghHelperLine,
            cloneBlock,
            setupBlock,
            `for _root in "\${SBX_CACHE_DIR:-/mnt/sbx-cache}/.t3-runtime" "\${T3CODE_SHARED_SESSIONS_DIR:-/mnt/t3-sessions}/.t3-runtime"; do
  [ -d "$_root" ] || continue
  _best=""
  for _cand in "$_root"/*/versions/*/t3.zst "$_root"/*/versions/*/t3; do
    [ -f "$_cand" ] && _best="$_cand"
  done
  if [ -n "$_best" ]; then
    _ver=$(basename "$(dirname "$_best")")
    _dest="/opt/t3/runtime/versions/$_ver"
    if [ ! -x "$_dest/t3" ]; then
      mkdir -p "$_dest"
      case "$_best" in
        *.zst) command -v zstd >/dev/null 2>&1 && zstd -dq -T0 "$_best" -o "$_dest/t3" && chmod 755 "$_dest/t3" && printf '%s' "$_ver" > "$_dest/.install-complete" ;;
        *) cp -f "$_best" "$_dest/t3" && chmod 755 "$_dest/t3" && printf '%s' "$_ver" > "$_dest/.install-complete" ;;
      esac
    fi
    break
  fi
done`,
            "rm -rf /run/sbx/* /var/log/sbx-*.log /var/log/sshd.log /var/log/ssh-relay.log /root/.t3/userdata /home/*/.t3/userdata /tmp/* 2>/dev/null || true",
            "touch /var/lib/sbx/baked-base",
          ]
            .filter(Boolean)
            .join("\n")
          say("cloning repo and running setup inside builder sandbox…")
          const res = yield* instance.exec(bakeScript, { timeoutSeconds: 1800 })
          if (res.code !== 0) {
            const detail = `${res.stdout}\n${res.stderr}`.trim().slice(-600)
            return yield* fail(`bake failed (exit ${res.code})${detail ? `\n${detail}` : ""}`)
          }
          say("taking immutable base image snapshot…")
          const imageId = yield* instance.snapshot
          say(`baked image ready: ${imageId}`)
          return { imageId, base: specImg.base, repo, branch, prebuilt: true as const }
        }).pipe(
          Effect.ensuring(
            (instance.destroy ?? instance.terminate).pipe(
              Effect.andThen(Effect.ignore(provider.discardExitSnapshot(instance.id))),
              Effect.ignore,
            ),
          ),
        )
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
      for (const plugin of plugins) {
        if (!plugin.doctor) continue
        const result = yield* lift(plugin.id, () => plugin.doctor!(pctx)).pipe(Effect.result)
        if (result._tag === "Success") findings.push(...result.success)
        else findings.push({ level: "fix", label: `${plugin.id}: check failed`, fix: result.failure.message })
      }
      if (profile.shared) {
        findings.push({ level: "info", label: `shared: its sandboxes are kept in ${provider.description}'s registry. Everyone who uses the profile sees them, and acts with the credentials stored there` })
      }
      if (!plugins.some((p) => p.id === "sleep")) {
        findings.push({ level: "info", label: `idle sleep: off (add the sleep plugin). Sandboxes sleep by \`sbx sleep\`${provider.lifetimeLimit !== false ? " or at the lifetime limit" : ""}` })
      }
      findings.push({ level: "info", label: `sandbox: ${settings.cpu} CPU, ${settings.memoryMiB} MiB; plugins: ${plugins.map((p) => p.id).join(", ")}` })
      return findings
    })

    /** After the last lifecycle operation of a command. */
    const finish = eachSoft("finishing", (p) => p.finish && lift(p.id, () => p.finish!(pctx)))

    /** What a plugin's command gets (see CommandContext). */
    const commandContext = (plugin: SandboxPlugin): CommandContext => ({
      ...pctx,
      open: (name, options = {}) =>
        promise(
          Effect.gen(function* () {
            let sandbox = yield* need(name)
            let instance = yield* running(sandbox)
            if (!instance) {
              if (!options.wake) return null
              // Whatever the wake prints is for people; this command's output may be a byte stream.
              const log = console.log
              console.log = (...args: unknown[]) => console.error(...args)
              yield* up(name, { open: false }).pipe(Effect.ensuring(Effect.sync(() => (console.log = log))))
              sandbox = store.get(name)!
              instance = yield* running(sandbox)
              if (!instance) return yield* fail(`${name} did not stay awake`)
            }
            return { ctx: wctx(plugin, sandbox), instance: handle(instance) }
          }),
        ),
      reloadAwakeVolumes: () =>
        promise(
          Effect.gen(function* () {
            yield* sync
            const awake = store.all().filter((s) => s.status === "awake" && s.profile === profile.name && !madeElsewhere(s))
            const reloaded: string[] = []
            yield* Effect.forEach(
              awake,
              (sandbox) =>
                Effect.gen(function* () {
                  const instance = yield* running(sandbox).pipe(Effect.catch(() => Effect.succeed(null)))
                  if (!instance?.reloadVolumes) return
                  const result = yield* instance.reloadVolumes.pipe(Effect.result)
                  if (result._tag === "Success") reloaded.push(sandbox.name)
                  else say(`warning: could not reload volumes for ${sandbox.name}: ${result.failure.message}`)
                }),
              { concurrency: 4, discard: true },
            )
            return reloaded
          }),
        ),
    })

    return { profile, plugins, context: pctx, commandContext, up, preview, urls, pair, sleep, rm, setup, logs, run, inspect, check, activity, plan, buildImage, bakeImage, doctor, finish, sync }
  })

export type Engine = Effect.Success<ReturnType<typeof makeEngine>>
