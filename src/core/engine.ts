/**
 * The lifecycle engine for one profile: up (create or wake), sleep (snapshot and stop), rm, reap
 * (the idle sweep, which also takes over the snapshot of a sandbox that put itself to sleep), and
 * `plan`, which shows what a sandbox would be made of.
 *
 * It knows no integration by name. Everything specific comes from the provider service and from
 * the profile's plugins, through the hooks in plugin.ts.
 */
import { randomBytes } from "node:crypto"
import { Cause, Effect, Exit, Schedule } from "effect"
import type { ProfileConfig } from "./config.ts"
import { assemble, uploadScript, waitThenBoot, type GuestBundle } from "./guest.ts"
import { duration, isRepo, repoDirname, repoUrl, say, sq } from "./host.ts"
import { orderedSteps } from "./image.ts"
import type {
  Activity, Awaitable, Finding, GuestContribution, ImageSpec, ProfileContext, Registry, SandboxHandle, SandboxSpec, WorkspaceContext, WorkspaceInfo, WorkspacePlugin,
} from "./plugin.ts"
import { fail, sandboxName, SandboxProvider, SbxError, type ProviderSandbox } from "./provider.ts"
import { publishedPorts } from "./plugin.ts"
import { originOf } from "./repo.ts"
import { makeSharing, me } from "./shared.ts"
import type { Kind, Store, Workspace } from "./state.ts"
import { BASE_IMAGE, setupFiles, workspace as workspacePlugin } from "../plugins/workspace/index.ts"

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

const handle = (sandbox: ProviderSandbox): SandboxHandle => ({
  id: sandbox.id,
  exec: (command, options) => promise(sandbox.exec(command, options)),
  tunnelUrl: (port) => promise(sandbox.tunnelUrl(port)),
})

/** One source from /run/sbx/activity.sh inside a workspace. */
export interface Source {
  readonly name: string
  /** In use right now, or when it was last used. */
  readonly use: "busy" | Date
}

export interface UpOptions {
  readonly repo?: string
  readonly branch?: string
  /** For a new workspace: "preview" makes it one branch's preview (see `sbx preview`). */
  readonly kind?: Kind
  /** Introduce the workspace to clients again (it always happens on the first boot). */
  readonly pair?: boolean
  /** Open desktop apps; false prints links instead. */
  readonly open?: boolean
}

export interface Plan {
  readonly workspace: string
  readonly profile: string
  readonly provider: string
  readonly image: { readonly base: string; readonly steps: ReadonlyArray<{ id: string; commands: ReadonlyArray<string> }> }
  readonly resources: { cpu: number; memoryMiB: number; timeoutHours: number; region?: string }
  readonly sandbox: SandboxSpec
  readonly guest: { readonly env: Readonly<Record<string, string>>; readonly oneShot: ReadonlyArray<string>; readonly files: ReadonlyArray<string> }
}

export const makeEngine = (profile: ProfileConfig, store: Store) =>
  Effect.gen(function* () {
    const provider = yield* SandboxProvider
    const settings = profile.settings
    const plugins: ReadonlyArray<WorkspacePlugin> = [workspacePlugin(), ...profile.plugins]
    const registry: Registry = { agents: [], forwards: [] }
    const pctx: ProfileContext = {
      profile: { name: profile.name, base: profile.base, dir: profile.dir },
      settings,
      provider: {
        name: provider.name,
        description: provider.description,
        app: provider.app,
        capabilities: provider.capabilities,
        hasSecret: (name) => promise(provider.hasSecret(name)),
        putSecret: (name, values) => promise(provider.putSecret(name, values)),
        readSecret: (name) => promise(provider.readSecret(name)),
        identity: (sidecar) => promise(provider.identity(sidecar)),
      },
      registry,
      say,
    }

    if (profile.shared && !provider.capabilities.has("registry")) {
      return yield* fail(`profile ${profile.name} is shared, which needs a provider that keeps a registry of workspaces; ${provider.name} doesn't`)
    }
    /** For a shared profile: the registry everyone's workspaces are kept in (see shared.ts). */
    const sharing = makeSharing(provider.kv, store, profile)
    const selfSleep = provider.capabilities.has("snapshots.onExit")
    const trustedRepo = profile.repo ? (originOf(profile.repo) ?? settings.repo) : undefined
    const ownSetup = trustedRepo ? repoDirname(repoUrl(trustedRepo)) : ""
    /** The engine's own notes on a workspace, next to the plugins' in the state database. */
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

    // ------------------------------------------------------------ helpers

    const info = (ws: Workspace, firstBoot: boolean): WorkspaceInfo => {
      const repos = ws.repo ? [repoDirname(ws.workdir)] : []
      for (const r of settings.repos) if (!repos.includes(repoDirname(repoUrl(r)))) repos.push(repoDirname(repoUrl(r)))
      return { name: ws.name, repo: ws.repo, branch: ws.branch, workdir: ws.workdir, repos, firstBoot, kind: ws.kind, owner: ws.owner }
    }
    const wctx = (plugin: WorkspacePlugin, ws: Workspace, flags: { firstBoot?: boolean; planning?: boolean } = {}): WorkspaceContext => ({
      ...pctx,
      workspace: info(ws, flags.firstBoot ?? false),
      state: store.plugin(ws.name, plugin.id),
      local: store.local(ws.name, plugin.id),
      planning: flags.planning ?? false,
    })
    /** Run one hook on every plugin that has it, in order. A failure stops the command. */
    const each = <A>(run: (plugin: WorkspacePlugin) => Effect.Effect<A, SbxError> | undefined) =>
      Effect.gen(function* () {
        const results: Array<{ plugin: WorkspacePlugin; value: A }> = []
        for (const plugin of plugins) {
          const effect = run(plugin)
          if (effect) results.push({ plugin, value: yield* effect })
        }
        return results
      })
    /** The same, for hooks whose failure is worth a warning but must not stop the command. */
    const eachSoft = (label: string, run: (plugin: WorkspacePlugin) => Effect.Effect<unknown, SbxError> | undefined) =>
      each((plugin) => run(plugin)?.pipe(Effect.catch((e) => Effect.sync(() => say(`warning: ${label}: ${e.message}`)))))

    const need = (name: string) =>
      Effect.gen(function* () {
        // In a shared profile someone else may have made, woken or removed it since we looked.
        yield* sharing.refresh(name)
        const ws = store.get(name)
        if (!ws) return yield* fail(`no workspace named ${name}`)
        if (ws.profile !== profile.name) return yield* fail(`${name} belongs to profile ${ws.profile}, not ${profile.name}`)
        return ws
      })
    const running = (ws: Workspace) => (ws.sandboxId ? provider.find(ws.sandboxId) : Effect.succeed(null))

    const imageSpec = (): ImageSpec => ({ base: BASE_IMAGE, steps: plugins.flatMap((p) => p.image?.(pctx) ?? []) })

    const sandboxSpec = (ws: Workspace, flags: { firstBoot: boolean; planning: boolean }) =>
      Effect.gen(function* () {
        let spec: SandboxSpec = { env: CORE_ENV, egress: [], sidecars: [], ...(settings.runtime ? { runtime: settings.runtime } : {}) }
        const parts = yield* each((p) => p.sandbox && lift(p.id, () => p.sandbox!(wctx(p, ws, flags))))
        for (const { value: part } of parts) {
          const runtime = part.runtime === "vm" || spec.runtime === "vm" ? "vm" : (part.runtime ?? spec.runtime)
          const ports = [...(spec.ports ?? []), ...(part.ports ?? [])]
          const inboundCidrs = [...(spec.inboundCidrs ?? []), ...(part.inboundCidrs ?? [])]
          spec = {
            env: { ...spec.env, ...part.env },
            egress: [...spec.egress, ...(part.egress ?? [])],
            sidecars: [...spec.sidecars, ...(part.sidecars ?? [])],
            ...(ports.length ? { ports } : {}),
            ...(inboundCidrs.length ? { inboundCidrs } : {}),
            ...(runtime ? { runtime } : {}),
          }
        }
        return spec
      })

    const guestBundle = (ws: Workspace, flags: { firstBoot: boolean; planning: boolean }) =>
      Effect.gen(function* () {
        const parts = yield* each((p) => p.guest && lift(p.id, () => p.guest!(wctx(p, ws, flags))))
        const core = {
          SBX_NAME: ws.name,
          SBX_REPO: ws.repo ?? "",
          SBX_BRANCH: ws.branch ?? "",
          SBX_WORKDIR: ws.workdir,
          // A preview is for looking at the running app: no first-boot agents saying hello.
          SBX_WELCOME: settings.welcome.enabled && ws.kind !== "preview" ? "1" : "0",
          SBX_KIND: ws.kind,
          SBX_OWNER: ws.owner,
          // The repos whose own .sbxctl/setup.sh may run here: the one whose config this profile
          // comes from, which is the one that was trusted. A repo that is merely cloned into a
          // workspace runs nothing by itself.
          SBX_OWN_SETUP: ownSetup,
          // Asked for by `sbx preview`: bring the checkout to its branch's head on this boot.
          SBX_SYNC: notes(ws.name).get().sync === true ? "1" : "0",
          SBX_WELCOME_PROMPT: settings.welcome.prompt,
          SBX_AGENTS: registry.agents.map((a) => a.id).join(" "),
          // Whether exiting leaves a snapshot, i.e. whether /run/sbx/sleep.sh may end the sandbox.
          SBX_EXIT_SNAPSHOT: selfSleep ? "1" : "0",
        }
        // What plugins registered for each other, for the steps that need it inside the sandbox.
        const shared: GuestContribution = { files: [{ path: "/run/sbx/agents.json", content: JSON.stringify(registry.agents) }] }
        return yield* Effect.try({
          try: () => assemble(core, [{ plugin: "core", guest: shared }, ...parts.map(({ plugin, value }) => ({ plugin: plugin.id, guest: value as GuestContribution }))]),
          catch: asSbx("guest bundle"),
        })
      })

    const create = (request: Parameters<typeof provider.create>[0]) => {
      const deadline = Date.now() + 120_000
      let told = false
      // A provider can take a moment to release the name after the previous sandbox stopped
      // (waking right after a sleep): wait for it.
      const attempt = (): Effect.Effect<ProviderSandbox, SbxError> =>
        provider.create(request, { announceBuild: say }).pipe(
          Effect.catchTag("NameInUse", () => {
            if (Date.now() > deadline) return Effect.fail(fail(`the previous sandbox of ${request.name} is still shutting down; try again shortly`))
            if (!told) say("the previous sandbox is still shutting down; waiting for it")
            told = true
            return Effect.sleep("3 seconds").pipe(Effect.andThen(Effect.suspend(attempt)))
          }),
        )
      return attempt()
    }

    const waitReady = (sandbox: ProviderSandbox, timeoutSeconds = 600) =>
      Effect.gen(function* () {
        const deadline = Date.now() + timeoutSeconds * 1000
        let last = ""
        while (Date.now() < deadline) {
          // A sandbox that is busy booting can be slow to answer: an exec that fails is asked again.
          const state = (yield* sandbox.exec("cat /run/sbx/state 2>/dev/null", { timeoutSeconds: 30 }).pipe(Effect.catch(() => Effect.succeed({ stdout: "" })))).stdout.trim()
          if (state && state !== last) say(`  ${state}`)
          last = state || last
          if (state === "ready") return
          if (state.startsWith("failed")) {
            const log = yield* sandbox.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
            return yield* fail(`boot ${state}\n${log.stdout}`)
          }
          if (!(yield* sandbox.alive.pipe(Effect.catch(() => Effect.succeed(true))))) return yield* fail("the sandbox exited during boot")
          yield* Effect.sleep("1 second")
        }
        return yield* fail("timed out waiting for the sandbox to boot")
      })

    const printInfo = (ws: Workspace, sandbox: ProviderSandbox) =>
      Effect.gen(function* () {
        const lines = yield* each((p) => p.info && lift(p.id, () => p.info!(wctx(p, ws), handle(sandbox))).pipe(Effect.catch(() => Effect.succeed([] as ReadonlyArray<string>))))
        // The headline is where the workspace is: the network plugin's first line.
        const network = lines.find((l) => l.plugin.kind === "network" && l.value.length > 0)
        console.log(`\n${ws.name}: ${network?.value[0] ?? sandbox.id}  (${ws.repo ?? "empty"} → ${ws.workdir})`)
        for (const l of lines) for (const line of l === network ? l.value.slice(1) : l.value) console.log(`  ${line}`)
      })

    /** For a shared profile: bring this machine's copy up to date. Without the registry, what
     * this machine knows has to do. */
    const sync = sharing.pull.pipe(
      Effect.catch((e) => Effect.sync(() => say(`warning: couldn't read ${profile.name}'s shared workspaces (${e.message}); going by what this machine last saw`))),
    )

    // ------------------------------------------------------------ snapshots

    /** Make `snapshot` the one the workspace wakes from. Returns the older ones, newest first. */
    const keep = (ws: Workspace, snapshot: string) => {
      const older = [ws.snapshotId, ...ws.snapshotHistory].filter((s): s is string => !!s && s !== snapshot)
      store.update(ws.name, { snapshotId: snapshot, snapshotHistory: older })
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
     * A workspace recorded as awake whose sandbox no longer runs: it put itself to sleep, reached
     * the provider's lifetime limit, or crashed. Where the provider snapshots a sandbox as it
     * exits, that snapshot becomes the one to wake from; otherwise the previous one is all there
     * is. Fails, changing nothing, while the exit snapshot is still being written.
     */
    const settle = (ws: Workspace, waitSeconds: number): Effect.Effect<Workspace, SbxError> =>
      Effect.gen(function* () {
        if (ws.status !== "awake") return ws
        const id = ws.sandboxId
        const left = id && selfSleep ? yield* provider.exitSnapshot(id, { waitSeconds }) : { none: "" }
        // Another command (the idle sweep, say) may have dealt with it while this one waited.
        const now = store.get(ws.name)
        if (!now || now.sandboxId !== id || now.status !== "awake") {
          if ("snapshot" in left && left.snapshot !== now?.snapshotId) yield* Effect.ignore(provider.deleteSnapshot(left.snapshot))
          return now ?? ws
        }
        if ("snapshot" in left) {
          const older = keep(now, left.snapshot)
          store.update(ws.name, { status: "asleep", sandboxId: null, sleptAt: Date.now() / 1000 })
          yield* prune(ws.name, older)
          say(`${ws.name} went to sleep by itself (snapshot ${left.snapshot})`)
        } else {
          const why = left.none ? ` (${left.none})` : ""
          say(`${ws.name}: its sandbox stopped without leaving a snapshot${why}; ${now.snapshotId ? "the last one is what it wakes from" : "there is none to wake from"}`)
          store.update(ws.name, { status: now.snapshotId ? "asleep" : "crashed", sandboxId: null })
        }
        return store.get(ws.name)!
      })

    /**
     * Sandboxes that were snapshotted and then stopped by the broker also left an exit snapshot,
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

    const needAwake = (ws: Workspace) =>
      Effect.gen(function* () {
        const sandbox = yield* running(ws)
        if (!sandbox) {
          // Recorded as awake, so it stopped by itself: note that while we are here.
          yield* Effect.ignore(sharing.exclusive(ws.name, "checking on", settle(ws, 20), { skipIfBusy: true }))
          return yield* fail(`${ws.name} is asleep; \`sbx up ${ws.name}\` first`)
        }
        return sandbox
      })

    // ------------------------------------------------------------ commands

    const up = (name: string, options: UpOptions = {}): Effect.Effect<void, SbxError> =>
      !NAME_RE.test(name)
        ? Effect.fail(fail("workspace names are lowercase letters, digits and dashes (max 31)"))
        : options.branch !== undefined && !BRANCH_RE.test(options.branch)
          ? Effect.fail(fail(`${JSON.stringify(options.branch)} is not a branch name`))
          : options.repo !== undefined && !isRepo(options.repo)
            ? Effect.fail(fail(`a repo is "owner/name" or a git URL, not ${JSON.stringify(options.repo)}`))
            : sharing.exclusive(name, "waking", waking(name, options)).pipe(Effect.asVoid)

    const waking = (name: string, options: UpOptions) =>
      Effect.gen(function* () {
        let ws = store.get(name)
        if (!ws) {
          const chosen = options.repo ?? settings.repo
          const repo = chosen ? repoUrl(chosen) : null
          // Fail before creating anything if a plugin can't do its part (e.g. join its tailnet).
          yield* each((p) => p.preflight && lift(p.id, () => p.preflight!(pctx)))
          ws = store.create(name, profile.name, repo, options.branch ?? null, `/work/${repoDirname(repo)}`, { owner: me(), kind: options.kind ?? "dev" })
          say(`created workspace ${name} in profile ${profile.name}`)
        } else if (ws.profile !== profile.name) {
          return yield* fail(`${name} belongs to profile ${ws.profile}, not ${profile.name}`)
        } else if (options.repo && repoUrl(options.repo) !== ws.repo) {
          return yield* fail(`${name} already exists for ${ws.repo}; pick another name or \`sbx rm ${name}\``)
        }

        const already = yield* running(ws)
        if (already) {
          say(`${name} is already awake`)
          if (options.pair) yield* introduce(ws, already, { pair: true, open: options.open ?? true })
          return yield* printInfo(ws, already)
        }
        if (ws.status === "awake") {
          ws = yield* settle(ws, 600).pipe(Effect.mapError((e) => fail(`${name}'s sandbox stopped and the snapshot it left isn't there yet (${e.message}); try again shortly`)))
        }

        const t0 = Date.now()
        const firstBoot = ws.snapshotId === null
        const flags = { firstBoot, planning: false }
        const spec = yield* sandboxSpec(ws, flags)
        const bundle = yield* guestBundle(ws, flags)
        const bootId = randomBytes(6).toString("hex")
        say(`${firstBoot ? "creating" : "waking"} ${name}`)
        const sandbox = yield* create({
          name: sandboxName(name),
          image: firstBoot ? { spec: imageSpec() } : { snapshot: ws.snapshotId! },
          command: waitThenBoot(bootId),
          spec,
          cpu: settings.cpu,
          memoryMiB: settings.memoryMiB,
          timeoutSeconds: Math.round(settings.timeoutHours * 3600),
          ...(settings.region ? { region: settings.region } : {}),
        })
        store.update(name, { sandboxId: sandbox.id, status: "awake", wokeAt: Date.now() / 1000 })
        const current = store.get(name)!

        const recordBoot = eachSoft("recording the boot", (p) => p.afterBoot && lift(p.id, () => p.afterBoot!(wctx(p, current, flags), handle(sandbox))))
        yield* Effect.gen(function* () {
          const put = yield* sandbox.exec("bash -s", { stdin: uploadScript(bundle.files, { flag: `/run/sbx/go-${bootId}` }) })
          if (put.code !== 0) return yield* fail(`uploading the boot files failed: ${put.stderr.slice(-400)}`)
          yield* waitReady(sandbox)
        }).pipe(
          Effect.tapError(() =>
            recordBoot.pipe(
              Effect.andThen(Effect.sync(() => say(`boot failed; sandbox ${sandbox.id} left running for inspection (\`sbx logs ${name}\`, \`sbx rm ${name}\`)`))),
            ),
          ),
        )
        yield* recordBoot
        if (notes(name).get().sync === true) notes(name).set({ sync: false })
        say(`${name} ready in ${Math.round((Date.now() - t0) / 1000)}s`)
        // By now the sandbox this one replaced has finished stopping, and its exit snapshot exists.
        yield* discardLeftovers(name)
        // A preview is for looking at the running app: it is only added to your apps when asked.
        const preview = store.get(name)!.kind === "preview"
        if (!preview || options.pair) yield* introduce(store.get(name)!, sandbox, { pair: options.pair || firstBoot, open: options.open ?? true }, firstBoot)
        yield* printInfo(store.get(name)!, sandbox)
      })

    /**
     * A preview: a workspace for one branch, to look at the running app. Made on first use; after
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
                if (existing && existing.kind !== "preview") return yield* fail(`${name} is a workspace people work in, not a preview: give the preview another name (--name)`)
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
                  const ws = store.get(name)!
                  const at = (yield* (yield* needAwake(ws)).exec(`git -C ${sq(ws.workdir)} rev-parse HEAD`)).stdout.trim()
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
        : Effect.fail(fail("workspace names are lowercase letters, digits and dashes (max 31)"))

    /** Where a running workspace is reached: its own address, then each published port. */
    const urls = (name: string) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* needAwake(ws)
        const network = registry.network
        if (!network) return [] as Array<{ name: string; url: string }>
        return yield* Effect.tryPromise({
          try: async () => {
            const found = [{ name: "workspace", url: await network.url(name, handle(sandbox)) }]
            for (const port of publishedPorts(settings, ws.kind)) if (network.portUrl) found.push({ name: port.name, url: await network.portUrl(name, handle(sandbox), port) })
            return found
          },
          catch: asSbx("addresses"),
        })
      })

    /** Tell the client plugins a workspace is up (pairing, host lists). */
    const introduce = (ws: Workspace, sandbox: ProviderSandbox, options: { pair: boolean; open: boolean }, firstBoot = false) =>
      eachSoft("introducing the workspace", (p) => p.ready && lift(p.id, () => p.ready!(wctx(p, ws, { firstBoot }), handle(sandbox), options)))

    const pair = (name: string, options: { open?: boolean } = {}) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* needAwake(ws)
        yield* introduce(ws, sandbox, { pair: true, open: options.open ?? true })
      })

    const sleep = (name: string, reason = ""): Effect.Effect<void, SbxError> => sharing.exclusive(name, "putting to sleep", sleeping(name, reason)).pipe(Effect.asVoid)

    const sleeping = (name: string, reason: string) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* running(ws)
        if (!sandbox) {
          if (ws.status === "awake") yield* settle(ws, 120)
          else say(`${name} is not running`)
          return
        }
        const t0 = Date.now()
        say(`sleeping ${name}${reason ? ` (${reason})` : ""}`)
        yield* eachSoft("before sleep", (p) => p.beforeSleep && lift(p.id, () => p.beforeSleep!(wctx(p, ws), handle(sandbox))))
        const t1 = Date.now()
        // Stopping cleanly is best effort. If it can't be confirmed (the connection dropped, e.g.
        // because this machine slept mid-way), the snapshot is still taken: a sandbox must never
        // be left running with its services half-stopped.
        yield* sandbox.exec("[ -x /run/sbx/stop.sh ] && /run/sbx/stop.sh; rm -rf /run/sbx/*", { timeoutSeconds: 180 }).pipe(
          Effect.catch((e) => Effect.sync(() => say(`warning: couldn't confirm a clean stop (${e.message}); snapshotting anyway`))),
        )
        const t2 = Date.now()
        yield* sharing.holding(name)
        const taken = yield* sandbox.snapshot.pipe(Effect.result)
        if (taken._tag === "Failure") {
          // It may have put itself to sleep in the meantime, which is just as good.
          if (yield* sandbox.alive.pipe(Effect.catch(() => Effect.succeed(true)))) return yield* taken.failure
          yield* settle(ws, 120)
          return
        }
        const snapshot = taken.success
        const t3 = Date.now()
        // Recorded as soon as it exists: if stopping or pruning fails below, the next wake still
        // restores this snapshot and not an older one.
        const older = keep(ws, snapshot)
        yield* sandbox.terminate
        store.update(name, { status: "asleep", sandboxId: null, sleptAt: Date.now() / 1000 })
        if (selfSleep) notes(name).set({ leftovers: [...((notes(name).get().leftovers as string[] | undefined) ?? []), sandbox.id] })
        yield* prune(name, older)
        const parts = { "before sleep": t1 - t0, stopping: t2 - t1, snapshot: t3 - t2 }
        const detail = Object.entries(parts).filter(([, ms]) => ms >= 3000).map(([k, ms]) => `${k} ${Math.round(ms / 1000)}s`).join(", ")
        say(`${name} asleep (snapshot ${snapshot}, ${Math.round((Date.now() - t0) / 1000)}s${detail ? `: ${detail}` : ""})`)
      })

    const rm = (name: string, options: { keepSnapshot?: boolean; force?: boolean } = {}): Effect.Effect<void, SbxError> =>
      sharing.exclusive(name, "removing", removing(name, options)).pipe(Effect.asVoid)

    const removing = (name: string, options: { keepSnapshot?: boolean; force?: boolean }) =>
      Effect.gen(function* () {
        let ws = yield* need(name)
        const sandbox = yield* running(ws)
        // A sandbox that stopped by itself may have left a snapshot: know about it, to delete it too.
        if (!sandbox) ws = yield* settle(ws, 60).pipe(Effect.catch((e) => Effect.sync(() => (say(`warning: ${e.message}`), ws))))
        if (!options.force) {
          const reasons = yield* each((p) => p.beforeRemove && lift(p.id, () => p.beforeRemove!(wctx(p, ws), sandbox ? handle(sandbox) : null)))
          const reason = reasons.map((r) => r.value).find((r) => r)
          if (reason) return yield* fail(reason)
        }
        if (sandbox) {
          yield* eachSoft("before removal", (p) => p.beforeSleep && lift(p.id, () => p.beforeSleep!(wctx(p, ws), handle(sandbox))))
          yield* sharing.holding(name)
          yield* sandbox.terminate
          // The provider snapshots it on the way out all the same: wait briefly for that, to delete it.
          if (selfSleep) {
            yield* Effect.ignore(provider.discardExitSnapshot(sandbox.id).pipe(Effect.retry({ times: 6, schedule: Schedule.spaced("3 seconds") })))
          }
        }
        yield* sharing.holding(name)
        if (!options.keepSnapshot) {
          for (const snapshot of [ws.snapshotId, ...ws.snapshotHistory]) {
            if (snapshot) yield* provider.deleteSnapshot(snapshot).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete snapshot ${snapshot}: ${e.message}`))))
          }
        }
        yield* discardLeftovers(name)
        yield* eachSoft("cleaning up", (p) => p.removed && lift(p.id, () => p.removed!(wctx(p, ws))))
        store.delete(name)
        say(`removed ${name}`)
      })

    /** Upload the current setup scripts to a running workspace and run them now. */
    const setup = (name: string) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* needAwake(ws)
        const files = setupFiles(pctx, info(ws, false))
        yield* sandbox.exec("rm -rf /run/sbx/setup /run/sbx/run-setup.sh")
        const put = yield* sandbox.exec("bash -s", { stdin: uploadScript(new Map(files.map((f) => [f.path, { content: f.content, mode: f.mode ?? "600" }]))) })
        if (put.code !== 0) return yield* fail(`uploading the setup scripts failed: ${put.stderr.slice(-400)}`)
        const result = yield* sandbox.exec("/run/sbx/run-setup.sh", { timeoutSeconds: 1800 })
        if (result.stdout.trimEnd().endsWith("sbx-setup: nothing to run")) {
          const repo = info(ws, false).repos[0] ?? "<repo>"
          const own = ownSetup ? `commit one to the repo as .sbxctl/setup.sh, or ` : ""
          return yield* fail(`no setup script applies to ${name}: ${own}create your own ${profile.dir}/setup.sh (every workspace) or ${profile.dir}/repos/${repo}/setup.sh (that repo)`)
        }
        const log = yield* sandbox.exec(`awk '/^===== sbx setup/{buf=""} {buf=buf $0 "\\n"} END{printf "%s", buf}' /var/log/sbx-setup.log`)
        console.log(log.stdout.trimEnd())
        say(`setup on ${name} ${result.code === 0 ? "succeeded" : `failed (exit ${result.code})`}; full log: /var/log/sbx-setup.log`)
        return result.code
      })

    const logs = (name: string, lines: number) =>
      Effect.gen(function* () {
        const sandbox = yield* needAwake(yield* need(name))
        const out = yield* sandbox.exec(
          `tail -n ${lines} /var/log/sbx-boot.log; echo '--- t3'; tail -n ${lines} /var/log/t3.log 2>/dev/null; echo '--- tailscaled'; tail -n 20 /var/log/tailscaled.log 2>/dev/null; echo '--- sleep'; tail -n 20 /var/log/sbx-sleep.log 2>/dev/null`,
        )
        console.log(out.stdout)
      })

    const run = (name: string, command: string) =>
      Effect.gen(function* () {
        const sandbox = yield* needAwake(yield* need(name))
        const out = yield* sandbox.exec(command, { timeoutSeconds: 600 })
        process.stdout.write(out.stdout)
        process.stderr.write(out.stderr)
        return out.code
      })

    /** What the plugins make of a running workspace (see `Activity`). One that fails has no say. */
    const opinions = (ws: Workspace, sandbox: ProviderSandbox) =>
      each((p) => p.activity && lift(p.id, () => p.activity!(wctx(p, ws), handle(sandbox))).pipe(Effect.catch(() => Effect.succeed<Activity>(null))))

    /** The idle rule: leave a running workspace awake, or sleep it, and why. */
    const judge = (ws: Workspace, said: ReadonlyArray<{ plugin: WorkspacePlugin; value: Activity }>): { readonly keep: string } | { readonly sleep: string } => {
      if (!said.length) return { keep: "no plugin in this profile says when a workspace is idle" }
      const verdicts = said.flatMap(({ plugin, value }) =>
        value === "busy" || value === "idle" ? [{ plugin: plugin.id, verdict: value, note: "" }] : value && !(value instanceof Date) ? [{ plugin: plugin.id, ...value }] : [],
      )
      const busy = verdicts.find((v) => v.verdict === "busy")
      if (busy) return { keep: busy.note || `in use (${busy.plugin})` }
      const idle = verdicts.find((v) => v.verdict === "idle")
      if (idle) return { sleep: idle.note || "idle" }
      // A plugin that can't tell (null) adds nothing; with no date at all, go by when it woke.
      // Keeping such a workspace instead would keep it forever, e.g. one whose services
      // stopped but whose sandbox still runs.
      const dates = said.map((o) => o.value).filter((v): v is Date => v instanceof Date)
      const unused = Date.now() - Math.max((ws.wokeAt ?? 0) * 1000, ...dates.map((d) => d.getTime()))
      return unused > settings.idleMinutes * 60_000
        ? { sleep: `idle ${Math.floor(unused / 60_000)}m` }
        : { keep: `last used ${duration(unused)} ago; sleeps after ${settings.idleMinutes}m without use` }
    }

    /**
     * The idle sweep, for the profile's workspaces recorded as awake: take over the snapshot of a
     * sandbox that stopped by itself, and sleep the ones that are idle or close to the provider's
     * lifetime limit.
     */
    const reap = Effect.gen(function* () {
      const limitMs = settings.timeoutHours * 3_600_000 - 30 * 60_000
      // A teammate may have woken a workspace this machine never saw.
      yield* sync
      for (const listed of store.all()) {
        if (listed.status !== "awake" || listed.profile !== profile.name) continue
        const check = Effect.gen(function* () {
          const ws = store.get(listed.name)
          if (!ws || ws.status !== "awake") return
          const sandbox = yield* running(ws)
          if (!sandbox) {
            yield* settle(ws, 20).pipe(Effect.mapError((e) => fail(`its sandbox stopped; the snapshot it left isn't there yet (${e.message})`)))
            return
          }
          const woke = (ws.wokeAt ?? 0) * 1000
          if (woke && Date.now() - woke > limitMs) return yield* sleep(ws.name, "lifetime limit")
          const verdict = judge(ws, yield* opinions(ws, sandbox))
          if ("sleep" in verdict) yield* sleep(ws.name, verdict.sleep)
        })
        // Someone else busy with it (waking it, sweeping it) is reason enough to leave it alone.
        yield* sharing.exclusive(listed.name, "checking on", check, { skipIfBusy: true }).pipe(Effect.catch((e) => Effect.sync(() => say(`${listed.name}: ${e.message}`))))
      }
    })

    /** What is in use in a running workspace, and what the idle rule makes of it. */
    const activity = (name: string) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* needAwake(ws)
        const out = yield* sandbox.exec("/run/sbx/activity.sh", { timeoutSeconds: 180 })
        const sources: Source[] = []
        for (const line of out.code === 0 ? out.stdout.split("\n") : []) {
          const [source, value] = line.trim().split(/\s+/)
          if (source && value === "busy") sources.push({ name: source, use: "busy" })
          else if (source && /^\d+$/.test(value ?? "")) sources.push({ name: source, use: new Date(Number(value) * 1000) })
        }
        const rank = (s: Source) => (s.use === "busy" ? Infinity : s.use.getTime())
        sources.sort((x, y) => rank(y) - rank(x))
        return { workspace: name, wokeAt: ws.wokeAt ? new Date(ws.wokeAt * 1000) : null, probed: out.code === 0, sources, verdict: judge(ws, yield* opinions(ws, sandbox)) }
      })

    /** What `up` would create, without creating or minting anything. */
    const plan = (name: string, options: { repo?: string } = {}): Effect.Effect<Plan, SbxError> =>
      Effect.gen(function* () {
        const chosen = options.repo ?? settings.repo
        const repo = chosen ? repoUrl(chosen) : null
        const ws: Workspace = store.get(name) ?? {
          name, profile: profile.name, repo, branch: null, workdir: `/work/${repoDirname(repo)}`, status: "new",
          sandboxId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
          kind: "dev", owner: me(), rev: 0,
        }
        const flags = { firstBoot: ws.snapshotId === null, planning: true }
        const spec = yield* sandboxSpec(ws, flags)
        const bundle: GuestBundle = yield* guestBundle(ws, flags)
        const image = imageSpec()
        return {
          workspace: name,
          profile: profile.name,
          provider: provider.description,
          image: { base: image.base, steps: orderedSteps(image).map((s) => ({ id: s.id, commands: s.commands })) },
          resources: { cpu: settings.cpu, memoryMiB: settings.memoryMiB, timeoutHours: settings.timeoutHours, ...(settings.region ? { region: settings.region } : {}) },
          sandbox: spec,
          guest: { env: bundle.env, oneShot: bundle.secretNames, files: [...bundle.files.keys()].sort() },
        }
      })

    const doctor: Effect.Effect<ReadonlyArray<Finding>, SbxError> = Effect.gen(function* () {
      const findings: Finding[] = []
      const credentials = yield* provider.check.pipe(Effect.result)
      findings.push(
        credentials._tag === "Success"
          ? { level: "ok", label: `${provider.description}: credentials work` }
          : { level: "fix", label: `${provider.description}: credentials`, fix: credentials.failure.message },
      )
      for (const plugin of plugins) {
        if (!plugin.doctor) continue
        const result = yield* lift(plugin.id, () => plugin.doctor!(pctx)).pipe(Effect.result)
        if (result._tag === "Success") findings.push(...result.success)
        else findings.push({ level: "fix", label: `${plugin.id}: check failed`, fix: result.failure.message })
      }
      if (profile.shared) {
        findings.push({ level: "info", label: `shared: its workspaces are kept in ${provider.description}'s registry. Everyone who uses the profile sees them, and acts with the credentials stored there` })
      }
      if (!plugins.some((p) => p.activity)) {
        findings.push({ level: "info", label: "idle sleep: off (no plugin says when a workspace is idle; add the sleep plugin). Workspaces sleep by `sbx sleep` or at the lifetime limit" })
      }
      findings.push({ level: "info", label: `sandbox: ${settings.cpu} CPU, ${settings.memoryMiB} MiB; plugins: ${plugins.map((p) => p.id).join(", ")}` })
      return findings
    })

    /** After the last lifecycle operation of a command. */
    const finish = eachSoft("finishing", (p) => p.finish && lift(p.id, () => p.finish!(pctx)))

    return { profile, plugins, context: pctx, up, preview, urls, pair, sleep, rm, setup, logs, run, reap, activity, plan, doctor, finish, sync }
  })

export type Engine = Effect.Success<ReturnType<typeof makeEngine>>
