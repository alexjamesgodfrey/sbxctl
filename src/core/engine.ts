/**
 * The lifecycle engine for one profile: up (create or wake), sleep (snapshot and stop), rm, reap
 * (the idle sweep), and `plan`, which shows what a sandbox would be made of.
 *
 * It knows no integration by name. Everything specific comes from the provider service and from
 * the profile's plugins, through the hooks in plugin.ts.
 */
import { randomBytes } from "node:crypto"
import { Cause, Effect, Exit } from "effect"
import type { ProfileConfig } from "./config.ts"
import { assemble, uploadScript, waitThenBoot, type GuestBundle } from "./guest.ts"
import { repoDirname, repoUrl, say } from "./host.ts"
import { orderedSteps } from "./image.ts"
import type {
  Awaitable, Finding, GuestContribution, ImageSpec, ProfileContext, Registry, SandboxHandle, SandboxSpec, WorkspaceContext, WorkspaceInfo, WorkspacePlugin,
} from "./plugin.ts"
import { fail, sandboxName, SandboxProvider, SbxError, type ProviderSandbox } from "./provider.ts"
import type { Store, Workspace } from "./state.ts"
import { BASE_IMAGE, setupFiles, workspace as workspacePlugin } from "../plugins/workspace/index.ts"

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,30}$/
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

export interface UpOptions {
  readonly repo?: string
  readonly branch?: string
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
      profile: { name: profile.name, dir: profile.dir },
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

    const seen = new Set<string>()
    for (const plugin of plugins) {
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
      return { name: ws.name, repo: ws.repo, branch: ws.branch, workdir: ws.workdir, repos, firstBoot }
    }
    const wctx = (plugin: WorkspacePlugin, ws: Workspace, flags: { firstBoot?: boolean; planning?: boolean } = {}): WorkspaceContext => ({
      ...pctx,
      workspace: info(ws, flags.firstBoot ?? false),
      state: store.plugin(ws.name, plugin.id),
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
        const ws = store.get(name)
        if (!ws) return yield* fail(`no workspace named ${name}`)
        if (ws.profile !== profile.name) return yield* fail(`${name} belongs to profile ${ws.profile}, not ${profile.name}`)
        return ws
      })
    const running = (ws: Workspace) => (ws.sandboxId ? provider.find(ws.sandboxId) : Effect.succeed(null))
    const needAwake = (ws: Workspace) =>
      Effect.gen(function* () {
        const sandbox = yield* running(ws)
        if (!sandbox) return yield* fail(`${ws.name} is asleep; \`sbx up ${ws.name}\` first`)
        return sandbox
      })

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
          SBX_WELCOME: settings.welcome.enabled ? "1" : "0",
          SBX_WELCOME_PROMPT: settings.welcome.prompt,
          SBX_AGENTS: registry.agents.map((a) => a.id).join(" "),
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
          const state = (yield* sandbox.exec("cat /run/sbx/state 2>/dev/null", { timeoutSeconds: 30 })).stdout.trim()
          if (state && state !== last) say(`  ${state}`)
          last = state || last
          if (state === "ready") return
          if (state.startsWith("failed")) {
            const log = yield* sandbox.exec("tail -40 /var/log/sbx-boot.log; echo ---; tail -40 /var/log/t3.log 2>/dev/null")
            return yield* fail(`boot ${state}\n${log.stdout}`)
          }
          if (!(yield* sandbox.alive)) return yield* fail("the sandbox exited during boot")
          yield* Effect.sleep("1 second")
        }
        return yield* fail("timed out waiting for the sandbox to boot")
      })

    const printInfo = (ws: Workspace, sandbox: ProviderSandbox) =>
      Effect.gen(function* () {
        const lines = yield* each((p) => p.info && lift(p.id, () => p.info!(wctx(p, ws), handle(sandbox))).pipe(Effect.catch(() => Effect.succeed([] as ReadonlyArray<string>))))
        const all = lines.flatMap((l) => l.value)
        console.log(`\n${ws.name}: ${all[0] ?? sandbox.id}  (${ws.repo ?? "empty"} → ${ws.workdir})`)
        for (const line of all.slice(1)) console.log(`  ${line}`)
      })

    // ------------------------------------------------------------ commands

    const up = (name: string, options: UpOptions = {}) =>
      Effect.gen(function* () {
        if (!NAME_RE.test(name)) return yield* fail("workspace names are lowercase letters, digits and dashes (max 31)")
        let ws = store.get(name)
        if (!ws) {
          const chosen = options.repo ?? settings.repo
          const repo = chosen ? repoUrl(chosen) : null
          // Fail before creating anything if a plugin can't do its part (e.g. join its tailnet).
          yield* each((p) => p.preflight && lift(p.id, () => p.preflight!(pctx)))
          ws = store.create(name, profile.name, repo, options.branch ?? null, `/work/${repoDirname(repo)}`)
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
        if (ws.status === "awake") say(`${name}'s sandbox stopped without a snapshot; restoring the last one`)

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
        say(`${name} ready in ${Math.round((Date.now() - t0) / 1000)}s`)
        yield* introduce(store.get(name)!, sandbox, { pair: options.pair || firstBoot, open: options.open ?? true }, firstBoot)
        yield* printInfo(store.get(name)!, sandbox)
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

    const sleep = (name: string, reason = "") =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* running(ws)
        if (!sandbox) {
          say(`${name} is not running`)
          if (ws.status === "awake") store.update(name, { status: ws.snapshotId ? "asleep" : "crashed", sandboxId: null })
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
        const snapshot = yield* sandbox.snapshot
        const t3 = Date.now()
        // Recorded as soon as it exists: if stopping or pruning fails below, the next wake still
        // restores this snapshot and not an older one.
        const history = [ws.snapshotId, ...ws.snapshotHistory].filter((s): s is string => !!s)
        store.update(name, { snapshotId: snapshot, snapshotHistory: history })
        yield* sandbox.terminate
        store.update(name, { status: "asleep", sandboxId: null, sleptAt: Date.now() / 1000 })
        const keep = Math.max(0, settings.keepSnapshots - 1)
        for (const old of history.slice(keep)) {
          yield* provider.deleteSnapshot(old).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete old snapshot ${old}: ${e.message}`))))
        }
        store.update(name, { snapshotHistory: history.slice(0, keep) })
        const parts = { "before sleep": t1 - t0, stopping: t2 - t1, snapshot: t3 - t2 }
        const detail = Object.entries(parts).filter(([, ms]) => ms >= 3000).map(([k, ms]) => `${k} ${Math.round(ms / 1000)}s`).join(", ")
        say(`${name} asleep (snapshot ${snapshot}, ${Math.round((Date.now() - t0) / 1000)}s${detail ? `: ${detail}` : ""})`)
      })

    const rm = (name: string, options: { keepSnapshot?: boolean; force?: boolean } = {}) =>
      Effect.gen(function* () {
        const ws = yield* need(name)
        const sandbox = yield* running(ws)
        if (!options.force) {
          const reasons = yield* each((p) => p.beforeRemove && lift(p.id, () => p.beforeRemove!(wctx(p, ws), sandbox ? handle(sandbox) : null)))
          const reason = reasons.map((r) => r.value).find((r) => r)
          if (reason) return yield* fail(reason)
        }
        if (sandbox) {
          yield* eachSoft("before removal", (p) => p.beforeSleep && lift(p.id, () => p.beforeSleep!(wctx(p, ws), handle(sandbox))))
          yield* sandbox.terminate
        }
        if (!options.keepSnapshot) {
          for (const snapshot of [ws.snapshotId, ...ws.snapshotHistory]) {
            if (snapshot) yield* provider.deleteSnapshot(snapshot).pipe(Effect.catch((e) => Effect.sync(() => say(`could not delete snapshot ${snapshot}: ${e.message}`))))
          }
        }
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
        if (!files.length) {
          return yield* fail(`no setup script applies to ${name}: create ${profile.dir}/setup.sh (profile) or ${profile.dir}/repos/${info(ws, false).repos[0] ?? "<repo>"}/setup.sh (repo)`)
        }
        yield* sandbox.exec("rm -rf /run/sbx/setup /run/sbx/run-setup.sh")
        const put = yield* sandbox.exec("bash -s", { stdin: uploadScript(new Map(files.map((f) => [f.path, { content: f.content, mode: f.mode ?? "600" }]))) })
        if (put.code !== 0) return yield* fail(`uploading the setup scripts failed: ${put.stderr.slice(-400)}`)
        const result = yield* sandbox.exec("/run/sbx/run-setup.sh", { timeoutSeconds: 1800 })
        const log = yield* sandbox.exec(`awk '/^===== sbx setup/{buf=""} {buf=buf $0 "\\n"} END{printf "%s", buf}' /var/log/sbx-setup.log`)
        console.log(log.stdout.trimEnd())
        say(`setup on ${name} ${result.code === 0 ? "succeeded" : `failed (exit ${result.code})`}; full log: /var/log/sbx-setup.log`)
        return result.code
      })

    const logs = (name: string, lines: number) =>
      Effect.gen(function* () {
        const sandbox = yield* needAwake(yield* need(name))
        const out = yield* sandbox.exec(
          `tail -n ${lines} /var/log/sbx-boot.log; echo '--- t3'; tail -n ${lines} /var/log/t3.log 2>/dev/null; echo '--- tailscaled'; tail -n 20 /var/log/tailscaled.log 2>/dev/null`,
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

    /** Sleep the profile's workspaces that have been idle, or are close to the lifetime limit. */
    const reap = Effect.gen(function* () {
      const idleMs = settings.idleMinutes * 60_000
      const limitMs = settings.timeoutHours * 3_600_000 - 30 * 60_000
      for (const ws of store.all()) {
        if (ws.status !== "awake" || ws.profile !== profile.name) continue
        yield* Effect.gen(function* () {
          const sandbox = yield* running(ws)
          if (!sandbox) {
            say(`${ws.name}: sandbox gone without a snapshot; marking ${ws.snapshotId ? "asleep" : "crashed"}`)
            store.update(ws.name, { status: ws.snapshotId ? "asleep" : "crashed", sandboxId: null })
            return
          }
          const woke = (ws.wokeAt ?? 0) * 1000
          if (woke && Date.now() - woke > limitMs) return yield* sleep(ws.name, "lifetime limit")
          const opinions = yield* each((p) => p.activity && lift(p.id, () => p.activity!(wctx(p, ws), handle(sandbox))).pipe(Effect.catch(() => Effect.succeed(null))))
          const values = opinions.map((o) => o.value)
          if (values.includes("busy")) return
          // A plugin that can't tell (null) adds nothing; with no date at all, go by when it woke.
          // Keeping such a workspace instead would keep it forever, e.g. one whose services
          // stopped but whose sandbox still runs.
          const dates = values.filter((v): v is Date => v instanceof Date)
          const last = Math.max(woke, ...dates.map((d) => d.getTime()))
          if (Date.now() - last > idleMs) yield* sleep(ws.name, `idle ${Math.floor((Date.now() - last) / 60_000)}m`)
        }).pipe(Effect.catch((e) => Effect.sync(() => say(`${ws.name}: ${e.message}`))))
      }
    })

    /** What `up` would create, without creating or minting anything. */
    const plan = (name: string, options: { repo?: string } = {}): Effect.Effect<Plan, SbxError> =>
      Effect.gen(function* () {
        const chosen = options.repo ?? settings.repo
        const repo = chosen ? repoUrl(chosen) : null
        const ws: Workspace = store.get(name) ?? {
          name, profile: profile.name, repo, branch: null, workdir: `/work/${repoDirname(repo)}`, status: "new",
          sandboxId: null, snapshotId: null, snapshotHistory: [], createdAt: 0, wokeAt: null, sleptAt: null, plugins: {},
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
      findings.push({
        level: "info",
        label: `sandbox: ${settings.cpu} CPU, ${settings.memoryMiB} MiB, idle sleep after ${settings.idleMinutes} min; plugins: ${plugins.map((p) => p.id).join(", ")}`,
      })
      return findings
    })

    /** After the last lifecycle operation of a command. */
    const finish = eachSoft("finishing", (p) => p.finish && lift(p.id, () => p.finish!(pctx)))

    return { profile, plugins, context: pctx, up, pair, sleep, rm, setup, logs, run, reap, plan, doctor, finish }
  })

export type Engine = Effect.Success<ReturnType<typeof makeEngine>>
