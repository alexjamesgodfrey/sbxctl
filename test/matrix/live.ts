/**
 * Layer D of the plugin matrix: a few stacks on the real providers, through the real `sbx`. It
 * costs money and takes minutes, so it runs when asked (`bun test/matrix/run.ts --tier live`) or
 * from the integration workflow, never in `bun test`.
 *
 * It works in a scratch world of its own (a temp directory: sbx's configuration, state and HOME),
 * whose `sbxctl.config.ts` imports the stacks from stacks.ts, so a live cell is the same stack as
 * a planned one. The providers come from the environment; one that isn't given is left out, and
 * the report says so:
 *
 *   SBX_MATRIX_DOCKER=1                    local Docker
 *   SBX_MATRIX_MODAL_PROFILE=NAME          a profile of ~/.modal.toml (and SBX_MATRIX_MODAL_ENV)
 *   SBX_MATRIX_EXE_KEY=PATH                an ssh key registered at exe.dev
 *   SBX_MATRIX_NITRO_AWS_PROFILE=NAME      an AWS profile for the Nitro cluster (SBX_MATRIX_NITRO_REGION)
 *
 * For each cell: `sbx up`, a look inside for each plugin (`claude --version`, the sleep watchdog
 * running…), a file written, `sbx sleep`, `sbx up` again, the file read back, and `sbx rm`, which
 * runs whatever happened before it.
 */
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { spawn } from "node:child_process"
import { join, resolve } from "node:path"
import type { CellPlugin, CellResult, CheckResult, MatrixEvent, MatrixInfo, MatrixReport } from "./events.ts"
import { PROVIDERS, STACKS, type ProviderId } from "./stacks.ts"

const ROOT = resolve(import.meta.dir, "../..")

/** The stacks a live run makes by default: no tailnet, no person's accounts, nothing to sign in to. */
export const LIVE_STACKS: ReadonlyArray<string> = ["bare", "agents", "more-agents"]

/** A look inside the sandbox for each plugin, by plugin id: a command that must exit 0. */
const PROBES: Readonly<Record<string, { readonly label: string; readonly command: string }>> = {
  claude: { label: "claude --version", command: "claude --version" },
  codex: { label: "codex --version", command: "codex --version" },
  lazyvim: { label: "nvim starts headless", command: "nvim --headless +qa" },
  sleep: { label: "the idle watchdog runs", command: "pgrep -f /run/sbx/sleep/watchdog.sh" },
  opencode: { label: "opencode --version", command: "opencode --version" },
  antigravity: { label: "agy --version", command: "agy --version" },
}

/** The providers this environment gives, as config-as-code, and why each other one is left out. */
const providersHere = (): { readonly given: Map<ProviderId, string>; readonly left: Map<ProviderId, string> } => {
  const env = process.env
  const given = new Map<ProviderId, string>(), left = new Map<ProviderId, string>()
  if (env.SBX_MATRIX_DOCKER === "1") given.set("docker", "dockerLocal()")
  else left.set("docker", "SBX_MATRIX_DOCKER=1 not set")
  if (env.SBX_MATRIX_MODAL_PROFILE) {
    given.set("modal", `modal(${JSON.stringify({ profile: env.SBX_MATRIX_MODAL_PROFILE, app: "sbx-matrix", ...(env.SBX_MATRIX_MODAL_ENV ? { environment: env.SBX_MATRIX_MODAL_ENV } : {}) })})`)
  } else left.set("modal", "SBX_MATRIX_MODAL_PROFILE not set")
  if (env.SBX_MATRIX_EXE_KEY) given.set("exe", `exe(${JSON.stringify({ sshKey: resolve(env.SBX_MATRIX_EXE_KEY) })})`)
  else left.set("exe", "SBX_MATRIX_EXE_KEY not set")
  if (env.SBX_MATRIX_NITRO_AWS_PROFILE) {
    given.set("nitro", `nitro(${JSON.stringify({ region: env.SBX_MATRIX_NITRO_REGION ?? "us-west-2", awsProfile: env.SBX_MATRIX_NITRO_AWS_PROFILE })})`)
  } else left.set("nitro", "SBX_MATRIX_NITRO_AWS_PROFILE not set")
  return { given, left }
}

const profileOf = (stack: string, provider: string) => `mx-${stack}-${provider}`

/** The scratch world's configuration: a profile for each stack on each given provider. */
const configOf = (given: ReadonlyMap<ProviderId, string>, stacks: ReadonlyArray<string>, dir: string) => {
  const src = join(ROOT, "src")
  const lines = [
    `import { dockerLocal } from ${JSON.stringify(join(src, "providers/docker/index.ts"))}`,
    `import { modal } from ${JSON.stringify(join(src, "providers/modal/index.ts"))}`,
    `import { exe } from ${JSON.stringify(join(src, "providers/exe/index.ts"))}`,
    `import { nitro } from ${JSON.stringify(join(src, "providers/nitro/index.ts"))}`,
    `import { STACKS } from ${JSON.stringify(join(import.meta.dir, "stacks.ts"))}`,
    `const stack = (id: string) => STACKS.find((s) => s.id === id)!`,
    `const dir = ${JSON.stringify(dir)}`,
    "export default {",
    "  profiles: {",
  ]
  for (const s of stacks) {
    for (const [p, provider] of given) {
      lines.push(`    ${JSON.stringify(profileOf(s, p))}: { provider: ${provider}, plugins: stack(${JSON.stringify(s)}).plugins(dir, ${JSON.stringify(p)}), git: { name: "Matrix", email: "matrix@example.com" } },`)
    }
  }
  lines.push("  },", "}", "")
  return lines.join("\n")
}

interface Ran {
  readonly code: number
  readonly out: string
  readonly err: string
  readonly ms: number
}

export interface LiveOptions {
  readonly onEvent?: (event: MatrixEvent) => void
  /** Stacks, providers or provider/stack cells; the default is LIVE_STACKS on every given provider. */
  readonly only?: ReadonlyArray<string>
  readonly concurrency?: number
  readonly say?: (line: string) => void
}

export const runLive = async (options: LiveOptions = {}): Promise<MatrixReport> => {
  const emit = options.onEvent ?? (() => {})
  const say = options.say ?? (() => {})
  const { given, left } = providersHere()
  if (!given.size) throw new Error(`no provider to run live cells on: ${[...left].map(([p, why]) => `${p} (${why})`).join(", ")}`)
  for (const [p, why] of left) say(`left out: ${p} (${why})`)
  const wanted = (provider: string, stack: string) =>
    options.only?.length ? options.only.some((o) => o === `${provider}/${stack}` || o === provider || o === stack) : LIVE_STACKS.includes(stack)
  const providers = PROVIDERS.filter((p) => given.has(p.id))
  const stacks = STACKS.filter((s) => providers.some((p) => wanted(p.id, s.id)))
  const cells = providers.flatMap((p) => stacks.filter((s) => wanted(p.id, s.id) && !s.refused?.[p.id]).map((s) => [p, s] as const))

  // The scratch world.
  const world = mkdtempSync(join(tmpdir(), "sbx-matrix-live-"))
  const home = join(world, "home"), config = join(world, "config"), state = join(world, "state")
  for (const d of [home, config, state]) mkdirSync(d, { recursive: true })
  // The providers' own credentials, where their tools look for them, as links: nothing is copied.
  const realHome = process.env.SBX_MATRIX_REAL_HOME ?? homedir()
  for (const name of [".modal.toml", ".aws"]) if (existsSync(join(realHome, name))) symlinkSync(join(realHome, name), join(home, name))
  // Docker's: its contexts, plugins and builders as links, and a config of its own whose
  // credential store is the world's (docker-credential-matrix), not the keychain a scratch HOME
  // can't reach: a registry login (Nitro's ECR) is kept in the scratch world, and goes with it.
  const docker = join(realHome, ".docker")
  if (existsSync(docker)) {
    mkdirSync(join(home, ".docker"))
    for (const name of readdirSync(docker)) if (name !== "config.json") symlinkSync(join(docker, name), join(home, ".docker", name))
    let context: string | undefined
    try {
      context = (JSON.parse(readFileSync(join(docker, "config.json"), "utf8")) as { currentContext?: string }).currentContext
    } catch {
      // No config of its own: the default context.
    }
    writeFileSync(join(home, ".docker", "config.json"), `${JSON.stringify({ credsStore: "matrix", ...(context ? { currentContext: context } : {}) })}\n`, { mode: 0o600 })
  }
  const bin = join(world, "bin")
  mkdirSync(bin)
  symlinkSync(join(import.meta.dir, "docker-credential-matrix"), join(bin, "docker-credential-matrix"))
  writeFileSync(join(config, "sbxctl.config.ts"), configOf(given, stacks.map((s) => s.id), world))
  const env = {
    ...process.env,
    HOME: home,
    SBX_CONFIG_DIR: config,
    SBX_STATE_DIR: state,
    SBX_USER: "matrix",
    PATH: `${bin}:${process.env.PATH}`,
    SBX_MATRIX_DOCKER_CREDS: join(world, "docker-credentials.json"),
  }
  // Each `sbx` in a process group of its own: Ctrl-C reaches this run, which stops cleanly, and
  // not an `sbx up` half way (on exe.dev, one killed after its copy leaves a VM nothing stops).
  const sbx = (args: ReadonlyArray<string>, timeoutSeconds: number): Promise<Ran> =>
    new Promise((done) => {
      const t0 = performance.now()
      const child = spawn("bun", [join(ROOT, "src/cli.ts"), ...args], { env, stdio: ["ignore", "pipe", "pipe"], detached: true })
      let out = "", err = ""
      child.stdout.on("data", (d) => (out += d))
      child.stderr.on("data", (d) => (err += d))
      const killer = setTimeout(() => child.kill(), timeoutSeconds * 1000)
      child.on("close", (code) => {
        clearTimeout(killer)
        done({ code: code ?? -1, out, err, ms: Math.round(performance.now() - t0) })
      })
    })

  const info: MatrixInfo = {
    tier: "live",
    title: "sbxctl / plugin matrix, live",
    providers: providers.map((p) => ({ id: p.id, name: p.name, mark: p.mark, capabilities: [] })),
    stacks: stacks.map((s) => ({ id: s.id, name: s.name, about: s.about, plugins: s.plugins(world, providers[0]!.id).map((x) => x.id) })),
    cells: cells.length,
    ids: cells.map(([p, s]) => `${p.id}/${s.id}`),
  }
  const at = new Date().toISOString()
  emit({ type: "begin", at, ...info })
  const start = performance.now()
  const now = () => Math.round(performance.now() - start)
  const results: CellResult[] = []
  /** Sandboxes made and not yet removed: what the end of the run removes, if a cell couldn't. */
  const alive = new Map<string, string>()
  const removeAll = async () => {
    await Promise.all([...alive].map(([name, profile]) => sbx(["rm", name, "-p", profile, "--force"], 300)))
  }
  const queue = [...cells]
  /**
   * Stopped (Ctrl-C, SIGTERM): no new cell starts, each one under way finishes the step it is on
   * and goes straight to `sbx rm`, and the run ends once they are removed. A second signal leaves
   * at once, saying what may still be running.
   */
  let stopping = false
  const onSignal = () => {
    if (stopping) {
      say(`stopped again: leaving now${alive.size ? `; may still be running: ${[...alive].map(([n, p]) => `${n} (-p ${p})`).join(", ")}, scratch world ${world}` : ""}`)
      process.exit(130)
    }
    stopping = true
    queue.length = 0
    say("stopping: no new cells; those under way finish their step and are removed (Ctrl-C again to leave now)")
  }
  process.on("SIGINT", onSignal)
  process.on("SIGTERM", onSignal)

  const one = async (providerId: ProviderId, stackId: string) => {
    const id = `${providerId}/${stackId}`
    const profile = profileOf(stackId, providerId)
    const name = `mx-${stackId}-${Math.random().toString(16).slice(2, 6)}`.slice(0, 31)
    const t0 = now()
    emit({ type: "cell-start", id, t: t0 })
    const checks: CheckResult[] = []
    const check = (cid: string, label: string, ok: boolean, detail?: string, plugin?: string) => {
      const result: CheckResult = { id: cid, label, ok, ...(plugin ? { plugin } : {}), ...(detail ? { detail } : {}), t: now() }
      checks.push(result)
      emit({ type: "check", id, check: result })
      return ok
    }
    const why = (r: Ran) => `${r.code === null ? "stopped" : `exit ${r.code}`}: ${(r.err || r.out).trim().split("\n").slice(-3).join(" / ").slice(0, 400)}`
    const run = (command: string, seconds = 180) => sbx(["run", name, "-p", profile, "--timeout", String(seconds), "--", "bash", "-lc", command], seconds + 60)
    const stack = STACKS.find((s) => s.id === stackId)!
    const pluginIds = stack.plugins(world, providerId).map((p) => p.id)
    const states = new Map<string, CellPlugin["state"]>(pluginIds.map((p) => [p, "waiting"]))
    let failed = false
    let resources: CellResult["resources"]
    /** The run was stopped: this cell goes no further than `sbx rm`. */
    const halted = () => {
      if (!stopping) return false
      failed = true
      check("stopped", "the run was stopped", false, "removed without the rest of its checks")
      return true
    }
    try {
      // What it will ask the provider for, which is what it costs by.
      const planned = await sbx(["plan", name, "-p", profile, "--json"], 120)
      try {
        const r = (JSON.parse(planned.out) as { resources?: { cpu: number; memoryMiB: number } }).resources
        if (r) resources = { cpu: r.cpu, memoryMiB: r.memoryMiB }
      } catch {
        // No plan: the cost isn't reckoned, the cell goes on.
      }
      // Stopped while it planned: nothing made, nothing to make.
      if (halted()) return
      alive.set(name, profile)
      const up = await sbx(["up", name, "-p", profile, "--no-open", "--json"], 40 * 60)
      if (!check("created", "made and booted", up.code === 0, up.code === 0 ? `${(up.ms / 1000).toFixed(1)} s` : why(up))) {
        failed = true
        return
      }
      if (halted()) return
      for (const plugin of pluginIds) {
        // A plugin with no look of its own: if it has a boot step, the boot's log says it ran.
        const probe = PROBES[plugin] ?? {
          label: "its boot steps ran",
          command: `if ls /run/sbx/boot.d | grep -q -- '-${plugin}.sh$'; then grep -q '^\\[sbx\\] step ${plugin}:' /var/log/sbx-boot.log; fi`,
        }
        const r = await run(probe.command, 120)
        const ok = check(`plugin:${plugin}`, probe.label, r.code === 0, r.code === 0 ? r.out.trim().split("\n")[0]?.slice(0, 120) || undefined : why(r), plugin)
        states.set(plugin, ok ? "counts" : "failed")
        if (!ok) failed = true
      }
      if (halted()) return
      const wrote = await run("echo kept > /work/.matrix-kept")
      if (!check("wrote", "a file written", wrote.code === 0, wrote.code === 0 ? undefined : why(wrote))) failed = true
      if (halted()) return
      const slept = await sbx(["sleep", name, "-p", profile, "--json"], 10 * 60)
      if (!check("slept", "slept", slept.code === 0, slept.code === 0 ? `${(slept.ms / 1000).toFixed(1)} s` : why(slept))) {
        failed = true
        return
      }
      if (halted()) return
      const woke = await sbx(["up", name, "-p", profile, "--no-open", "--json"], 20 * 60)
      if (!check("woke", "woke", woke.code === 0, woke.code === 0 ? `${(woke.ms / 1000).toFixed(1)} s` : why(woke))) {
        failed = true
        return
      }
      const kept = await run("cat /work/.matrix-kept")
      if (!check("kept", "the file is still there", kept.code === 0 && kept.out.trim() === "kept", kept.code === 0 ? kept.out.trim().slice(0, 80) : why(kept))) failed = true
    } finally {
      const rm = await sbx(["rm", name, "-p", profile, "--force", "--json"], 10 * 60)
      // An `up` that failed before anything was made leaves nothing to remove.
      const none = rm.code !== 0 && rm.err.includes(`no sandbox named ${name}`)
      if (rm.code === 0 || none) alive.delete(name)
      if (!check("removed", "removed", rm.code === 0 || none, rm.code === 0 ? `${(rm.ms / 1000).toFixed(1)} s` : none ? "nothing was made" : why(rm))) failed = true
      const result: CellResult = {
        id,
        provider: providerId,
        stack: stackId,
        status: failed ? "failed" : "planned",
        t0,
        t1: now(),
        plugins: pluginIds.map((p) => ({ id: p, factory: p, state: states.get(p)! })),
        checks,
        ...(resources ? { resources } : {}),
      }
      results.push(result)
      emit({ type: "cell", cell: result })
    }
  }

  try {
    const workers = Array.from({ length: Math.max(1, options.concurrency ?? 6) }, async () => {
      for (let next = queue.shift(); next; next = queue.shift()) await one(next[0].id, next[1].id)
    })
    await Promise.all(workers)
  } finally {
    await removeAll()
    process.off("SIGINT", onSignal)
    process.off("SIGTERM", onSignal)
    // What is left in the scratch world's state is a sandbox this run could not remove: say so.
    const ls = await sbx(["ls", "--json"], 120)
    if (ls.code === 0 && ls.out.includes('"name"')) say(`still listed after the run (remove by hand): ${ls.out.trim().slice(0, 400)}`)
    if (alive.size) say(`could not remove: ${[...alive].map(([n, p]) => `${n} (-p ${p})`).join(", ")}; the scratch world is kept at ${world}`)
    else rmSync(world, { recursive: true, force: true })
  }
  const ms = now()
  const failed = results.filter((r) => r.status === "failed").length
  const checks = results.reduce((n, r) => n + r.checks.length, 0)
  emit({ type: "end", ms, passed: results.length - failed, failed, checks, coverage: [] })
  const ordered = info.ids.map((i) => results.find((r) => r.id === i)).filter((r): r is CellResult => r !== undefined)
  return { ...info, at, ms, passed: results.length - failed, failed, checks, uncovered: [], results: ordered }
}
