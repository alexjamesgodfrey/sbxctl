/**
 * Layer B of the plugin matrix: every stack made, put to sleep, woken and removed by the real engine
 * and plugins, on the providers that have a stand-in for their cloud in this repo (exe.dev,
 * test/fake-exe.ts; AWS Nitro, test/fake-nitro.ts). The provider code is the real one; only what it
 * talks to is in memory.
 *
 * For each cell (a stack on one of those providers), in order:
 * - created, booted: `up` makes it and it says it is ready
 * - what it was given: the files that reached the sandbox are the ones `sbx plan` names
 * - secrets stay out: a value put in a secret is never in the sandbox (its files, the commands run
 *   in it, its environment) nor in a command line on this machine
 * - slept, woke, removed
 * - nothing left: what the provider had before the sandbox is what it has after `rm`
 * - this machine as it was: `rm` takes back what `up` put in the person's home
 *
 * It runs plugins' own code for this machine too, so it runs in Linux with no network
 * (linux.ts): a stub stands in for each program a plugin may run here (gh, ssh, tailscale…), and
 * `fetch` is refused.
 */
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"
import { gunzipSync } from "node:zlib"
import { Clock, Duration, Effect } from "effect"
import { resolveProfile } from "../../src/core/config.ts"
import { makeEngine, type Plan } from "../../src/core/engine.ts"
import { SandboxProvider, SbxError, type ProviderDefinition } from "../../src/core/provider.ts"
import { Store } from "../../src/core/state.ts"
import { exeWith } from "../../src/providers/exe/index.ts"
import { nitroWith } from "../../src/providers/nitro/index.ts"
import { fakeExe } from "../fake-exe.ts"
import { fakeNitro } from "../fake-nitro.ts"
import type { CellPlugin, CellResult, CheckResult, MatrixEvent, MatrixInfo, MatrixReport } from "./events.ts"
import { outlineOf, planCell, refusalOf } from "./matrix.ts"
import { COMPANY_OAUTH, factoryOf, PROVIDERS, STACKS, TAILSCALE_OAUTH, type ProviderId, type Stack } from "./stacks.ts"
import { CONFIG_DIR, STATE_DIR } from "../../src/core/host.ts"

// ---------------------------------------------------------------- the stand-ins

/** What a stand-in shows of the cloud it stands in for. */
interface Cloud {
  readonly definition: ProviderDefinition
  /** Everything it keeps, one line each, to compare before a sandbox and after it. */
  readonly holdings: () => ReadonlyArray<string>
  /** Everything that reached the sandbox itself: its files, the commands run in it, its environment. */
  readonly inside: (sandbox: string) => ReadonlyArray<{ readonly where: string; readonly text: string }>
  /** What went through a command line on this machine (where any process can read it). */
  readonly argv: () => ReadonlyArray<string>
  /** The files the sandbox has under /run/sbx now. */
  readonly runSbx: (sandbox: string) => ReadonlyArray<string>
  /** Every value kept in a secret there, but for what is public (a CA's certificate). */
  readonly secretValues: () => ReadonlyArray<string>
}

const PUBLIC_KEYS = /_CERT$/
const valuesOf = (record: Readonly<Record<string, string>>) => Object.entries(record).filter(([k]) => !PUBLIC_KEYS.test(k)).map(([, v]) => v)

const STATE_READY = "S:ready\n"

const exeCloud = (dir: string): Cloud => {
  const fake = fakeExe()
  fake.script = (_vm, command) => (command.includes("cat /run/sbx/state") ? { stdout: STATE_READY } : undefined)
  const key = join(dir, "exe_key")
  writeFileSync(key, "not a key\n", { mode: 0o600 })
  return {
    definition: exeWith({ sshKey: key }, fake.transport, async () => {}),
    holdings: () => [
      ...fake.names().map((n) => `vm ${n} ${fake.vms.get(n)!.status}`),
      ...[...fake.integrations.values()].map((i) => `integration ${i.name} → ${[...i.attachments].sort().join(",")}`),
      ...[...fake.keys.keys()].map((k) => `key ${k}`),
      ...[...fake.vault.secrets.keys()].map((k) => `secret ${k}`),
    ],
    inside: (sandbox) => {
      const vm = fake.sandboxVm(sandbox)
      if (!vm) return []
      return [
        ...[...vm.files].map(([path, text]) => ({ where: `the file ${path}`, text })),
        ...fake.vmCalls.filter((c) => c.vm === vm.name).map((c) => ({ where: `a command run in it`, text: `${c.command}\n${c.stdin ?? ""}` })),
      ]
    },
    argv: () => fake.lobbyCalls,
    secretValues: () => [...fake.vault.secrets.values()].flatMap(valuesOf),
    runSbx: (sandbox) => [...(fake.sandboxVm(sandbox)?.files.keys() ?? [])].filter((p) => p.startsWith("/run/sbx/")),
  }
}

/** The files of a compact bundle (core/guest.ts encodeCompactPayload): gzip, then base64. */
const compactFiles = (b64: string): Map<string, string> => {
  const out = new Map<string, string>()
  for (const line of gunzipSync(Buffer.from(b64, "base64")).toString("utf8").split("\n")) {
    if (!line) continue
    const [path, , content] = line.split("\0")
    out.set(path!, Buffer.from(content ?? "", "base64").toString("utf8"))
  }
  return out
}

const nitroCloud = (): Cloud => {
  const fake = fakeNitro()
  fake.onExec = (command) => (command.includes("/run/sbx/state") ? { code: 0, stdout: STATE_READY, stderr: "" } : { code: 0, stdout: "", stderr: "" })
  /** The files of the last boot's bundle, given with the claim of a pod. */
  const bundle = () => {
    const last = [...fake.claims].reverse().find((c) => typeof c.claim.bundleB64 === "string")
    return last ? compactFiles(last.claim.bundleB64) : new Map<string, string>()
  }
  return {
    definition: nitroWith({ region: "us-west-2" }, { transport: fake.transport }),
    holdings: () => [
      ...[...fake.objects.keys()].sort(),
      ...[...fake.secrets].filter(([, s]) => !s.deleted).map(([name]) => `secret ${name}`),
      ...[...fake.sessions.keys()].map((k) => `proxy session ${k}`),
      ...[...fake.s3Buckets].flatMap(([bucket, keys]) => [...keys.keys()].map((k) => `s3 ${bucket}/${k}`)),
    ],
    inside: () => {
      const pods = fake.names("pod").map((n) => fake.the("pod", n)!)
      const env = pods.flatMap((pod) =>
        ((pod.spec?.containers ?? []) as Array<{ name: string; env?: Array<{ name: string; value?: string }>; args?: string[]; command?: string[] }>)
          .filter((c) => c.name === "sandbox")
          .map((c) => ({ where: `the sandbox's container in ${pod.metadata.name}`, text: JSON.stringify({ env: c.env, args: c.args, command: c.command }) })),
      )
      const claims = fake.claims.map((c) => {
        const { bundleB64: _bundle, ...rest } = c.claim
        return { where: "what a pod was claimed with", text: JSON.stringify(rest) }
      })
      const files = fake.claims.flatMap((c) => (typeof c.claim.bundleB64 === "string" ? [...compactFiles(c.claim.bundleB64)].map(([path, text]) => ({ where: `the file ${path}`, text })) : []))
      return [...fake.execs.filter((e) => e.inSandbox).map((e) => ({ where: "a command run in it", text: `${e.command}\n${e.stdin ?? ""}` })), ...env, ...claims, ...files]
    },
    argv: () => fake.calls.map((c) => [c.cmd, ...c.args].join(" ")),
    secretValues: () =>
      [...fake.secrets.values()].flatMap((s) => {
        try {
          return valuesOf(JSON.parse(s.value))
        } catch {
          return [s.value]
        }
      }),
    runSbx: () => [...bundle().keys()].filter((p) => p.startsWith("/run/sbx/")),
  }
}

/**
 * What a provider keeps for a profile rather than for one sandbox, and so keeps after `rm`: exe's
 * image VMs, made once for a stack's layers and copied for each sandbox, and its vault VM, which
 * keeps the profile's secrets, and the identity integration of each of its sidecars; nitro's runtime config map,
 * named by a hash of what is in it and mounted by every pod.
 */
const PROFILE_HOLDINGS = [/^vm sbx-img-/, /^vm sbx-vault-/, /^integration sbx-[a-z0-9-]+-id → /, /^configmap\/sbx\/sbx-runtime-[0-9a-f]+$/]

/**
 * Files `up` writes under /run/sbx that `sbx plan` doesn't name, and why: exe's go flag and the boot
 * state are the provider's own; `init-person` holds the person's ssh key, which a plan never reads.
 */
const NOT_PLANNED = [/^\/run\/sbx\/go-[0-9a-f]+$/, /^\/run\/sbx\/state$/, /^\/run\/sbx\/ssh\/init-person$/]

export const LIFE_PROVIDERS: ReadonlyArray<ProviderId> = ["exe", "nitro"]
const cloudOf = (provider: ProviderId, dir: string): Cloud => (provider === "exe" ? exeCloud(dir) : nitroCloud())

// ---------------------------------------------------------------- the network

/** What the tailnet's API was asked, for a run. */
export const tailnet = { keys: [] as string[], deleted: [] as string[], calls: [] as string[] }

/**
 * The only network the matrix has: Tailscale's API, in memory (the tailscale plugins mint a key for
 * each sandbox and delete its device). Anything else is refused at once.
 */
export const matrixFetch = (async (input: unknown, init?: RequestInit) => {
  const url = String(input instanceof Request ? input.url : input)
  const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase()
  const api = "https://api.tailscale.com/api/v2"
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } })
  if (url.startsWith(api)) {
    const path = url.slice(api.length)
    tailnet.calls.push(`${method} ${path}`)
    if (method === "POST" && path === "/oauth/token") return json({ access_token: "matrix-tailnet-token" })
    if (method === "POST" && path === "/tailnet/-/keys") {
      const id = `k${tailnet.keys.length + 1}`
      tailnet.keys.push(id)
      return json({ id, key: `tskey-auth-matrix-${id}` })
    }
    if (method === "DELETE") {
      tailnet.deleted.push(path)
      return json({})
    }
  }
  throw new Error(`no network in the plugin matrix (${method} ${url.slice(0, 120)})`)
}) as unknown as typeof fetch

// ---------------------------------------------------------------- this machine

/**
 * What sbx sets up once on a person's machine for every sandbox, and keeps: the `Include` of its own
 * ssh config (the sandboxes' entries are in that file, under sbx's state, and go with them).
 */
const MACHINE_SETUP: ReadonlyArray<{ readonly file: string; readonly line: RegExp }> = [
  { file: ".ssh/config", line: /^# sbx: sandboxes you can ssh to/ },
  { file: ".ssh/config", line: /^Include \S+\/ssh\/config$/ },
  { file: ".ssh/config", line: /^$/ },
]

/** Every file under `root`, with what is in it: to tell what a sandbox left there. */
const tree = (root: string, skip: ReadonlyArray<string>): Map<string, string> => {
  const out = new Map<string, string>()
  const walk = (d: string) => {
    if (!existsSync(d)) return
    for (const name of readdirSync(d)) {
      const p = join(d, name)
      const rel = relative(root, p)
      if (skip.some((s) => rel === s || rel.startsWith(`${s}/`))) continue
      const st = statSync(p)
      if (st.isDirectory()) walk(p)
      else out.set(rel, readFileSync(p, "utf8"))
    }
  }
  walk(root)
  return out
}

// ---------------------------------------------------------------- the run

/** Sleeps a thousand times shorter: what the engine waits for is answered at once here. */
const quickClock = Effect.runSync(Effect.clockWith((clock) => Effect.succeed(clock)))
const quick: Clock.Clock = {
  ...quickClock,
  currentTimeMillisUnsafe: () => quickClock.currentTimeMillisUnsafe(),
  currentTimeNanosUnsafe: () => quickClock.currentTimeNanosUnsafe(),
  monotonicTimeNanosUnsafe: () => quickClock.monotonicTimeNanosUnsafe(),
  sleep: (d) => quickClock.sleep(Duration.millis(Duration.toMillis(d) / 1000)),
}

const STEP_SECONDS = 60

const go = <A>(effect: Effect.Effect<A, SbxError, SandboxProvider>, layer: ProviderDefinition["layer"]): Promise<A> =>
  Effect.runPromise(
    effect.pipe(
      Effect.timeoutOrElse({ duration: Duration.seconds(STEP_SECONDS), orElse: () => Effect.fail(new SbxError({ message: `no answer in ${STEP_SECONDS} s` })) }),
      Effect.provide(layer),
      Effect.provideService(Clock.Clock, quick),
    ),
  )

const messageOf = (cause: unknown) => (cause instanceof Error ? cause.message : String(cause))

/** The secrets a plan's egress rules add from, each `$KEY` given a value that can be looked for. */
const secretsOf = (plan: Plan): Map<string, Record<string, string>> => {
  const out = new Map<string, Record<string, string>>()
  for (const rule of plan.spec.egress) {
    if (!rule.secret) continue
    const values = out.get(rule.secret) ?? {}
    for (const value of Object.values(rule.headers ?? {})) for (const [, k] of String(value).matchAll(/\$([A-Z_][A-Z0-9_]*)/g)) values[k!] = `MATRIXSECRET${createHash("sha256").update(`${rule.secret}/${k}`).digest("hex").slice(0, 16)}`
    out.set(rule.secret, values)
  }
  return out
}

export interface LifeOptions {
  readonly onEvent?: (event: MatrixEvent) => void
  readonly only?: ReadonlyArray<string>
  /** What the engine and plugins printed while a cell that failed ran. */
  readonly onSaid?: (id: string, text: string) => void
}

/**
 * What the engine and the plugins print for a person while they work (`sbx: waking cell`) is kept
 * in `said`, not printed: stdout carries the run's events. `emit` writes past it.
 */
const original = { out: process.stdout.write.bind(process.stdout), err: process.stderr.write.bind(process.stderr) }
export const writeOut = (text: string) => original.out(text)
export const writeErr = (text: string) => original.err(text)
const hushed = async <A>(said: string[], run: () => Promise<A>): Promise<A> => {
  const keep = ((chunk: string | Uint8Array) => {
    said.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString())
    return true
  }) as typeof process.stdout.write
  process.stdout.write = keep
  process.stderr.write = keep
  const log = console.log, error = console.error
  console.log = (...a: unknown[]) => void said.push(`${a.join(" ")}\n`)
  console.error = console.log
  try {
    return await run()
  } finally {
    process.stdout.write = original.out
    process.stderr.write = original.err
    console.log = log
    console.error = error
  }
}

export const runLife = async (options: LifeOptions = {}): Promise<MatrixReport> => {
  const emit = options.onEvent ?? (() => {})
  // Each cell starts on a fresh machine: its home, sbx configuration and state are emptied. Only
  // ever the ones run.ts made for this run, in a temp directory of its own.
  const own = process.env.SBX_MATRIX_ROOT
  const machine = [CONFIG_DIR, STATE_DIR, process.env.HOME ?? ""]
  if (!own || !own.startsWith(tmpdir()) || !machine.every((d) => d.startsWith(`${own}/`))) {
    throw new Error("the lifecycle tier empties HOME and sbx's configuration and state for each cell: run it with `bun test/matrix/run.ts --tier life`, which points them at a temp directory first")
  }
  const root = mkdtempSync(join(tmpdir(), "sbx-matrix-life-"))
  /** Each cell on a machine of its own: nothing a cell before it set up or kept. */
  const freshMachine = () => {
    for (const d of [CONFIG_DIR, STATE_DIR, process.env.HOME!]) {
      rmSync(d, { recursive: true, force: true })
      mkdirSync(d, { recursive: true })
    }
    writeFileSync(join(CONFIG_DIR, "tailscale-oauth.json"), `${JSON.stringify(TAILSCALE_OAUTH)}\n`, { mode: 0o600 })
  }
  const want = (provider: string, stack: string) => !options.only?.length || options.only.some((o) => o === `${provider}/${stack}` || o === provider || o === stack)
  const providers = PROVIDERS.filter((p) => LIFE_PROVIDERS.includes(p.id))
  const cells = providers.flatMap((p) => STACKS.filter((s) => want(p.id, s.id)).map((s) => [p, s] as const))
  const capabilitiesOf = async (id: ProviderId) =>
    Effect.runPromise(Effect.gen(function* () { return [...(yield* SandboxProvider).capabilities].sort() }).pipe(Effect.provide(cloudOf(id, root).definition.layer)))
  const info: MatrixInfo = {
    tier: "life",
    title: "sbxctl / plugin lifecycle",
    providers: await Promise.all(providers.map(async (p) => ({ id: p.id, name: p.name, mark: p.mark, capabilities: await capabilitiesOf(p.id) }))),
    stacks: STACKS.map((s) => {
      const byProvider = Object.fromEntries(providers.map((p) => [p.id, s.plugins(root, p.id).map((x) => x.id)]))
      const first = byProvider[providers[0]!.id]!
      const same = providers.every((p) => JSON.stringify(byProvider[p.id]) === JSON.stringify(first))
      return { id: s.id, name: s.name, about: s.about, plugins: first, ...(same ? {} : { byProvider }) }
    }),
    cells: cells.length,
    ids: cells.map(([p, s]) => `${p.id}/${s.id}`),
  }
  const at = new Date().toISOString()
  emit({ type: "begin", at, ...info })
  const start = performance.now()
  const now = () => Math.round((performance.now() - start) * 100) / 100
  const results: CellResult[] = []

  try {
    for (const [provider, stack] of cells) {
      const id = `${provider.id}/${stack.id}`
      const t0 = now()
      emit({ type: "cell-start", id, t: t0 })
      const checks: CheckResult[] = []
      const check = (cid: string, label: string, ok: boolean, detail?: string, plugin?: string) => {
        const result: CheckResult = { id: cid, label, ok, ...(plugin ? { plugin } : {}), ...(detail ? { detail } : {}), t: now() }
        checks.push(result)
        emit({ type: "check", id, check: result })
        return ok
      }
      const dir = join(root, id.replace("/", "-"))
      mkdirSync(dir, { recursive: true })
      freshMachine()
      const said: string[] = []
      const cell = await hushed(said, () => lifeOf(provider.id, stack, dir, check))
      if (cell.status === "failed" && options.onSaid) options.onSaid(id, said.join(""))
      const result: CellResult = { id, provider: provider.id, stack: stack.id, t0, t1: now(), checks, ...cell }
      results.push(result)
      emit({ type: "cell", cell: result })
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
  const ms = now()
  const failed = results.filter((r) => r.status === "failed").length
  const checks = results.reduce((n, r) => n + r.checks.length, 0)
  emit({ type: "end", ms, passed: results.length - failed, failed, checks, coverage: [] })
  return { ...info, at, ms, passed: results.length - failed, failed, checks, uncovered: [], results }
}

const lifeOf = async (
  providerId: ProviderId,
  stack: Stack,
  dir: string,
  check: (id: string, label: string, ok: boolean, detail?: string, plugin?: string) => boolean,
): Promise<Pick<CellResult, "status" | "plugins" | "refusal" | "plan">> => {
  const home = process.env.HOME!
  const plugins = stack.plugins(dir, providerId)
  const pluginsAs = (state: CellPlugin["state"], blocking?: string) =>
    plugins.map((p): CellPlugin => ({ id: p.id, factory: factoryOf(p), state: blocking && p.id === blocking ? "blocks" : state }))
  const expected = stack.refused?.[providerId]
  const cloud = cloudOf(providerId, dir)
  let engine
  try {
    const profile = resolveProfile("matrix", { provider: cloud.definition, plugins, git: { name: "Matrix", email: "matrix@example.com" } })
    engine = await Effect.runPromise(makeEngine(profile, new Store(join(dir, "state.db"))).pipe(Effect.provide(cloud.definition.layer)))
    if (expected) {
      // Refused when planned (layer A says so); here, refused before anything is made.
      await go(engine.plan("cell"), cloud.definition.layer)
    }
  } catch (cause) {
    const message = messageOf(cause)
    const refusal = refusalOf(message)
    if (expected !== undefined && message === expected) {
      check("outcome", "refused before anything was made", true, message)
      return { status: "refused", plugins: pluginsAs("waiting", refusal.plugin), refusal }
    }
    check("outcome", "made the profile", false, message)
    return { status: "failed", plugins: pluginsAs("waiting", refusal.plugin), refusal }
  }
  if (expected !== undefined) {
    check("outcome", "refused before anything was made", false, `planned, but should be refused: ${expected}`)
    return { status: "failed", plugins: pluginsAs("waiting") }
  }
  const layer = cloud.definition.layer
  // What a person runs once for a profile: a plugin's `init` (the aws plugin's edge CA).
  for (const plugin of plugins) {
    const init = plugin.commands?.find((c) => c.name === "init")
    if (!init) continue
    try {
      await init.run(engine.commandContext(plugin), { values: {}, positionals: [] })
      check("init", `sbx init (${plugin.id})`, true)
    } catch (cause) {
      check("init", `sbx init (${plugin.id})`, false, messageOf(cause))
      return { status: "failed", plugins: pluginsAs("waiting") }
    }
  }
  const plan = await go(engine.plan("cell"), layer)
  const secrets = secretsOf(plan)
  for (const [name, values] of secrets) await go(Effect.flatMap(SandboxProvider, (p) => p.putSecret(name, values)), layer)
  // Every value kept in a secret, and the tailnets' OAuth client secrets, which stay on this machine.
  const markers = [...new Set([...cloud.secretValues(), TAILSCALE_OAUTH.client_secret, COMPANY_OAUTH.client_secret])].filter((v) => v.length >= 16)
  const before = cloud.holdings()
  const homeBefore = tree(home, [".bun", ".cache"])
  let failed = false
  const step = async (cid: string, label: string, run: () => Promise<unknown>) => {
    try {
      await run()
      return check(cid, label, true)
    } catch (cause) {
      failed = true
      return check(cid, label, false, messageOf(cause))
    }
  }

  const made = await step("created", "made and booted", () => go(engine.up("cell", { open: false }), layer))
  const states: CellPlugin[] = []
  if (made) {
    // Each plugin's own part: the files under /run/sbx that its plan has and the plan without it
    // hasn't. All of them reached the sandbox.
    const inSandbox = new Set(cloud.runSbx("cell"))
    const provider = PROVIDERS.find((p) => p.id === providerId)!
    const all = new Set(plan.guest.files.filter((f) => f.startsWith("/run/sbx/")))
    for (const plugin of plugins) {
      const without = await planCell(provider, dir, plugins.filter((p) => p !== plugin))
      const own = without.ok ? [...all].filter((f) => !without.plan.guest.files.includes(f)) : []
      const missing = own.filter((f) => !inSandbox.has(f))
      const ok = missing.length === 0
      check(`plugin:${plugin.id}`, own.length ? "its files reached the sandbox" : "nothing of its own in the sandbox", ok, missing.length ? `missing ${missing.join(", ")}` : own.length ? `${own.length} files` : undefined, plugin.id)
      states.push({ id: plugin.id, factory: factoryOf(plugin), state: ok ? "counts" : "failed", ...(ok ? {} : { note: `missing ${missing.join(", ")}` }) })
      if (!ok) failed = true
    }
    const want = plan.guest.files.filter((f) => f.startsWith("/run/sbx/")).sort()
    const got = [...new Set(cloud.runSbx("cell"))].sort()
    const missing = want.filter((f) => !got.includes(f)), extra = got.filter((f) => !want.includes(f) && !NOT_PLANNED.some((r) => r.test(f)))
    if (!check("given", "given the files its plan names", missing.length === 0 && extra.length === 0, [missing.length ? `missing ${missing.join(", ")}` : "", extra.length ? `not planned ${extra.join(", ")}` : ""].filter(Boolean).join("; ") || undefined)) failed = true
    await step("slept", "slept", () => go(engine.sleep("cell"), layer))
    await step("woke", "woke", () => go(engine.up("cell", { open: false }), layer))
  }
  const leaks: string[] = []
  for (const where of cloud.inside("cell")) for (const m of markers) if (where.text.includes(m)) leaks.push(where.where)
  for (const line of cloud.argv()) for (const m of markers) if (line.includes(m)) leaks.push(`a command line here: ${line.slice(0, 80)}`)
  if (!check("secrets", "secrets stay out of it", leaks.length === 0, leaks.length ? [...new Set(leaks)].join("; ") : `${markers.length} secret values looked for`)) failed = true
  await step("removed", "removed", () => go(engine.rm("cell", { force: true }), layer))
  const after = cloud.holdings()
  const left = after.filter((h) => !before.includes(h) && !PROFILE_HOLDINGS.some((r) => r.test(h)))
  if (!check("left", "nothing left at the provider", left.length === 0, left.length ? left.join("; ") : undefined)) failed = true
  const homeAfter = tree(home, [".bun", ".cache"])
  const diff = (k: string) => {
    const was = (homeBefore.get(k) ?? "").split("\n"), now = (homeAfter.get(k) ?? "").split("\n")
    const setup = (l: string) => MACHINE_SETUP.some((m) => m.file === k && m.line.test(l))
    return { added: now.filter((l) => !was.includes(l) && !setup(l)), removed: was.filter((l) => !now.includes(l)) }
  }
  const changed = [...new Set([...homeBefore.keys(), ...homeAfter.keys()])]
    .filter((k) => homeBefore.get(k) !== homeAfter.get(k))
    .filter((k) => homeAfter.has(k) && !homeBefore.has(k) ? diff(k).added.length > 0 : diff(k).added.length + diff(k).removed.length > 0)
    .sort()
  const lines = (k: string) => {
    const { added, removed } = diff(k)
    return `~/${k}${homeBefore.has(k) ? "" : " (new)"}${added.length ? ` + ${JSON.stringify(added.slice(0, 4))}` : ""}${removed.length ? ` - ${JSON.stringify(removed.slice(0, 4))}` : ""}`
  }
  if (!check("home", "this machine as it was", changed.length === 0, changed.length ? changed.map(lines).join("; ") : undefined)) failed = true

  return { status: failed ? "failed" : "planned", plugins: states.length ? states : pluginsAs("waiting"), plan: outlineOf(plan) }
}
