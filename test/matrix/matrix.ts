/**
 * Layer A of the plugin matrix: every cell (a stack on a provider, stacks.ts) planned with the real
 * engine, real plugins and the real provider definitions, nothing started and nothing reached.
 *
 * For each cell, in order:
 * - outcome: refused with exactly the words the stack expects, or planned
 * - stable: planned twice, the same plan
 * - every plugin counts: taking any one plugin out changes the plan (unless the stack says why not)
 * - no clashes: no two plugins write the same file or set the same variable to different values
 * - saved plan: the plan's outline is the one in plans.json (`bun test/matrix/run.ts --update`)
 *
 * What it finds goes to `onEvent` as it happens (the viewer draws from those), and back as one report.
 */
import { createHash } from "node:crypto"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import { resolveProfile } from "../../src/core/config.ts"
import { makeEngine, type Plan } from "../../src/core/engine.ts"
import type { GuestBundle } from "../../src/core/guest.ts"
import type { SandboxPlugin } from "../../src/core/plugin.ts"
import { SandboxProvider } from "../../src/core/provider.ts"
import { Store } from "../../src/core/state.ts"
import type { CellPlugin, CellResult, CheckId, CheckResult, MatrixEvent, MatrixInfo, MatrixReport, PlanOutline } from "./events.ts"
import { FACTORIES, MERGED_ENV, NEEDS, PROVIDERS, STACKS, factoryOf, used, type Factory, type MatrixProvider, type ProviderId, type Stack } from "./stacks.ts"

export const PLANS_FILE = join(import.meta.dir, "plans.json")

// ---------------------------------------------------------------- what a run reports

export type { CellPlugin, CellResult, CheckId, CheckResult, MatrixEvent, MatrixInfo, MatrixReport, PlanOutline } from "./events.ts"

export const CHECK_LABELS: Record<CheckId, string> = {
  outcome: "refused or planned as expected",
  stable: "the same plan twice",
  counts: "every plugin counts",
  clashes: "no two plugins clash",
  saved: "matches the saved plan",
}

// ---------------------------------------------------------------- planning

/**
 * A plan, and a short hash of each file it writes in the sandbox: what is in a boot script is part
 * of what a cell is, not only its name.
 */
type Planned =
  | { readonly ok: true; readonly plan: Plan; readonly files: Readonly<Record<string, string>>; readonly bundle: GuestBundle }
  | { readonly ok: false; readonly message: string }

/** What changes from one run to the next by design: this machine's ssh key, the run's temp dir. */
const MACHINE_KEYS = ["SBX_SSH_PUBKEY", "SBX_AUTHORIZED_KEY"]

/**
 * The sbx program inside every sandbox, the same in each: its own tests cover it, and a change to it
 * is not a change to any stack. Its files are named in plans.json, not hashed.
 */
const GUEST_PROGRAM = "/usr/local/lib/sbx/"

/** guest.json names the release and commit it was made by: new at every release. */
const unreleased = (content: string) =>
  content.replace(/"version": "[^"]*"/, '"version": "<version>"').replace(/"commit": "[^"]*"/, '"commit": "<commit>"')

const hashes = (bundle: GuestBundle, p: Plan, dir: string): Record<string, string> => {
  const machine = MACHINE_KEYS.map((k) => p.guest.env[k] ?? p.spec.env[k]).filter((v): v is string => typeof v === "string" && v.length > 0)
  const out: Record<string, string> = {}
  for (const path of [...bundle.files.keys()].sort()) {
    const file = bundle.files.get(path)!
    if (path.startsWith(GUEST_PROGRAM)) {
      out[path] = "sbx"
      continue
    }
    let content = unreleased(file.content).replaceAll(dir, "<dir>")
    for (const v of machine) content = content.replaceAll(v, "<key>")
    out[path] = createHash("sha256").update(`${file.mode}\n${content}`).digest("hex").slice(0, 10)
  }
  return out
}

/** Whose sandbox a cell plans: the same on every machine (it is in /run/sbx/env and guest.json). */
const OWNER = "matrix"

export const planCell = async (provider: MatrixProvider, dir: string, plugins: ReadonlyArray<SandboxPlugin>): Promise<Planned> => {
  const owner = process.env.SBX_USER
  process.env.SBX_USER = OWNER
  try {
    const profile = resolveProfile("matrix", { provider: provider.make(dir), plugins, git: { name: "Matrix", email: "matrix@example.com" } })
    const made = await Effect.runPromise(
      Effect.gen(function* () {
        const engine = yield* makeEngine(profile, new Store(":memory:"))
        return yield* engine.planned("cell")
      }).pipe(Effect.provide(profile.provider.layer)),
    )
    return { ok: true, plan: made.plan, files: hashes(made.bundle, made.plan, dir), bundle: made.bundle }
  } catch (cause) {
    return { ok: false, message: cause instanceof Error ? cause.message : String(cause) }
  } finally {
    if (owner === undefined) delete process.env.SBX_USER
    else process.env.SBX_USER = owner
  }
}
const plan = planCell

const capabilitiesOf = async (provider: MatrixProvider, dir: string): Promise<string[]> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const made = yield* SandboxProvider
      return [...made.capabilities].sort()
    }).pipe(Effect.provide(provider.make(dir).layer)),
  )

/** The plan and what its files hold, without what changes from one run to the next by design. */
const comparable = (p: Extract<Planned, { ok: true }>): string =>
  JSON.stringify({ plan: p.plan, files: p.files }, (key, value) => (MACHINE_KEYS.includes(key) ? "<key>" : value))

const steps = (p: Plan, kind: string) =>
  p.guest.files.filter((f) => f.startsWith(`/run/sbx/${kind}.d/`)).map((f) => f.slice(`/run/sbx/${kind}.d/`.length).replace(/\.(sh|py)$/, ""))

export const outlineOf = (p: Plan): PlanOutline => ({
  layers: p.image.steps.map((s) => ({ id: s.id, commands: s.commands.length })),
  boot: steps(p, "boot"),
  post: steps(p, "post"),
  egress: p.spec.egress.map((r) => r.domain),
  sidecars: p.spec.sidecars.map((s) => s.name),
  volumes: (p.spec.volumes ?? []).map((v) => v.mountPath),
  files: p.guest.files.length,
  env: Object.keys(p.guest.env).length + Object.keys(p.spec.env).length,
})

/**
 * What is saved in plans.json for a cell: enough to show a change's reach, nothing of this machine.
 * `files`: each file the sandbox gets, and a hash of what is in it.
 */
const savedOf = (p: Plan, files: Readonly<Record<string, string>>) => ({
  layers: p.image.steps.map((s) => s.id),
  files,
  env: [...new Set([...Object.keys(p.guest.env), ...Object.keys(p.spec.env)])].sort(),
  egress: p.spec.egress.map((r) => r.domain).sort(),
  sidecars: p.spec.sidecars.map((s) => s.name).sort(),
  volumes: (p.spec.volumes ?? []).map((v) => v.mountPath).sort(),
})
type Saved = ReturnType<typeof savedOf> | { readonly refused: string }

const differences = (was: Saved | undefined, now: Saved): string => {
  if (!was) return "not in plans.json yet"
  if ("refused" in was || "refused" in now) return "refused" in was ? `was refused: ${was.refused}` : `is refused now: ${(now as { refused: string }).refused}`
  const out: string[] = []
  const filesWere: Record<string, string> = was.files ?? {}
  const changed = Object.keys(now.files).filter((f) => f in filesWere && filesWere[f] !== now.files[f])
  if (changed.length) out.push(`changed ${changed.join(", ")}`)
  for (const key of Object.keys(now) as Array<keyof typeof now>) {
    const list = (v: unknown): string[] => (Array.isArray(v) ? v : v && typeof v === "object" ? Object.keys(v) : [])
    const before = new Set(key === "files" ? Object.keys(filesWere) : list(was[key])), after = new Set(list(now[key]))
    const added = [...after].filter((x) => !before.has(x)), removed = [...before].filter((x) => !after.has(x))
    if (added.length) out.push(`${key} + ${added.join(", ")}`)
    if (removed.length) out.push(`${key} - ${removed.join(", ")}`)
    if (key !== "files" && !added.length && !removed.length && JSON.stringify(was[key]) !== JSON.stringify(now[key])) out.push(`${key}: another order`)
  }
  return out.join("; ")
}

/**
 * "the github plugin needs "egress.headerInjection"" → github, egress.headerInjection; "the browse
 * plugin needs a network that … ("lends")" → browse, lends; "s3: needs the T3 server" → s3.
 */
export const refusalOf = (message: string) => {
  const m = /the (\S+) plugin needs "([^"]+)"/.exec(message) ?? /the (\S+) plugin needs [^(]*\("([^"]+)"\)/.exec(message) ?? /^(\S+?): needs (?:the )?(\S+)/.exec(message)
  return { message, ...(m?.[1] ? { plugin: m[1] } : {}), ...(m?.[2] ? { needs: m[2] } : {}) }
}

// ---------------------------------------------------------------- the run

export interface RunOptions {
  readonly onEvent?: (event: MatrixEvent) => void
  /** Write each planned cell's outline to plans.json in place of comparing it. */
  readonly update?: boolean
  /** Only these cells (`provider/stack`, or a provider or a stack alone). */
  readonly only?: ReadonlyArray<string>
}

export const runMatrix = async (options: RunOptions = {}): Promise<MatrixReport> => {
  const emit = options.onEvent ?? (() => {})
  const dir = mkdtempSync(join(tmpdir(), "sbx-matrix-"))
  const saved: Record<string, Saved> = existsSync(PLANS_FILE) ? JSON.parse(readFileSync(PLANS_FILE, "utf8")) : {}
  const next: Record<string, Saved> = options.update ? {} : saved
  const want = (provider: string, stack: string) =>
    !options.only?.length || options.only.some((o) => o === `${provider}/${stack}` || o === provider || o === stack)

  const cells = PROVIDERS.flatMap((p) => STACKS.filter((s) => want(p.id, s.id)).map((s) => [p, s] as const))
  const info: MatrixInfo = {
    tier: "plan",
    title: "sbxctl / plugin matrix",
    providers: await Promise.all(PROVIDERS.map(async (p) => ({ id: p.id, name: p.name, mark: p.mark, capabilities: await capabilitiesOf(p, dir) }))),
    stacks: STACKS.map((s) => {
      const byProvider = Object.fromEntries(PROVIDERS.map((p) => [p.id, s.plugins(dir, p.id).map((x) => x.id)]))
      const first = byProvider[PROVIDERS[0]!.id]!
      const same = PROVIDERS.every((p) => JSON.stringify(byProvider[p.id]) === JSON.stringify(first))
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
      const check = (cid: CheckId, ok: boolean, detail?: string) => {
        const result: CheckResult = { id: cid, label: CHECK_LABELS[cid], ok, ...(detail ? { detail } : {}), t: now() }
        checks.push(result)
        emit({ type: "check", id, check: result })
        return ok
      }
      const cell = await runCell(provider, stack, dir, check, saved[id], (s) => (next[id] = s), options.update === true)
      const result: CellResult = { id, provider: provider.id, stack: stack.id, t0, t1: now(), checks, ...cell }
      results.push(result)
      emit({ type: "cell", cell: result })
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }

  if (options.update) {
    const merged = options.only?.length ? { ...saved, ...next } : next
    // A line for each list of each cell, and for each file: a change shows as the lines of the
    // cells it reaches.
    const cellLines = (value: Saved) =>
      Object.entries(value)
        .map(([k, v]) =>
          v && typeof v === "object" && !Array.isArray(v)
            ? `    ${JSON.stringify(k)}: {\n${Object.entries(v).map(([f, h]) => `      ${JSON.stringify(f)}: ${JSON.stringify(h)}`).join(",\n")}\n    }`
            : `    ${JSON.stringify(k)}: ${JSON.stringify(v).replaceAll('","', '", "')}`,
        )
        .join(",\n")
    const body = Object.keys(merged)
      .sort()
      .map((k) => `  ${JSON.stringify(k)}: {\n${cellLines(merged[k]!)}\n  }`)
      .join(",\n")
    writeFileSync(PLANS_FILE, `{\n${body}\n}\n`)
  }
  const ms = now()
  const failed = results.filter((r) => r.status === "failed").length
  const checks = results.reduce((n, r) => n + r.checks.length, 0)
  // Only a run of every cell made every stack, so only then is coverage known.
  const uncovered = options.only?.length ? [] : FACTORIES.filter((f) => !used.has(f))
  emit({ type: "end", ms, passed: results.length - failed, failed, checks, coverage: uncovered })
  return { ...info, at, ms, passed: results.length - failed, failed, checks, uncovered, results }
}

const runCell = async (
  provider: MatrixProvider,
  stack: Stack,
  dir: string,
  check: (id: CheckId, ok: boolean, detail?: string) => boolean,
  saved: Saved | undefined,
  save: (s: Saved) => void,
  update: boolean,
): Promise<Pick<CellResult, "status" | "plugins" | "refusal" | "plan">> => {
  const plugins = stack.plugins(dir, provider.id)
  const expected = stack.refused?.[provider.id]
  const first = await plan(provider, dir, plugins)
  const pluginsAs = (state: CellPlugin["state"], blocking?: string) =>
    plugins.map((p): CellPlugin => ({ id: p.id, factory: factoryOf(p), state: blocking && p.id === blocking ? "blocks" : state }))

  // outcome
  if (!first.ok) {
    const refusal = refusalOf(first.message)
    if (expected === undefined) {
      check("outcome", false, `refused: ${first.message}`)
      return { status: "failed", plugins: pluginsAs("waiting", refusal.plugin), refusal }
    }
    const ok = check("outcome", first.message === expected, first.message === expected ? `refused: ${first.message}` : `refused, but with other words: ${first.message}\nexpected: ${expected}`)
    if (update) save({ refused: first.message })
    return { status: ok ? "refused" : "failed", plugins: pluginsAs("waiting", refusal.plugin), refusal }
  }
  if (expected !== undefined) {
    check("outcome", false, `planned, but should be refused: ${expected}`)
    return { status: "failed", plugins: pluginsAs("waiting"), plan: outlineOf(first.plan) }
  }
  check("outcome", true, "planned")
  const base = comparable(first)
  let failed = false

  // stable
  const again = await plan(provider, dir, plugins)
  const same = again.ok && comparable(again) === base
  if (!check("stable", same, same ? undefined : again.ok ? "a second plan of the same profile differs" : `the second plan was refused: ${again.message}`)) failed = true

  // every plugin counts
  const quiet = stack.quiet ?? {}
  const states: CellPlugin[] = []
  const noEffect: string[] = []
  for (const plugin of plugins) {
    const factory = factoryOf(plugin)
    const without = await plan(provider, dir, plugins.filter((p) => p !== plugin))
    const counts = !without.ok || comparable(without) !== base
    const why = quiet[factory]
    if (counts) states.push({ id: plugin.id, factory, state: "counts", ...(why ? { note: `said to be quiet, but it counts: ${why}` } : {}) })
    else if (why) states.push({ id: plugin.id, factory, state: "quiet", note: why })
    else {
      states.push({ id: plugin.id, factory, state: "failed", note: "taking it out changes nothing" })
      noEffect.push(plugin.id)
    }
  }
  const stale = states.filter((s) => s.state === "counts" && s.note).map((s) => s.id)
  if (!check("counts", noEffect.length === 0 && stale.length === 0, noEffect.length ? `changes nothing: ${noEffect.join(", ")}` : stale.length ? `said to be quiet, but count: ${stale.join(", ")}` : undefined)) failed = true

  // no clashes: what each plugin writes on top of what it needs
  const byFactory = new Map(plugins.map((p) => [factoryOf(p), p]))
  const own = new Map<string, { files: Set<string>; env: Map<string, string> }>()
  const cache = new Map<string, Planned>()
  const planOf = async (list: SandboxPlugin[]) => {
    const key = list.map((p) => p.id).join(" ")
    if (!cache.has(key)) cache.set(key, await plan(provider, dir, list))
    return cache.get(key)!
  }
  const envOf = (p: Plan) => new Map(Object.entries({ ...p.guest.env, ...p.spec.env }).map(([k, v]) => [k, String(v)]))
  const clashes: string[] = []
  const adds = new Map<string, string>()
  for (const plugin of plugins) {
    const needs = (NEEDS[factoryOf(plugin)] ?? []).map((f) => byFactory.get(f)).filter((p): p is SandboxPlugin => p !== undefined)
    const [alone, under] = await Promise.all([planOf([...needs, plugin]), planOf(needs)])
    if (!alone.ok || !under.ok) {
      clashes.push(`${plugin.id} can't be planned on its own: ${!alone.ok ? alone.message : (under as { message: string }).message}`)
      continue
    }
    const beneath = new Set(under.plan.guest.files), beneathEnv = envOf(under.plan)
    const mine = {
      files: new Set(alone.plan.guest.files.filter((f) => !beneath.has(f))),
      env: new Map([...envOf(alone.plan)].filter(([k, v]) => beneathEnv.get(k) !== v && !MERGED_ENV.has(k))),
    }
    own.set(plugin.id, mine)
    const count = (n: number, one: string) => (n === 0 ? "" : n === 1 ? `${/^[aeiou]/.test(one) ? "an" : "a"} ${one}` : `${n} ${one}s`)
    const newOnes = <T>(all: ReadonlyArray<T>, before: ReadonlyArray<T>, key: (x: T) => string) => all.filter((x) => !before.some((b) => key(b) === key(x))).length
    const parts = [
      count(newOnes(alone.plan.image.steps, under.plan.image.steps, (s) => s.id), "layer"),
      count(newOnes(alone.plan.spec.sidecars, under.plan.spec.sidecars, (s) => s.name), "sidecar"),
      count(newOnes(alone.plan.spec.egress, under.plan.spec.egress, (r) => r.domain), "egress rule"),
      count(newOnes(alone.plan.spec.volumes ?? [], under.plan.spec.volumes ?? [], (v) => v.mountPath), "volume"),
      count(mine.files.size, "file"),
      count(mine.env.size, "variable"),
    ].filter(Boolean)
    adds.set(plugin.id, parts.length ? parts.join(", ") : "nothing of its own")
  }
  // A plugin built on another (NEEDS) adds to what that one writes: that is no clash.
  const factoryById = new Map(plugins.map((p) => [p.id, factoryOf(p)]))
  const builtOn = (a: string, b: string) => (NEEDS[factoryById.get(a)!] ?? []).includes(factoryById.get(b)!)
  const ids = [...own.keys()]
  for (let i = 0; i < ids.length; i++) {
    for (let j = i + 1; j < ids.length; j++) {
      if (builtOn(ids[i]!, ids[j]!) || builtOn(ids[j]!, ids[i]!)) continue
      const a = own.get(ids[i]!)!, b = own.get(ids[j]!)!
      for (const f of a.files) if (b.files.has(f)) clashes.push(`${ids[i]} and ${ids[j]} both write ${f}`)
      for (const [k, v] of a.env) if (b.env.has(k) && b.env.get(k) !== v) clashes.push(`${ids[i]} sets ${k}=${v}, ${ids[j]} sets it to ${b.env.get(k)}`)
    }
  }
  if (!check("clashes", clashes.length === 0, clashes.join("\n") || undefined)) failed = true

  // saved plan
  const outline = savedOf(first.plan, first.files)
  if (update) {
    save(outline)
    check("saved", true, "saved")
  } else {
    const diff = differences(saved, outline)
    const ok = diff === ""
    if (!check("saved", ok, ok ? undefined : `${diff} (if that is meant: bun test/matrix/run.ts --update)`)) failed = true
  }

  const plugged = states.map((s) => (adds.has(s.id) ? { ...s, adds: adds.get(s.id)! } : s))
  return { status: failed ? "failed" : "planned", plugins: plugged, plan: outlineOf(first.plan) }
}
